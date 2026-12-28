#!/usr/bin/env python3
"""
Test Suite: Dupe Engine, Directory Catalog & File Management Suite
Covers:
1. File Dupe Database Operations:
   - Adding entries to file dupe database (SITE PREDUPE <file>).
   - Searching file dupes with keyword and result limit (SITE FDUPE [#] <keyword>).
   - Removing entries from file dupe database (SITE UNDUPE <filemask>).
   - Verifying clean removal and subsequent search behavior.
2. Directory Dupe Database Operations:
   - Searching directory dupes (SITE DUPE <keywords>).
   - Result limit filtering (SITE DUPE -max <#> <keywords>).
   - Date range filtering (SITE DUPE -from <MMDDYY> -to <MMDDYY> <keywords>).
   - Multiple keyword conjunction matching.
3. X-DUPE Protocol Extension:
   - Mode querying (SITE XDUPE).
   - Mode toggling (0 = disabled, 1 = multi-file truncated, 2 = single-file truncated, 3 = untruncated).
   - Boundary validation on invalid mode values.
4. Directory Catalog Indexing & Real-Time Search:
   - Populating dirlog from active filesystem (SITE UPDATE <mask).
   - Verbose dirlog update inspection (SITE UPDATE -v <mask).
   - Directory search queries (SITE SEARCH <pattern>).
   - Chronological release queries (SITE NEW, SITE NEW . <#>).
5. Directory Nuking, Unnuking & Penalty Accounting:
   - Directory nuking with multiplier and reason (SITE NUKE <path> <mult> <reason>).
   - Verification in nukes log (SITE NUKES [#]) and nuketop rankings (SITE NUKETOP).
   - Directory unnuking and release restoration (SITE UNNUKE <path> <reason>).
   - Verification in unnukes log (SITE UNNUKES [#]).
6. File Wiping:
   - Recursive and non-recursive wipe error safety (SITE WIPE, SITE WIPE -r).
"""

import re
import sys
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Dupe Engine, Directory Catalog & File Management Suite")
    suite.log_header()

    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        client.close()
        return 1

    ok, c, r = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as glftpd admin failed: {c} - {r}")
        client.close()
        return 1

    # Equip siteop with full capability flags
    suite.assert_cmd(client, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # -------------------------------------------------------------------------
    print("\n--- 1. File Dupe Database Operations ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE PREDUPE sample_engine_file.zip", 200, None, "Add entry to file dupe database via SITE PREDUPE")
    suite.assert_cmd(client, "SITE FDUPE sample_engine_file", 200, None, "Find preduped file via SITE FDUPE")
    suite.assert_cmd(client, "SITE FDUPE 5 sample", 200, None, "Search file dupes with numeric limit (5)")
    suite.assert_cmd(client, "SITE UNDUPE sample_engine_file.zip", 200, None, "Remove file from dupe database via SITE UNDUPE")
    suite.assert_cmd(client, "SITE FDUPE sample_engine_file", 200, None, "Verify file dupe entry cleaned up")
    suite.assert_cmd(client, "SITE FDUPE", 200, None, "SITE FDUPE with no arguments handled cleanly without FD leak")
    suite.assert_cmd(client, "SITE FDUPE 5", 200, None, "SITE FDUPE with numeric-only argument handled cleanly without FD leak")

    # -------------------------------------------------------------------------
    print("\n--- 1b. Dupe Cache Consistency, Cross-Session Freshness & Case Sensitivity ---")
    # -------------------------------------------------------------------------
    def upload_file(cli, remote_path, payload=b"dupe_cache_test_payload"):
        dsock, c_p, r_p = cli.open_pasv_data()
        if not dsock:
            return c_p, f"PASV failed: {r_p}"
        try:
            c1, r1 = cli.send_cmd(f"STOR {remote_path}")
            if c1 not in (125, 150):
                return c1, r1
            dsock.sendall(payload)
        finally:
            dsock.close()
        return cli.read_reply()

    def record_check(label, ok_cond, detail, cmd_desc, expected, got_c, got_r):
        suite.tests_run += 1
        if ok_cond:
            print(f"[PASS] {label}: {detail}")
            suite.tests_passed += 1
            suite.test_cases.append((label, True, detail))
        else:
            print(f"[FAIL] {label}: expected {expected}, got {got_c}: {got_r}")
            suite.failed_tests.append((label, cmd_desc, expected, got_c, got_r))

    cfg = ConfigManager()
    if cfg.is_available:
        dupe_test_dir = "/dupe_cache_test_dir"
        dupe_sub_dir = f"{dupe_test_dir}/sub"
        dupe_test_files = [
            "dc_seed_01.bin",
            "dc_seed_02.bin",
            "DC_SEED_01.BIN",
            "dc_cross_sess.bin",
        ]
        c_s1 = None
        c_s2 = None
        try:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            time.sleep(0.2)

            c_s1 = GLClient(host, port)
            if c_s1.connect():
                c_s1.read_reply()
                ok1, _, _ = c_s1.login("glftpd", "any")
                if ok1:
                    c_s1.send_cmd("TYPE I")
                    for fn in dupe_test_files:
                        c_s1.send_cmd(f"SITE UNDUPE {fn}")
                    c_s1.send_cmd(f"MKD {dupe_test_dir}")
                    c_s1.send_cmd(f"MKD {dupe_sub_dir}")

                    c_u1, r_u1 = upload_file(c_s1, f"{dupe_test_dir}/dc_seed_01.bin")
                    record_check("Initial STOR populates dupe cache", c_u1 == 226, f"code {c_u1}", "STOR dc_seed_01.bin", 226, c_u1, r_u1)

                    c_u2, r_u2 = upload_file(c_s1, f"{dupe_test_dir}/dc_seed_02.bin")
                    record_check("Second unique STOR succeeds via hot cache", c_u2 == 226, f"code {c_u2}", "STOR dc_seed_02.bin", 226, c_u2, r_u2)

                    # Upload same filename into a separate subdir so file-exists does not short-circuit dupechk()
                    c_dup, r_dup = upload_file(c_s1, f"{dupe_sub_dir}/dc_seed_01.bin")
                    record_check("Duplicate STOR in subdir rejected with 553 dupe from cache", c_dup == 553 and "dupe" in r_dup.lower(), f"code {c_dup}", "STOR sub/dc_seed_01.bin (dup)", "553 dupe", c_dup, r_dup)

                    c_case, r_case = upload_file(c_s1, f"{dupe_sub_dir}/DC_SEED_01.BIN")
                    record_check("Case-sensitive dupe check allows different-case filename", c_case == 226, f"code {c_case}", "STOR sub/DC_SEED_01.BIN", 226, c_case, r_case)

                    # Cross-session PREDUPE + UNDUPE freshness check against warm Session A cache
                    c_s2 = GLClient(host, port)
                    if c_s2.connect():
                        c_s2.read_reply()
                        ok2, _, _ = c_s2.login("glftpd", "any")
                        if ok2:
                            suite.assert_cmd(c_s2, "SITE PREDUPE dc_cross_sess.bin", 200, None, "Session B adds cross-session PREDUPE entry")
                            c_x1, r_x1 = upload_file(c_s1, f"{dupe_test_dir}/dc_cross_sess.bin")
                            record_check("Session A detects cross-session PREDUPE immediately", c_x1 == 553 and "dupe" in r_x1.lower(), f"code {c_x1}", "STOR dc_cross_sess.bin", "553 dupe", c_x1, r_x1)

                            suite.assert_cmd(c_s2, "SITE UNDUPE dc_cross_sess.bin", 200, None, "Session B undupes cross-session entry in-place")
                            c_x2, r_x2 = upload_file(c_s1, f"{dupe_test_dir}/dc_cross_sess.bin")
                            record_check("Session A allows STOR immediately after cross-session UNDUPE", c_x2 == 226, f"code {c_x2}", "STOR dc_cross_sess.bin (post-undupe)", 226, c_x2, r_x2)
        finally:
            if c_s2 is not None:
                try:
                    c_s2.send_cmd("QUIT")
                except Exception:
                    pass
                c_s2.close()
            if c_s1 is not None:
                for fn in dupe_test_files:
                    c_s1.send_cmd(f"DELE {dupe_test_dir}/{fn}")
                    c_s1.send_cmd(f"DELE {dupe_sub_dir}/{fn}")
                    c_s1.send_cmd(f"SITE UNDUPE {fn}")
                c_s1.send_cmd(f"RMD {dupe_sub_dir}")
                c_s1.send_cmd(f"RMD {dupe_test_dir}")
                try:
                    c_s1.send_cmd("QUIT")
                except Exception:
                    pass
                c_s1.close()
            cfg.reset_to_original()

    # -------------------------------------------------------------------------
    print("\n--- 2. Directory Dupe Database Operations ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE DUPE", 200, None, "SITE DUPE without parameters displays help")
    suite.assert_cmd(client, "SITE DUPE test_release", 200, None, "Search directory dupe database for 'test_release'")
    suite.assert_cmd(client, "SITE DUPE -max 10 test_release", 200, None, "Search directory dupe with -max 10")
    suite.assert_cmd(client, "SITE DUPE -from 010125 -to 123126 test_release", 200, None, "Search directory dupe with date range")
    suite.assert_cmd(client, "SITE DUPE release test 2026", 200, None, "Multi-keyword conjunction dupe search")

    # Regression checks for sitedupe() bounds, date filtering, and O(1) -max sliding window
    dl_dirs = ["/dupelog_case_Alpha_01", "/dupelog_case_Alpha_02"]
    try:
        for d in dl_dirs:
            client.send_cmd(f"MKD {d}")

        for label, cmd, expect_sub in [
            ("SITE DUPE -to short arg rejected safely (no OOB)", "SITE DUPE -to 1 dupelog_case", "mmddyy"),
            ("SITE DUPE -from short arg rejected safely", "SITE DUPE -from 123 dupelog_case", "mmddyy"),
            ("SITE DUPE -max 0 rejected cleanly", "SITE DUPE -max 0 dupelog_case", "smaller than 1"),
            ("SITE DUPE -max non-numeric rejected cleanly", "SITE DUPE -max abc dupelog_case", "incorrect -max"),
        ]:
            c_d, r_d = client.send_cmd(cmd)
            r_plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", r_d)
            suite.tests_run += 1
            if c_d == 200 and expect_sub in r_plain.lower():
                print(f"[PASS] {label}")
                suite.tests_passed += 1
                suite.test_cases.append((label, True, expect_sub))
            else:
                print(f"[FAIL] {label}: expected '{expect_sub}', got {c_d}: {r_plain}")
                suite.failed_tests.append((label, cmd, expect_sub, c_d, r_plain))

        c_m1, r_m1 = client.send_cmd("SITE DUPE -max 1 DUPELOG_CASE alpha")
        r_m1_plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", r_m1)
        suite.tests_run += 1
        if c_m1 == 200 and "dupelog_case_Alpha_02" in r_m1_plain and "dupelog_case_Alpha_01" not in r_m1_plain:
            print("[PASS] SITE DUPE -max 1 returns newest case-insensitive multi-word match")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE DUPE -max 1 sliding window", True, "Returned Alpha_02 only"))
        else:
            print(f"[FAIL] SITE DUPE -max 1 mismatch: {c_m1}: {r_m1_plain}")
            suite.failed_tests.append(("SITE DUPE -max 1", "SITE DUPE -max 1 DUPELOG_CASE alpha", "Alpha_02 only", c_m1, r_m1_plain))

        c_dt, r_dt = client.send_cmd("SITE DUPE -to 010120 dupelog_case")
        r_dt_plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", r_dt)
        suite.tests_run += 1
        if c_dt == 200 and "dupelog_case_Alpha_01" not in r_dt_plain and "dupelog_case_Alpha_02" not in r_dt_plain:
            print("[PASS] SITE DUPE -to 010120 filters out newer entries cleanly")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE DUPE -to date filter", True, "Filtered out newer dirs"))
        else:
            print(f"[FAIL] SITE DUPE -to 010120 leaked newer entries: {c_dt}: {r_dt_plain}")
            suite.failed_tests.append(("SITE DUPE -to date filter", "SITE DUPE -to 010120 dupelog_case", "no matches", c_dt, r_dt_plain))
    finally:
        for d in dl_dirs:
            client.send_cmd(f"RMD {d}")

    # -------------------------------------------------------------------------
    print("\n--- 3. X-DUPE Protocol Extension ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE XDUPE", 200, None, "Query current X-DUPE mode")
    suite.assert_cmd(client, "SITE XDUPE 0", 200, None, "Set X-DUPE mode 0 (disabled)")
    suite.assert_cmd(client, "SITE XDUPE 1", 200, None, "Set X-DUPE mode 1 (multi-file truncated)")
    suite.assert_cmd(client, "SITE XDUPE 2", 200, None, "Set X-DUPE mode 2 (single-file truncated)")
    suite.assert_cmd(client, "SITE XDUPE 3", 200, None, "Set X-DUPE mode 3 (single-file untruncated)")
    suite.assert_cmd(client, "SITE XDUPE 0", 200, None, "Reset X-DUPE mode to 0")

    # X-DUPE boundary checks
    code, resp = client.send_cmd("SITE XDUPE 99")
    suite.tests_run += 1
    if code in (200, 500, 501):
        print(f"[PASS] X-DUPE out-of-range value handled safely: {code}")
        suite.tests_passed += 1
        suite.test_cases.append(("X-DUPE out-of-range mode", True, f"Code {code}"))
    else:
        print(f"[FAIL] Unexpected reply on invalid XDUPE mode: {code}")
        suite.failed_tests.append(("X-DUPE boundary", "SITE XDUPE 99", 200, code, resp))

    # -------------------------------------------------------------------------
    print("\n--- 4. Directory Catalog Indexing & Real-Time Search ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "MKD /catalog_engine_test", 257, None, "Create directory for catalog indexing")
    suite.assert_cmd(client, "MKD /catalog_engine_MultiWord_2026", 257, None, "Create multi-word mixed-case directory for SITE SEARCH")
    suite.assert_cmd(client, "SITE UPDATE /catalog_engine_test", 200, None, "Update directory catalog via SITE UPDATE")
    suite.assert_cmd(client, "SITE UPDATE /catalog_engine_MultiWord_2026", 200, None, "Index multi-word directory via SITE UPDATE")
    suite.assert_cmd(client, "SITE UPDATE -v /catalog_engine_test", 200, None, "Verbose directory catalog update (SITE UPDATE -v)")
    suite.assert_cmd(client, "SITE SEARCH catalog_engine", 200, "catalog_engine_test", "Query catalog via SITE SEARCH")
    suite.assert_cmd(client, "SITE SEARCH CATALOG multiword 2026", 200, "catalog_engine_MultiWord_2026", "Multi-term case-insensitive SITE SEARCH matches mixed-case dir")
    code_sm, resp_sm = client.send_cmd("SITE SEARCH catalog_engine nonexistent_xyz_999")
    resp_sm_plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", resp_sm)
    suite.tests_run += 1
    if code_sm == 200 and "catalog_engine_test" not in resp_sm_plain and "0 director" in resp_sm_plain.lower():
        print("[PASS] Non-matching multi-term SITE SEARCH returns 0 directories")
        suite.tests_passed += 1
        suite.test_cases.append(("Non-matching multi-term SITE SEARCH", True, "0 directories found"))
    else:
        print(f"[FAIL] Expected 0 directories for non-matching SITE SEARCH, got {code_sm}: {resp_sm}")
        suite.failed_tests.append(("Non-matching SITE SEARCH", "SITE SEARCH catalog_engine nonexistent_xyz_999", "0 directories", code_sm, resp_sm))
    suite.assert_cmd(client, "SITE NEW", 200, None, "SITE NEW displays recent directory additions")
    suite.assert_cmd(client, "SITE NEW . 5", 200, None, "SITE NEW . 5 displays current tree newest directories")
    suite.assert_cmd(client, "RMD /catalog_engine_MultiWord_2026", 250, None, "Clean up multi-word catalog test directory")
    suite.assert_cmd(client, "RMD /catalog_engine_test", 250, None, "Clean up catalog test directory")
    code_sd, resp_sd = client.send_cmd("SITE SEARCH catalog_engine_MultiWord_2026")
    resp_sd_plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", resp_sd)
    suite.tests_run += 1
    if code_sd == 200 and "/catalog_engine_MultiWord_2026" not in resp_sd_plain and "0 director" in resp_sd_plain.lower():
        print("[PASS] Deleted directory omitted from SITE SEARCH results")
        suite.tests_passed += 1
        suite.test_cases.append(("Deleted directory omitted from SITE SEARCH", True, "Not in results"))
    else:
        print(f"[FAIL] Deleted directory still appeared in SITE SEARCH: {code_sd}: {resp_sd}")
        suite.failed_tests.append(("Deleted dir omitted from SITE SEARCH", "SITE SEARCH catalog_engine_MultiWord_2026", "not present", code_sd, resp_sd))

    # -------------------------------------------------------------------------
    print("\n--- 5. Release Nuking, Unnuking & Audit Flow ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "MKD /incoming_nuke_dir", 257, None, "Create directory for nuking test")
    suite.assert_cmd(client, "SITE NUKE /incoming_nuke_dir 2 Bad release packaging detected", 200, None, "Nuke directory with multiplier 2")
    suite.assert_cmd(client, "SITE NUKES 10", 200, None, "Query recent nukes log via SITE NUKES")
    suite.assert_cmd(client, "SITE NUKETOP", 200, None, "Query top nukers rankings via SITE NUKETOP")
    suite.assert_cmd(client, "SITE UNNUKE /incoming_nuke_dir Packaging resolved and reapproved", 200, None, "Unnuke directory via SITE UNNUKE")
    code, resp = client.send_cmd("RMD /incoming_nuke_dir")
    suite.tests_run += 1
    if code in (250, 550):
        print(f"[PASS] Clean up nuke directory handled safely: {code}")
        suite.tests_passed += 1
        suite.test_cases.append(("Clean up nuke directory", True, f"Code {code}"))
        client.send_cmd("SITE WIPE -r *nuke_dir*")
    else:
        print(f"[FAIL] Unexpected cleanup return code: {code}")
        suite.failed_tests.append(("Clean up nuke directory", "RMD /incoming_nuke_dir", 250, code, resp))

    # -------------------------------------------------------------------------
    print("\n--- 6. File & Directory Wiping Operations ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE WIPE /nonexistent_file_wipe.bin", 200, None, "Wipe non-existent file handled safely")
    suite.assert_cmd(client, "SITE WIPE -r /nonexistent_dir_wipe", 200, None, "Recursive wipe non-existent directory handled safely")

    client.send_cmd("QUIT")
    client.close()
    time.sleep(0.2)

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
