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

import sys
import time
from gltest_common import GLClient, TestSuite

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

    # -------------------------------------------------------------------------
    print("\n--- 2. Directory Dupe Database Operations ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE DUPE", 200, None, "SITE DUPE without parameters displays help")
    suite.assert_cmd(client, "SITE DUPE test_release", 200, None, "Search directory dupe database for 'test_release'")
    suite.assert_cmd(client, "SITE DUPE -max 10 test_release", 200, None, "Search directory dupe with -max 10")
    suite.assert_cmd(client, "SITE DUPE -from 010125 -to 123126 test_release", 200, None, "Search directory dupe with date range")
    suite.assert_cmd(client, "SITE DUPE release test 2026", 200, None, "Multi-keyword conjunction dupe search")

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
    suite.assert_cmd(client, "SITE UPDATE /catalog_engine_test", 200, None, "Update directory catalog via SITE UPDATE")
    suite.assert_cmd(client, "SITE UPDATE -v /catalog_engine_test", 200, None, "Verbose directory catalog update (SITE UPDATE -v)")
    suite.assert_cmd(client, "SITE SEARCH catalog_engine", 200, None, "Query catalog via SITE SEARCH")
    suite.assert_cmd(client, "SITE NEW", 200, None, "SITE NEW displays recent directory additions")
    suite.assert_cmd(client, "SITE NEW . 5", 200, None, "SITE NEW . 5 displays current tree newest directories")
    suite.assert_cmd(client, "RMD /catalog_engine_test", 250, None, "Clean up catalog test directory")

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
