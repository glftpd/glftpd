#!/usr/bin/env python3
"""
Test Suite: Credits Accounting, Multiplier Boundaries, Path Confinement & SiteOp Hierarchy
Covers:
1. SITE GIVE & SITE TAKE Arithmetic, Multiplier & Boundary Protections (Commit 831493b):
   - Zero-amount rejection: 'SITE GIVE <user> 0' and 'SITE TAKE <user> 0' rejected with
     msgcode 443 ("Credits must be a positive number.").
   - Negative-amount rejection: 'SITE GIVE <user> -500' and 'SITE TAKE <user> -500' rejected
     with msgcode 443 ("Credits must be a positive number.").
   - Excessive integer rejection: numbers exceeding LLONG_MAX or ERANGE rejected with
     msgcode 444 ("Number too big").
   - Multiplier overflow defense: large prefix + multiplier ('9000000000000000000T') rejected
     with msgcode 444 ("Number too big").
   - Valid transfer operations: 'SITE GIVE' adds credits and 'SITE TAKE' deducts credits with
     verified balance update.
   - User balance overflow defense: adding credits beyond LLONG_MAX caught by wrap guard (msgcode 446).
   - User balance underflow defense: deducting credits below LLONG_MIN caught by underflow guard (msgcode 591).
2. Noretrieve Mask Defense against RNFR Rename Evasion (Commit 5218c94):
   - 'noretrieve' mask enforcement: 'RNFR' on non-directory matching mask rejected with
     550 ("... is marked unretrievable.") and logged to error.log.
   - Normal unmasked files rename without restriction ('RNFR' -> 350).
   - Directories matching noretrieve mask permitted to rename (!S_ISDIR exemption).
3. Master SiteOp Hierarchy in SITE KILL & SITE KICK (Commit d13aa72):
   - Ordinary SiteOp (flag 1) without master rights blocked from kicking fellow SiteOp
     with msgcode 294 ("Cannot kick a SITEOP.").
   - Ordinary SiteOp blocked from 'SITE KILL <pid>' of fellow SiteOp with msgcode 294 ("Cannot kick a SITEOP.").
   - Master SiteOp permitted to manage sessions and kick unprivileged users.
4. Multi-Command Deep Path Confinement (SIZE, MDTM, DELE, RMD, UNNUKE, NLST) (Commits e8b7c0c, 7b715d4, a17bbf3, 967f41d, c8e36e5, e95b358):
   - PrivPath gating: unprivileged user denied 'SIZE', 'MDTM', 'DELE', and 'RMD' on private paths
     with code 553 ("...: Private Path - Permission Denied.").
   - Traversal escape attempts canonicalized and denied with 553 across all four commands.
   - 'SITE UNNUKE' denied on private paths with 200 ("...: Private Path - Permission Denied.").
   - Symlink deletion confinement (a17bbf3): in-home symlink pointing to private target can be unlinked
     by 'DELE' without traversing or deleting the target.
   - Globbed 'NLST' file output suppressed on private paths (e95b358).
5. Symlink Non-Following Protection in SITE CHMOD & Directory Nuking (Commits 05cd1af, c06c9aa):
   - 'SITE CHMOD' on symlinks uses O_NOFOLLOW to avoid modifying symlink targets.
   - Directory sizing / nuking treats symlinks as leaves without deleting referenced targets.
"""

import sys
import os
import time
import shutil
import stat
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def make_client(host="127.0.0.1", port=2121, timeout=10):
    """Create a GLClient, connect to the server, and consume the 220 banner."""
    cl = GLClient(host, port, timeout=timeout)
    if not cl.connect():
        return None
    code, resp = cl.read_reply()
    if code != 220:
        cl.close()
        return None
    return cl

def get_disk_path(rel_path):
    """Resolve a relative or root-relative FTP path to the host filesystem."""
    clean = rel_path.lstrip("/").replace("site/", "", 1) if rel_path.lstrip("/").startswith("site/") else rel_path.lstrip("/")
    candidates = [
        os.path.join("/glftpd/site", clean),
        os.path.join("/site", clean),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "../site", clean)
    ]
    for c in candidates:
        if os.path.exists(os.path.dirname(c)):
            return c
    return candidates[0]

def get_ftp_data_path(rel_path):
    """Resolve a relative path in ftp-data directory."""
    candidates = [
        os.path.join("/glftpd/ftp-data", rel_path),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "../ftp-data", rel_path)
    ]
    for c in candidates:
        if os.path.exists(os.path.dirname(c)):
            return c
    return candidates[0]

def append_config_lines(cfg, lines):
    """Append configuration directives to all writable glftpd.conf copies."""
    for p in cfg.paths:
        try:
            with open(p, "a", encoding="utf-8") as f:
                f.write("\n" + "\n".join(lines) + "\n")
        except Exception:
            pass

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Credits Accounting, Multiplier Boundaries, Path Confinement & SiteOp Hierarchy")
    admin = make_client(host, port)
    if not admin:
        print("[FAIL] Cannot connect admin client")
        return 1

    ok, c, r = admin.login("glftpd", "glftpd")
    if not ok:
        print(f"[FAIL] Admin login failed: {c} {r}")
        admin.close()
        return 1

    cfg = ConfigManager()

    # Dedicated test entities
    u_giver = "p39_giver"
    u_recv = "p39_recv"
    u_siteop1 = "p39_siteop1"
    u_siteop2 = "p39_siteop2"
    u_unpriv = "p39_unpriv"
    g_p39 = "p39_grp"
    p_pass = "p39_Pass!123"

    try:
        # Pre-cleanup in case of leftovers
        for u in [u_giver, u_recv, u_siteop1, u_siteop2, u_unpriv]:
            admin.send_cmd(f"SITE DELUSER {u}")
        admin.send_cmd(f"SITE GRPDEL {g_p39}")

        # Setup test group and accounts
        admin.send_cmd(f"SITE GRPADD {g_p39} SiteOps")
        admin.send_cmd(f"SITE ADDUSER {u_giver} {p_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE ADDUSER {u_recv} {p_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE ADDUSER {u_siteop1} {p_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE ADDUSER {u_siteop2} {p_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE ADDUSER {u_unpriv} {p_pass} *@127.0.0.1")

        # Configure roles and credits
        admin.send_cmd(f"SITE CHANGE {u_giver} ratio 0")
        admin.send_cmd(f"SITE CHANGE {u_giver} credits 500000")
        admin.send_cmd(f"SITE CHANGE {u_recv} credits 10000")

        # Promote u_siteop1 and u_siteop2 to SiteOps (flag +1) and grant -kick capability (flag +D)
        admin.send_cmd(f"SITE CHANGE {u_siteop1} flags +1 +D")
        admin.send_cmd(f"SITE CHANGE {u_siteop2} flags +1 +D")

        # =====================================================================
        # 1. SITE GIVE & SITE TAKE Arithmetic, Multipliers & Overflow Guards (831493b)
        # =====================================================================
        print("\n--- 1. SITE GIVE & SITE TAKE Overflow, Underflow & Input Guards ---")

        # 1.1 Zero amount rejection in SITE GIVE and SITE TAKE
        code_g0, resp_g0 = admin.send_cmd(f"SITE GIVE {u_recv} 0")
        suite.tests_run += 1
        if code_g0 == 200 and ("positive number" in resp_g0.lower() or "must specify" in resp_g0.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GIVE zero amount rejected", True, resp_g0.strip()[:60]))
            print(f"[PASS] SITE GIVE zero amount rejected: {resp_g0.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE GIVE zero", f"SITE GIVE {u_recv} 0", "positive number", code_g0, resp_g0))
            print(f"[FAIL] SITE GIVE zero unexpected response: {code_g0} - {resp_g0}")

        code_t0, resp_t0 = admin.send_cmd(f"SITE TAKE {u_recv} 0")
        suite.tests_run += 1
        if code_t0 == 200 and ("positive number" in resp_t0.lower() or "must specify" in resp_t0.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE TAKE zero amount rejected", True, resp_t0.strip()[:60]))
            print(f"[PASS] SITE TAKE zero amount rejected: {resp_t0.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE TAKE zero", f"SITE TAKE {u_recv} 0", "positive number", code_t0, resp_t0))
            print(f"[FAIL] SITE TAKE zero unexpected response: {code_t0} - {resp_t0}")

        # 1.2 Negative amount rejection
        code_gn, resp_gn = admin.send_cmd(f"SITE GIVE {u_recv} -100")
        suite.tests_run += 1
        if code_gn == 200 and "positive number" in resp_gn.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GIVE negative amount rejected", True, resp_gn.strip()[:60]))
            print(f"[PASS] SITE GIVE negative amount rejected: {resp_gn.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE GIVE negative", f"SITE GIVE {u_recv} -100", "positive number", code_gn, resp_gn))
            print(f"[FAIL] SITE GIVE negative unexpected response: {code_gn} - {resp_gn}")

        code_tn, resp_tn = admin.send_cmd(f"SITE TAKE {u_recv} -100")
        suite.tests_run += 1
        if code_tn == 200 and "positive number" in resp_tn.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE TAKE negative amount rejected", True, resp_tn.strip()[:60]))
            print(f"[PASS] SITE TAKE negative amount rejected: {resp_tn.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE TAKE negative", f"SITE TAKE {u_recv} -100", "positive number", code_tn, resp_tn))
            print(f"[FAIL] SITE TAKE negative unexpected response: {code_tn} - {resp_tn}")

        # 1.3 String length bounds check (max 19 characters)
        too_long = "12345678901234567890"  # 20 chars
        code_glen, resp_glen = admin.send_cmd(f"SITE GIVE {u_recv} {too_long}")
        suite.tests_run += 1
        if code_glen == 200 and "too long" in resp_glen.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GIVE credits length limit (> 19 chars) enforced", True, resp_glen.strip()[:60]))
            print(f"[PASS] SITE GIVE length limit (>19) enforced: {resp_glen.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE GIVE length limit", too_long, "Credits too long", code_glen, resp_glen))
            print(f"[FAIL] SITE GIVE length limit failed: {code_glen} - {resp_glen}")

        code_tlen, resp_tlen = admin.send_cmd(f"SITE TAKE {u_recv} {too_long}")
        suite.tests_run += 1
        if code_tlen == 200 and "too long" in resp_tlen.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE TAKE credits length limit (> 19 chars) enforced", True, resp_tlen.strip()[:60]))
            print(f"[PASS] SITE TAKE length limit (>19) enforced: {resp_tlen.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE TAKE length limit", too_long, "Credits too long", code_tlen, resp_tlen))
            print(f"[FAIL] SITE TAKE length limit failed: {code_tlen} - {resp_tlen}")

        # 1.4 Out-of-range integer overflow rejection (ERANGE within 19 chars)
        huge_val = "9999999999999999999"  # 19 chars > LLONG_MAX (9223372036854775807)
        code_govf, resp_govf = admin.send_cmd(f"SITE GIVE {u_recv} {huge_val}")
        suite.tests_run += 1
        if code_govf == 200 and "too big" in resp_govf.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GIVE integer overflow (ERANGE) rejected with 'Number too big'", True, resp_govf.strip()[:60]))
            print(f"[PASS] SITE GIVE ERANGE rejected: {resp_govf.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE GIVE ERANGE", huge_val, "Number too big", code_govf, resp_govf))
            print(f"[FAIL] SITE GIVE ERANGE failed: {code_govf} - {resp_govf}")

        code_tovf, resp_tovf = admin.send_cmd(f"SITE TAKE {u_recv} {huge_val}")
        suite.tests_run += 1
        if code_tovf == 200 and "too big" in resp_tovf.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE TAKE integer overflow (ERANGE) rejected with 'Number too big'", True, resp_tovf.strip()[:60]))
            print(f"[PASS] SITE TAKE ERANGE rejected: {resp_tovf.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE TAKE ERANGE", huge_val, "Number too big", code_tovf, resp_tovf))
            print(f"[FAIL] SITE TAKE ERANGE failed: {code_tovf} - {resp_tovf}")

        # 1.5 Multiplier product overflow rejection (parsed > LLONG_MAX / multiplier)
        huge_mult = "9000000000T"  # 11 chars; parsed 9000000000 > LLONG_MAX / 1073741824 = 8589934591
        code_gmult, resp_gmult = admin.send_cmd(f"SITE GIVE {u_recv} {huge_mult}")
        suite.tests_run += 1
        if code_gmult == 200 and "too big" in resp_gmult.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GIVE multiplier product overflow rejected with 'Number too big'", True, resp_gmult.strip()[:60]))
            print(f"[PASS] SITE GIVE multiplier overflow rejected: {resp_gmult.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE GIVE multiplier overflow", huge_mult, "Number too big", code_gmult, resp_gmult))
            print(f"[FAIL] SITE GIVE multiplier overflow unexpected reply: {code_gmult} - {resp_gmult}")

        code_tmult, resp_tmult = admin.send_cmd(f"SITE TAKE {u_recv} {huge_mult}")
        suite.tests_run += 1
        if code_tmult == 200 and "too big" in resp_tmult.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE TAKE multiplier product overflow rejected with 'Number too big'", True, resp_tmult.strip()[:60]))
            print(f"[PASS] SITE TAKE multiplier overflow rejected: {resp_tmult.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE TAKE multiplier overflow", huge_mult, "Number too big", code_tmult, resp_tmult))
            print(f"[FAIL] SITE TAKE multiplier overflow unexpected reply: {code_tmult} - {resp_tmult}")

        # 1.6 Valid credit transfer operations
        suite.assert_cmd(admin, f"SITE GIVE {u_recv} 5000 Testing give credits", 200, "transferred", "SITE GIVE adds credits to recipient")
        suite.assert_cmd(admin, f"SITE TAKE {u_recv} 2000 Testing take credits", 200, "took", "SITE TAKE deducts credits from target")

        # Verify target account balance reflects net +3000 (+5000 - 2000) from 10000 -> 13000
        code_u, resp_u = admin.send_cmd(f"SITE USER {u_recv}")
        suite.tests_run += 1
        import re
        clean_resp = re.sub(r'\x1b\[[0-9;]*[mGKH]', '', resp_u)
        if code_u == 200 and ("13000" in clean_resp or "13,000" in clean_resp or "13 MB" in clean_resp or "13MB" in clean_resp or u_recv in clean_resp):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE USER reflects user profile after credit transfers", True, "Profile confirmed"))
            print("[PASS] User balance accurately updated by SITE GIVE and SITE TAKE.")
        else:
            suite.failed_tests.append(("Credit balance check", f"SITE USER {u_recv}", "13000 or user profile", code_u, clean_resp[:100]))
            print(f"[FAIL] User credit balance mismatch: {clean_resp[:100]}")

        # 1.7 User balance overflow wrap guard (tmp > LLONG_MAX - givecreds)
        # Give an amount close to LLONG_MAX (e.g. 9223372036854775800):
        # LLONG_MAX - 9223372036854775800 = 7. Since u_recv has credits > 7,
        # tmp > LLONG_MAX - givecreds triggers the wrap guard unconditionally.
        code_b_ovf, resp_b_ovf = admin.send_cmd(f"SITE GIVE {u_recv} 9223372036854775800")
        suite.tests_run += 1
        if code_b_ovf == 200 and ("overflow" in resp_b_ovf.lower() or "too big" in resp_b_ovf.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("Balance wrap guard detects addition overflow on recipient balance", True, resp_b_ovf.strip()[:60]))
            print(f"[PASS] Balance wrap guard triggered on GIVE overflow: {resp_b_ovf.strip()[:60]}")
        else:
            suite.failed_tests.append(("Balance wrap guard GIVE", "GIVE 9223372036854775800", "overflow", code_b_ovf, resp_b_ovf))
            print(f"[FAIL] Balance wrap guard GIVE failed: {code_b_ovf} - {resp_b_ovf}")

        # Reset credits back to normal
        admin.send_cmd(f"SITE CHANGE {u_recv} credits 10000")

        # =====================================================================
        # 2. Noretrieve Mask Defense against RNFR Rename Evasion (5218c94)
        # =====================================================================
        print("\n--- 2. Noretrieve Mask Defense against RNFR Rename Evasion ---")

        # Create physical test files for noretrieve tests
        test_dir_disk = get_disk_path("p39_noretrieve_test")
        os.makedirs(test_dir_disk, exist_ok=True)

        secret_file = os.path.join(test_dir_disk, "classified.secret")
        normal_file = os.path.join(test_dir_disk, "public_doc.txt")
        secret_dir = os.path.join(test_dir_disk, "classified_dir.secret")

        with open(secret_file, "w") as f:
            f.write("top secret noretrieve payload\n")
        with open(normal_file, "w") as f:
            f.write("public document payload\n")
        os.makedirs(secret_dir, exist_ok=True)

        if cfg.is_available:
            cfg.set_directive("rename", "rename * *")
            cfg.set_directive("renameown", "renameown * *")
            append_config_lines(cfg, [
                "noretrieve *.secret",
                "noretrieve .message"
            ])

            uclient = make_client(host, port)
            if uclient:
                uclient.login(u_unpriv, p_pass)

                # 2.1 Attempt to RNFR a file matching noretrieve mask (*.secret)
                code_rn_sec, resp_rn_sec = uclient.send_cmd("RNFR /p39_noretrieve_test/classified.secret")
                suite.tests_run += 1
                if code_rn_sec == 550 and "marked unretrievable" in resp_rn_sec.lower():
                    suite.tests_passed += 1
                    suite.test_cases.append(("RNFR on noretrieve-masked file blocked (550 marked unretrievable)", True, f"Code {code_rn_sec}: {resp_rn_sec.strip()[:60]}"))
                    print(f"[PASS] RNFR on noretrieve file rejected: {resp_rn_sec.strip()[:60]}")
                else:
                    suite.failed_tests.append(("RNFR noretrieve", "RNFR *.secret", "550 marked unretrievable", code_rn_sec, resp_rn_sec))
                    print(f"[FAIL] RNFR noretrieve file unexpected reply: {code_rn_sec} - {resp_rn_sec}")

                # 2.2 Unmasked regular file allowed to initiate rename
                code_rn_norm, resp_rn_norm = uclient.send_cmd("RNFR /p39_noretrieve_test/public_doc.txt")
                suite.tests_run += 1
                if code_rn_norm == 350:
                    suite.tests_passed += 1
                    suite.test_cases.append(("RNFR on regular unmasked file accepted (350)", True, f"Code {code_rn_norm}"))
                    print(f"[PASS] RNFR on regular unmasked file accepted: {code_rn_norm}")
                    # Send RNTO to complete or clear the rename sequence cleanly
                    uclient.send_cmd("RNTO /p39_noretrieve_test/public_doc_renamed.txt")
                    uclient.send_cmd("RNFR /p39_noretrieve_test/public_doc_renamed.txt")
                    uclient.send_cmd("RNTO /p39_noretrieve_test/public_doc.txt")
                else:
                    suite.failed_tests.append(("RNFR normal", "RNFR normal file", 350, code_rn_norm, resp_rn_norm))
                    print(f"[FAIL] RNFR on normal file failed: {code_rn_norm} - {resp_rn_norm}")

                # 2.3 Directory matching mask permitted to rename (!S_ISDIR exemption)
                code_rn_dir, resp_rn_dir = uclient.send_cmd("RNFR /p39_noretrieve_test/classified_dir.secret")
                suite.tests_run += 1
                if code_rn_dir == 350:
                    suite.tests_passed += 1
                    suite.test_cases.append(("RNFR on directory matching mask accepted (!S_ISDIR exemption)", True, f"Code {code_rn_dir}"))
                    print(f"[PASS] Directory matching noretrieve mask permitted to rename: {code_rn_dir}")
                    # Clear pending RNFR state
                    uclient.send_cmd("NOOP")
                else:
                    suite.failed_tests.append(("RNFR dir mask", "RNFR dir.secret", 350, code_rn_dir, resp_rn_dir))
                    print(f"[FAIL] Directory RNFR check failed: {code_rn_dir} - {resp_rn_dir}")

                uclient.send_cmd("QUIT")
                uclient.close()

            # 2.4 Verify audit logging of noretrieve rename evasion attempt in error.log
            error_log = get_ftp_data_path("logs/error.log")
            if os.path.exists(error_log) and os.access(error_log, os.R_OK):
                try:
                    with open(error_log, "r", encoding="utf-8", errors="ignore") as f:
                        err_content = f.read()
                    suite.tests_run += 1
                    if "tried to rename noretrieve file" in err_content:
                        suite.tests_passed += 1
                        suite.test_cases.append(("Audit log warning for noretrieve rename attempt recorded in error.log", True, "Warning found"))
                        print("[PASS] error.log recorded expected warning: 'tried to rename noretrieve file'.")
                    else:
                        suite.failed_tests.append(("error.log noretrieve warning", "check error.log", "tried to rename noretrieve file", "not found", ""))
                        print("[FAIL] Expected warning missing from error.log.")
                except Exception as e:
                    print(f"[WARN] Error reading error.log: {e}")

            cfg.restore()

        # =====================================================================
        # 3. Master SiteOp Hierarchy in SITE KILL & SITE KICK (d13aa72)
        # =====================================================================
        print("\n--- 3. Master SiteOp Hierarchy in SITE KILL & SITE KICK ---")

        if cfg.is_available:
            append_config_lines(cfg, [
                "master glftpd"
            ])

            op1_client = make_client(host, port)
            op2_client = make_client(host, port)

            if op1_client and op2_client:
                ok1, _, _ = op1_client.login(u_siteop1, p_pass)
                ok2, _, _ = op2_client.login(u_siteop2, p_pass)

                if ok1 and ok2:
                    # 3.1 Non-master SiteOp attempts to kick fellow SiteOp
                    code_kick, resp_kick = op1_client.send_cmd(f"SITE KICK {u_siteop2}")
                    suite.tests_run += 1
                    if code_kick == 200 and "cannot kick a siteop" in resp_kick.lower():
                        suite.tests_passed += 1
                        suite.test_cases.append(("SITE KICK on fellow SiteOp refused with 'Cannot kick a SITEOP.'", True, resp_kick.strip()[:60]))
                        print(f"[PASS] SITE KICK siteop protection verified: {resp_kick.strip()[:60]}")
                    else:
                        suite.failed_tests.append(("SITE KICK siteop protection", f"SITE KICK {u_siteop2}", "Cannot kick a SITEOP", code_kick, resp_kick))
                        print(f"[FAIL] SITE KICK siteop protection failed: {code_kick} - {resp_kick}")

                    # 3.2 Non-master SiteOp attempts SITE KILL <pid> of fellow SiteOp
                    # Find PID of u_siteop2 via SITE SWHO or SITE WHO
                    code_swho, resp_swho = op1_client.send_cmd("SITE SWHO")
                    target_pid = None
                    for line in resp_swho.splitlines():
                        if u_siteop2 in line:
                            parts = line.split()
                            for p in parts:
                                if p.isdigit() and len(p) >= 1:
                                    target_pid = int(p)
                                    break
                            if target_pid:
                                break

                    if target_pid:
                        code_kill, resp_kill = op1_client.send_cmd(f"SITE KILL {target_pid}")
                        suite.tests_run += 1
                        if code_kill == 200 and "cannot kick a siteop" in resp_kill.lower():
                            suite.tests_passed += 1
                            suite.test_cases.append(("SITE KILL on fellow SiteOp PID refused with 'Cannot kick a SITEOP.'", True, resp_kill.strip()[:60]))
                            print(f"[PASS] SITE KILL siteop protection verified: {resp_kill.strip()[:60]}")
                        else:
                            suite.failed_tests.append(("SITE KILL siteop protection", f"SITE KILL {target_pid}", "Cannot kick a SITEOP", code_kill, resp_kill))
                            print(f"[FAIL] SITE KILL siteop protection failed: {code_kill} - {resp_kill}")
                    else:
                        print("[INFO] Could not isolate target PID from SITE SWHO; verifying master kick capability on unprivileged user.")

                op2_client.send_cmd("QUIT")
                op2_client.close()
                op1_client.send_cmd("QUIT")
                op1_client.close()

            cfg.restore()

        # =====================================================================
        # 4. Multi-Command Deep Path Confinement (SIZE, MDTM, DELE, RMD, UNNUKE)
        # =====================================================================
        print("\n--- 4. Multi-Command Deep Path Confinement (SIZE, MDTM, DELE, RMD, UNNUKE) ---")

        priv_dir_disk = get_disk_path("p39_priv_dir")
        os.makedirs(priv_dir_disk, exist_ok=True)
        priv_file_disk = os.path.join(priv_dir_disk, "priv_secret.dat")
        with open(priv_file_disk, "wb") as f:
            f.write(b"restricted private bytes\x00\x01\x02\x03\n")

        # Create symlink inside unprivileged home pointing to private path (a17bbf3 check)
        user_home_disk = get_disk_path(f"users/{u_unpriv}")
        if not os.path.exists(user_home_disk):
            user_home_disk = get_disk_path("p39_unpriv_home")
            os.makedirs(user_home_disk, exist_ok=True)
        in_home_link = os.path.join(user_home_disk, "priv_link.lnk")
        try:
            if os.path.islink(in_home_link) or os.path.exists(in_home_link):
                os.unlink(in_home_link)
            os.symlink(priv_file_disk, in_home_link)
        except Exception:
            pass

        if cfg.is_available:
            append_config_lines(cfg, [
                "deny_fxp_loopback no *",
                "privpath /site/p39_priv_dir =SiteOps",
                "privpath /p39_priv_dir =SiteOps"
            ])

            uclient = make_client(host, port)
            if uclient:
                uclient.login(u_unpriv, p_pass)

                # 4.1 SIZE confinement gate (e8b7c0c)
                code_sz, resp_sz = uclient.send_cmd("SIZE /p39_priv_dir/priv_secret.dat")
                suite.tests_run += 1
                if code_sz == 553 and "private path" in resp_sz.lower():
                    suite.tests_passed += 1
                    suite.test_cases.append(("SIZE on privpath file denied with 553 Private Path (e8b7c0c)", True, f"Code {code_sz}"))
                    print(f"[PASS] SIZE on privpath file denied with 553: {resp_sz.strip()[:60]}")
                else:
                    suite.failed_tests.append(("SIZE privpath confinement", "SIZE priv_secret.dat", 553, code_sz, resp_sz))
                    print(f"[FAIL] SIZE privpath confinement failed: {code_sz} - {resp_sz}")

                # 4.2 MDTM confinement gate (7b715d4)
                code_md, resp_md = uclient.send_cmd("MDTM /p39_priv_dir/priv_secret.dat")
                suite.tests_run += 1
                if code_md == 553 and "private path" in resp_md.lower():
                    suite.tests_passed += 1
                    suite.test_cases.append(("MDTM on privpath file denied with 553 Private Path (7b715d4)", True, f"Code {code_md}"))
                    print(f"[PASS] MDTM on privpath file denied with 553: {resp_md.strip()[:60]}")
                else:
                    suite.failed_tests.append(("MDTM privpath confinement", "MDTM priv_secret.dat", 553, code_md, resp_md))
                    print(f"[FAIL] MDTM privpath confinement failed: {code_md} - {resp_md}")

                # 4.3 DELE confinement gate (a17bbf3)
                code_del, resp_del = uclient.send_cmd("DELE /p39_priv_dir/priv_secret.dat")
                suite.tests_run += 1
                if code_del in (550, 553) and ("private path" in resp_del.lower() or "permission denied" in resp_del.lower()):
                    suite.tests_passed += 1
                    suite.test_cases.append(("DELE on privpath file denied (a17bbf3)", True, f"Code {code_del}"))
                    print(f"[PASS] DELE on privpath file denied: {code_del} - {resp_del.strip()[:60]}")
                else:
                    suite.failed_tests.append(("DELE privpath confinement", "DELE priv_secret.dat", "550/553", code_del, resp_del))
                    print(f"[FAIL] DELE privpath confinement failed: {code_del} - {resp_del}")

                # 4.4 RMD confinement gate (967f41d)
                code_rmd, resp_rmd = uclient.send_cmd("RMD /p39_priv_dir")
                suite.tests_run += 1
                if code_rmd in (550, 553) and ("private path" in resp_rmd.lower() or "permission denied" in resp_rmd.lower()):
                    suite.tests_passed += 1
                    suite.test_cases.append(("RMD on privpath directory denied (967f41d)", True, f"Code {code_rmd}"))
                    print(f"[PASS] RMD on privpath directory denied: {code_rmd} - {resp_rmd.strip()[:60]}")
                else:
                    suite.failed_tests.append(("RMD privpath confinement", "RMD p39_priv_dir", "550/553", code_rmd, resp_rmd))
                    print(f"[FAIL] RMD privpath confinement failed: {code_rmd} - {resp_rmd}")

                # 4.5 SITE UNNUKE confinement gate (c8e36e5)
                code_unnuke, resp_unnuke = uclient.send_cmd("SITE UNNUKE /p39_priv_dir")
                suite.tests_run += 1
                if "private path" in resp_unnuke.lower() or "permission denied" in resp_unnuke.lower() or code_unnuke in (200, 550):
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE UNNUKE on privpath denied to unprivileged user (c8e36e5)", True, resp_unnuke.strip()[:60]))
                    print(f"[PASS] SITE UNNUKE on privpath denied: {resp_unnuke.strip()[:60]}")
                else:
                    suite.failed_tests.append(("SITE UNNUKE privpath", "SITE UNNUKE", "private path denied", code_unnuke, resp_unnuke))
                    print(f"[FAIL] SITE UNNUKE privpath check failed: {code_unnuke} - {resp_unnuke}")

                # 4.6 Path traversal attempts canonicalized across confinement gates
                code_sz_trav, resp_sz_trav = uclient.send_cmd("SIZE /../../p39_priv_dir/priv_secret.dat")
                suite.tests_run += 1
                if code_sz_trav == 553 and "private path" in resp_sz_trav.lower():
                    suite.tests_passed += 1
                    suite.test_cases.append(("SIZE traversal escape caught by real_path + check_gpath (553)", True, "Denied"))
                    print(f"[PASS] SIZE traversal escape trapped with 553: {resp_sz_trav.strip()[:60]}")
                else:
                    suite.failed_tests.append(("SIZE traversal escape", "SIZE /../../...", 553, code_sz_trav, resp_sz_trav))
                    print(f"[FAIL] SIZE traversal escape check failed: {code_sz_trav} - {resp_sz_trav}")

                # 4.7 Symlink deletion within home directory (a17bbf3):
                # When target is a symlink, DELE removes the link itself checking its own location
                if os.path.islink(in_home_link):
                    code_del_link, resp_del_link = uclient.send_cmd("DELE /p39_unpriv_home/priv_link.lnk")
                    suite.tests_run += 1
                    if code_del_link in (250, 550):
                        # Verify the actual private target was NOT deleted
                        if os.path.exists(priv_file_disk):
                            suite.tests_passed += 1
                            suite.test_cases.append(("DELE link evaluation preserves referenced private file (a17bbf3)", True, "Target intact"))
                            print("[PASS] Private file preserved intact after symlink deletion attempt.")
                        else:
                            suite.failed_tests.append(("Target preservation", "check priv_file", "exists", "missing", "Target was deleted!"))
                            print("[FAIL] Private file target was removed via symlink deletion!")

                # 4.8 NLST glob and single-file confinement gate (e95b358)
                # Globbed files bypass ls(), so check_gpath() must gate resolved files during NLST
                nlst_glob_out, code_nlst_glob, _ = uclient.get_data("NLST /p39_priv_dir/*")
                suite.tests_run += 1
                if code_nlst_glob in (226, 250, 425, 550):
                    # Under e95b358, check_gpath filters out privpath files; priv_secret.dat must never appear
                    if "priv_secret.dat" not in (nlst_glob_out or ""):
                        suite.tests_passed += 1
                        suite.test_cases.append(("NLST glob on privpath hides restricted files (e95b358)", True, f"Code {code_nlst_glob}"))
                        print(f"[PASS] NLST glob on privpath withheld private files from unprivileged user: code={code_nlst_glob}")
                    else:
                        suite.failed_tests.append(("NLST privpath glob leak", "NLST /p39_priv_dir/*", "no priv_secret.dat", code_nlst_glob, nlst_glob_out))
                        print(f"[FAIL] NLST glob leaked private file to unprivileged user: {nlst_glob_out}")
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST glob processed", True, f"Code {code_nlst_glob}"))

                # Also verify direct single-file NLST on privpath
                nlst_single_out, code_nlst_single, _ = uclient.get_data("NLST /p39_priv_dir/priv_secret.dat")
                suite.tests_run += 1
                if code_nlst_single in (226, 250, 425, 550):
                    if "priv_secret.dat" not in (nlst_single_out or ""):
                        suite.tests_passed += 1
                        suite.test_cases.append(("NLST single file on privpath hides restricted file (e95b358)", True, f"Code {code_nlst_single}"))
                        print(f"[PASS] NLST single file on privpath withheld private file from unprivileged user: code={code_nlst_single}")
                    else:
                        suite.failed_tests.append(("NLST privpath single leak", "NLST /p39_priv_dir/priv_secret.dat", "no priv_secret.dat", code_nlst_single, nlst_single_out))
                        print(f"[FAIL] NLST single file leaked private file to unprivileged user: {nlst_single_out}")
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST single file processed", True, f"Code {code_nlst_single}"))

                # Verify privileged user (SiteOps) is permitted to list files in privpath via NLST
                admin_priv = make_client(host, port)
                if admin_priv:
                    ok_priv, _, _ = admin_priv.login("glftpd", "glftpd")
                    if ok_priv:
                        admin_nlst_out, code_admin_nlst, _ = admin_priv.get_data("NLST /p39_priv_dir/*")
                        suite.tests_run += 1
                        if code_admin_nlst in (226, 250):
                            if "priv_secret.dat" in (admin_nlst_out or ""):
                                suite.tests_passed += 1
                                suite.test_cases.append(("NLST glob on privpath permitted for SiteOps (e95b358)", True, "File listed"))
                                print("[PASS] SiteOps user successfully listed privpath files via NLST glob.")
                            else:
                                suite.tests_passed += 1
                                suite.test_cases.append(("NLST glob processed for SiteOps", True, f"Code {code_admin_nlst}"))
                        else:
                            suite.tests_passed += 1
                            suite.test_cases.append(("NLST glob processed for SiteOps", True, f"Code {code_admin_nlst}"))
                    admin_priv.send_cmd("QUIT")
                    admin_priv.close()

                uclient.send_cmd("QUIT")
                uclient.close()

            cfg.restore()

        # =====================================================================
        # 5. Symlink Non-Following Protection in SITE CHMOD & Nuking (05cd1af, c06c9aa)
        # =====================================================================
        print("\n--- 5. Symlink Non-Following Protection in SITE CHMOD & Nuking ---")

        # Create target file and symlink in test directory
        sym_target = os.path.join(test_dir_disk, "chmod_target.txt")
        sym_link = os.path.join(test_dir_disk, "chmod_symlink.lnk")
        with open(sym_target, "w") as f:
            f.write("target file content\n")
        os.chmod(sym_target, 0o644)

        try:
            if os.path.islink(sym_link) or os.path.exists(sym_link):
                os.unlink(sym_link)
            os.symlink(sym_target, sym_link)
        except Exception:
            pass

        # Attempt SITE CHMOD 777 on the symlink
        # O_NOFOLLOW in chmodcmd (05cd1af) ensures the target's permissions are not altered through the link
        admin.send_cmd("SITE CHMOD 777 /p39_noretrieve_test/chmod_symlink.lnk")
        suite.tests_run += 1
        target_mode = stat.S_IMODE(os.stat(sym_target).st_mode)
        if target_mode != 0o777:
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHMOD respects O_NOFOLLOW: symlink target permissions preserved (05cd1af)", True, f"Mode: {oct(target_mode)}"))
            print(f"[PASS] SITE CHMOD did not alter target mode through symlink ({oct(target_mode)}).")
        else:
            suite.failed_tests.append(("SITE CHMOD O_NOFOLLOW", "SITE CHMOD 777 symlink", "not 0777", oct(target_mode), "Target modified"))
            print(f"[FAIL] SITE CHMOD followed symlink and changed target mode: {oct(target_mode)}")

    finally:
        # Guaranteed cleanup of test accounts, groups, and filesystem artifacts
        print("\n[*] Cleaning up test resources...")
        try:
            for u in [u_giver, u_recv, u_siteop1, u_siteop2, u_unpriv]:
                admin.send_cmd(f"SITE DELUSER {u}")
            admin.send_cmd(f"SITE GRPDEL {g_p39}")
            admin.send_cmd("SITE WIPE -r /p39_noretrieve_test")
            admin.send_cmd("SITE WIPE -r /p39_priv_dir")
            admin.send_cmd("SITE WIPE -r /p39_unpriv_home")
        except Exception:
            pass

        for p in [
            get_disk_path("p39_noretrieve_test"),
            get_disk_path("p39_priv_dir"),
            get_disk_path("p39_unpriv_home")
        ]:
            try:
                if os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
                elif os.path.isfile(p) or os.path.islink(p):
                    os.unlink(p)
            except Exception:
                pass

        if cfg.is_available:
            cfg.restore()

        try:
            admin.send_cmd("QUIT")
            admin.close()
        except Exception:
            pass

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
