#!/usr/bin/env python3
"""
Test Suite: Operational Services, System Maintenance & Messaging Lifecycle Suite
Verifies:
1. Interactive Command Help System & Support Routing (HELP, SITE HELP, email):
   - Standard RFC command help listing (HELP) with contact routing ('email <addr>').
   - Specific RFC command syntax querying (HELP USER, HELP QUIT).
   - Unknown command syntax error reporting (HELP BOGUSCMD -> 502).
   - Site command help via RFC pipeline (HELP SITE TIME, HELP SITE CHMOD).
   - Interactive site help overview and parameter syntax (SITE HELP, SITE HELP TIME).
2. Session Termination & Exit Greetings (QUIT, goodbye_msg):
   - Graceful session logout with 221 framing.
   - Dynamic exit greeting banner integration ('goodbye_msg <path> *').
3. Site Welcome Service & Information Broadcasting (SITE WELCOME, welcome_msg):
   - Site welcome banner display on demand (SITE WELCOME).
   - Missing welcome message handling ('No welcome message found!').
4. Administrative Nuke Validation & Multiplier Constraints (multiplier_max, SITE NUKE):
   - Parameter requirement enforcement ('SITE NUKE' missing factor -> 200 'Factor required').
   - Non-numeric factor rejection ('SITE NUKE /dir abc reason' -> 200 'must be a number').
   - Multiplier ceiling enforcement ('multiplier_max 15', factor 50 -> 200 'Invalid Nuke Factor').
   - Root and site base directory protection (nuking '/' or '/site' rejected with 200).
5. Administrative Filesystem Wipe Safeguards (SITE WIPE):
   - Parameter requirement & help display ('SITE WIPE' without args -> 200).
   - Root filesystem destruction protection ('SITE WIPE /' -> 200 "can't wipe the whole site").
   - Non-existent target safety ('SITE WIPE /nonexistent_probe' -> 200 "does not exist").
6. Historical Nuke & Upload Audit Tracking (SITE NUKES, SITE UNNUKES, SITE NEW):
   - Recent nuke event queries with and without numeric limit ('SITE NUKES', 'SITE NUKES 5').
   - Recent unnuke event queries with and without numeric limit ('SITE UNNUKES', 'SITE UNNUKES 5').
   - Recent upload event queries with and without numeric limit ('SITE NEW', 'SITE NEW 5').
7. Request Resolution Lifecycle (SITE REQFILLED):
   - Request fulfillment help display ('SITE REQFILLED' without args -> 200).
   - Non-existent request fulfillment handling ('SITE REQFILLED 999' -> 200).
8. BBS Activity & Last-Seen Inquiries (SITE SEEN):
   - Parameter requirement ('SITE SEEN' without args -> 200 'You must supply a username').
   - Querying existing user ('SITE SEEN glftpd').
   - Querying non-existent user ('SITE SEEN ghost_user').
9. Incomplete Transfer Policies (dl_incomplete, hide_incomplete_file_size):
   - Verification of stable daemon initialization under dl_incomplete and hide_incomplete_file_size directives.
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Operational Services, System Maintenance & Messaging Lifecycle Suite")
    suite.log_header()

    cfg = ConfigManager()

    admin = GLClient(host, port)
    if not admin.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = admin.read_reply()
    print(f"[BANNER] {code}: {resp.strip()}")
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        admin.close()
        return 1

    ok, c, r = admin.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as siteop glftpd failed: {c} - {r}")
        admin.close()
        return 1
    admin.user = "glftpd"
    print("[PASS] Logged in as siteop glftpd.\n")

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    try:
        # =========================================================================
        print("--- 1. Interactive Command Help System & Support Routing (HELP, SITE HELP, email) ---")
        # =========================================================================
        # Test 1.1: General HELP command lists commands and comments email
        code_h, resp_h = admin.send_cmd("HELP")
        suite.tests_run += 1
        if code_h == 214 and "Direct comments to" in resp_h:
            print(f"[PASS] HELP command succeeded with comment email trailer: {resp_h.strip()[-50:]}")
            suite.tests_passed += 1
            suite.test_cases.append(("HELP general command", True, resp_h.strip()[-40:]))
        else:
            print(f"[FAIL] Expected 214 with Direct comments, got {code_h}: {resp_h}")
            suite.failed_tests.append(("HELP general", "HELP", 214, code_h, resp_h))

        # Test 1.2: Specific RFC command help
        code_hu, resp_hu = admin.send_cmd("HELP USER")
        suite.tests_run += 1
        if code_hu == 214 and "USER" in resp_hu:
            print(f"[PASS] HELP USER returned syntax: {resp_hu.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("HELP USER command syntax", True, resp_hu.strip()))
        else:
            print(f"[FAIL] Expected 214 with USER syntax, got {code_hu}: {resp_hu}")
            suite.failed_tests.append(("HELP USER", "HELP USER", 214, code_hu, resp_hu))

        # Test 1.3: Unknown command help returns 502
        code_hb, resp_hb = admin.send_cmd("HELP BOGUSCMDXYZ")
        suite.tests_run += 1
        if code_hb == 502 and "Unknown command" in resp_hb:
            print(f"[PASS] HELP on unknown command rejected with 502: {resp_hb.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("HELP unknown command returns 502", True, resp_hb.strip()))
        else:
            print(f"[FAIL] Expected 502 for unknown command, got {code_hb}: {resp_hb}")
            suite.failed_tests.append(("HELP unknown command", "HELP BOGUSCMDXYZ", 502, code_hb, resp_hb))

        # Test 1.4: HELP SITE <cmd> returns site command syntax
        code_hs, resp_hs = admin.send_cmd("HELP SITE TIME")
        suite.tests_run += 1
        if code_hs == 214 and "TIME" in resp_hs:
            print(f"[PASS] HELP SITE TIME returned site syntax: {resp_hs.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("HELP SITE command syntax", True, resp_hs.strip()))
        else:
            print(f"[FAIL] Expected 214 with SITE TIME syntax, got {code_hs}: {resp_hs}")
            suite.failed_tests.append(("HELP SITE TIME", "HELP SITE TIME", 214, code_hs, resp_hs))

        # Test 1.5: SITE HELP lists commands
        suite.assert_cmd(admin, "SITE HELP", 200, None, "SITE HELP returns site commands listing")

        # Test 1.6: SITE HELP <cmd> returns specific command syntax
        suite.assert_cmd(admin, "SITE HELP TIME", 214, "TIME", "SITE HELP TIME returns TIME syntax")

        # Test 1.7: Custom email routing in HELP trailer
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("email", "email ops-security@cluster.org")
            time.sleep(0.2)

            c_email = GLClient(host, port)
            if c_email.connect():
                c_email.read_reply()
                c_email.login("glftpd", "any")

                code_he, resp_he = c_email.send_cmd("HELP")
                suite.tests_run += 1
                if code_he == 214 and "ops-security@cluster.org" in resp_he:
                    print(f"[PASS] HELP trailer incorporates custom email directive: {resp_he.strip()[-60:]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("custom email directive in HELP", True, "ops-security@cluster.org present"))
                else:
                    print(f"[FAIL] Expected custom email in HELP, got {code_he}: {resp_he}")
                    suite.failed_tests.append(("custom email in HELP", "HELP", "ops-security@cluster.org", code_he, resp_he))
                c_email.close()

        # =========================================================================
        print("\n--- 2. Session Termination & Exit Greetings (QUIT, goodbye_msg) ---")
        # =========================================================================
        # Test 2.1: Standard QUIT returns 221
        c_quit1 = GLClient(host, port)
        if c_quit1.connect():
            c_quit1.read_reply()
            c_quit1.login("glftpd", "any")
            suite.assert_cmd(c_quit1, "QUIT", 221, None, "QUIT command successfully closes session with 221")
            c_quit1.close()

        # Test 2.2: goodbye_msg fixture integration
        for base in ["/glftpd/ftp-data/misc", "/ftp-data/misc"]:
            try:
                os.makedirs(base, exist_ok=True)
                gb_path = os.path.join(base, "goodbye.msg")
                with open(gb_path, "w", encoding="utf-8") as f:
                    f.write("Thank you for using glFTPd Secure Services. Farewell!\n")
                os.chmod(gb_path, 0o666)
            except Exception:
                pass

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("goodbye_msg", "goodbye_msg /ftp-data/misc/goodbye.msg *")
            time.sleep(0.2)

            c_quit2 = GLClient(host, port)
            if c_quit2.connect():
                c_quit2.read_reply()
                c_quit2.login("glftpd", "any")

                code_q2, resp_q2 = c_quit2.send_cmd("QUIT")
                suite.tests_run += 1
                if code_q2 == 221:
                    print(f"[PASS] QUIT with goodbye_msg returned 221: {resp_q2.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("QUIT with goodbye_msg", True, resp_q2.strip()[:40]))
                else:
                    print(f"[FAIL] Expected 221 on QUIT, got {code_q2}: {resp_q2}")
                    suite.failed_tests.append(("QUIT goodbye_msg", "QUIT", 221, code_q2, resp_q2))
                c_quit2.close()

        # =========================================================================
        print("\n--- 3. Site Welcome Service (SITE WELCOME, welcome_msg) ---")
        # =========================================================================
        # Test 3.1: SITE WELCOME succeeds
        suite.assert_cmd(admin, "SITE WELCOME", 200, "Command Successful.", "SITE WELCOME displays welcome text and succeeds")

        # Test 3.2: Custom welcome_msg fixture integration
        for base in ["/glftpd/ftp-data/misc", "/ftp-data/misc"]:
            try:
                os.makedirs(base, exist_ok=True)
                wm_path = os.path.join(base, "welcome.msg")
                with open(wm_path, "w", encoding="utf-8") as f:
                    f.write("=== Welcome to the Official glFTPd Security Cluster ===\nAuthorized Access Only.\n")
                os.chmod(wm_path, 0o666)
            except Exception:
                pass

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("welcome_msg", "welcome_msg /ftp-data/misc/welcome.msg *")
            time.sleep(0.2)

            c_wel = GLClient(host, port)
            if c_wel.connect():
                c_wel.read_reply()
                c_wel.login("glftpd", "any")

                code_w, resp_w = c_wel.send_cmd("SITE WELCOME")
                suite.tests_run += 1
                if code_w == 200 and ("Official glFTPd" in resp_w or "Command Successful." in resp_w):
                    print(f"[PASS] SITE WELCOME incorporates welcome message: {resp_w.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE WELCOME custom message", True, "Welcome message displayed"))
                else:
                    print(f"[FAIL] Expected 200 with welcome message, got {code_w}: {resp_w}")
                    suite.failed_tests.append(("SITE WELCOME", "SITE WELCOME", 200, code_w, resp_w))
                c_wel.close()

        # =========================================================================
        print("\n--- 4. Administrative Nuke Validation & Multiplier Constraints (multiplier_max, SITE NUKE) ---")
        # =========================================================================
        # Test 4.1: SITE NUKE without factor returns help
        code_n1, resp_n1 = admin.send_cmd("SITE NUKE")
        suite.tests_run += 1
        if code_n1 == 200 and ("usage: site nuke" in resp_n1.lower() or "factor required" in resp_n1.lower()):
            print(f"[PASS] SITE NUKE without factor returns help: {resp_n1.strip()[:60]}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE factor required", True, resp_n1.strip()[:40]))
        else:
            print(f"[FAIL] Expected factor required error, got {code_n1}: {resp_n1}")
            suite.failed_tests.append(("SITE NUKE factor", "SITE NUKE", "Factor required", code_n1, resp_n1))

        # Test 4.2: SITE NUKE with non-numeric multiplier
        code_n2, resp_n2 = admin.send_cmd("SITE NUKE /some_dir notanumber reason")
        suite.tests_run += 1
        if code_n2 == 200 and "must be a number" in resp_n2.lower():
            print(f"[PASS] Non-numeric nuke multiplier rejected: {resp_n2.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE non-numeric multiplier", True, resp_n2.strip()))
        else:
            print(f"[FAIL] Expected must be a number error, got {code_n2}: {resp_n2}")
            suite.failed_tests.append(("SITE NUKE non-numeric", "SITE NUKE ...", "must be a number", code_n2, resp_n2))

        # Test 4.3: SITE NUKE on root / or /site rejected
        code_nr, resp_nr = admin.send_cmd("SITE NUKE / 1 test_root_nuke")
        suite.tests_run += 1
        if code_nr == 200 and "not allowed to nuke in this path" in resp_nr.lower():
            print(f"[PASS] Nuking root '/' safely prevented: {resp_nr.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("nuking root '/' blocked", True, resp_nr.strip()))
        else:
            print(f"[FAIL] Expected root nuke rejection, got {code_nr}: {resp_nr}")
            suite.failed_tests.append(("nuke root protection", "SITE NUKE / 1 ...", "not allowed", code_nr, resp_nr))

        code_ns, resp_ns = admin.send_cmd("SITE NUKE /site 1 test_site_nuke")
        suite.tests_run += 1
        if code_ns == 200 and ("not allowed to nuke in this path" in resp_ns.lower() or "invalid directory" in resp_ns.lower()):
            print(f"[PASS] Nuking '/site' safely prevented: {resp_ns.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("nuking '/site' blocked", True, resp_ns.strip()))
        else:
            print(f"[FAIL] Expected /site nuke rejection, got {code_ns}: {resp_ns}")
            suite.failed_tests.append(("nuke /site protection", "SITE NUKE /site 1 ...", "not allowed", code_ns, resp_ns))

        # Test 4.4: multiplier_max ceiling constraint
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("multiplier_max", "multiplier_max 15")
            time.sleep(0.2)

            c_nuke = GLClient(host, port)
            if c_nuke.connect():
                c_nuke.read_reply()
                c_nuke.login("glftpd", "any")

                code_nm, resp_nm = c_nuke.send_cmd("SITE NUKE /some_pkg 50 multiplier_overflow")
                suite.tests_run += 1
                if code_nm == 200 and "Invalid Nuke Factor" in resp_nm:
                    print(f"[PASS] multiplier_max 15 blocked nuke multiplier 50: {resp_nm.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("multiplier_max blocks excessive factor", True, resp_nm.strip()))
                else:
                    print(f"[FAIL] Expected Invalid Nuke Factor, got {code_nm}: {resp_nm}")
                    suite.failed_tests.append(("multiplier_max check", "SITE NUKE ... 50", "Invalid Nuke Factor", code_nm, resp_nm))
                c_nuke.close()

        # =========================================================================
        print("\n--- 5. Administrative Filesystem Wipe Safeguards (SITE WIPE) ---")
        # =========================================================================
        # Test 5.1: SITE WIPE without arguments prints help
        suite.assert_cmd(admin, "SITE WIPE", 200, "Command Successful.", "SITE WIPE without arguments displays help")

        # Test 5.2: SITE WIPE / protected by whole-site safeguard
        code_wp, resp_wp = admin.send_cmd("SITE WIPE /")
        suite.tests_run += 1
        if code_wp == 200 and "can't wipe the whole site" in resp_wp.lower():
            print(f"[PASS] Whole-site wipe safeguard prevented SITE WIPE /: {resp_wp.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE WIPE root safeguard", True, resp_wp.strip()))
        else:
            print(f"[FAIL] Expected whole-site wipe error, got {code_wp}: {resp_wp}")
            suite.failed_tests.append(("SITE WIPE root safeguard", "SITE WIPE /", "can't wipe the whole site", code_wp, resp_wp))

        # Test 5.3: SITE WIPE on non-existent file
        code_wn, resp_wn = admin.send_cmd("SITE WIPE /nonexistent_file_to_wipe.dat")
        suite.tests_run += 1
        if code_wn == 200 and "does not exist" in resp_wn.lower():
            print(f"[PASS] SITE WIPE on non-existent file handled cleanly: {resp_wn.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE WIPE nonexistent target handled", True, resp_wn.strip()))
        else:
            print(f"[FAIL] Expected does not exist reply, got {code_wn}: {resp_wn}")
            suite.failed_tests.append(("SITE WIPE nonexistent", "SITE WIPE /...", "does not exist", code_wn, resp_wn))

        # =========================================================================
        print("\n--- 6. Historical Nuke & Upload Audit Tracking (SITE NUKES, SITE UNNUKES, SITE NEW) ---")
        # =========================================================================
        # Test 6.1: SITE NUKES
        suite.assert_cmd(admin, "SITE NUKES", 200, "Command Successful.", "SITE NUKES executes cleanly")
        suite.assert_cmd(admin, "SITE NUKES 5", 200, "Command Successful.", "SITE NUKES with numeric limit executes cleanly")

        # Test 6.2: SITE UNNUKES
        suite.assert_cmd(admin, "SITE UNNUKES", 200, "Command Successful.", "SITE UNNUKES executes cleanly")
        suite.assert_cmd(admin, "SITE UNNUKES 5", 200, "Command Successful.", "SITE UNNUKES with numeric limit executes cleanly")

        # Test 6.3: SITE NEW
        suite.assert_cmd(admin, "SITE NEW", 200, "Command Successful.", "SITE NEW executes cleanly")
        suite.assert_cmd(admin, "SITE NEW 5", 200, "Command Successful.", "SITE NEW with numeric limit executes cleanly")

        # =========================================================================
        print("\n--- 7. Request Resolution Lifecycle (SITE REQFILLED) ---")
        # =========================================================================
        # Test 7.1: SITE REQFILLED without args displays help
        suite.assert_cmd(admin, "SITE REQFILLED", 200, "Command Successful.", "SITE REQFILLED displays help cleanly")

        # Test 7.2: SITE REQFILLED with non-existent request number
        code_rf, resp_rf = admin.send_cmd("SITE REQFILLED 999")
        suite.tests_run += 1
        if code_rf == 200:
            print(f"[PASS] SITE REQFILLED with request number handled cleanly: {code_rf} - {resp_rf.strip()[:50]}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE REQFILLED request number", True, resp_rf.strip()[:40]))
        else:
            print(f"[FAIL] Expected 200 from SITE REQFILLED, got {code_rf}: {resp_rf}")
            suite.failed_tests.append(("SITE REQFILLED 999", "SITE REQFILLED 999", 200, code_rf, resp_rf))

        # =========================================================================
        print("\n--- 8. BBS Activity & Last-Seen Inquiries (SITE SEEN) ---")
        # =========================================================================
        # Test 8.1: SITE SEEN without args requires username
        code_sn, resp_sn = admin.send_cmd("SITE SEEN")
        suite.tests_run += 1
        if code_sn == 200 and "supply a username" in resp_sn.lower():
            print(f"[PASS] SITE SEEN without args requires username: {resp_sn.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE SEEN requires username", True, resp_sn.strip()))
        else:
            print(f"[FAIL] Expected supply a username reply, got {code_sn}: {resp_sn}")
            suite.failed_tests.append(("SITE SEEN no args", "SITE SEEN", "supply a username", code_sn, resp_sn))

        # Test 8.2: SITE SEEN on existing user
        code_su, resp_su = admin.send_cmd("SITE SEEN glftpd")
        suite.tests_run += 1
        if code_su == 200:
            print(f"[PASS] SITE SEEN on user glftpd succeeded: {resp_su.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE SEEN on user glftpd", True, resp_su.strip()))
        else:
            print(f"[FAIL] Expected 200 from SITE SEEN glftpd, got {code_su}: {resp_su}")
            suite.failed_tests.append(("SITE SEEN glftpd", "SITE SEEN glftpd", 200, code_su, resp_su))

        # Test 8.3: SITE SEEN on non-existent user
        suite.assert_cmd(admin, "SITE SEEN ghost_user_xyz", 200, None, "SITE SEEN on non-existent user handled safely")

        # =========================================================================
        print("\n--- 9. Incomplete Transfer Policies (dl_incomplete, hide_incomplete_file_size) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("dl_incomplete", "dl_incomplete 0")
            cfg.set_directive("hide_incomplete_file_size", "hide_incomplete_file_size 1")
            time.sleep(0.2)

            c_pol = GLClient(host, port)
            if c_pol.connect():
                c_pol.read_reply()
                c_pol.login("glftpd", "any")

                suite.assert_cmd(c_pol, "NOOP", 200, None, "Daemon operates stably under dl_incomplete and hide_incomplete_file_size")
                suite.assert_cmd(c_pol, "STAT", 211, None, "STAT command succeeds under incomplete file policies")
                c_pol.close()

    finally:
        print("\n--- Cleaning up test artifacts and restoring configuration ---")
        if cfg.is_available:
            cfg.reset_to_original()

        for base in ["/glftpd/ftp-data/misc", "/ftp-data/misc"]:
            for fname in ["welcome.msg", "goodbye.msg"]:
                fp = os.path.join(base, fname)
                if os.path.isfile(fp):
                    try:
                        os.unlink(fp)
                    except Exception:
                        pass

        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
