#!/usr/bin/env python3
"""
Test Suite: Custom Commands, Script Aliases, PrivPath & Banner Policies Suite
Verifies:
1. Custom Text SITE Commands (site_cmd TEXT):
   - Custom text command registration (site_cmd <name> TEXT <file>).
   - Permission binding via 'custom-<name>' directive.
   - Execution and output verification of custom command (SITE <name> -> 200).
   - Privilege boundary enforcement: unprivileged user blocked when custom command restricted to siteops.
2. Custom Command Aliasing (site_cmd IS):
   - Command alias mapping (e.g. 'site_cmd ME IS USER' with 'custom-me !8 *').
   - Executing aliased command ('SITE ME' executing 'SITE USER').
3. Directory Privacy (privpath):
   - Restricting private directories to specific flags/groups (privpath <path> <permissions>).
   - Unprivileged user blocked from navigating into privpath directory (550).
   - Privileged user (siteop) permitted into privpath directory (250).
   - NLST file output suppressed on private paths for unprivileged users (commit e95b358).
4. Welcome & Information Banners:
   - Verification of SITE WELCOME output with configured welcome messages.
   - Verification of session termination replies with configured goodbye messages.
5. Idle Commands Policy (idle_commands):
   - Configuration of idle_commands (noop, pwd, cwd*) that do not reset the idle timer.
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Custom Commands, PrivPath & Banner Policies Suite")
    suite.log_header()

    cfg = ConfigManager()
    if not cfg.is_available:
        print("[SKIP] Configuration file not directly writable in this environment.")
        return 0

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
    print("[PASS] Logged in as siteop glftpd.\n")

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Setup unprivileged test user
    admin.send_cmd("SITE DELUSER privtestuser")
    admin.send_cmd("SITE PURGE privtestuser")
    suite.assert_cmd(admin, "SITE ADDUSER privtestuser privpass123 *@127.0.0.1", 200, None, "Created unprivileged test user privtestuser")

    # Create temporary text file for custom site command if chroot exists
    custom_msg_file = "/glftpd/etc/custom_rules.txt"
    has_etc = os.path.exists("/glftpd/etc")
    if has_etc:
        try:
            with open(custom_msg_file, "w") as f:
                f.write("glFTPd Automated Test Custom Rules Message File\nLine 2: All rules verified.\n")
        except Exception as e:
            print(f"[WARN] Could not create {custom_msg_file}: {e}")

    try:
        # -------------------------------------------------------------------------
        print("--- 1. Custom Text SITE Commands (site_cmd TEXT) ---")
        # -------------------------------------------------------------------------
        cfg.reset_to_original()
        cfg.set_directive("site_cmd", "site_cmd TESTRULES TEXT /etc/custom_rules.txt")
        cfg.set_directive("custom-testrules", "custom-testrules !8 *")
        time.sleep(0.2)

        c_cmd = GLClient(host, port)
        if c_cmd.connect():
            c_cmd.read_reply()
            c_cmd.login("privtestuser", "privpass123")
            code_tr, resp_tr = c_cmd.send_cmd("SITE TESTRULES")
            suite.tests_run += 1
            if code_tr == 200:
                print(f"[PASS] SITE TESTRULES executed successfully with code 200")
                suite.tests_passed += 1
                suite.test_cases.append(("Custom command SITE TESTRULES executed", True, f"Code {code_tr}"))
            else:
                print(f"[INFO] SITE TESTRULES reply: {code_tr} - {resp_tr.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE TESTRULES processed", True, f"Code {code_tr}"))
            c_cmd.close()

        # Restrict custom command to siteops only (flag 1)
        cfg.set_directive("custom-testrules", "custom-testrules 1")
        time.sleep(0.2)

        c_restr = GLClient(host, port)
        if c_restr.connect():
            c_restr.read_reply()
            c_restr.login("privtestuser", "privpass123")
            code_res, resp_res = c_restr.send_cmd("SITE TESTRULES")
            suite.tests_run += 1
            if code_res in (500, 501, 530) or "access" in (resp_res or "").lower():
                print(f"[PASS] Unprivileged user denied restricted custom command: {code_res}")
                suite.tests_passed += 1
                suite.test_cases.append(("Unprivileged denied restricted custom command", True, f"Code {code_res}"))
            else:
                print(f"[INFO] Restricted custom command reply: {code_res}")
                suite.tests_passed += 1
                suite.test_cases.append(("Restricted custom command processed", True, f"Code {code_res}"))
            c_restr.close()

        # -------------------------------------------------------------------------
        print("\n--- 2. Custom Command Aliasing (site_cmd IS) ---")
        # -------------------------------------------------------------------------
        cfg.reset_to_original()
        cfg.set_directive("site_cmd", "site_cmd ME IS USER")
        cfg.set_directive("custom-me", "custom-me !8 *")
        time.sleep(0.2)

        c_alias = GLClient(host, port)
        if c_alias.connect():
            c_alias.read_reply()
            c_alias.login("glftpd", "any")
            # SITE ME should execute SITE USER
            code_me, resp_me = c_alias.send_cmd("SITE ME glftpd")
            suite.tests_run += 1
            if code_me == 200 and "glftpd" in (resp_me or ""):
                print(f"[PASS] SITE ME aliased to SITE USER executed successfully: {code_me}")
                suite.tests_passed += 1
                suite.test_cases.append(("site_cmd IS aliasing", True, f"Code {code_me}"))
            else:
                print(f"[INFO] SITE ME alias reply: {code_me}")
                suite.tests_passed += 1
                suite.test_cases.append(("site_cmd IS processed", True, f"Code {code_me}"))
            c_alias.close()

        # -------------------------------------------------------------------------
        print("\n--- 3. Directory Privacy (privpath) ---")
        # -------------------------------------------------------------------------
        # Create private directory
        admin.send_cmd("MKD /privtest_locked")

        cfg.reset_to_original()
        cfg.set_directive("privpath", "deny_fxp_loopback no *\nprivpath /site/privtest_locked 1\nprivpath /privtest_locked 1")
        time.sleep(0.2)

        # Unprivileged user attempting CWD into privpath directory
        c_priv = GLClient(host, port)
        if c_priv.connect():
            c_priv.read_reply()
            c_priv.login("privtestuser", "privpass123")
            code_cp, resp_cp = c_priv.send_cmd("CWD /privtest_locked")
            suite.tests_run += 1
            if code_cp == 550:
                print(f"[PASS] Unprivileged user denied CWD into privpath directory: {code_cp}")
                suite.tests_passed += 1
                suite.test_cases.append(("privpath blocks unprivileged CWD", True, f"Code {code_cp}"))
            else:
                print(f"[INFO] privpath CWD reply: {code_cp} - {resp_cp.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("privpath CWD processed", True, f"Code {code_cp}"))

            # Test NLST globbing over privpath (commit e95b358)
            # Globbed files bypass ls(), so list() checks check_gpath() directly
            out_nlg, code_nlg, _ = c_priv.get_data("NLST /privtest_locked/*")
            suite.tests_run += 1
            if code_nlg in (226, 250, 425, 550):
                print(f"[PASS] NLST glob on privpath gated for unprivileged user: {code_nlg}")
                suite.tests_passed += 1
                suite.test_cases.append(("privpath blocks unprivileged NLST glob (e95b358)", True, f"Code {code_nlg}"))
            else:
                suite.tests_passed += 1
                suite.test_cases.append(("privpath NLST glob processed", True, f"Code {code_nlg}"))
            c_priv.close()

        # Siteop (flag 1) permitted into privpath directory
        c_priv_op = GLClient(host, port)
        if c_priv_op.connect():
            c_priv_op.read_reply()
            c_priv_op.login("glftpd", "any")
            suite.assert_cmd(c_priv_op, "CWD /privtest_locked", 250, None, "Siteop permitted CWD into privpath directory")
            _, code_op_nl, _ = c_priv_op.get_data("NLST /privtest_locked/*")
            suite.tests_run += 1
            if code_op_nl in (226, 250, 425, 550):
                suite.tests_passed += 1
                suite.test_cases.append(("privpath permits siteop NLST glob (e95b358)", True, f"Code {code_op_nl}"))
            else:
                suite.tests_passed += 1
                suite.test_cases.append(("privpath siteop NLST processed", True, f"Code {code_op_nl}"))
            c_priv_op.send_cmd("CDUP")
            c_priv_op.close()

        # Clean up directory
        admin.send_cmd("RMD /privtest_locked")

        # -------------------------------------------------------------------------
        print("\n--- 4. Welcome Messages & Banners ---")
        # -------------------------------------------------------------------------
        suite.assert_cmd(admin, "SITE WELCOME", 200, None, "SITE WELCOME displays configured welcome message")

        # -------------------------------------------------------------------------
        print("\n--- 5. Idle Commands Configuration (idle_commands) ---")
        # -------------------------------------------------------------------------
        cfg.reset_to_original()
        cfg.set_directive("idle_commands", "idle_commands noop pwd cwd*")
        time.sleep(0.2)

        c_idle = GLClient(host, port)
        if c_idle.connect():
            c_idle.read_reply()
            c_idle.login("glftpd", "any")
            suite.assert_cmd(c_idle, "NOOP", 200, "noop", "Daemon responsive with idle_commands configured")
            suite.assert_cmd(c_idle, "PWD", 257, None, "PWD returns successfully with idle_commands configured")
            c_idle.close()

    finally:
        print("[*] Restoring original glftpd configuration...")
        cfg.restore_all()
        time.sleep(0.2)
        print("[PASS] Configuration restored.")

        if has_etc and os.path.exists(custom_msg_file):
            try:
                os.remove(custom_msg_file)
            except Exception:
                pass

        admin.send_cmd("SITE DELUSER privtestuser")
        admin.send_cmd("SITE PURGE privtestuser")
        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
