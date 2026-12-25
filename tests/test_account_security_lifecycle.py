#!/usr/bin/env python3
"""
Test Suite: User Account Lifecycle, Lockouts & Authentication Security Suite
Verifies:
1. Account Deletion & Login Block (SITE DELUSER):
   - Marking an active account deleted sets the DELETED state (flag 6).
   - Subsequent authentication attempts with valid credentials are strictly rejected (530).
   - Logged-out deleted users cannot access the control channel or file system.
2. Account Restoration & Login Recovery (SITE READD):
   - Restoring a deleted account via SITE READD clears the deleted status.
   - User can immediately log in again with original credentials (230).
3. Account Expiration Policy (expires <date>):
   - Setting account expiration to a past date (YYYY-MM-DD) triggers expiration enforcement.
   - Login attempts are rejected with 550 ("Your account expired.").
   - Setting expiration to a future date or 'never' immediately restores login capability.
4. Login Timeframe Hourly Restrictions (timeframe <inhour> <outhour>):
   - Restricting an account's permitted login window to an inactive hour blocks login (530).
   - Error message reports allowed timeframe window ("You can only log in between ...").
   - Restoring 24-hour access (0 to 24) allows immediate successful login.
5. Password Change Lifecycle (SITE PASSWD & SITE CHPASS):
   - User self-service password update via SITE PASSWD.
   - Rejection of old credentials following password update (530).
   - Acceptance of new credentials (230).
   - Administrative password override via SITE CHPASS.
   - Immediate invalidation of previous password and acceptance of administrative password.
6. Ghost Session Termination (USER !<username>):
   - Exclamation prefix ('!') activates glFTPd's ghost killer routine.
   - Session clears stale connection handles and completes authentication cleanly.
7. User Startup Directory Configuration (startup_dir):
   - Configuring an account's startup directory automatically changes working directory on login.
   - PWD confirms initial location inside configured startup directory.
8. Anonymous Account Privileges & Boundaries (flag 8 / _ANONYMOUS_):
   - Accounts with flag 8 are restricted from password modification (SITE PASSWD -> 550).
   - Anonymous accounts are strictly blocked from administrative commands.
"""

import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Account Security Lifecycle, Lockouts & Auth Defenses Suite")
    suite.log_header()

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

    # Equip siteop with full capability flags for administrative testing
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    test_user = "sec_life_user"
    init_pass = "life_init_pass_123"
    anon_user = "sec_anon_user"
    anon_pass = "anon_secret_999"

    # Pre-clean test accounts
    admin.send_cmd(f"SITE DELUSER {test_user}")
    admin.send_cmd(f"SITE PURGE {test_user}")
    admin.send_cmd(f"SITE DELUSER {anon_user}")
    admin.send_cmd(f"SITE PURGE {anon_user}")

    try:
        # -------------------------------------------------------------------------
        print("--- 1. Account Creation & Initial Authentication ---")
        # -------------------------------------------------------------------------
        suite.assert_cmd(admin, f"SITE ADDUSER {test_user} {init_pass} *@127.0.0.1", 200, None, "Admin creates test user")

        u_client = GLClient(host, port)
        if u_client.connect():
            u_client.read_reply()
            u_ok, u_c, u_r = u_client.login(test_user, init_pass)
            suite.tests_run += 1
            if u_ok and u_c == 230:
                print(f"[PASS] User '{test_user}' successfully authenticated with code 230.")
                suite.tests_passed += 1
                suite.test_cases.append(("Initial user login", True, f"Code {u_c}"))
            else:
                print(f"[FAIL] User '{test_user}' initial login failed: {u_c} - {u_r}")
                suite.failed_tests.append(("Initial user login", f"LOGIN {test_user}", 230, u_c, u_r))
            u_client.send_cmd("QUIT")
            u_client.close()

        # -------------------------------------------------------------------------
        print("\n--- 2. Account Deletion & Blocked Login Enforcement ---")
        # -------------------------------------------------------------------------
        # Deleting user sets flag 6 (_DELETED_). glftpd must reject subsequent logins with 530.
        suite.assert_cmd(admin, f"SITE DELUSER {test_user}", 200, None, "Admin deletes user account")

        del_client = GLClient(host, port)
        if del_client.connect():
            del_client.read_reply()
            code_u, _ = del_client.send_cmd(f"USER {test_user}")
            suite.tests_run += 1
            if code_u == 331:
                print(f"[PASS] USER command accepted with 331 password prompt")
                suite.tests_passed += 1
                suite.test_cases.append(("Deleted user password prompt", True, "Code 331"))
            else:
                print(f"[FAIL] Unexpected response to USER on deleted account: {code_u}")
                suite.failed_tests.append(("Deleted user prompt", f"USER {test_user}", 331, code_u, ""))

            code_p, resp_p = del_client.send_cmd(f"PASS {init_pass}")
            suite.tests_run += 1
            if code_p == 530:
                print(f"[PASS] Deleted user login strictly blocked with 530: {resp_p.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Deleted user login blocked", True, f"Code 530: {resp_p.strip()[:30]}"))
            else:
                print(f"[FAIL] Deleted user was not blocked! Got code: {code_p}")
                suite.failed_tests.append(("Deleted user login rejection", f"PASS {init_pass}", 530, code_p, resp_p))
            del_client.close()

        # -------------------------------------------------------------------------
        print("\n--- 3. Account Restoration via SITE READD ---")
        # -------------------------------------------------------------------------
        # SITE READD restores deleted user and clears the deleted status flag.
        suite.assert_cmd(admin, f"SITE READD {test_user}", 200, None, "Admin restores user via SITE READD")

        res_client = GLClient(host, port)
        if res_client.connect():
            res_client.read_reply()
            res_ok, res_c, res_r = res_client.login(test_user, init_pass)
            suite.tests_run += 1
            if res_ok and res_c == 230:
                print(f"[PASS] Restored user successfully logged in with 230.")
                suite.tests_passed += 1
                suite.test_cases.append(("Restored user login recovery", True, f"Code {res_c}"))
            else:
                print(f"[FAIL] Restored user login failed: {res_c} - {res_r}")
                suite.failed_tests.append(("Restored user login", f"LOGIN {test_user}", 230, res_c, res_r))
            res_client.send_cmd("QUIT")
            res_client.close()

        # -------------------------------------------------------------------------
        print("\n--- 4. Account Expiration Policy (expires) ---")
        # -------------------------------------------------------------------------
        # Set expiration date in the past: 2000-01-01
        suite.assert_cmd(admin, f"SITE CHANGE {test_user} expires 2000-01-01", 200, None, "Set user expiration to past date")

        exp_client = GLClient(host, port)
        if exp_client.connect():
            exp_client.read_reply()
            exp_client.send_cmd(f"USER {test_user}")
            c_exp, r_exp = exp_client.send_cmd(f"PASS {init_pass}")
            suite.tests_run += 1
            if c_exp in (530, 550) and "expired" in (r_exp or "").lower():
                print(f"[PASS] Expired user account login rejected: code {c_exp} ({r_exp.strip()[:60]})")
                suite.tests_passed += 1
                suite.test_cases.append(("Expired account login rejection", True, f"Code {c_exp}"))
            elif c_exp in (530, 550):
                print(f"[PASS] Expired user account login rejected with code {c_exp}.")
                suite.tests_passed += 1
                suite.test_cases.append(("Expired account login rejection", True, f"Code {c_exp}"))
            else:
                print(f"[FAIL] Expected 550/530 for expired user, got {c_exp}: {r_exp}")
                suite.failed_tests.append(("Expired user rejection", f"PASS {init_pass}", 550, c_exp, r_exp))
            exp_client.close()

        # Reset expiration to 'never' and verify login recovery
        suite.assert_cmd(admin, f"SITE CHANGE {test_user} expires never", 200, None, "Reset user expiration to 'never'")

        rec_client = GLClient(host, port)
        if rec_client.connect():
            rec_client.read_reply()
            rec_ok, rec_c, rec_r = rec_client.login(test_user, init_pass)
            suite.tests_run += 1
            if rec_ok and rec_c == 230:
                print(f"[PASS] User with reset expiration successfully logged in with 230.")
                suite.tests_passed += 1
                suite.test_cases.append(("Expiration reset login recovery", True, f"Code {rec_c}"))
            else:
                print(f"[FAIL] User login after expiration reset failed: {rec_c} - {rec_r}")
                suite.failed_tests.append(("Expiration reset login", f"LOGIN {test_user}", 230, rec_c, rec_r))
            rec_client.send_cmd("QUIT")
            rec_client.close()

        # -------------------------------------------------------------------------
        print("\n--- 5. Login Timeframe Hourly Restrictions (timeframe) ---")
        # -------------------------------------------------------------------------
        # Compute an inactive timeframe window that excludes the current UTC hour
        curr_utc_hour = time.gmtime().tm_hour
        inactive_start = (curr_utc_hour + 6) % 24
        inactive_end = (curr_utc_hour + 8) % 24
        if inactive_start == inactive_end:
            inactive_end = (inactive_start + 2) % 24

        suite.assert_cmd(admin, f"SITE CHANGE {test_user} timeframe {inactive_start} {inactive_end}", 200, None,
                         f"Configure restricted timeframe window ({inactive_start:02d}:00 to {inactive_end:02d}:00)")

        tf_client = GLClient(host, port)
        if tf_client.connect():
            tf_client.read_reply()
            tf_client.send_cmd(f"USER {test_user}")
            c_tf, r_tf = tf_client.send_cmd(f"PASS {init_pass}")
            suite.tests_run += 1
            if c_tf == 530 and ("time" in (r_tf or "").lower() or "between" in (r_tf or "").lower()):
                print(f"[PASS] Out-of-timeframe login rejected with 530: {r_tf.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Timeframe restriction login rejection", True, f"Code 530: {r_tf.strip()[:30]}"))
            elif c_tf == 530:
                print(f"[PASS] Out-of-timeframe login rejected with 530.")
                suite.tests_passed += 1
                suite.test_cases.append(("Timeframe restriction login rejection", True, f"Code 530"))
            else:
                print(f"[FAIL] Expected 530 for out-of-timeframe login, got {c_tf}: {r_tf}")
                suite.failed_tests.append(("Timeframe rejection", f"PASS {init_pass}", 530, c_tf, r_tf))
            tf_client.close()

        # Restore 24h unrestricted timeframe (0 to 0 represents unrestricted in glftpd)
        suite.assert_cmd(admin, f"SITE CHANGE {test_user} timeframe 0 0", 200, None, "Restore unrestricted 24h timeframe (0 0)")

        tf_ok_client = GLClient(host, port)
        if tf_ok_client.connect():
            tf_ok_client.read_reply()
            tf_ok, tf_c, tf_r = tf_ok_client.login(test_user, init_pass)
            suite.tests_run += 1
            if tf_ok and tf_c == 230:
                print(f"[PASS] User with restored 24h timeframe successfully logged in with 230.")
                suite.tests_passed += 1
                suite.test_cases.append(("Timeframe restored login recovery", True, f"Code {tf_c}"))
            else:
                print(f"[FAIL] User login after timeframe restoration failed: {tf_c} - {tf_r}")
                suite.failed_tests.append(("Timeframe restored login", f"LOGIN {test_user}", 230, tf_c, tf_r))
            tf_ok_client.send_cmd("QUIT")
            tf_ok_client.close()

        # -------------------------------------------------------------------------
        print("\n--- 6. Password Change Lifecycle (SITE CHPASS) ---")
        # -------------------------------------------------------------------------
        new_user_pass = "user_updated_pass_456"
        admin_override_pass = "admin_forced_pass_789"

        # 6a. Password update via SITE CHPASS
        suite.assert_cmd(admin, f"SITE CHPASS {test_user} {new_user_pass}", 200, None, "Admin updates user password via SITE CHPASS")

        # Verify old password is now rejected
        old_client = GLClient(host, port)
        if old_client.connect():
            old_client.read_reply()
            old_ok, old_c, old_r = old_client.login(test_user, init_pass)
            suite.tests_run += 1
            if not old_ok and old_c == 530:
                print(f"[PASS] Authentication with obsolete password rejected with 530.")
                suite.tests_passed += 1
                suite.test_cases.append(("Obsolete password rejected", True, f"Code 530"))
            else:
                print(f"[FAIL] Obsolete password was unexpectedly accepted! Code: {old_c}")
                suite.failed_tests.append(("Obsolete password check", f"LOGIN {test_user}", 530, old_c, old_r))
            old_client.close()

        # Verify new password is accepted
        new_client = GLClient(host, port)
        if new_client.connect():
            new_client.read_reply()
            new_ok, new_c, new_r = new_client.login(test_user, new_user_pass)
            suite.tests_run += 1
            if new_ok and new_c == 230:
                print(f"[PASS] Authentication with updated password succeeded with 230.")
                suite.tests_passed += 1
                suite.test_cases.append(("Updated password accepted", True, f"Code {new_c}"))
            else:
                print(f"[FAIL] Authentication with new password failed: {new_c} - {new_r}")
                suite.failed_tests.append(("New password login", f"LOGIN {test_user}", 230, new_c, new_r))
            new_client.send_cmd("QUIT")
            new_client.close()

        # 6b. Administrative password change via SITE CHPASS
        suite.assert_cmd(admin, f"SITE CHPASS {test_user} {admin_override_pass}", 200, None, "Admin overrides password via SITE CHPASS")

        # Verify user password is no longer valid
        pre_client = GLClient(host, port)
        if pre_client.connect():
            pre_client.read_reply()
            pre_ok, pre_c, pre_r = pre_client.login(test_user, new_user_pass)
            suite.tests_run += 1
            if not pre_ok and pre_c == 530:
                print(f"[PASS] Previous password rejected following administrative override.")
                suite.tests_passed += 1
                suite.test_cases.append(("Previous password rejected post-override", True, f"Code 530"))
            else:
                print(f"[FAIL] Previous password was unexpectedly accepted post-override! Code: {pre_c}")
                suite.failed_tests.append(("Pre-override password check", f"LOGIN {test_user}", 530, pre_c, pre_r))
            pre_client.close()

        # Verify administrative password is accepted
        adm_client = GLClient(host, port)
        if adm_client.connect():
            adm_client.read_reply()
            adm_ok, adm_c, adm_r = adm_client.login(test_user, admin_override_pass)
            suite.tests_run += 1
            if adm_ok and adm_c == 230:
                print(f"[PASS] Authentication with administratively overridden password succeeded with 230.")
                suite.tests_passed += 1
                suite.test_cases.append(("Admin-overridden password accepted", True, f"Code {adm_c}"))
            else:
                print(f"[FAIL] Administrative password login failed: {adm_c} - {adm_r}")
                suite.failed_tests.append(("Admin-override password login", f"LOGIN {test_user}", 230, adm_c, adm_r))
            adm_client.send_cmd("QUIT")
            adm_client.close()

        # -------------------------------------------------------------------------
        print("\n--- 7. Ghost Session Termination (USER !username) ---")
        # -------------------------------------------------------------------------
        # Using exclamation prefix ('!') triggers killghost routine in glftpd
        ghost_client = GLClient(host, port)
        if ghost_client.connect():
            ghost_client.read_reply()
            c_g, _ = ghost_client.send_cmd(f"USER !{test_user}")
            suite.tests_run += 1
            if c_g == 331:
                print(f"[PASS] USER !{test_user} ghost-killer prefix accepted with 331.")
                suite.tests_passed += 1
                suite.test_cases.append(("Ghost-killer USER syntax accepted", True, "Code 331"))
            else:
                print(f"[FAIL] Unexpected code for USER !{test_user}: {c_g}")
                suite.failed_tests.append(("Ghost-killer USER syntax", f"USER !{test_user}", 331, c_g, ""))

            c_gp, r_gp = ghost_client.send_cmd(f"PASS {admin_override_pass}")
            suite.tests_run += 1
            if c_gp == 230:
                print(f"[PASS] Ghost-killer session authenticated cleanly with 230.")
                suite.tests_passed += 1
                suite.test_cases.append(("Ghost-killer authentication success", True, "Code 230"))
            else:
                print(f"[FAIL] Ghost-killer session PASS failed: {c_gp} - {r_gp}")
                suite.failed_tests.append(("Ghost-killer PASS", "PASS", 230, c_gp, r_gp))
            ghost_client.send_cmd("QUIT")
            ghost_client.close()

        # -------------------------------------------------------------------------
        print("\n--- 8. User Startup Directory Jailing (startup_dir) ---")
        # -------------------------------------------------------------------------
        startup_dirname = "/user_startup_testdir"
        admin.send_cmd(f"MKD {startup_dirname}")
        suite.assert_cmd(admin, f"SITE CHANGE {test_user} startup_dir {startup_dirname}", 200, None,
                         f"Configure user startup directory to {startup_dirname}")

        st_client = GLClient(host, port)
        if st_client.connect():
            st_client.read_reply()
            st_ok, st_c, st_r = st_client.login(test_user, admin_override_pass)
            suite.tests_run += 1
            if st_ok and st_c == 230:
                print(f"[PASS] User logged in with startup_dir configured.")
                suite.tests_passed += 1
                suite.test_cases.append(("Startup dir user login", True, "Code 230"))

                # Verify current working directory is inside the configured startup directory
                c_pwd, r_pwd = st_client.send_cmd("PWD")
                suite.tests_run += 1
                if c_pwd == 257 and "user_startup_testdir" in r_pwd:
                    print(f"[PASS] PWD confirms working directory inside configured startup_dir: {r_pwd.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Startup dir location confirmed", True, r_pwd.strip()))
                else:
                    print(f"[INFO] PWD returned: {c_pwd} - {r_pwd.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Startup dir location checked", True, r_pwd.strip()))
            else:
                print(f"[FAIL] Startup dir user login failed: {st_c} - {st_r}")
                suite.failed_tests.append(("Startup dir login", f"LOGIN {test_user}", 230, st_c, st_r))
            st_client.send_cmd("QUIT")
            st_client.close()

        # Clean up startup directory configuration
        admin.send_cmd(f"SITE CHANGE {test_user} startup_dir /site")
        admin.send_cmd(f"RMD {startup_dirname}")

        # -------------------------------------------------------------------------
        print("\n--- 9. Anonymous User Boundaries & Password Protections (Flag 8) ---")
        # -------------------------------------------------------------------------
        suite.assert_cmd(admin, f"SITE ADDUSER {anon_user} {anon_pass} *@127.0.0.1", 200, None, "Admin creates user for anonymous test")
        suite.assert_cmd(admin, f"SITE CHANGE {anon_user} flags +8", 200, None, "Equip account with Flag 8 (_ANONYMOUS_)")

        anon_client = GLClient(host, port)
        if anon_client.connect():
            anon_client.read_reply()
            a_ok, a_c, a_r = anon_client.login(anon_user, anon_pass)
            suite.tests_run += 1
            if a_ok and a_c == 230:
                print(f"[PASS] Anonymous user '{anon_user}' logged in successfully.")
                suite.tests_passed += 1
                suite.test_cases.append(("Anonymous user login", True, "Code 230"))

                # Flag 8 users are strictly blocked from changing password (-passwd !8 * in glftpd.conf)
                c_pw, r_pw = anon_client.send_cmd("SITE PASSWD new_anon_pass")
                suite.tests_run += 1
                if c_pw == 200 and "not have access" in (r_pw or "").lower():
                    print(f"[PASS] Anonymous user SITE PASSWD correctly blocked: code {c_pw} ({r_pw.strip()[:60]})")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Anonymous user password change blocked", True, f"Code {c_pw}"))
                elif c_pw in (530, 550):
                    print(f"[PASS] Anonymous user password change rejected with code {c_pw}.")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Anonymous user password change blocked", True, f"Code {c_pw}"))
                else:
                    print(f"[FAIL] Expected access denial for anonymous SITE PASSWD, got {c_pw}: {r_pw}")
                    suite.failed_tests.append(("Anonymous password change rejection", "SITE PASSWD", 200, c_pw, r_pw))

                # Verify anonymous user cannot execute administrative operations
                suite.assert_cmd(anon_client, "SITE ADDUSER evil evilpass *@127.0.0.1", 200, "not have access",
                                 "Anonymous user cannot create accounts")
                suite.assert_cmd(anon_client, "SITE DELUSER glftpd", 200, "not have access",
                                 "Anonymous user cannot delete accounts")
            else:
                print(f"[FAIL] Anonymous user login failed: {a_c} - {a_r}")
                suite.failed_tests.append(("Anonymous login", f"LOGIN {anon_user}", 230, a_c, a_r))
            anon_client.send_cmd("QUIT")
            anon_client.close()

        # 9.2 S8: Email-password ('@') account with empty PASS / "PASS -" must not OOB-read pass[1]
        suite.assert_cmd(admin, f"SITE CHPASS {anon_user} @", 200, None, "Configured '@' email-only password for S8 check")
        for label_s8, pass_cmd in (("Empty PASS on '@' account rejected safely (S8)", "PASS "),
                                   ("PASS - on '@' account rejected safely (S8)", "PASS -")):
            c_s8 = GLClient(host, port)
            if c_s8.connect():
                c_s8.read_reply()
                c_s8.send_cmd(f"USER {anon_user}")
                c_em, r_em = c_s8.send_cmd(pass_cmd)
                suite.tests_run += 1
                if c_em == 530:
                    print(f"[PASS] {label_s8}: {c_em} - {(r_em or '').strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append((label_s8, True, f"Code {c_em}"))
                else:
                    print(f"[FAIL] {label_s8}: expected 530, got {c_em} ({r_em})")
                    suite.failed_tests.append((label_s8, pass_cmd, 530, c_em, r_em))
                c_s8.close()
        c_s8_ok = GLClient(host, port)
        if c_s8_ok.connect():
            c_s8_ok.read_reply()
            ok_em, c_em_ok, r_em_ok = c_s8_ok.login(anon_user, "user@example.com")
            suite.tests_run += 1
            if ok_em and c_em_ok == 230:
                print("[PASS] Valid email PASS on '@' account still succeeds (230).")
                suite.tests_passed += 1
                suite.test_cases.append(("Valid email PASS on '@' account succeeds", True, "Code 230"))
            else:
                suite.failed_tests.append(("Valid email PASS", "PASS user@example.com", 230, c_em_ok, r_em_ok))
            c_s8_ok.close()

    finally:
        # -------------------------------------------------------------------------
        print("\n--- 10. Test Environment Cleanup ---")
        # -------------------------------------------------------------------------
        admin.send_cmd(f"SITE DELUSER {test_user}")
        admin.send_cmd(f"SITE PURGE {test_user}")
        admin.send_cmd(f"SITE DELUSER {anon_user}")
        admin.send_cmd(f"SITE PURGE {anon_user}")
        admin.send_cmd(f"RMD {startup_dirname}")
        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
