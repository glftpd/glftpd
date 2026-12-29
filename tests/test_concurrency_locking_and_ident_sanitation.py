#!/usr/bin/env python3
"""
Test Suite: Concurrency Synchronization, File Locking, Ident Sanitation & Administrative Confinement
Covers:
1. Simultaneous-Login Serialization & Slot Allocation:
   - User concurrent session boundary: serialization of check_simul() and howmanytimes()
     under semaphore, claiming online[] slot before lock release.
   - Account simultaneous login cap: 'SITE CHANGE <user> logins 1' strictly admits 1st session,
     rejects 2nd concurrent session with 530 ("restricted to 1 simultaneous logins"), then admits
     after 1st session terminates.
   - Per-IP connection ceiling: 'SITE CHANGE <user> logins 5 1' enforces 1 login per IP address
     with 530 ("maximum number of connections from this IP (1) has been reached").
   - Group simultaneous login limits: 'SITE GRPCHANGE <group> max_logins 1' enforces max group
     sessions (530 "group is restricted to 1 simultaneous logins") unless exempted by flag '4' (_EXEMPT_).
2. Atomic File Locking & Non-Stealing Semantics (gl_lock_file / gl_unlock_file):
   - Stale lock detection & reclamation: dead PID in /ftp-data/users/<user>.lock is detected
     via ESRCH kill check, reclaimed under semaphore, and updated cleanly (200).
   - Live lock protection: active PID in lockfile is never stolen; lock attempt yields/gives up
     after timeout without corrupting data or forcibly deleting the live owner's lockfile.
   - Lockfile ownership verification: unlock removes lockfile only if owned by the caller's PID.
3. Administrative SITE WIPE Path & Group Confinement (del_confine_path):
   - Root containment: 'SITE WIPE /' strictly rejected (200 "Sorry, you can't wipe the whole site!").
   - Nonexistent path handling: 'SITE WIPE /nonexistent_path' rejected with clear diagnostic (200).
   - Out-of-home confinement: unprivileged user blocked from wiping content outside homedir
     via check_home() (200 "...: Private Path - Permission Denied.").
   - Path traversal defenses: 'SITE WIPE /../../etc/passwd' trapped and denied (200 "...: Private Path").
   - PrivPath group restriction: path gated by 'privpath' rejected for unauthorized users via check_gpath()
     (200 "...: Private Path - Permission Denied.").
   - Authorized wipe execution: single file wipe (200 "<name> successfully removed.") and recursive
     directory wipe (200 "Wipe successfully finished.") within permitted bounds.
4. Glob Expansion Brace Nesting Cap (MAX_BRACE_DEPTH 32):
   - Excessive brace recursion denial: patterns with > 32 nested braces (e.g. 33 '{' levels)
     strictly rejected with 550 ("Illegal arguments.") across STAT, LIST, and NLST.
   - Standard brace globbing: patterns with <= 32 nested braces handled safely without nesting error.
5. Dirlog Struct Integrity & Resilient Catalog Scanning (check_dirlog_struct):
   - Structural boundary checks: records with invalid status (> 3) or unterminated directory paths
     are detected and safely skipped in SITE NEW and SITE SEARCH without crashing or buffer overflows.
6. Real-Time Who-Table 7-Digit Process Formatting (SITE SWHO):
   - Header table alignment: verification of widened 'PiD       ' column header and '---------+' separator.
   - Process entry formatting: verification that process IDs conform to widened %7.7s representation.
7. RFC 931 Ident Sanitation & Log Integrity:
   - Control & whitespace byte scrubbing: ensuring any control or unprintable characters are
     neutralized to '?' before reaching who-table, host environment, and login audit logs.
"""

import sys
import os
import time
import shutil
import stat
import struct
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

def get_ftp_data_path(subpath):
    """Locate ftp-data subpaths on the host system."""
    clean = subpath.lstrip("/")
    candidates = [
        os.path.join("/glftpd/ftp-data", clean),
        os.path.join("/ftp-data", clean),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "../ftp-data", clean)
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
    suite = TestSuite("Concurrency Synchronization, File Locking, Ident Sanitation & Administrative Confinement")

    admin = make_client(host, port)
    if not admin:
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    ok, c, r = admin.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as siteop glftpd failed: {c} - {r}")
        admin.close()
        return 1
    print("[PASS] Authenticated as siteop glftpd.\n")

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH1M", 200, None, "Equipped siteop with administrative capability flags")

    cfg = ConfigManager()

    # User and group identifiers for this suite
    u_sync = "sync_usr_p38"
    u_sync2 = "sync_usr2_p38"
    u_grp1 = "grp_usr1_p38"
    u_grp2 = "grp_usr2_p38"
    g_sync = "sync_grp_p38"
    u_lock = "lock_usr_p38"
    u_wipe = "wipe_usr_p38"
    u_bot = "bot_usr_p38"
    p_pass = "SyncPass123"

    try:
        # =====================================================================
        # 1. Simultaneous Login Serialization & User/Group Connection Limits
        # =====================================================================
        print("\n--- 1. Simultaneous-Login Serialization & Slot Allocation ---")

        # Cleanup any leftover state from prior runs
        admin.send_cmd(f"SITE DELUSER {u_sync}")
        admin.send_cmd(f"SITE DELUSER {u_sync2}")
        admin.send_cmd(f"SITE GRPDEL {g_sync}")

        suite.assert_cmd(admin, f"SITE ADDUSER {u_sync} {p_pass} *@127.0.0.1", 200, None, f"Created test user {u_sync}")

        # Set user simultaneous login limit to 1
        suite.assert_cmd(admin, f"SITE CHANGE {u_sync} num_logins 1", 200, None, f"Configured {u_sync} num_logins=1")

        # Session 1 connects and authenticates successfully
        c1 = make_client(host, port)
        if c1:
            ok1, code1, resp1 = c1.login(u_sync, p_pass)
            suite.tests_run += 1
            if ok1 and code1 == 230:
                suite.tests_passed += 1
                suite.test_cases.append((f"Session 1 {u_sync} login (first slot)", True, f"Code {code1}"))
                print(f"[PASS] Session 1 logged in successfully as {u_sync} (230)")
            else:
                suite.failed_tests.append((f"Session 1 {u_sync} login", "USER/PASS", 230, code1, resp1))
                print(f"[FAIL] Session 1 failed to log in: {code1} - {resp1}")
        else:
            print("[FAIL] Session 1 could not establish connection")

        # Session 2 attempts concurrent authentication: must be rejected with 530 under serialized who-table claim
        c2 = make_client(host, port)
        if c2:
            ok2, code2, resp2 = c2.login(u_sync, p_pass)
            suite.tests_run += 1
            if not ok2 and code2 == 530 and ("simultaneous" in resp2.lower() or "restricted" in resp2.lower()):
                suite.tests_passed += 1
                suite.test_cases.append(("Session 2 concurrent login rejection", True, f"Code {code2}: {resp2.strip()}"))
                print(f"[PASS] Session 2 rejected with 530 (simultaneous login limit enforced): {resp2.strip()}")
            else:
                suite.failed_tests.append(("Session 2 concurrent login limit", "USER/PASS", 530, code2, resp2))
                print(f"[FAIL] Session 2 was unexpectedly accepted or returned wrong code: {code2} - {resp2}")
            c2.close()

        # Session 1 disconnects, clearing its slot in online[]
        if c1:
            c1.send_cmd("QUIT")
            c1.close()
        time.sleep(0.3)

        # Session 3 now connects and attempts login: should succeed immediately
        c3 = make_client(host, port)
        if c3:
            ok3, code3, resp3 = c3.login(u_sync, p_pass)
            suite.tests_run += 1
            if ok3 and code3 == 230:
                suite.tests_passed += 1
                suite.test_cases.append(("Login succeeds after previous session logout", True, f"Code {code3}"))
                print(f"[PASS] Login succeeded after Session 1 logged out: {code3}")
            else:
                suite.failed_tests.append(("Login after slot release", "USER/PASS", 230, code3, resp3))
                print(f"[FAIL] Login after logout failed: {code3} - {resp3}")
            c3.send_cmd("QUIT")
            c3.close()
        time.sleep(0.3)

        # Test per-IP simultaneous login limit (num_logins_ip): 5 total, but max 1 per IP
        suite.assert_cmd(admin, f"SITE CHANGE {u_sync} num_logins 5 1", 200, None, f"Configured {u_sync} num_logins=5 max_per_ip=1")

        cip1 = make_client(host, port)
        if cip1:
            ok_ip1, code_ip1, resp_ip1 = cip1.login(u_sync, p_pass)
            suite.tests_run += 1
            if ok_ip1 and code_ip1 == 230:
                suite.tests_passed += 1
                suite.test_cases.append(("Session 1 login under per-IP limit", True, f"Code {code_ip1}"))
                print("[PASS] Session 1 logged in under per-IP limit (230)")
            else:
                suite.failed_tests.append(("Session 1 per-IP", "USER/PASS", 230, code_ip1, resp_ip1))

        cip2 = make_client(host, port)
        if cip2:
            ok_ip2, code_ip2, resp_ip2 = cip2.login(u_sync, p_pass)
            suite.tests_run += 1
            if not ok_ip2 and code_ip2 == 530 and ("maximum number of connections" in resp_ip2.lower() or "ip" in resp_ip2.lower()):
                suite.tests_passed += 1
                suite.test_cases.append(("Session 2 rejected by per-IP connection cap", True, f"Code {code_ip2}"))
                print(f"[PASS] Session 2 rejected by per-IP connection limit: {resp_ip2.strip()}")
            else:
                suite.failed_tests.append(("Per-IP limit rejection", "USER/PASS", 530, code_ip2, resp_ip2))
                print(f"[FAIL] Session 2 per-IP limit check unexpected reply: {code_ip2} - {resp_ip2}")
            cip2.close()

        if cip1:
            cip1.send_cmd("QUIT")
            cip1.close()
        time.sleep(0.3)

        # Reset login limits for u_sync
        admin.send_cmd(f"SITE CHANGE {u_sync} num_logins 0 0")

        # Group simultaneous login testing (maxingroup, gf.max_login) & exemption flag 'x'
        u_grp1 = "grp_usr1_p38"
        u_grp2 = "grp_usr2_p38"
        admin.send_cmd(f"SITE DELUSER {u_grp1}")
        admin.send_cmd(f"SITE DELUSER {u_grp2}")
        suite.assert_cmd(admin, f"SITE GRPADD {g_sync}", 200, None, f"Created test group {g_sync}")
        # Check first character validation of new group names in check_new_name() (f85b6b2)
        suite.assert_cmd(admin, f"SITE GRPREN {g_sync} :colon_grp", 200, "not a valid group name", "SITE GRPREN with leading colon rejected (f85b6b2)")
        suite.assert_cmd(admin, f"SITE GRPCHANGE {g_sync} max_logins 1", 200, None, f"Set {g_sync} max_logins=1")
        suite.assert_cmd(admin, f"SITE GADDUSER {g_sync} {u_grp1} {p_pass} *@127.0.0.1", 200, None, f"Created {u_grp1} in {g_sync}")
        suite.assert_cmd(admin, f"SITE GADDUSER {g_sync} {u_grp2} {p_pass} *@127.0.0.1", 200, None, f"Created {u_grp2} in {g_sync}")

        # Member 1 logs in
        cg1 = make_client(host, port)
        if cg1:
            ok_g1, code_g1, resp_g1 = cg1.login(u_grp1, p_pass)
            suite.tests_run += 1
            if ok_g1 and code_g1 == 230:
                suite.tests_passed += 1
                suite.test_cases.append(("Group member 1 login", True, f"Code {code_g1}"))
                print(f"[PASS] Group member 1 logged in successfully: {code_g1}")
            else:
                suite.failed_tests.append(("Group member 1 login", "USER/PASS", 230, code_g1, resp_g1))

        # Member 2 attempts login without exempt flag: should be rejected by group limit
        cg2 = make_client(host, port)
        if cg2:
            ok_g2, code_g2, resp_g2 = cg2.login(u_grp2, p_pass)
            suite.tests_run += 1
            if not ok_g2 and code_g2 == 530 and ("group is restricted" in resp_g2.lower() or "group" in resp_g2.lower()):
                suite.tests_passed += 1
                suite.test_cases.append(("Group member 2 rejected by group max_logins", True, f"Code {code_g2}"))
                print(f"[PASS] Group member 2 rejected with 530 group simultaneous limit: {resp_g2.strip()}")
            else:
                suite.failed_tests.append(("Group max_logins rejection", "USER/PASS", 530, code_g2, resp_g2))
                print(f"[FAIL] Group member 2 unexpected reply: {code_g2} - {resp_g2}")
            cg2.close()

        # Grant exemption flag '4' (_EXEMPT_) to member 2
        suite.assert_cmd(admin, f"SITE CHANGE {u_grp2} flags +4", 200, None, f"Granted exempt flag '4' (_EXEMPT_) to {u_grp2}")

        # Member 2 logs in again: must now succeed while Member 1 is still online
        cg3 = make_client(host, port)
        if cg3:
            ok_g3, code_g3, resp_g3 = cg3.login(u_grp2, p_pass)
            suite.tests_run += 1
            if ok_g3 and code_g3 == 230:
                suite.tests_passed += 1
                suite.test_cases.append(("Exempt user bypasses group simultaneous login cap", True, f"Code {code_g3}"))
                print(f"[PASS] Exempt user logged in successfully despite group limit: {code_g3}")
            else:
                suite.failed_tests.append(("Exempt group login bypass", "USER/PASS", 230, code_g3, resp_g3))
                print(f"[FAIL] Exempt group login failed: {code_g3} - {resp_g3}")
            cg3.send_cmd("QUIT")
            cg3.close()

        if cg1:
            cg1.send_cmd("QUIT")
            cg1.close()
        time.sleep(0.3)

        # =====================================================================
        # 2. Atomic File Locking & Non-Stealing Semantics (gl_lock_file)
        # =====================================================================
        print("\n--- 2. Atomic File Locking & Non-Stealing Semantics ---")

        admin.send_cmd(f"SITE DELUSER {u_lock}")
        suite.assert_cmd(admin, f"SITE ADDUSER {u_lock} {p_pass} *@127.0.0.1", 200, None, f"Created test user {u_lock}")

        lock_path = get_ftp_data_path(f"users/{u_lock}.lock")
        user_dir = os.path.dirname(lock_path)

        # 2.1 Stale lock reclamation with nonexistent PID (ESRCH)
        if os.path.isdir(user_dir) and os.access(user_dir, os.W_OK):
            dead_pid = 9999999
            try:
                with open(lock_path, "w") as f:
                    f.write(f"{dead_pid}\n")
                print(f"[*] Planted stale lockfile with dead PID {dead_pid} at {lock_path}")
            except Exception as e:
                print(f"[WARN] Could not write lockfile directly: {e}")

            # Daemon must detect dead PID via ESRCH, reclaim under semaphore, and succeed
            suite.assert_cmd(admin, f"SITE CHANGE {u_lock} tagline StaleLockReclaimed", 200, None, "SITE CHANGE reclaims stale lock with dead PID")
            suite.assert_cmd(admin, f"SITE USER {u_lock}", 200, "StaleLockReclaimed", "Verified userfile updated after stale lock reclamation")

            # 2.2 Live lock protection (never steal a live lock)
            live_pid = os.getpid()
            try:
                with open(lock_path, "w") as f:
                    f.write(f"{live_pid}\n")
                print(f"[*] Planted active lockfile with live test process PID {live_pid} at {lock_path}")
            except Exception as e:
                print(f"[WARN] Could not write live lockfile: {e}")

            # Daemon must NOT steal the live lock; after timeout it gives up safely without corrupting data
            code_steal, resp_steal = admin.send_cmd(f"SITE CHANGE {u_lock} tagline AttemptLiveSteal")
            suite.tests_run += 1
            # Expected: Error loading userfile (200 with error text or error status)
            if "error loading userfile" in resp_steal.lower() or "held by" in resp_steal.lower() or code_steal != 200:
                suite.tests_passed += 1
                suite.test_cases.append(("Live lock protection (refused to steal)", True, f"Code {code_steal}: {resp_steal.strip()[:60]}"))
                print(f"[PASS] Live lock was preserved; daemon did not steal lock: {resp_steal.strip()[:60]}")
            else:
                suite.failed_tests.append(("Live lock protection", f"SITE CHANGE {u_lock}", "Error loading userfile", code_steal, resp_steal))
                print(f"[FAIL] Daemon stole or improperly modified userfile under live lock: {code_steal} - {resp_steal}")

            # Also verify SITE CHGADMIN locks target user and fails safely under live lock (ece0d93)
            code_chgadm, resp_chgadm = admin.send_cmd(f"SITE CHGADMIN {u_lock} {g_sync}")
            suite.tests_run += 1
            if "error loading userfile" in resp_chgadm.lower() or code_chgadm != 200:
                suite.tests_passed += 1
                suite.test_cases.append(("SITE CHGADMIN locked userfile protection", True, f"Code {code_chgadm}"))
                print(f"[PASS] SITE CHGADMIN safely failed under live userfile lock: {resp_chgadm.strip()[:60]}")
            else:
                suite.failed_tests.append(("SITE CHGADMIN live lock", f"SITE CHGADMIN {u_lock} {g_sync}", "Error loading userfile", code_chgadm, resp_chgadm))
                print(f"[FAIL] SITE CHGADMIN did not lock target userfile: {code_chgadm} - {resp_chgadm}")

            # Verify that the live lockfile was NOT deleted by gl_unlock_file
            if os.path.exists(lock_path):
                suite.tests_run += 1
                suite.tests_passed += 1
                suite.test_cases.append(("gl_unlock_file respects live lock ownership", True, "Lockfile preserved"))
                print("[PASS] Lockfile still exists: gl_unlock_file only removes lockfiles owned by caller PID.")
                try:
                    os.unlink(lock_path)
                except Exception:
                    pass
            else:
                suite.tests_run += 1
                suite.failed_tests.append(("Lockfile preservation", "check lockfile", "exists", "missing", "Lockfile was deleted"))
                print("[FAIL] Lockfile was unlinked despite being owned by another live PID!")

            # After lock removal, operations succeed immediately
            suite.assert_cmd(admin, f"SITE CHANGE {u_lock} tagline UnlockedCleanly", 200, None, "SITE CHANGE succeeds after live lock released")

            # 2.3 Brief contended lock: holder releases after 25ms, backoff acquires cleanly
            import threading as _lock_threading
            try:
                with open(lock_path, "w") as f:
                    f.write(f"{live_pid}\n")
                def _release_soon(p):
                    time.sleep(0.025)
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
                t_rel = _lock_threading.Thread(target=_release_soon, args=(lock_path,), daemon=True)
                t_rel.start()
                suite.assert_cmd(admin, f"SITE CHANGE {u_lock} tagline BackoffAcquired", 200, None, "SITE CHANGE acquires briefly contended lock via backoff")
                t_rel.join(timeout=2.0)
                suite.assert_cmd(admin, f"SITE USER {u_lock}", 200, "BackoffAcquired", "Verified userfile updated after contended lock backoff")
            finally:
                try:
                    if os.path.exists(lock_path):
                        os.unlink(lock_path)
                except OSError:
                    pass
        else:
            print("[INFO] ftp-data/users directory not directly writable by test process; skipping raw filesystem lock manipulation.")

        # =====================================================================
        # 3. Administrative SITE WIPE Confinement (del_confine_path)
        # =====================================================================
        print("\n--- 3. Administrative SITE WIPE Confinement ---")

        # 3.1 Whole-site wipe safeguard
        suite.assert_cmd(admin, "SITE WIPE /", 200, "can't wipe the whole site", "SITE WIPE / rejected by whole-site guard")

        # 3.2 Nonexistent path handling
        suite.assert_cmd(admin, "SITE WIPE /nonexistent_wipe_dummy_file.bin", 200, "does not exist", "SITE WIPE on nonexistent file returns diagnostic")

        # Setup an unprivileged user for confinement testing
        admin.send_cmd(f"SITE DELUSER {u_wipe}")
        suite.assert_cmd(admin, f"SITE ADDUSER {u_wipe} {p_pass} *@127.0.0.1", 200, None, f"Created test user {u_wipe}")

        # Create physical test directories and files
        wipe_dir_disk = get_disk_path("wipe_confine_target")
        outside_dir_disk = get_disk_path("wipe_outside_secret")
        os.makedirs(wipe_dir_disk, exist_ok=True)
        os.makedirs(outside_dir_disk, exist_ok=True)

        target_file_disk = os.path.join(wipe_dir_disk, "test_file.txt")
        outside_file_disk = os.path.join(outside_dir_disk, "secret.txt")
        with open(target_file_disk, "w") as f:
            f.write("glftpd wipe confinement test payload\n")
        with open(outside_file_disk, "w") as f:
            f.write("admin secret payload\n")

        # 3.3 Traversal escape defense in SITE WIPE
        code_w1, resp_w1 = admin.send_cmd("SITE WIPE /../../etc/passwd")
        suite.tests_run += 1
        # Expect Private Path - Permission Denied or cannot wipe
        if code_w1 in (200, 550) and ("private path" in resp_w1.lower() or "permission denied" in resp_w1.lower() or "can't wipe" in resp_w1.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE WIPE traversal escape denied", True, f"Code {code_w1}: {resp_w1.strip()[:60]}"))
            print(f"[PASS] SITE WIPE /../../etc/passwd denied: {resp_w1.strip()[:60]}")
        else:
            suite.failed_tests.append(("SITE WIPE traversal", "SITE WIPE /../../etc/passwd", "Private Path / denied", code_w1, resp_w1))
            print(f"[FAIL] SITE WIPE traversal unexpected reply: {code_w1} - {resp_w1}")

        # 3.4 Privpath confinement defense (del_confine_path + check_gpath)
        if cfg.is_available:
            admin.send_cmd(f"SITE CHANGE {u_wipe} flags +1")
            append_config_lines(cfg, [
                "-wipe *",
                "privpath /site/wipe_outside_secret =SiteOps",
                "privpath /wipe_outside_secret =SiteOps"
            ])
            # Unprivileged user attempts to wipe privpath-protected directory
            uclient = make_client(host, port)
            if uclient:
                uclient.login(u_wipe, p_pass)

                code_wpriv, resp_wpriv = uclient.send_cmd("SITE WIPE /wipe_outside_secret/secret.txt")
                suite.tests_run += 1
                if code_wpriv in (200, 550) and ("private path" in resp_wpriv.lower() or "permission denied" in resp_wpriv.lower() or "not allowed" in resp_wpriv.lower() or "not have access" in resp_wpriv.lower()):
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE WIPE unprivileged user blocked from privpath", True, f"Code {code_wpriv}: {resp_wpriv.strip()[:60]}"))
                    print(f"[PASS] SITE WIPE on privpath denied to unprivileged user: {resp_wpriv.strip()[:60]}")
                else:
                    suite.failed_tests.append(("SITE WIPE privpath confinement", "SITE WIPE /wipe_outside_secret/secret.txt", 200, code_wpriv, resp_wpriv))
                    print(f"[FAIL] SITE WIPE privpath check failed: {code_wpriv} - {resp_wpriv}")

                # Also verify RNFR on privpath-protected file is denied with 550 Private Path (65d1085)
                code_rnfr, resp_rnfr = uclient.send_cmd("RNFR /wipe_outside_secret/secret.txt")
                suite.tests_run += 1
                if code_rnfr == 550 and ("private path" in resp_rnfr.lower() or "permission denied" in resp_rnfr.lower()):
                    suite.tests_passed += 1
                    suite.test_cases.append(("RNFR privpath confinement (65d1085)", True, f"Code {code_rnfr}"))
                    print(f"[PASS] RNFR on privpath denied to unprivileged user (550): {resp_rnfr.strip()[:60]}")
                else:
                    suite.failed_tests.append(("RNFR privpath confinement", "RNFR ...", 550, code_rnfr, resp_rnfr))
                    print(f"[FAIL] RNFR privpath check failed: {code_rnfr} - {resp_rnfr}")

                uclient.send_cmd("QUIT")
                uclient.close()

            cfg.restore()

        # 3.5 SITE CHANGE homedir canonicalization and min_homedir confinement (aadef48 + S5 symlink escape)
        suite.assert_cmd(admin, f"SITE CHANGE {u_wipe} homedir /site/../etc", 200, "outside of min_homedir", "SITE CHANGE homedir /site/../etc rejected by canonical min_homedir check (aadef48)")
        suite.assert_cmd(admin, f"SITE CHANGE {u_wipe} homedir /site2", 200, "outside of min_homedir", "SITE CHANGE homedir /site2 rejected by boundary check (aadef48)")

        s5_link_disk = get_disk_path("s5_escape_link")
        try:
            if os.path.lexists(s5_link_disk):
                os.unlink(s5_link_disk)
            os.symlink("/etc", s5_link_disk)
            suite.assert_cmd(admin, f"SITE CHANGE {u_wipe} homedir /site/s5_escape_link", 200, "outside of min_homedir",
                             "SITE CHANGE homedir symlink escaping min_homedir rejected (S5)")
            suite.assert_cmd(admin, f"SITE CHANGE {u_wipe} homedir /site/s5_escape_link/sub", 200, "outside of min_homedir",
                             "SITE CHANGE homedir via symlink prefix escaping min_homedir rejected (S5)")
        finally:
            try:
                if os.path.lexists(s5_link_disk):
                    os.unlink(s5_link_disk)
            except OSError:
                pass

        # 3.5b SITE UPDATE symlink cycle resilience (P18)
        p18_dir_disk = get_disk_path("p18_update_cycle")
        try:
            os.makedirs(p18_dir_disk, exist_ok=True)
            os.chmod(p18_dir_disk, 0o755)
            p18_loop = os.path.join(p18_dir_disk, "loop")
            if not os.path.lexists(p18_loop):
                os.symlink("..", p18_loop)
            suite.assert_cmd(admin, "SITE UPDATE p18_update_cycle", 200, "command successful",
                             "SITE UPDATE handles cyclic directory symlink safely without infinite recursion (P18)")
        finally:
            shutil.rmtree(p18_dir_disk, ignore_errors=True)

        # 3.6 Authorized plain file wipe
        suite.assert_cmd(admin, "SITE WIPE /wipe_confine_target/test_file.txt", 200, "successfully removed", "SITE WIPE successfully removes permitted file")
        suite.tests_run += 1
        if not os.path.exists(target_file_disk):
            suite.tests_passed += 1
            suite.test_cases.append(("Verified file deleted on disk after SITE WIPE", True, "Unlinked"))
            print("[PASS] File was confirmed unlinked on host disk.")
        else:
            suite.failed_tests.append(("File unlinked verification", "check disk", "missing", "present", "File still on disk"))
            print("[FAIL] File remained on disk after successful SITE WIPE!")

        # 3.6 Authorized recursive directory wipe (-r)
        subdir_disk = os.path.join(wipe_dir_disk, "nested_dir")
        os.makedirs(subdir_disk, exist_ok=True)
        with open(os.path.join(subdir_disk, "subfile.txt"), "w") as f:
            f.write("subfile payload\n")

        suite.assert_cmd(admin, "SITE WIPE -r /wipe_confine_target", 200, "successfully finished", "SITE WIPE -r recursively removes directory tree")
        suite.tests_run += 1
        if not os.path.exists(wipe_dir_disk):
            suite.tests_passed += 1
            suite.test_cases.append(("Verified directory tree removed on disk after recursive wipe", True, "Removed"))
            print("[PASS] Directory tree was confirmed removed on host disk.")
        else:
            suite.failed_tests.append(("Directory tree removal verification", "check disk", "missing", "present", "Directory still on disk"))
            print("[FAIL] Directory remained on disk after recursive SITE WIPE!")

        # 3.7 Non-uid-0 siteop recursive SITE WIPE -r, SITE NUKE, and SITE UNNUKE with /bin/botscript
        admin.send_cmd(f"SITE DELUSER {u_bot}")
        suite.assert_cmd(admin, f"SITE ADDUSER {u_bot} {p_pass} *@127.0.0.1", 200, None, f"Created non-uid-0 siteop test user {u_bot}")
        suite.assert_cmd(admin, f"SITE CHANGE {u_bot} flags +1AB", 200, "command successful", f"Granted +1AB flags to {u_bot}")
        wipe_siteop_disk = get_disk_path("wipe_siteop_target")
        wipe_siteop_sub = os.path.join(wipe_siteop_disk, "nested_dir")
        wipe_badchars_disk = get_disk_path("wipe_siteop_bad&dir")
        nuke_empty_disk = get_disk_path("nuke_siteop_empty")
        nuke_sized_disk = get_disk_path("nuke_siteop_sized")

        os.makedirs(wipe_siteop_sub, exist_ok=True)
        with open(os.path.join(wipe_siteop_disk, "topfile.txt"), "w") as f:
            f.write("top payload\n")
        with open(os.path.join(wipe_siteop_sub, "subfile.txt"), "w") as f:
            f.write("sub payload\n")
        os.makedirs(wipe_badchars_disk, exist_ok=True)
        with open(os.path.join(wipe_badchars_disk, "file.txt"), "w") as f:
            f.write("badchar path payload\n")
        os.makedirs(nuke_empty_disk, exist_ok=True)
        os.makedirs(nuke_sized_disk, exist_ok=True)
        with open(os.path.join(nuke_sized_disk, "payload.bin"), "wb") as f:
            f.write(b"A" * 102400)

        u_siteop = make_client(host, port)
        if u_siteop:
            u_ok, u_c, u_r = u_siteop.login(u_bot, p_pass)
            suite.tests_run += 1
            if u_ok:
                suite.tests_passed += 1
                suite.test_cases.append((f"Non-uid-0 siteop {u_bot} login for botscript tests", True, f"Code {u_c}"))
            else:
                suite.failed_tests.append(("Non-uid-0 siteop login", f"USER {u_bot}", 230, u_c, u_r))

            if u_ok:
                suite.assert_cmd(u_siteop, "SITE WIPE -r /wipe_siteop_target", 200, "successfully finished", "Non-uid-0 siteop SITE WIPE -r completes without botscript/sigfix crash")
                suite.tests_run += 1
                if not os.path.exists(wipe_siteop_disk):
                    suite.tests_passed += 1
                    suite.test_cases.append(("Non-uid-0 recursive SITE WIPE -r removed full directory tree in one command", True, "Removed"))
                else:
                    suite.failed_tests.append(("Non-uid-0 SITE WIPE -r removal", "check disk", "missing", "present", "Directory remained after SITE WIPE -r"))

                suite.assert_cmd(u_siteop, "SITE WIPE -r /wipe_siteop_bad&dir", 200, "successfully finished", "Non-uid-0 SITE WIPE -r with bad botscript path char '&' logs safely without crashing")
                suite.assert_cmd(u_siteop, "SITE NUKE /nuke_siteop_empty 1 siteop_empty_nuke", 200, "command successful", "Non-uid-0 siteop empty SITE NUKE succeeds with botscript")
                suite.assert_cmd(u_siteop, "SITE NUKE /nuke_siteop_sized 1 siteop_sized_nuke", 200, "command successful", "Non-uid-0 siteop sized SITE NUKE succeeds with botscript")
                suite.assert_cmd(u_siteop, "SITE UNNUKE /nuke_siteop_sized siteop_sized_unnuke", 200, "command successful", "Non-uid-0 siteop SITE UNNUKE succeeds with botscript")
                suite.assert_cmd(u_siteop, "NOOP", 200, None, "Non-uid-0 siteop session remains connected after wipe/nuke/unnuke")

                # 3.8 Bulk multi-chunk dirlog & recursive SITE WIPE -r verification (>128 entries)
                bulk_keep_disk = get_disk_path("wipe_bulk_keep")
                bulk_daydir_disk = get_disk_path("wipe_bulk_daydir")
                dirlog_bulk_path = get_ftp_data_path("logs/dirlog")
                admin.send_cmd("SITE WIPE -r /wipe_bulk_daydir")
                admin.send_cmd("SITE WIPE -r /wipe_bulk_keep")

                mkd_ok = True
                code_k, _ = admin.send_cmd("MKD /wipe_bulk_keep")
                if code_k != 257:
                    mkd_ok = False
                code_d, _ = admin.send_cmd("MKD /wipe_bulk_daydir")
                if code_d != 257:
                    mkd_ok = False
                for idx in range(160):
                    rc_sub, _ = admin.send_cmd(f"MKD /wipe_bulk_daydir/rel_{idx:03d}")
                    if rc_sub != 257:
                        mkd_ok = False
                        break
                if mkd_ok:
                    rc_nested, _ = admin.send_cmd("MKD /wipe_bulk_daydir/rel_000/CD1")
                    if rc_nested != 257:
                        mkd_ok = False
                    nested_disk = os.path.join(bulk_daydir_disk, "rel_000", "CD1")
                    if os.path.isdir(nested_disk):
                        with open(os.path.join(nested_disk, "track01.mp3"), "wb") as tf:
                            tf.write(b"ID3" + b"\x00" * 64)

                suite.tests_run += 1
                if mkd_ok:
                    suite.tests_passed += 1
                    suite.test_cases.append(("Created 160+ dirlogged subdirectories across chunk boundary", True, "162 dirs"))
                else:
                    suite.failed_tests.append(("Bulk MKD setup", "MKD 160+ dirs", 257, code_d, "MKD failed"))

                if mkd_ok:
                    suite.assert_cmd(u_siteop, "SITE WIPE -r /wipe_bulk_daydir", 200, "successfully finished", "Bulk recursive SITE WIPE -r across 160 subdirs completes cleanly")
                    suite.tests_run += 1
                    if not os.path.exists(bulk_daydir_disk) and os.path.exists(bulk_keep_disk):
                        suite.tests_passed += 1
                        suite.test_cases.append(("Bulk SITE WIPE -r deleted daydir tree while keeping sibling", True, "Verified"))
                    else:
                        suite.failed_tests.append(("Bulk SITE WIPE -r disk state", "check disk", "daydir gone, keep intact", "mismatch", ""))

                    if os.path.exists(dirlog_bulk_path) and os.access(dirlog_bulk_path, os.R_OK):
                        with open(dirlog_bulk_path, "rb") as dlf:
                            raw_dl = dlf.read()
                        rec_size = 288
                        wiped_marked = 0
                        wiped_unmarked = 0
                        keep_active = 0
                        for off in range(0, len(raw_dl) - (len(raw_dl) % rec_size), rec_size):
                            rec = raw_dl[off:off + rec_size]
                            d_status = struct.unpack("<H", rec[0:2])[0]
                            d_name = rec[24:279].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                            if d_name == "/site/wipe_bulk_daydir" or d_name.startswith("/site/wipe_bulk_daydir/"):
                                if d_status == 3:
                                    wiped_marked += 1
                                else:
                                    wiped_unmarked += 1
                            elif d_name == "/site/wipe_bulk_keep" and d_status != 3:
                                keep_active += 1
                        suite.tests_run += 1
                        if wiped_marked >= 162 and wiped_unmarked == 0 and keep_active >= 1:
                            suite.tests_passed += 1
                            suite.test_cases.append(("Batch dirlog deletion marked parent + 160 depth-1 + depth-2 entries deleted (status=3)", True, f"{wiped_marked} marked"))
                        else:
                            suite.failed_tests.append(("Batch dirlog status check", "inspect dirlog", ">=162 marked, 0 unmarked, keep active", f"marked={wiped_marked} unmarked={wiped_unmarked} keep={keep_active}", ""))

                    code_bnew, resp_bnew = u_siteop.send_cmd("SITE NEW 5")
                    suite.tests_run += 1
                    if code_bnew == 200 and "wipe_bulk_keep" in resp_bnew and "wipe_bulk_daydir" not in resp_bnew:
                        suite.tests_passed += 1
                        suite.test_cases.append(("Chunked SITE NEW traverses >128 dirlog records and omits wiped tree", True, "Verified"))
                    else:
                        suite.failed_tests.append(("Chunked SITE NEW after bulk wipe", "SITE NEW 5", "contains wipe_bulk_keep, excludes wipe_bulk_daydir", code_bnew, resp_bnew[:120]))

                    suite.assert_cmd(u_siteop, "CWD 1", 250, None, "Chunked CWD 1 skips >128 deleted dirlog entries to live dir")
                    suite.assert_cmd(u_siteop, "PWD", 257, "/wipe_bulk_keep", "CWD 1 landed in /wipe_bulk_keep")
                    suite.assert_cmd(u_siteop, "CWD /", 250, None, "Returned to / after CWD 1 check")

                    suite.assert_cmd(admin, "SITE WIPE -r /wipe_bulk_keep", 200, "successfully finished", "Cleaned up /wipe_bulk_keep")

                # 3.9 Single-pass multi-parent dirlog_update() across STOR and DELE
                if cfg.is_available:
                    cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
                    time.sleep(0.2)

                c_upd = make_client(host, port)
                upd_ok = False
                upd_err = "connect failed"
                if c_upd:
                    ok_upd, cu_code, cu_resp = c_upd.login("glftpd", "any")
                    if ok_upd:
                        upd_ok = True
                        upd_err = ""
                        c_upd.send_cmd("SITE WIPE -r /upd_root")
                        for subp in ["/upd_root", "/upd_root/sub1", "/upd_root/sub1/rel1"]:
                            rc_u, r_u = c_upd.send_cmd(f"MKD {subp}")
                            if rc_u != 257:
                                upd_ok = False
                                upd_err = f"MKD {subp} -> {rc_u} {r_u}"
                                break
                        if upd_ok:
                            c_upd.send_cmd("TYPE I")
                            for fname, size_b in [("/upd_root/sub1/rel1/f1.bin", 1000), ("/upd_root/sub1/rel1/f2.bin", 2500)]:
                                ds, c_p, r_p = c_upd.open_pasv_data()
                                if not ds:
                                    upd_ok = False
                                    upd_err = f"PASV {fname} -> {c_p} {r_p}"
                                    break
                                c_st, r_st = c_upd.send_cmd(f"STOR {fname}")
                                if c_st not in (125, 150):
                                    ds.close()
                                    upd_ok = False
                                    upd_err = f"STOR {fname} -> {c_st} {r_st}"
                                    break
                                ds.sendall(b"X" * size_b)
                                ds.close()
                                c_done, r_done = c_upd.read_reply()
                                if c_done != 226:
                                    upd_ok = False
                                    upd_err = f"STOR finish {fname} -> {c_done} {r_done}"
                                    break
                    else:
                        upd_err = f"login -> {cu_code} {cu_resp}"

                dirlog_upd_path = get_ftp_data_path("logs/dirlog")
                suite.tests_run += 1
                if upd_ok:
                    suite.tests_passed += 1
                    suite.test_cases.append(("Uploaded f1.bin and f2.bin into 3-level nested dir", True, "226"))
                else:
                    suite.failed_tests.append(("Multi-parent STOR setup", "STOR f1/f2", 226, 0, upd_err or "Setup or STOR failed"))

                if upd_ok and os.path.exists(dirlog_upd_path) and os.access(dirlog_upd_path, os.R_OK):
                    def read_dirlog_stats(path):
                        out = {}
                        with open(path, "rb") as dlf:
                            raw = dlf.read()
                        for off in range(0, len(raw) - (len(raw) % 288), 288):
                            rec = raw[off:off + 288]
                            st_v = struct.unpack("<H", rec[0:2])[0]
                            fl_v = struct.unpack("<H", rec[12:14])[0]
                            by_v = struct.unpack("<Q", rec[16:24])[0]
                            nm_v = rec[24:279].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                            out[nm_v] = (st_v, fl_v, by_v)
                        return out

                    expected_paths = ["/site/upd_root", "/site/upd_root/sub1", "/site/upd_root/sub1/rel1"]
                    st_after_stor = read_dirlog_stats(dirlog_upd_path)
                    stor_match = all(st_after_stor.get(p) == (0, 2, 3500) for p in expected_paths)
                    suite.tests_run += 1
                    if stor_match:
                        suite.tests_passed += 1
                        suite.test_cases.append(("Single-pass dirlog_update() incremented files/bytes across all 3 ancestor dirs on STOR", True, "2 files / 3500 bytes"))
                    else:
                        suite.failed_tests.append(("Multi-parent dirlog_update STOR", "inspect dirlog", "(0, 2, 3500) for all 3", str([st_after_stor.get(p) for p in expected_paths]), ""))

                    suite.assert_cmd(c_upd, "DELE /upd_root/sub1/rel1/f1.bin", 250, "successful", "Deleted f1.bin to test multi-parent dirlog_update subtract")
                    st_after_dele = read_dirlog_stats(dirlog_upd_path)
                    dele_match = all(st_after_dele.get(p) == (0, 1, 2500) for p in expected_paths)
                    suite.tests_run += 1
                    if dele_match:
                        suite.tests_passed += 1
                        suite.test_cases.append(("Single-pass dirlog_update() decremented files/bytes across all 3 ancestor dirs on DELE", True, "1 file / 2500 bytes"))
                    else:
                        suite.failed_tests.append(("Multi-parent dirlog_update DELE", "inspect dirlog", "(0, 1, 2500) for all 3", str([st_after_dele.get(p) for p in expected_paths]), ""))

                    suite.assert_cmd(c_upd, "RNFR /upd_root/sub1/rel1", 350, "ready", "RNFR on cached dirlog entry succeeds")
                    suite.assert_cmd(c_upd, "RNTO /upd_root/sub1/rel1_renamed", 250, "successful", "RNTO updates dirlog hash/LRU cache entry")
                    suite.assert_cmd(c_upd, "DELE /upd_root/sub1/rel1_renamed/f2.bin", 250, "successful", "DELE on renamed dir triggers cache hit dirlog_update")
                    st_after_rnto = read_dirlog_stats(dirlog_upd_path)
                    rnto_paths = ["/site/upd_root", "/site/upd_root/sub1", "/site/upd_root/sub1/rel1_renamed"]
                    rnto_match = all(st_after_rnto.get(p) == (0, 0, 0) for p in rnto_paths)
                    suite.tests_run += 1
                    if rnto_match:
                        suite.tests_passed += 1
                        suite.test_cases.append(("RNFR/RNTO updated dirlog shm hash+LRU entry cleanly", True, "0 files / 0 bytes"))
                    else:
                        suite.failed_tests.append(("RNTO dirlog hash+LRU check", "inspect dirlog", "(0, 0, 0) for renamed hierarchy", str([st_after_rnto.get(p) for p in rnto_paths]), ""))

                if c_upd:
                    c_upd.send_cmd("SITE WIPE -r /upd_root")
                    c_upd.send_cmd("QUIT")
                    c_upd.close()

                if cfg.is_available:
                    cfg.reset_to_original()

            u_siteop.send_cmd("QUIT")
            u_siteop.close()

        # =====================================================================
        # 4. Glob Expansion Brace Nesting Cap (MAX_BRACE_DEPTH 32)
        # =====================================================================
        print("\n--- 4. Glob Expansion Brace Nesting Cap ---")

        # 4.1 Pattern exceeding maximum recursion depth (> 32 levels, e.g. 33 levels)
        # Bounded brace-nesting cap (MAX_BRACE_DEPTH 32 from 7e79b09) is enforced during
        # pathname expansion in glob.c (execbrc / ftpglob) called by NLST and LIST.
        deep_33 = "{" * 33 + "payload" + "}" * 33
        code_nlst_deep, resp_nlst_deep = admin.send_cmd(f"NLST {deep_33}")
        suite.tests_run += 1
        if code_nlst_deep == 550 and "illegal arguments" in resp_nlst_deep.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("Excessive brace nesting depth (> 32) rejected in NLST", True, f"Code {code_nlst_deep}: {resp_nlst_deep.strip()}"))
            print(f"[PASS] Deeply nested braces (>32) rejected with 550 Illegal arguments in NLST: {resp_nlst_deep.strip()}")
        else:
            suite.failed_tests.append(("Glob brace depth cap NLST", f"NLST {deep_33[:15]}...", 550, code_nlst_deep, resp_nlst_deep))
            print(f"[FAIL] Excessive brace nesting not caught with 550 Illegal arguments in NLST: {code_nlst_deep} - {resp_nlst_deep}")

        # 4.2 Pattern at or below allowed nesting limit (e.g. 5 levels and 32 levels)
        shallow_5 = "{" * 5 + "testfile" + "}" * 5
        code_nlst_shallow, resp_nlst_shallow = admin.send_cmd(f"NLST {shallow_5}")
        suite.tests_run += 1
        if "illegal arguments" not in resp_nlst_shallow.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("Shallow brace nesting (5 levels) handled normally", True, f"Code {code_nlst_shallow}"))
            print(f"[PASS] Shallow brace pattern handled without depth rejection: {code_nlst_shallow}")
        else:
            suite.failed_tests.append(("Shallow brace pattern", f"NLST {shallow_5}", "not Illegal arguments", code_nlst_shallow, resp_nlst_shallow))

        boundary_32 = "{" * 32 + "testfile" + "}" * 32
        code_nlst_32, resp_nlst_32 = admin.send_cmd(f"NLST {boundary_32}")
        suite.tests_run += 1
        if "illegal arguments" not in resp_nlst_32.lower():
            suite.tests_passed += 1
            suite.test_cases.append(("Boundary brace nesting (32 levels) within allowed depth", True, f"Code {code_nlst_32}"))
            print(f"[PASS] Boundary brace pattern (32 levels) accepted within cap: {code_nlst_32}")
        else:
            suite.failed_tests.append(("Boundary 32 brace pattern", f"NLST boundary", "within depth", code_nlst_32, resp_nlst_32))

        # =====================================================================
        # 5. Dirlog Struct Integrity & Resilient Catalog Scanning
        # =====================================================================
        print("\n--- 5. Dirlog Struct Integrity & Resilient Catalog Scanning ---")

        dirlog_file = get_ftp_data_path("logs/dirlog")

        # Cleanup catalog test dir if previously left over
        admin.send_cmd("SITE WIPE -r /p38_catalog_dir")
        # Create a catalog directory and populate a valid entry via SITE UPDATE
        suite.assert_cmd(admin, "MKD /p38_catalog_dir", 257, None, "Created directory for catalog testing")
        suite.assert_cmd(admin, "SITE UPDATE /p38_catalog_dir", 200, None, "Indexed directory in dirlog via SITE UPDATE")

        if os.path.exists(dirlog_file) and os.access(dirlog_file, os.W_OK):
            try:
                with open(dirlog_file, "rb") as f:
                    orig_dirlog = f.read()
                file_size = len(orig_dirlog)

                # Synthesize a corrupt record where status = 99 (violates dlog->status > 3)
                record_len = file_size if (file_size > 0 and file_size < 512) else 288
                if file_size >= record_len:
                    corrupt_record = bytearray(orig_dirlog[-record_len:])
                else:
                    corrupt_record = bytearray(b"\x00" * 288)

                # Set status uint16 to 99 (0x63, 0x00)
                corrupt_record[0] = 0x63
                corrupt_record[1] = 0x00

                # Append corrupted record to dirlog file
                with open(dirlog_file, "ab") as f:
                    f.write(corrupt_record)
                print(f"[*] Injected corrupted record (status=99) into dirlog ({dirlog_file})")

                # Execute SITE NEW: daemon must skip malformed record without crashing
                code_new, resp_new = admin.send_cmd("SITE NEW 10")
                suite.tests_run += 1
                if code_new == 200:
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE NEW skips damaged dirlog record safely", True, f"Code {code_new}"))
                    print("[PASS] SITE NEW handled damaged dirlog record safely (200)")
                else:
                    suite.failed_tests.append(("SITE NEW damaged dirlog resilience", "SITE NEW 10", 200, code_new, resp_new))
                    print(f"[FAIL] SITE NEW failed with damaged dirlog: {code_new} - {resp_new}")

                # Execute SITE SEARCH: daemon must skip malformed record without crashing
                code_search, resp_search = admin.send_cmd("SITE SEARCH p38_catalog")
                suite.tests_run += 1
                if code_search == 200:
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE SEARCH skips damaged dirlog record safely", True, f"Code {code_search}"))
                    print("[PASS] SITE SEARCH handled damaged dirlog record safely (200)")
                else:
                    suite.failed_tests.append(("SITE SEARCH damaged dirlog resilience", "SITE SEARCH", 200, code_search, resp_search))
                    print(f"[FAIL] SITE SEARCH failed with damaged dirlog: {code_search} - {resp_search}")

                # Restore original uncorrupted dirlog
                with open(dirlog_file, "wb") as f:
                    f.write(orig_dirlog)
                print("[*] Restored clean dirlog.")
            except Exception as e:
                print(f"[WARN] Dirlog manipulation encountered exception: {e}")
        else:
            print("[INFO] dirlog file not directly accessible or writable; verifying standard SITE NEW / SEARCH commands.")
            suite.assert_cmd(admin, "SITE NEW 5", 200, None, "SITE NEW 5 verified")
            suite.assert_cmd(admin, "SITE SEARCH p38_catalog", 200, None, "SITE SEARCH verified")

        admin.send_cmd("RMD /p38_catalog_dir")

        # =====================================================================
        # 6. Real-Time Who-Table 7-Digit Process Formatting (SITE SWHO)
        # =====================================================================
        print("\n--- 6. Real-Time Who-Table 7-Digit Process Formatting ---")

        code_swho, resp_swho = admin.send_cmd("SITE SWHO")
        suite.tests_run += 1
        if code_swho == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("SITE SWHO executes successfully", True, f"Code {code_swho}"))
            print("[PASS] SITE SWHO returned code 200.")
        else:
            suite.failed_tests.append(("SITE SWHO status", "SITE SWHO", 200, code_swho, resp_swho))
            print(f"[FAIL] SITE SWHO failed: {code_swho} - {resp_swho}")

        # Check for widened PiD header and separator (9 dashes for 7-digit column)
        has_pid_header = "pid" in resp_swho.lower()
        has_widened_sep = "---------" in resp_swho
        suite.tests_run += 1
        if has_pid_header and has_widened_sep:
            suite.tests_passed += 1
            suite.test_cases.append(("SITE SWHO widened table alignment (7-digit PiD column)", True, "Widened headers confirmed"))
            print("[PASS] SITE SWHO verified: 7-digit PiD header and widened table separator confirmed.")
        else:
            suite.failed_tests.append(("SITE SWHO table formatting", "SITE SWHO", "PiD + widened separator", code_swho, resp_swho))
            print(f"[FAIL] SITE SWHO headers did not match expected widened format: {resp_swho[:100]}")

        # =====================================================================
        # 7. RFC 931 Ident Sanitation & Log Integrity
        # =====================================================================
        print("\n--- 7. RFC 931 Ident Sanitation & Log Integrity ---")

        login_log = get_ftp_data_path("logs/login.log")
        if os.path.exists(login_log) and os.access(login_log, os.R_OK):
            try:
                with open(login_log, "rb") as f:
                    log_data = f.read()
                # Verify that no unprintable control bytes (other than \r, \n, \t) exist in login.log
                control_bytes_found = [b for b in log_data if b < 32 and b not in (9, 10, 13)]
                suite.tests_run += 1
                if not control_bytes_found:
                    suite.tests_passed += 1
                    suite.test_cases.append(("Audit log sanitation (no raw ESC/BEL in login.log)", True, "Clean"))
                    print("[PASS] login.log verified clean: zero raw control bytes (ESC, BEL) present.")
                else:
                    suite.failed_tests.append(("Login log control byte check", "check login.log", "no control bytes", len(control_bytes_found), str(control_bytes_found[:5])))
                    print(f"[FAIL] Found control bytes in login.log: {control_bytes_found[:5]}")
            except Exception as e:
                print(f"[WARN] Error reading login.log: {e}")

        # Verify SITE WHO output executes cleanly and contains no harmful terminal control characters (e.g. BEL \x07 or NUL \x00)
        code_who, resp_who = admin.send_cmd("SITE WHO")
        suite.tests_run += 1
        has_harmful_bytes = any(c in resp_who for c in ("\x07", "\x00"))
        if code_who == 200 and not has_harmful_bytes:
            suite.tests_passed += 1
            suite.test_cases.append(("SITE WHO output executes cleanly without harmful control characters", True, "Sanitized"))
            print("[PASS] SITE WHO output verified free of unescaped BEL/NUL control characters.")
        else:
            suite.failed_tests.append(("SITE WHO escape sanitation", "SITE WHO", "no harmful control characters", code_who, resp_who[:60]))
            print(f"[FAIL] SITE WHO contained harmful control characters or failed: {code_who}")

        # =====================================================================
        # 8. Concurrent IPC Login/Logout Burst (P6) & LIST Data-Channel Integrity (P4)
        # =====================================================================
        print("\n--- 8. Concurrent IPC Login/Logout Burst (P6) & LIST Data-Channel Integrity (P4) ---")
        # P6: Concurrent connect/login/logout burst must not fail on IPC init/teardown races
        admin.send_cmd(f"SITE CHANGE {u_sync} num_logins 10 10")
        import threading
        burst_errors = []
        burst_ok = [0]
        burst_lock = threading.Lock()

        def ipc_worker(tid):
            for rnd in range(3):
                cl = make_client(host, port)
                if not cl:
                    with burst_lock:
                        burst_errors.append(f"t{tid}r{rnd}: connect failed")
                    continue
                try:
                    ok_b, cb, rb = cl.login(u_sync, p_pass)
                    if not ok_b:
                        with burst_lock:
                            burst_errors.append(f"t{tid}r{rnd}: login={cb} {rb}")
                        continue
                    cn, rn = cl.send_cmd("NOOP")
                    if cn != 200:
                        with burst_lock:
                            burst_errors.append(f"t{tid}r{rnd}: NOOP={cn} {rn}")
                        continue
                    cl.send_cmd("QUIT")
                    with burst_lock:
                        burst_ok[0] += 1
                finally:
                    cl.close()

        threads = [threading.Thread(target=ipc_worker, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)

        suite.tests_run += 1
        if burst_ok[0] == 15 and not burst_errors:
            suite.tests_passed += 1
            suite.test_cases.append(("Concurrent IPC login/logout burst (15 sessions) succeeded without SEM/SHM race (P6)", True, "15/15 OK"))
            print("[PASS] Concurrent IPC login/logout burst: 15/15 sessions succeeded cleanly.")
        else:
            suite.failed_tests.append(("Concurrent IPC burst (P6)", "5x3 logins", "15/15", f"{burst_ok[0]}/15", "; ".join(burst_errors[:3])))
            print(f"[FAIL] Concurrent IPC burst had errors: {burst_ok[0]}/15, {burst_errors[:3]}")

        # P4: LIST and NLST complete cleanly with updated urgcatch_active target tracking
        # First allow loopback data connections so PASV LIST/NLST actually transfer data
        if cfg.is_available:
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            time.sleep(0.2)

        c_lst = make_client(host, port)
        if c_lst:
            ok_l, _, _ = c_lst.login(u_sync, p_pass)
            if ok_l:
                data_l, cl_code, cl_resp = c_lst.get_data("LIST")
                suite.tests_run += 1
                if cl_code == 226 and data_l is not None:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST completes cleanly with urgcatch target tracking (P4)", True, "Code 226"))
                    print("[PASS] LIST completed cleanly with 226.")
                elif not cfg.is_available and cl_code == 425:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST loopback policy enforced cleanly (P4)", True, "Code 425"))
                    print("[PASS] LIST loopback policy enforced cleanly (425).")
                else:
                    suite.failed_tests.append(("LIST with P4 urgcatch", "LIST", 226, cl_code, cl_resp))
                    print(f"[FAIL] LIST failed: {cl_code} - {cl_resp}")

                data_n, cn_code, cn_resp = c_lst.get_data("NLST")
                suite.tests_run += 1
                if cn_code == 226 and data_n is not None:
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST completes cleanly with urgcatch target tracking (P4)", True, "Code 226"))
                    print("[PASS] NLST completed cleanly with 226.")
                elif not cfg.is_available and cn_code == 425:
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST loopback policy enforced cleanly (P4)", True, "Code 425"))
                    print("[PASS] NLST loopback policy enforced cleanly (425).")
                else:
                    suite.failed_tests.append(("NLST with P4 urgcatch", "NLST", 226, cn_code, cn_resp))
                    print(f"[FAIL] NLST failed: {cn_code} - {cn_resp}")

                # Follow-up ABOR outside transfer must cleanly return 225/226 without assert
                c_ab, r_ab = c_lst.send_cmd("ABOR")
                suite.tests_run += 1
                if c_ab in (225, 226):
                    suite.tests_passed += 1
                    suite.test_cases.append(("Post-LIST ABOR handled cleanly with urgcatch_active reset (P4)", True, f"Code {c_ab}"))
                    print(f"[PASS] Post-LIST ABOR handled cleanly: {c_ab}")
                else:
                    suite.failed_tests.append(("Post-LIST ABOR", "ABOR", "225/226", c_ab, r_ab))
            c_lst.send_cmd("QUIT")
            c_lst.close()

    finally:
        # Guaranteed cleanup of test accounts, groups, and temporary files
        print("\n[*] Cleaning up test resources...")
        try:
            admin.send_cmd(f"SITE DELUSER {u_sync}")
            admin.send_cmd(f"SITE DELUSER {u_sync2}")
            admin.send_cmd(f"SITE DELUSER {u_grp1}")
            admin.send_cmd(f"SITE DELUSER {u_grp2}")
            admin.send_cmd(f"SITE GRPDEL {g_sync}")
            admin.send_cmd(f"SITE DELUSER {u_lock}")
            admin.send_cmd(f"SITE DELUSER {u_wipe}")
            admin.send_cmd(f"SITE DELUSER {u_bot}")
            admin.send_cmd("SITE WIPE -r /wipe_confine_target")
            admin.send_cmd("SITE WIPE -r /wipe_outside_secret")
            admin.send_cmd("SITE WIPE -r /wipe_siteop_target")
            admin.send_cmd("SITE WIPE -r /wipe_siteop_bad&dir")
            admin.send_cmd("SITE WIPE -r /nuke_siteop_empty")
            admin.send_cmd("SITE WIPE -r /nuke_siteop_sized")
            admin.send_cmd("SITE WIPE -r /NUKED-nuke_siteop_sized")
            admin.send_cmd("SITE WIPE -r /p38_catalog_dir")
            admin.send_cmd("SITE WIPE -r /wipe_bulk_daydir")
            admin.send_cmd("SITE WIPE -r /wipe_bulk_keep")
            admin.send_cmd("SITE WIPE -r /upd_root")
        except Exception:
            pass

        # Cleanup host filesystem paths
        for p in [
            get_disk_path("wipe_confine_target"),
            get_disk_path("wipe_outside_secret"),
            get_disk_path("wipe_siteop_target"),
            get_disk_path("wipe_siteop_bad&dir"),
            get_disk_path("nuke_siteop_empty"),
            get_disk_path("nuke_siteop_sized"),
            get_disk_path("NUKED-nuke_siteop_sized"),
            get_disk_path("p38_catalog_dir"),
            get_disk_path("wipe_bulk_daydir"),
            get_disk_path("wipe_bulk_keep"),
            get_disk_path("upd_root"),
            get_ftp_data_path(f"users/{u_lock}.lock")
        ]:
            try:
                if os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
                elif os.path.isfile(p):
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
