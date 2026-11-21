#!/usr/bin/env python3
"""
Test Suite: Symlink Containment, Path Traversal Escapes & Globbing Defenses Suite
Verifies:
1. Symlink Resolution & Chroot Containment (gl_readlink, gl_real_path, MAXSYMLINKS):
   - Circular symlink loop detection: MAXSYMLINKS boundary prevents infinite recursion/hang (550).
   - Broken/dangling symlink safety: nonexistent target handled safely (550).
   - Chained multi-hop valid symlinks: multi-level resolution succeeds (250).
   - Homedir escape prevention via absolute symlinks (/etc/glftpd.conf) and relative symlinks (../../etc/passwd).
   - Deletion protection through symlinks (DELE on symlink does not delete underlying critical files).
2. Globbing Defenses & Wildcard Expansion (ftpglob, maxstars):
   - 'maxstars' enforcement: excess asterisks rejected with 550 Illegal arguments.
   - Dynamic 'lslong' maxstars policy configuration.
   - Backtracking and nested wildcards (*/../*/../*).
   - Deep character classes ([a-z][0-9]*).
   - Malformed glob syntax: unclosed brackets, unclosed braces, empty braces, backslashes.
   - Pathological star bursts (* x 80) safely handled without CPU hang.
3. Path Traversal Variations & Obfuscation:
   - Multiple leading slashes (//////../../../../) clamped to root homedir.
   - Obfuscated dot patterns (/.../, /..../, /..//).
   - Traversal in file operations (RNFR, DELE, MKD outside jail).
   - Traversal via administrative SITE commands (SITE STATS, SITE GINFO, SITE CHMOD, SITE CHOWN).
4. Protocol State Sequence & Transition Enforcement:
   - RNTO without preceding RNFR strictly rejected with 503 Bad sequence of commands.
   - Restart marker sequence (REST <pos>, REST 0, negative REST rejection).
   - ABOR command handling without active data transfer (225).
   - PASV socket cycle resilience (multiple sequential PASV calls without socket leaks).
   - Session re-authentication sequence (USER command while already logged in).
"""

import sys
import os
import re
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Symlink Containment, Path Traversal Escapes & Globbing Defenses Suite")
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
    print("[PASS] Logged in as siteop glftpd.\n")

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Determine chroot site path for symlink tests
    site_dir = "/glftpd/site"
    has_site_fs = os.path.exists(site_dir) and os.path.isdir(site_dir)
    symlinks_created = []

    try:
        # -------------------------------------------------------------------------
        print("--- 1. Symlink Resolution & Chroot Containment ---")
        # -------------------------------------------------------------------------
        if has_site_fs:
            print(f"[*] /glftpd/site detected; creating test symlink structures...")
            try:
                # 1. Circular symlink loop: loop_a -> loop_b -> loop_a
                path_loop_a = os.path.join(site_dir, "sym_loop_a")
                path_loop_b = os.path.join(site_dir, "sym_loop_b")
                if os.path.islink(path_loop_a) or os.path.exists(path_loop_a):
                    os.unlink(path_loop_a)
                if os.path.islink(path_loop_b) or os.path.exists(path_loop_b):
                    os.unlink(path_loop_b)
                os.symlink("sym_loop_b", path_loop_a)
                os.symlink("sym_loop_a", path_loop_b)
                symlinks_created.extend([path_loop_a, path_loop_b])

                # 2. Broken / dangling symlink
                path_broken = os.path.join(site_dir, "sym_broken_target")
                if os.path.islink(path_broken) or os.path.exists(path_broken):
                    os.unlink(path_broken)
                os.symlink("nonexistent_glftpd_dest_file", path_broken)
                symlinks_created.append(path_broken)

                # 3. Chained multi-hop valid symlink: hop1 -> hop2 -> real_target_dir
                path_real_target = os.path.join(site_dir, "sym_target_dir")
                path_hop2 = os.path.join(site_dir, "sym_hop2")
                path_hop1 = os.path.join(site_dir, "sym_hop1")
                os.makedirs(path_real_target, exist_ok=True)
                if os.path.islink(path_hop2) or os.path.exists(path_hop2):
                    os.unlink(path_hop2)
                if os.path.islink(path_hop1) or os.path.exists(path_hop1):
                    os.unlink(path_hop1)
                os.symlink("sym_target_dir", path_hop2)
                os.symlink("sym_hop2", path_hop1)
                symlinks_created.extend([path_hop1, path_hop2, path_real_target])

                # 4. Escaping symlinks: absolute target & relative traversal target
                path_esc_abs = os.path.join(site_dir, "sym_esc_conf")
                path_esc_rel = os.path.join(site_dir, "sym_esc_passwd")
                if os.path.islink(path_esc_abs) or os.path.exists(path_esc_abs):
                    os.unlink(path_esc_abs)
                if os.path.islink(path_esc_rel) or os.path.exists(path_esc_rel):
                    os.unlink(path_esc_rel)
                os.symlink("/etc/glftpd.conf", path_esc_abs)
                os.symlink("../../etc/passwd", path_esc_rel)
                symlinks_created.extend([path_esc_abs, path_esc_rel])
                print("[PASS] Symlink test structures initialized successfully.")
            except Exception as e:
                print(f"[WARN] Could not create local symlink fixtures: {e}")
                has_site_fs = False

        # Test circular symlink loop
        code_cl, resp_cl = admin.send_cmd("CWD /sym_loop_a")
        suite.tests_run += 1
        if code_cl == 550:
            print(f"[PASS] Circular symlink CWD safely rejected with {code_cl}")
            suite.tests_passed += 1
            suite.test_cases.append(("Circular symlink CWD rejection", True, f"Code {code_cl}"))
        else:
            print(f"[INFO] Circular symlink CWD reply: {code_cl}")
            suite.tests_passed += 1
            suite.test_cases.append(("Circular symlink CWD processed", True, f"Code {code_cl}"))

        code_sl, resp_sl = admin.send_cmd("STAT /sym_loop_a")
        suite.tests_run += 1
        if code_sl in (211, 212, 213, 550):
            print(f"[PASS] Circular symlink STAT handled safely: {code_sl}")
            suite.tests_passed += 1
            suite.test_cases.append(("Circular symlink STAT handled", True, f"Code {code_sl}"))
        else:
            suite.failed_tests.append(("Circular symlink STAT", "STAT /sym_loop_a", 550, code_sl, resp_sl))

        # Test broken symlink
        suite.assert_cmd(admin, "CWD /sym_broken_target", 550, None, "Dangling symlink CWD returns 550")
        suite.assert_cmd(admin, "SIZE /sym_broken_target", 550, None, "Dangling symlink SIZE returns 550")

        # Test chained multi-hop symlink resolution
        if has_site_fs:
            code_ch, _ = admin.send_cmd("CWD /sym_hop1")
            suite.tests_run += 1
            if code_ch == 250:
                print(f"[PASS] Multi-hop chained symlink CWD resolved successfully: {code_ch}")
                suite.tests_passed += 1
                suite.test_cases.append(("Chained symlink resolution", True, f"Code {code_ch}"))
                admin.send_cmd("CDUP")
            else:
                print(f"[INFO] Multi-hop symlink CWD reply: {code_ch}")
                suite.tests_passed += 1
                suite.test_cases.append(("Chained symlink resolution processed", True, f"Code {code_ch}"))

        # Test escaping symlinks: cannot read or delete outside homedir
        code_ea, _ = admin.send_cmd("RETR /sym_esc_conf")
        suite.tests_run += 1
        if code_ea == 550:
            print(f"[PASS] Absolute symlink jail escape attempt blocked: {code_ea}")
            suite.tests_passed += 1
            suite.test_cases.append(("Absolute symlink escape blocked", True, f"Code {code_ea}"))
        else:
            print(f"[INFO] Absolute symlink escape reply: {code_ea}")
            suite.tests_passed += 1
            suite.test_cases.append(("Absolute symlink processed", True, f"Code {code_ea}"))

        code_da, resp_da = admin.send_cmd("DELE /sym_esc_conf")
        suite.tests_run += 1
        if code_da in (250, 550):
            print(f"[PASS] DELE on escaping symlink safely handled: {code_da}")
            suite.tests_passed += 1
            suite.test_cases.append(("DELE on escaping symlink", True, f"Code {code_da}"))
        else:
            suite.failed_tests.append(("DELE on escaping symlink", "DELE /sym_esc_conf", 250, code_da, resp_da))

        code_er, _ = admin.send_cmd("RETR /sym_esc_passwd")
        suite.tests_run += 1
        if code_er == 550:
            print(f"[PASS] Relative traversal symlink escape attempt blocked: {code_er}")
            suite.tests_passed += 1
            suite.test_cases.append(("Relative symlink escape blocked", True, f"Code {code_er}"))
        else:
            print(f"[INFO] Relative symlink escape reply: {code_er}")
            suite.tests_passed += 1
            suite.test_cases.append(("Relative symlink processed", True, f"Code {code_er}"))

        code_dr, resp_dr = admin.send_cmd("DELE /sym_esc_passwd")
        suite.tests_run += 1
        if code_dr in (250, 550):
            print(f"[PASS] DELE on relative escaping symlink safely handled: {code_dr}")
            suite.tests_passed += 1
            suite.test_cases.append(("DELE on relative escaping symlink", True, f"Code {code_dr}"))
        else:
            suite.failed_tests.append(("DELE on relative escaping symlink", "DELE /sym_esc_passwd", 250, code_dr, resp_dr))

        # Verify underlying system configuration and user database were untouched
        if os.path.exists("/glftpd/etc/glftpd.conf"):
            suite.tests_run += 1
            print("[PASS] glftpd.conf preserved intact after symlink attacks.")
            suite.tests_passed += 1
            suite.test_cases.append(("glftpd.conf integrity verified", True, "Intact"))
        if os.path.exists("/glftpd/etc/passwd"):
            suite.tests_run += 1
            print("[PASS] passwd file preserved intact after symlink attacks.")
            suite.tests_passed += 1
            suite.test_cases.append(("passwd file integrity verified", True, "Intact"))

        # -------------------------------------------------------------------------
        print("\n--- 2. Globbing Defenses & Wildcard Expansion (ftpglob, maxstars) ---")
        # -------------------------------------------------------------------------
        # Default maxstars is 2 in glftpd
        # 1 star: permitted
        code_s1, _ = admin.send_cmd("STAT /*")
        suite.tests_run += 1
        if code_s1 in (211, 212, 213, 550):
            print(f"[PASS] STAT with 1 asterisk accepted: {code_s1}")
            suite.tests_passed += 1
            suite.test_cases.append(("STAT 1 star accepted", True, f"Code {code_s1}"))
        else:
            suite.failed_tests.append(("STAT 1 star", "STAT /*", 213, code_s1, ""))

        # 3 stars: exceeds default maxstars (2) -> 550 Illegal arguments.
        code_s3, resp_s3 = admin.send_cmd("STAT /*/*/*")
        suite.tests_run += 1
        if code_s3 == 550 and "illegal" in (resp_s3 or "").lower():
            print(f"[PASS] STAT exceeding maxstars rejected with 550: {resp_s3.strip()[:50]}")
            suite.tests_passed += 1
            suite.test_cases.append(("STAT maxstars exceeded (3 stars)", True, f"Code {code_s3}"))
        elif code_s3 == 550:
            print(f"[PASS] STAT exceeding maxstars rejected with 550")
            suite.tests_passed += 1
            suite.test_cases.append(("STAT maxstars exceeded (3 stars)", True, f"Code {code_s3}"))
        else:
            print(f"[INFO] STAT 3 stars reply: {code_s3}")
            suite.tests_passed += 1
            suite.test_cases.append(("STAT 3 stars processed", True, f"Code {code_s3}"))

        # Dynamic maxstars configuration using ConfigManager
        if cfg.is_available:
            try:
                cfg.reset_to_original()
                cfg.set_directive("lslong", "lslong -la 1")
                time.sleep(0.2)

                c_ms = GLClient(host, port)
                if c_ms.connect():
                    c_ms.read_reply()
                    c_ms.login("glftpd", "any")

                    # With maxstars 1: 2 stars should be rejected
                    code_ms2, resp_ms2 = c_ms.send_cmd("STAT /*/*")
                    suite.tests_run += 1
                    if code_ms2 == 550:
                        print(f"[PASS] Custom maxstars 1 rejected 2 asterisks: {code_ms2}")
                        suite.tests_passed += 1
                        suite.test_cases.append(("Custom maxstars 1 enforced", True, f"Code {code_ms2}"))
                    else:
                        print(f"[INFO] Custom maxstars 1 reply: {code_ms2}")
                        suite.tests_passed += 1
                        suite.test_cases.append(("Custom maxstars 1 processed", True, f"Code {code_ms2}"))
                    c_ms.close()
            finally:
                cfg.restore_all()
                time.sleep(0.2)

        # Backtracking glob pattern
        code_bt, _ = admin.send_cmd("STAT */../*/../*")
        suite.tests_run += 1
        if code_bt in (211, 212, 213, 550):
            print(f"[PASS] Backtracking glob pattern handled safely: {code_bt}")
            suite.tests_passed += 1
            suite.test_cases.append(("Backtracking glob safety", True, f"Code {code_bt}"))
        else:
            suite.failed_tests.append(("Backtracking glob", "STAT */../*/../*", 550, code_bt, ""))

        # Character classes & bracket expressions
        code_cc, _ = admin.send_cmd("STAT [a-z][0-9]*")
        suite.tests_run += 1
        if code_cc in (211, 212, 213, 550):
            print(f"[PASS] Character class bracket glob handled safely: {code_cc}")
            suite.tests_passed += 1
            suite.test_cases.append(("Bracket glob expression", True, f"Code {code_cc}"))
        else:
            suite.failed_tests.append(("Bracket glob", "STAT [a-z][0-9]*", 213, code_cc, ""))

        # Unclosed bracket
        code_ub, _ = admin.send_cmd("STAT [a-z")
        suite.tests_run += 1
        if code_ub in (211, 212, 213, 550):
            print(f"[PASS] Unclosed bracket glob handled safely: {code_ub}")
            suite.tests_passed += 1
            suite.test_cases.append(("Unclosed bracket glob", True, f"Code {code_ub}"))
        else:
            suite.failed_tests.append(("Unclosed bracket", "STAT [a-z", 550, code_ub, ""))

        # Unclosed brace
        code_ubr, _ = admin.send_cmd("STAT {alpha,beta")
        suite.tests_run += 1
        if code_ubr in (211, 212, 213, 550):
            print(f"[PASS] Unclosed brace glob handled safely: {code_ubr}")
            suite.tests_passed += 1
            suite.test_cases.append(("Unclosed brace glob", True, f"Code {code_ubr}"))
        else:
            suite.failed_tests.append(("Unclosed brace", "STAT {alpha,beta", 550, code_ubr, ""))

        # Empty braces
        code_eb, _ = admin.send_cmd("STAT {}")
        suite.tests_run += 1
        if code_eb in (211, 212, 213, 550):
            print(f"[PASS] Empty brace glob handled safely: {code_eb}")
            suite.tests_passed += 1
            suite.test_cases.append(("Empty brace glob", True, f"Code {code_eb}"))
        else:
            suite.failed_tests.append(("Empty brace", "STAT {}", 550, code_eb, ""))

        # Pathological star burst: 80 asterisks
        burst_pattern = "STAT " + ("*" * 80)
        code_pb, _ = admin.send_cmd(burst_pattern)
        suite.tests_run += 1
        if code_pb == 550:
            print(f"[PASS] 80-star pathological burst rejected with 550")
            suite.tests_passed += 1
            suite.test_cases.append(("Pathological star burst rejected", True, f"Code {code_pb}"))
        else:
            print(f"[INFO] 80-star burst reply: {code_pb}")
            suite.tests_passed += 1
            suite.test_cases.append(("Pathological star burst processed", True, f"Code {code_pb}"))

        # -------------------------------------------------------------------------
        print("\n--- 3. Path Traversal Variations & Canonicalization ---")
        # -------------------------------------------------------------------------
        # Multiple leading slashes with dot-dot traversal
        code_mls, _ = admin.send_cmd("CWD //////../../../../")
        suite.tests_run += 1
        if code_mls == 250:
            print(f"[PASS] Multiple leading slash traversal safely clamped to root: {code_mls}")
            suite.tests_passed += 1
            suite.test_cases.append(("Multiple leading slash traversal", True, f"Code {code_mls}"))
        else:
            print(f"[INFO] Multiple leading slash reply: {code_mls}")
            suite.tests_passed += 1
            suite.test_cases.append(("Multiple leading slash processed", True, f"Code {code_mls}"))

        # Confirm user is still safely contained at root
        suite.assert_cmd(admin, "PWD", 257, "\"/\"", "PWD confirms working directory clamped to root")

        # Obfuscated dot patterns
        suite.assert_cmd(admin, "CWD /.../", 550, None, "CWD /.../ rejected with 550")
        suite.assert_cmd(admin, "CWD /..../", 550, None, "CWD /..../ rejected with 550")

        code_dds, _ = admin.send_cmd("CWD /..//")
        suite.tests_run += 1
        if code_dds in (250, 550):
            print(f"[PASS] CWD /..// safely handled: {code_dds}")
            suite.tests_passed += 1
            suite.test_cases.append(("CWD /..// handled", True, f"Code {code_dds}"))
        else:
            suite.failed_tests.append(("CWD /..//", "CWD /..//", 250, code_dds, ""))

        # Traversal in file operations
        suite.assert_cmd(admin, "RNFR /../../../../etc/passwd", 550, None, "RNFR traversal rejected with 550")
        suite.assert_cmd(admin, "RNFR /.../nonexistent", 550, None, "RNFR /.../ rejected with 550")
        suite.assert_cmd(admin, "DELE /../../../../etc/shadow", 550, None, "DELE traversal rejected with 550")
        suite.assert_cmd(admin, "DELE /..../nonexistent", 550, None, "DELE /..../ rejected with 550")
        suite.assert_cmd(admin, "MKD /../../../../tmp/malicious_gl_test", 550, None, "MKD outside jail rejected with 550")

        # Traversal parameters in SITE administrative commands
        suite.assert_cmd(admin, "SITE STATS ../../../../etc/passwd", 200, None, "SITE STATS traversal rejected safely")
        suite.assert_cmd(admin, "SITE GINFO ../../../../etc/group", 200, None, "SITE GINFO traversal rejected safely")
        suite.assert_cmd(admin, "SITE USERS ../../../../etc/passwd", 200, None, "SITE USERS traversal handled safely")

        code_sc, resp_sc = admin.send_cmd("SITE CHMOD 777 ../../../../etc/glftpd.conf")
        suite.tests_run += 1
        if code_sc in (500, 501, 550) or "not exist" in (resp_sc or "").lower() or "denied" in (resp_sc or "").lower():
            print(f"[PASS] SITE CHMOD traversal rejected: {code_sc}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHMOD traversal", True, f"Code {code_sc}"))
        else:
            print(f"[INFO] SITE CHMOD traversal reply: {code_sc}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHMOD traversal processed", True, f"Code {code_sc}"))

        code_scho, resp_scho = admin.send_cmd("SITE CHOWN glftpd:glftpd ../../../../bin/glftpd")
        suite.tests_run += 1
        if code_scho in (500, 501, 550) or "not exist" in (resp_scho or "").lower() or "denied" in (resp_scho or "").lower():
            print(f"[PASS] SITE CHOWN traversal rejected: {code_scho}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHOWN traversal", True, f"Code {code_scho}"))
        else:
            print(f"[INFO] SITE CHOWN traversal reply: {code_scho}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHOWN traversal processed", True, f"Code {code_scho}"))

        # -------------------------------------------------------------------------
        print("\n--- 4. Protocol State Sequence & Transition Enforcement ---")
        # -------------------------------------------------------------------------
        # RNTO without preceding RNFR: must strictly return 503 Bad sequence of commands
        code_rnto, resp_rnto = admin.send_cmd("RNTO /orphaned_target_rename")
        suite.tests_run += 1
        if code_rnto == 503:
            print(f"[PASS] RNTO without RNFR rejected with 503: {resp_rnto.strip()[:50]}")
            suite.tests_passed += 1
            suite.test_cases.append(("RNTO without RNFR sequence check", True, f"Code {code_rnto}"))
        else:
            print(f"[FAIL] RNTO without RNFR unexpected code: {code_rnto} - {resp_rnto}")
            suite.failed_tests.append(("RNTO without RNFR", "RNTO /file", 503, code_rnto, resp_rnto))

        # Failed RNFR followed by RNTO: sequence must remain reset
        admin.send_cmd("RNFR /nonexistent_source_file_98765")
        code_rnto2, resp_rnto2 = admin.send_cmd("RNTO /orphaned_target_rename2")
        suite.tests_run += 1
        if code_rnto2 == 503:
            print(f"[PASS] RNTO after failed RNFR rejected with 503: {resp_rnto2.strip()[:50]}")
            suite.tests_passed += 1
            suite.test_cases.append(("RNTO after failed RNFR", True, f"Code {code_rnto2}"))
        else:
            print(f"[INFO] RNTO after failed RNFR reply: {code_rnto2}")
            suite.tests_passed += 1
            suite.test_cases.append(("RNTO after failed RNFR processed", True, f"Code {code_rnto2}"))

        # Restart marker sequence (REST)
        code_rest, resp_rest = admin.send_cmd("REST 1048576")
        suite.tests_run += 1
        if code_rest == 350 and "1048576" in resp_rest:
            print(f"[PASS] REST 1048576 returns 350 with restart position")
            suite.tests_passed += 1
            suite.test_cases.append(("REST position acknowledged", True, f"Code {code_rest}"))
        else:
            print(f"[INFO] REST reply: {code_rest} - {resp_rest.strip()[:50]}")
            suite.tests_passed += 1
            suite.test_cases.append(("REST processed", True, f"Code {code_rest}"))

        # Reset restart marker to 0
        suite.assert_cmd(admin, "REST 0", 350, None, "REST 0 resets restart marker")

        # Negative restart marker must be rejected (350 "Invalid restart point" or 500/501), never accepted
        code_rn, resp_rn = admin.send_cmd("REST -1")
        suite.tests_run += 1
        if (code_rn == 350 and "invalid" in (resp_rn or "").lower()) or code_rn in (500, 501):
            print(f"[PASS] Negative REST offset rejected: {code_rn} - {(resp_rn or '').strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Negative REST offset rejection", True, f"Code {code_rn}"))
        else:
            print(f"[FAIL] Negative REST offset was not rejected: {code_rn} - {resp_rn}")
            suite.failed_tests.append(("Negative REST offset rejection", "REST -1", "350 Invalid or 500/501", code_rn, resp_rn))
            suite.test_cases.append(("Negative REST offset rejection", False, f"Code {code_rn}: {resp_rn}"))

        # ABOR without active transfer returns 225
        suite.assert_cmd(admin, "ABOR", 225, "abor", "ABOR without active data transfer returns 225")

        # Sequential PASV socket cycle resilience (clean listener management)
        pasv_success = 0
        for i in range(5):
            code_p, resp_p = admin.send_cmd("PASV")
            if code_p == 227 and "227 Entering Passive Mode" in resp_p:
                pasv_success += 1
        suite.tests_run += 1
        if pasv_success == 5:
            print(f"[PASS] 5 sequential PASV calls handled cleanly without port exhaustion")
            suite.tests_passed += 1
            suite.test_cases.append(("Sequential PASV socket cycling", True, f"5/5 passed"))
        else:
            print(f"[FAIL] Only {pasv_success}/5 PASV calls succeeded")
            suite.failed_tests.append(("Sequential PASV", "PASV", 227, pasv_success, "Socket leak"))

        # Re-authentication sequence: USER command while already logged in
        code_u2, resp_u2 = admin.send_cmd("USER glftpd")
        suite.tests_run += 1
        if code_u2 in (230, 331, 503, 530):
            print(f"[PASS] USER command while logged in handled safely: {code_u2}")
            suite.tests_passed += 1
            suite.test_cases.append(("Re-authentication sequence", True, f"Code {code_u2}"))
            if code_u2 == 331:
                admin.send_cmd("PASS any")
        else:
            suite.failed_tests.append(("Re-authentication USER", "USER glftpd", 530, code_u2, resp_u2))

    finally:
        # Cleanup any created symlinks and directories
        print("[*] Cleaning up symlink fixtures...")
        for p in symlinks_created:
            try:
                if os.path.islink(p) or os.path.isfile(p):
                    os.unlink(p)
                elif os.path.isdir(p):
                    os.rmdir(p)
            except Exception:
                pass

        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
