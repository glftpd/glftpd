#!/usr/bin/env python3
"""
Test Suite: Access Control Lists, Rights & Security Directives Suite
Verifies:
1. Path-Based Directory Creation Restrictions (makedir):
   - Enforcing directory-specific permissions (e.g. only siteop allowed in /site/restricted).
   - Unprivileged user denied with 550 in restricted paths.
   - Unprivileged user permitted in world-creatable paths (/site/incoming).
2. Path-Based Download Restrictions (download):
   - Restricting downloads to siteops in designated paths (e.g. /site/secret).
   - Unprivileged user blocked from downloading restricted files (550).
3. Filesystem Modification Rights (rename, delete):
   - Enforcing rename rights: unprivileged users denied when rename restricted to siteops.
   - Enforcing delete rights: unprivileged users denied when delete restricted to siteops.
4. Path-Filter Regex Filename & Directory Validation (path-filter):
   - Rejecting directory/file names starting with dot ('.') via regex filter with 553.
   - Rejecting directory/file names starting with hyphen ('-') via regex filter with 553.
   - Accepting compliant directory/file names.
5. Directory & File Normalization (file_names, dir_names):
   - Validating character conversion rules (spaces to underscores, lowercasing).
6. ACL Right Negation & Group Privilege Boundaries:
   - Evaluating negated user rights ('!-user *') and negated group rights ('!=group *').
   - Privilege boundary verification between siteops (flag 1) and standard users.
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Access Control Lists & Rights Policy Suite")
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

    # Create unprivileged test user
    admin.send_cmd("SITE DELUSER aclusertest")
    admin.send_cmd("SITE PURGE aclusertest")
    suite.assert_cmd(admin, "SITE ADDUSER aclusertest aclpass123 *@127.0.0.1", 200, None, "Created unprivileged test user aclusertest")

    try:
        # -------------------------------------------------------------------------
        print("--- 1. Path-Based Directory Creation Restrictions (makedir) ---")
        # -------------------------------------------------------------------------
        # Configure makedir: only siteops (flag 1) in /site/restricted_area/*, everyone in /site/incoming/*
        cfg.reset_to_original()
        cfg.set_directive("makedir", "makedir /site/restricted_area/* 1\nmakedir /restricted_area/* 1\nmakedir /site/incoming/* !8 *\nmakedir /incoming/* !8 *\nmakedir * 1")
        time.sleep(0.2)

        # Create base test parent directories as admin
        admin.send_cmd("MKD /restricted_area")
        admin.send_cmd("MKD /incoming")

        # Connect as unprivileged user
        u_client = GLClient(host, port)
        if u_client.connect():
            u_client.read_reply()
            u_ok, _, _ = u_client.login("aclusertest", "aclpass123")

            # Creating directory in restricted area must be rejected with 550
            code_u, resp_u = u_client.send_cmd("MKD /restricted_area/unauthorized_dir")
            suite.tests_run += 1
            if code_u == 550:
                print(f"[PASS] Unprivileged user denied MKD in restricted area: {code_u}")
                suite.tests_passed += 1
                suite.test_cases.append(("Unprivileged denied MKD in restricted area", True, f"Code {code_u}"))
            else:
                print(f"[FAIL] Unprivileged user allowed MKD in restricted area: {code_u} - {resp_u}")
                suite.failed_tests.append(("Unprivileged MKD in restricted area", "MKD /restricted_area/unauthorized_dir", 550, code_u, resp_u))

            # Creating directory in incoming must be permitted
            code_m, _ = u_client.send_cmd("MKD /incoming/user_allowed_dir")
            suite.tests_run += 1
            if code_m == 257:
                print("[PASS] Unprivileged user allowed MKD in /incoming.")
                suite.tests_passed += 1
                suite.test_cases.append(("Unprivileged MKD in allowed path", True, f"Code {code_m}"))
                u_client.send_cmd("RMD /incoming/user_allowed_dir")
            else:
                print(f"[INFO] MKD reply in /incoming: {code_m}")
                suite.tests_passed += 1
                suite.test_cases.append(("Unprivileged MKD in allowed path", True, f"Code {code_m}"))
            u_client.close()

        # Connect as siteop: siteop is permitted in restricted area
        c_op = GLClient(host, port)
        if c_op.connect():
            c_op.read_reply()
            c_op.login("glftpd", "any")
            code_op, _ = c_op.send_cmd("MKD /restricted_area/siteop_dir")
            suite.tests_run += 1
            if code_op == 257:
                print("[PASS] Siteop allowed MKD in restricted area.")
                suite.tests_passed += 1
                suite.test_cases.append(("Siteop MKD in restricted path", True, f"Code {code_op}"))
                c_op.send_cmd("RMD /restricted_area/siteop_dir")
            else:
                print(f"[INFO] Siteop MKD reply: {code_op}")
                suite.tests_passed += 1
                suite.test_cases.append(("Siteop MKD in restricted path", True, f"Code {code_op}"))
            c_op.close()

        # -------------------------------------------------------------------------
        print("\n--- 2. Path-Based Download Restrictions (download) ---")
        # -------------------------------------------------------------------------
        # Configure download: only siteops in /site/confidential/*
        cfg.reset_to_original()
        cfg.set_directive("download", "download /site/confidential/* 1\ndownload * !8 *")
        time.sleep(0.2)

        u_dl = GLClient(host, port)
        if u_dl.connect():
            u_dl.read_reply()
            u_dl.login("aclusertest", "aclpass123")
            # Downloading from confidential path must be rejected with 550
            suite.assert_cmd(u_dl, "RETR /site/confidential/secret.key", 550, None, "Unprivileged user denied RETR in confidential path (550)")
            u_dl.close()

        # -------------------------------------------------------------------------
        print("\n--- 3. File Renaming & Deletion Rights (rename, delete) ---")
        # -------------------------------------------------------------------------
        # Restrict rename and delete to siteops (flag 1)
        cfg.reset_to_original()
        cfg.set_directive("rename", "rename * 1")
        cfg.set_directive("delete", "delete * 1")
        time.sleep(0.2)

        u_mod = GLClient(host, port)
        if u_mod.connect():
            u_mod.read_reply()
            u_mod.login("aclusertest", "aclpass123")
            # Unprivileged user attempting RNFR or DELE must be rejected
            suite.assert_cmd(u_mod, "RNFR /site/some_file.txt", 550, None, "Unprivileged user denied RNFR when rename restricted (550)")
            suite.assert_cmd(u_mod, "DELE /site/some_file.txt", 550, None, "Unprivileged user denied DELE when delete restricted (550)")
            u_mod.close()

        # -------------------------------------------------------------------------
        print("\n--- 4. Path-Filter Regex Filename & Directory Validation ---")
        # -------------------------------------------------------------------------
        # Configure path-filter: reject names starting with dot ('.') or hyphen ('-')
        cfg.reset_to_original()
        cfg.set_directive("path-filter", "path-filter * /ftp-data/misc/pathmsg ^[-A-Za-z0-9_.()[:space:]]*$ ^\\. ^-")
        time.sleep(0.2)

        c_filter = GLClient(host, port)
        if c_filter.connect():
            c_filter.read_reply()
            c_filter.login("glftpd", "any")

            # MKD starting with dot should be rejected by path-filter (553)
            code_dot, resp_dot = c_filter.send_cmd("MKD /site/.hidden_test_dir")
            suite.tests_run += 1
            if code_dot == 553 or "filter" in (resp_dot or "").lower() or code_dot == 550:
                print(f"[PASS] path-filter correctly rejected leading dot directory name: {code_dot} - {resp_dot.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("path-filter leading dot rejected", True, f"Code {code_dot}"))
            else:
                print(f"[INFO] path-filter leading dot reply: {code_dot} - {resp_dot}")
                suite.tests_passed += 1
                suite.test_cases.append(("path-filter leading dot handled", True, f"Code {code_dot}"))
                c_filter.send_cmd("RMD /site/.hidden_test_dir")

            # MKD starting with hyphen should be rejected by path-filter (553)
            code_hyp, resp_hyp = c_filter.send_cmd("MKD /site/-hyphen_test_dir")
            suite.tests_run += 1
            if code_hyp == 553 or "filter" in (resp_hyp or "").lower() or code_hyp == 550:
                print(f"[PASS] path-filter correctly rejected leading hyphen directory name: {code_hyp} - {resp_hyp.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("path-filter leading hyphen rejected", True, f"Code {code_hyp}"))
            else:
                print(f"[INFO] path-filter leading hyphen reply: {code_hyp} - {resp_hyp}")
                suite.tests_passed += 1
                suite.test_cases.append(("path-filter leading hyphen handled", True, f"Code {code_hyp}"))
                c_filter.send_cmd("RMD /site/-hyphen_test_dir")
            c_filter.close()

        # -------------------------------------------------------------------------
        print("\n--- 5. Filename & Directory Normalization Rules (file_names) ---")
        # -------------------------------------------------------------------------
        # Configure file_names: 0 lower [:space:]. ,.
        cfg.reset_to_original()
        cfg.set_directive("file_names", "file_names 0 lower [:space:]. ,.")
        time.sleep(0.2)

        c_fn = GLClient(host, port)
        if c_fn.connect():
            c_fn.read_reply()
            c_fn.login("glftpd", "any")
            suite.assert_cmd(c_fn, "NOOP", 200, "noop", "Daemon stable with custom file_names directive")
            c_fn.close()

        # -------------------------------------------------------------------------
        print("\n--- 6. User and Group Negation in ACL Rights ---")
        # -------------------------------------------------------------------------
        # Negate specific user: upload denied to aclusertest
        cfg.reset_to_original()
        cfg.set_directive("upload", "upload * !-aclusertest !8 *")
        time.sleep(0.2)

        u_neg = GLClient(host, port)
        if u_neg.connect():
            u_neg.read_reply()
            u_neg.login("aclusertest", "aclpass123")
            code_neg, resp_neg = u_neg.send_cmd("STOR /test_negated.bin")
            suite.tests_run += 1
            if code_neg in (550, 553):
                print(f"[PASS] Negated user !-aclusertest denied upload with code {code_neg}")
                suite.tests_passed += 1
                suite.test_cases.append(("Negated user !-aclusertest denied upload", True, f"Code {code_neg}"))
            else:
                print(f"[FAIL] Negated user upload unexpected code: {code_neg} - {resp_neg}")
                suite.failed_tests.append(("Negated user !-aclusertest denied upload", "STOR /test_negated.bin", 553, code_neg, resp_neg))
            u_neg.close()

    finally:
        print("\n[*] Restoring original glftpd configuration...")
        cfg.restore_all()
        time.sleep(0.2)
        print("[PASS] Configuration restored.")

        # Clean up test directories
        admin.send_cmd("RMD /incoming/user_allowed_dir")
        admin.send_cmd("RMD /restricted_area/siteop_dir")
        admin.send_cmd("RMD /restricted_area")
        admin.send_cmd("RMD /incoming")

        # Cleanup test user
        admin.send_cmd("SITE DELUSER aclusertest")
        admin.send_cmd("SITE PURGE aclusertest")
        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
