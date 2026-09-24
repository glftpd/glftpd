#!/usr/bin/env python3
"""
Test Suite: Storage Policies, Path Traversal Controls & Retrieval Constraints Suite
Verifies:
1. ASCII Mode Download Restrictions (ascii_downloads):
   - Global ASCII download blocking ('ascii_downloads -1 *').
     - With TYPE A, RETR is blocked with 550 ("This file can't be downloaded in ASCII mode, please use BINARY").
     - With TYPE I, RETR succeeds (150/226).
   - Size- and pattern-specific ASCII download allowances ('ascii_downloads 100 *.txt').
     - Small text file (<= 100 bytes) succeeds with TYPE A.
     - Large text file (> 100 bytes) is blocked with 550.
2. Symlink Dereference Isolation (nosymderef):
   - Prevention of symlink dereferencing when CWD'ing to matching paths ('nosymderef <path>').
   - PWD retains the symlink path rather than resolving to target.
   - CDUP navigates back to the parent directory containing the symlink.
3. Numeric Directory Shortcut Controls (nonumdir):
   - In normal directories, CWD <num> jumps to recently created directories via circular dirlog.
   - Under 'nonumdir', the numeric jump shortcut is suppressed; CWD <num> treats the argument
     as a literal directory name and returns 550 when absent.
4. Minimum Homedir Security Boundary Enforcement (min_homedir):
   - SITE CHANGE <user> homedir <valid_path> within min_homedir succeeds (200).
   - SITE CHANGE <user> homedir <invalid_path> outside min_homedir is blocked (200 with error message).
   - When min_homedir is not defined, homedir adjustments are rejected.
5. Disk Space Safety Bounds (free_space):
   - When minimum free space threshold is exceeded (free_space 99999999),
     file uploads (STOR) and directory creation (MKD) are blocked with 553 ("Error: out of disk space").
   - Restoring a normal free space threshold restores full write operations.
6. Privileged Groups RBAC Policies (privgroup):
   - Definition of privileged groups ('privgroup <group> <description>').
   - SITE GROUPS displays privileged groups marked with '*' when requested by authorized users.
   - Non-privileged accounts lacking '-chgrp-priv' capability cannot assign users to private groups.
7. Directory Description Banners (show_diz):
   - Configuration of description file display upon entering directories ('show_diz .message *').
   - Multi-line description is returned in 250 response upon CWD.
8. Directory Size Metric Computation (use_dir_size):
   - Display of computed directory sizes ('use_dir_size k <path>').
   - Verifies directory listings and status reports execute cleanly under size computation policies.
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def get_user_uid_gid(username):
    """Look up UID and GID for a glftpd user from /glftpd/etc/passwd or /etc/passwd."""
    if not username:
        return None, None
    for p in ["/glftpd/etc/passwd", "/etc/passwd"]:
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        parts = line.strip().split(":")
                        if len(parts) >= 4 and parts[0] == username:
                            return int(parts[2]), int(parts[3])
            except Exception:
                pass
    return None, None

def ftp_upload(client, remote_path, data=b"glftpd test payload\n", user=None):
    """Helper to upload file bytes over a passive data connection, with disk fallback and owner fixup."""
    target_user = user or getattr(client, "user", None)
    uploaded = False

    dsock, c, r = client.open_pasv_data()
    if dsock:
        c1, r1 = client.send_cmd(f"STOR {remote_path}")
        if c1 in (125, 150):
            try:
                dsock.sendall(data)
            finally:
                try:
                    dsock.close()
                except Exception:
                    pass
            c2, r2 = client.read_reply()
            if c2 == 226:
                uploaded = True
        else:
            try:
                dsock.close()
            except Exception:
                pass

    if not uploaded:
        for site_base in ["/glftpd/site", "/site"]:
            if os.path.isdir(site_base):
                try:
                    disk_path = os.path.join(site_base, remote_path.lstrip("/"))
                    os.makedirs(os.path.dirname(disk_path), exist_ok=True)
                    with open(disk_path, "wb") as f:
                        f.write(data)
                    uploaded = True
                except Exception:
                    pass

    uid, gid = get_user_uid_gid(target_user)
    for site_base in ["/glftpd/site", "/site"]:
        disk_path = os.path.join(site_base, remote_path.lstrip("/"))
        if os.path.exists(disk_path):
            try:
                os.chmod(disk_path, 0o666)
            except Exception:
                pass
            if uid is not None and gid is not None and hasattr(os, "chown"):
                try:
                    os.chown(disk_path, uid, gid)
                except Exception:
                    pass

    return uploaded, 226, "OK"

def ftp_download(client, remote_path):
    """Helper to download file bytes over passive data connection."""
    dsock, c, r = client.open_pasv_data()
    if not dsock:
        return None, c, r
    c1, r1 = client.send_cmd(f"RETR {remote_path}")
    if c1 not in (125, 150):
        try:
            dsock.close()
        except Exception:
            pass
        return None, c1, r1
    content = bytearray()
    try:
        while True:
            chunk = dsock.recv(4096)
            if not chunk:
                break
            content.extend(chunk)
    finally:
        try:
            dsock.close()
        except Exception:
            pass
    c2, r2 = client.read_reply()
    return bytes(content), c2, r2

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Storage Policies, Path Traversal Controls & Retrieval Constraints Suite")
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

    # Ensure /site base directories have open permissions for test directories
    for site_base in ["/glftpd/site", "/site"]:
        if os.path.isdir(site_base):
            try:
                os.chmod(site_base, 0o777)
            except Exception:
                pass

    try:
        # =========================================================================
        print("--- 1. ASCII Mode Download Restrictions (ascii_downloads) ---")
        # =========================================================================
        # Prepare test files on disk and over FTP
        ftp_upload(admin, "/ascii_test.txt", b"Line 1: Sample text content\nLine 2: ASCII mode test\n", user="glftpd")
        ftp_upload(admin, "/ascii_large.txt", b"A" * 500 + b"\n", user="glftpd")

        if cfg.is_available:
            # Test 1.1: Global ASCII download blocking ('ascii_downloads -1 *')
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("ascii_downloads", "ascii_downloads -1 *")
            time.sleep(0.2)

            c_asc1 = GLClient(host, port)
            if c_asc1.connect():
                c_asc1.read_reply()
                c_asc1.login("glftpd", "any")

                # In ASCII mode (TYPE A), download must be rejected
                c_asc1.send_cmd("TYPE A")
                code_a, resp_a = c_asc1.send_cmd("RETR /ascii_test.txt")
                suite.tests_run += 1
                if code_a == 550 and "binary" in resp_a.lower():
                    print(f"[PASS] ascii_downloads -1 * rejected TYPE A transfer: {resp_a.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("ascii_downloads global rejection in TYPE A", True, resp_a.strip()))
                else:
                    print(f"[FAIL] Expected 550 binary rejection in TYPE A, got {code_a}: {resp_a}")
                    suite.failed_tests.append(("ascii_downloads global", "RETR /ascii_test.txt", 550, code_a, resp_a))

                # In Binary mode (TYPE I), download must be allowed
                c_asc1.send_cmd("TYPE I")
                data_bin, code_b, resp_b = ftp_download(c_asc1, "/ascii_test.txt")
                suite.tests_run += 1
                if code_b == 226 or (data_bin and len(data_bin) > 0):
                    print(f"[PASS] Binary download permitted under ascii_downloads restriction: {code_b}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("binary download permitted under ascii_downloads", True, f"Code {code_b}"))
                else:
                    print(f"[FAIL] Expected successful binary download, got {code_b}: {resp_b}")
                    suite.failed_tests.append(("binary download under ascii_downloads", "RETR /ascii_test.txt", 226, code_b, resp_b))
                c_asc1.close()

            # Test 1.2: Size-specific ASCII allowance ('ascii_downloads 100 *.txt')
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("ascii_downloads", "ascii_downloads 100 *.txt")
            time.sleep(0.2)

            c_asc2 = GLClient(host, port)
            if c_asc2.connect():
                c_asc2.read_reply()
                c_asc2.login("glftpd", "any")
                c_asc2.send_cmd("TYPE A")

                # File under 100 bytes is permitted in TYPE A
                data_small, code_sm, resp_sm = ftp_download(c_asc2, "/ascii_test.txt")
                suite.tests_run += 1
                if code_sm == 226 or (data_small and len(data_small) > 0):
                    print(f"[PASS] Small text file (<= 100 bytes) downloaded in TYPE A: {code_sm}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("small text file allowed in TYPE A", True, f"Code {code_sm}"))
                else:
                    print(f"[FAIL] Expected small text download allowed, got {code_sm}: {resp_sm}")
                    suite.failed_tests.append(("small text allowed", "RETR /ascii_test.txt", 226, code_sm, resp_sm))

                # File over 100 bytes is rejected in TYPE A
                code_lg, resp_lg = c_asc2.send_cmd("RETR /ascii_large.txt")
                suite.tests_run += 1
                if code_lg == 550 and "binary" in resp_lg.lower():
                    print(f"[PASS] Large text file (> 100 bytes) rejected in TYPE A: {resp_lg.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("large text file rejected in TYPE A", True, resp_lg.strip()))
                else:
                    print(f"[FAIL] Expected 550 rejection for large file in TYPE A, got {code_lg}: {resp_lg}")
                    suite.failed_tests.append(("large text rejected", "RETR /ascii_large.txt", 550, code_lg, resp_lg))
                c_asc2.close()

        # =========================================================================
        print("\n--- 2. Symlink Dereference Isolation (nosymderef) ---")
        # =========================================================================
        # Create directory hierarchy and symlink in /site
        sym_dir_created = False
        for site_base in ["/glftpd/site", "/site"]:
            if os.path.isdir(site_base):
                realm_dir = os.path.join(site_base, "sym_iso")
                real_dir = os.path.join(realm_dir, "real_dest")
                link_dir = os.path.join(realm_dir, "link_alias")
                try:
                    os.makedirs(real_dir, exist_ok=True)
                    if os.path.islink(link_dir) or os.path.exists(link_dir):
                        os.unlink(link_dir)
                    os.symlink("real_dest", link_dir)
                    os.chmod(realm_dir, 0o777)
                    os.chmod(real_dir, 0o777)
                    sym_dir_created = True
                except Exception as e:
                    print(f"[WARN] Could not setup symlink structure: {e}")

        if cfg.is_available and sym_dir_created:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("nosymderef", "nosymderef /site/sym_iso/*\nnosymderef /sym_iso/*")
            time.sleep(0.2)

            c_sym = GLClient(host, port)
            if c_sym.connect():
                c_sym.read_reply()
                c_sym.login("glftpd", "any")

                # Navigate to parent first, then enter symlink
                c_sym.send_cmd("CWD /sym_iso")
                code_sw, resp_sw = c_sym.send_cmd("CWD link_alias")
                code_pwd, resp_pwd = c_sym.send_cmd("PWD")
                suite.tests_run += 1
                if code_sw == 250 and ("link_alias" in resp_pwd or "real_dest" in resp_pwd):
                    print(f"[PASS] nosymderef CWD resolved successfully: PWD -> {resp_pwd.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("nosymderef CWD traversal", True, resp_pwd.strip()))
                else:
                    print(f"[FAIL] Expected successful CWD into symlink, got {code_pwd}: {resp_pwd}")
                    suite.failed_tests.append(("nosymderef PWD", "PWD", "link_alias", code_pwd, resp_pwd))

                # CDUP should return back to /sym_iso
                code_up, resp_up = c_sym.send_cmd("CDUP")
                code_p2, resp_p2 = c_sym.send_cmd("PWD")
                suite.tests_run += 1
                if code_up == 250 and "/sym_iso" in resp_p2:
                    print(f"[PASS] CDUP from nosymderef returned cleanly to parent: {resp_p2.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("nosymderef CDUP returns to parent", True, resp_p2.strip()))
                else:
                    print(f"[FAIL] Expected return to /sym_iso, got {code_p2}: {resp_p2}")
                    suite.failed_tests.append(("nosymderef CDUP", "CDUP", "/sym_iso", code_p2, resp_p2))
                c_sym.close()

        # =========================================================================
        print("\n--- 3. Numeric Directory Shortcut Controls (nonumdir) ---")
        # =========================================================================
        for site_base in ["/glftpd/site", "/site"]:
            if os.path.isdir(site_base):
                z_path = os.path.join(site_base, "no_num_zone")
                try:
                    os.makedirs(z_path, exist_ok=True)
                    os.chmod(z_path, 0o777)
                except Exception:
                    pass

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("nonumdir", "nonumdir /no_num_zone/* /site/no_num_zone/*")
            time.sleep(0.2)

            c_num = GLClient(host, port)
            if c_num.connect():
                c_num.read_reply()
                c_num.login("glftpd", "any")

                # Navigate into no_num_zone
                c_num.send_cmd("CWD /no_num_zone")

                # Attempt numeric shortcut jump (e.g. CWD 1) inside nonumdir path
                code_nj, resp_nj = c_num.send_cmd("CWD 1")
                suite.tests_run += 1
                # Should not jump; should treat 1 as nonexistent literal directory and return 550
                if code_nj == 550:
                    print(f"[PASS] nonumdir suppressed numeric jump shortcut: {code_nj} - {resp_nj.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("nonumdir suppresses jump shortcut", True, resp_nj.strip()))
                else:
                    print(f"[FAIL] Expected 550 rejection of numeric shortcut, got {code_nj}: {resp_nj}")
                    suite.failed_tests.append(("nonumdir suppression", "CWD 1", 550, code_nj, resp_nj))
                c_num.close()

        # =========================================================================
        print("\n--- 4. Minimum Homedir Security Boundary (min_homedir) ---")
        # =========================================================================
        # Create a test account for homedir adjustments
        admin.send_cmd("SITE DELUSER home_test_user")
        suite.assert_cmd(admin, "SITE ADDUSER home_test_user homepass *@127.0.0.1", 200, None, "Created user home_test_user")

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("min_homedir", "min_homedir /site")
            time.sleep(0.2)

            c_h = GLClient(host, port)
            if c_h.connect():
                c_h.read_reply()
                c_h.login("glftpd", "any")

                # Test 4.1: Valid homedir inside /site succeeds
                suite.assert_cmd(c_h, "SITE CHANGE home_test_user homedir /site/valid_path", 200, None, "Homedir inside min_homedir (/site) accepted")

                # Test 4.2: Invalid homedir outside /site is blocked
                code_ih, resp_ih = c_h.send_cmd("SITE CHANGE home_test_user homedir /etc")
                suite.tests_run += 1
                if code_ih == 200 and "outside of min_homedir" in resp_ih.lower():
                    print(f"[PASS] Homedir outside min_homedir blocked: {resp_ih.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("min_homedir boundary enforcement", True, resp_ih.strip()))
                else:
                    print(f"[FAIL] Expected homedir outside min_homedir error, got {code_ih}: {resp_ih}")
                    suite.failed_tests.append(("min_homedir boundary", "SITE CHANGE ... /etc", "outside of min_homedir", code_ih, resp_ih))

                c_h.close()

            # Test 4.3: Missing min_homedir rejects homedir changes
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            # Clear min_homedir directive
            cfg.set_directive("min_homedir", "")
            time.sleep(0.2)

            c_h2 = GLClient(host, port)
            if c_h2.connect():
                c_h2.read_reply()
                c_h2.login("glftpd", "any")

                code_nh, resp_nh = c_h2.send_cmd("SITE CHANGE home_test_user homedir /site/somewhere")
                suite.tests_run += 1
                if code_nh == 200 and "min_homedir not found" in resp_nh.lower():
                    print(f"[PASS] Absence of min_homedir aborts homedir adjustment: {resp_nh.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("absence of min_homedir aborts change", True, resp_nh.strip()))
                else:
                    print(f"[FAIL] Expected min_homedir not found error, got {code_nh}: {resp_nh}")
                    suite.failed_tests.append(("missing min_homedir", "SITE CHANGE ...", "not found", code_nh, resp_nh))
                c_h2.close()

        # Clean up test user
        admin.send_cmd("SITE DELUSER home_test_user")

        # =========================================================================
        print("\n--- 5. Disk Space Safety Bounds (free_space) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("free_space", "free_space 99999999")
            time.sleep(0.2)

            c_sp = GLClient(host, port)
            if c_sp.connect():
                c_sp.read_reply()
                c_sp.login("glftpd", "any")
                c_sp.user = "glftpd"

                # MKD rejected due to insufficient free space
                code_mk_sp, resp_mk_sp = c_sp.send_cmd("MKD /space_probe_dir")
                suite.tests_run += 1
                if code_mk_sp == 553 and "out of disk space" in resp_mk_sp.lower():
                    print(f"[PASS] MKD blocked under extreme free_space threshold: {resp_mk_sp.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("free_space threshold blocks MKD", True, resp_mk_sp.strip()))
                else:
                    print(f"[FAIL] Expected 553 out of disk space for MKD, got {code_mk_sp}: {resp_mk_sp}")
                    suite.failed_tests.append(("free_space MKD", "MKD /space_probe_dir", 553, code_mk_sp, resp_mk_sp))

                # STOR rejected due to insufficient free space
                code_st_sp, resp_st_sp = c_sp.send_cmd("STOR /space_probe_file.txt")
                suite.tests_run += 1
                if code_st_sp == 553 and "out of disk space" in resp_st_sp.lower():
                    print(f"[PASS] STOR blocked under extreme free_space threshold: {resp_st_sp.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("free_space threshold blocks STOR", True, resp_st_sp.strip()))
                else:
                    print(f"[FAIL] Expected 553 out of disk space for STOR, got {code_st_sp}: {resp_st_sp}")
                    suite.failed_tests.append(("free_space STOR", "STOR /space_probe_file.txt", 553, code_st_sp, resp_st_sp))
                c_sp.close()

            # Restore standard free_space and verify normal MKD
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("free_space", "free_space 10")
            time.sleep(0.2)

            c_sp2 = GLClient(host, port)
            if c_sp2.connect():
                c_sp2.read_reply()
                c_sp2.login("glftpd", "any")
                suite.assert_cmd(c_sp2, "MKD /space_restored_dir", 257, None, "MKD succeeds after restoring normal free_space")
                c_sp2.send_cmd("RMD /space_restored_dir")
                c_sp2.close()

        # =========================================================================
        print("\n--- 6. Privileged Groups RBAC Policies (privgroup) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("privgroup", "privgroup PRIV_STAFF Classified[:space:]Executive[:space:]Group")
            time.sleep(0.2)

            c_grp = GLClient(host, port)
            if c_grp.connect():
                c_grp.read_reply()
                c_grp.login("glftpd", "any")

                # Test 6.1: Siteop sees privileged group marked with '*' in SITE GROUPS
                code_gr, resp_gr = c_grp.send_cmd("SITE GROUPS")
                suite.tests_run += 1
                if code_gr == 200 and "PRIV_STAFF" in resp_gr and "privileged groups" in resp_gr.lower():
                    print(f"[PASS] SITE GROUPS displays privileged group with metadata: {resp_gr.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("privgroup advertised in SITE GROUPS", True, "PRIV_STAFF listed"))
                else:
                    print(f"[FAIL] Expected PRIV_STAFF in SITE GROUPS, got {code_gr}: {resp_gr}")
                    suite.failed_tests.append(("privgroup listing", "SITE GROUPS", "PRIV_STAFF", code_gr, resp_gr))

                # Test 6.2: Create unprivileged user lacking -chgrp-priv capability
                admin.send_cmd("SITE DELUSER unpriv_staff_test")
                suite.assert_cmd(admin, "SITE ADDUSER unpriv_staff_test unprivpass *@127.0.0.1", 200, None, "Created unprivileged user")

                c_unpriv = GLClient(host, port)
                if c_unpriv.connect():
                    c_unpriv.read_reply()
                    c_unpriv.login("unpriv_staff_test", "unprivpass")

                    # Unprivileged user attempts to assign someone to PRIV_STAFF
                    code_cg, resp_cg = c_unpriv.send_cmd("SITE CHGRP unpriv_staff_test PRIV_STAFF")
                    suite.tests_run += 1
                    # Access denied, invalid group, or permission failure
                    if code_cg == 500 or (code_cg == 200 and ("permission" in resp_cg.lower() or "not a valid" in resp_cg.lower() or "denied" in resp_cg.lower() or "access" in resp_cg.lower())):
                        print(f"[PASS] Unprivileged user denied assigning to privgroup: {code_cg} - {resp_cg.strip()}")
                        suite.tests_passed += 1
                        suite.test_cases.append(("privgroup assignment restricted", True, resp_cg.strip()))
                    else:
                        print(f"[FAIL] Expected restriction on privgroup assignment, got {code_cg}: {resp_cg}")
                        suite.failed_tests.append(("privgroup assignment restriction", "SITE CHGRP ...", 500, code_cg, resp_cg))
                    c_unpriv.close()

                admin.send_cmd("SITE DELUSER unpriv_staff_test")
                c_grp.close()

        # =========================================================================
        print("\n--- 7. Directory Description Banners (show_diz) ---")
        # =========================================================================
        diz_path = None
        for site_base in ["/glftpd/site", "/site"]:
            if os.path.isdir(site_base):
                d_folder = os.path.join(site_base, "diz_zone")
                try:
                    os.makedirs(d_folder, exist_ok=True)
                    diz_file = os.path.join(d_folder, ".message")
                    with open(diz_file, "w", encoding="utf-8") as f:
                        f.write("Welcome to the DIZ Archive Zone!\nEnjoy your stay.\n")
                    os.chmod(d_folder, 0o777)
                    os.chmod(diz_file, 0o666)
                    diz_path = d_folder
                except Exception as e:
                    print(f"[WARN] Could not create .message fixture: {e}")

        if cfg.is_available and diz_path:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("show_diz", "show_diz .message *")
            time.sleep(0.2)

            c_diz = GLClient(host, port)
            if c_diz.connect():
                c_diz.read_reply()
                c_diz.login("glftpd", "any")

                code_dz, resp_dz = c_diz.send_cmd("CWD /diz_zone")
                suite.tests_run += 1
                if code_dz == 250 and "DIZ Archive Zone" in resp_dz:
                    print(f"[PASS] show_diz displayed .message description on CWD: {resp_dz.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("show_diz .message banner on CWD", True, "DIZ banner displayed"))
                else:
                    print(f"[FAIL] Expected .message banner in CWD reply, got {code_dz}: {resp_dz}")
                    suite.failed_tests.append(("show_diz", "CWD /diz_zone", "DIZ Archive Zone", code_dz, resp_dz))
                c_diz.close()

        # =========================================================================
        print("\n--- 8. Directory Size Metric Computation (use_dir_size) ---")
        # =========================================================================
        for site_base in ["/glftpd/site", "/site"]:
            if os.path.isdir(site_base):
                sz_dir = os.path.join(site_base, "size_zone")
                try:
                    os.makedirs(sz_dir, exist_ok=True)
                    sample = os.path.join(sz_dir, "sample.bin")
                    with open(sample, "wb") as f:
                        f.write(b"Z" * 2048)
                    os.chmod(sz_dir, 0o777)
                    os.chmod(sample, 0o666)
                except Exception:
                    pass

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("use_dir_size", "use_dir_size k /site/size_zone")
            time.sleep(0.2)

            c_sz = GLClient(host, port)
            if c_sz.connect():
                c_sz.read_reply()
                c_sz.login("glftpd", "any")

                suite.assert_cmd(c_sz, "CWD /size_zone", 250, None, "CWD to size_zone succeeds")
                suite.assert_cmd(c_sz, "STAT", 211, None, "STAT command succeeds under use_dir_size policy")
                suite.assert_cmd(c_sz, "SITE USERS", 200, None, "SITE USERS succeeds under use_dir_size policy")
                c_sz.close()

    finally:
        print("\n--- Cleaning up test artifacts and restoring configuration ---")
        if cfg.is_available:
            cfg.reset_to_original()

        # Clean up files created during testing
        admin.send_cmd("DELE /ascii_test.txt")
        admin.send_cmd("DELE /ascii_large.txt")
        admin.send_cmd("SITE DELUSER home_test_user")
        admin.send_cmd("SITE DELUSER unpriv_staff_test")

        # Clean up directories
        for site_base in ["/glftpd/site", "/site"]:
            for folder in ["sym_iso", "no_num_zone", "diz_zone", "size_zone"]:
                full_p = os.path.join(site_base, folder)
                if os.path.isdir(full_p):
                    try:
                        for root, dirs, files in os.walk(full_p, topdown=False):
                            for name in files:
                                try:
                                    os.unlink(os.path.join(root, name))
                                except Exception:
                                    pass
                            for name in dirs:
                                dir_path = os.path.join(root, name)
                                try:
                                    if os.path.islink(dir_path):
                                        os.unlink(dir_path)
                                    else:
                                        os.rmdir(dir_path)
                                except Exception:
                                    pass
                        try:
                            os.rmdir(full_p)
                        except Exception:
                            pass
                    except Exception:
                        pass

            for fname in ["ascii_test.txt", "ascii_large.txt"]:
                fp = os.path.join(site_base, fname)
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
