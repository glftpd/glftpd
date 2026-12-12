#!/usr/bin/env python3
"""
Test Suite: MFMT (Modify Fact: Last Modified Time) & filetime/filetimeown ACL Suite

Verifies:
1. Unauthenticated Rejection:
   - MFMT with and without arguments rejected with 530 before login.
2. Default-Deny & Conditional FEAT Advertisement:
   - FEAT omits MFMT when neither filetime nor filetimeown is configured.
   - MFMT denied with 550 by default even for siteops when unconfigured.
   - FEAT advertises MFMT once filetime or filetimeown is configured.
3. Owner-Only Timestamp Modification (filetimeown):
   - User A uploads a file and sets UTC mtime via MFMT; verified with 213 reply and MDTM.
   - Leap day and fractional seconds (YYYYMMDDHHMMSS.sss) accepted and applied.
   - Filenames containing spaces handled unambiguously.
   - User B (also granted filetimeown, not filetime) denied (550) on User A's file; mtime unchanged.
   - Path-scoped filetimeown enforces allowed vs denied directories.
4. Non-Owner Timestamp Modification (filetime):
   - Siteop granted filetime updates mtime on User A's file (verifies privileged futimens + euid restore).
5. Syntax, Calendar & Range Validation (501):
   - Missing args, missing pathname, short/non-digit timestamps, trailing dot, pre-1970,
     invalid month/day/hour/minute/second, non-leap Feb 29 (2023, 2100).
6. Target Restrictions & Security Confinement:
   - Directories rejected with 550 (not a plain file).
   - Symlinks rejected with 550 and target file mtime untouched.
   - privpath / out-of-homedir paths rejected with 553.
   - noretrieve-protected files rejected with 550.
   - In-progress upload files (mode 0755 with recent mtime) rejected with 550.
"""

import os
import sys
import time
import shutil
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager


def make_client(host="127.0.0.1", port=2121, timeout=10):
    cl = GLClient(host, port, timeout=timeout)
    if not cl.connect():
        return None
    code, _ = cl.read_reply()
    if code != 220:
        cl.close()
        return None
    return cl


def ftp_upload(client, remote_path, data=b"mfmt test payload\n"):
    client.send_cmd("TYPE I")
    dsock, c, r = client.open_pasv_data()
    if not dsock:
        return False, c, r
    c1, r1 = client.send_cmd(f"STOR {remote_path}")
    if c1 not in (125, 150):
        dsock.close()
        return False, c1, r1
    try:
        dsock.sendall(data)
    finally:
        try:
            dsock.close()
        except Exception:
            pass
    c2, r2 = client.read_reply()
    return c2 in (226, 250), c2, r2


def check_cond(suite, name, cond, detail=""):
    suite.tests_run += 1
    if cond:
        print(f"[PASS] {name}" + (f" ({detail})" if detail else ""))
        suite.tests_passed += 1
        suite.test_cases.append((name, True, detail or "OK"))
    else:
        print(f"[FAIL] {name}" + (f" ({detail})" if detail else ""))
        suite.failed_tests.append((name, name, "pass", "fail", detail))


def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("MFMT File Modification Time & filetime ACL Suite")
    suite.log_header()

    cfg = ConfigManager()
    if not cfg.is_available:
        print("[SKIP] Configuration file not directly writable in this environment.")
        return 0

    site_dir = "/glftpd/site"
    has_site_fs = os.path.exists(site_dir) and os.path.isdir(site_dir)

    # -------------------------------------------------------------------------
    print("--- 1. Unauthenticated MFMT Rejection ---")
    # -------------------------------------------------------------------------
    unauth = make_client(host, port)
    if not unauth:
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1
    suite.assert_cmd(unauth, "MFMT 20240501120000 /test.txt", 530, None, "Unauthenticated MFMT with args rejected with 530")
    suite.assert_cmd(unauth, "MFMT", 530, None, "Unauthenticated bare MFMT rejected with 530")
    unauth.close()

    admin = make_client(host, port)
    if not admin:
        print(f"[FAIL] Could not connect admin client to {host}:{port}")
        return 1
    ok, c, r = admin.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Admin login failed: {c} - {r}")
        admin.close()
        return 1

    user_a = "mfmt_user_a"
    user_b = "mfmt_user_b"
    user_pass = "MfmtPass!123"

    for u in (user_a, user_b):
        admin.send_cmd(f"SITE DELUSER {u}")
        admin.send_cmd(f"SITE PURGE {u}")
    suite.assert_cmd(admin, f"SITE ADDUSER {user_a} {user_pass} *@127.0.0.1", 200, None, f"Created test user {user_a}")
    suite.assert_cmd(admin, f"SITE ADDUSER {user_b} {user_pass} *@127.0.0.1", 200, None, f"Created test user {user_b}")

    test_root = "/mfmt_test"
    fs_root = os.path.join(site_dir, "mfmt_test")

    try:
        # ---------------------------------------------------------------------
        print("\n--- 2. Default-Deny & Conditional FEAT Advertisement ---")
        # ---------------------------------------------------------------------
        cfg.reset_to_original()
        cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
        time.sleep(0.2)

        c_def = make_client(host, port)
        c_def.login("glftpd", "any")
        c_feat, r_feat = c_def.send_cmd("FEAT")
        feat_tokens = [line.strip().upper() for line in (r_feat or "").splitlines()]
        check_cond(
            suite,
            "FEAT omits MFMT when filetime/filetimeown unconfigured",
            c_feat == 211 and "MFMT" not in feat_tokens,
            f"code={c_feat}",
        )

        c_def.send_cmd(f"MKD {test_root}")
        c_def.send_cmd(f"MKD {test_root}/allowed")
        c_def.send_cmd(f"MKD {test_root}/denied")
        c_def.send_cmd(f"MKD {test_root}/priv")
        up_ok, up_c, up_r = ftp_upload(c_def, f"{test_root}/admin_default.txt", b"admin file\n")
        check_cond(suite, "Admin uploaded baseline file", up_ok, f"code={up_c}")

        suite.assert_cmd(
            c_def,
            f"MFMT 20240501120000 {test_root}/admin_default.txt",
            550,
            None,
            "MFMT denied by default when filetime/filetimeown not configured",
        )
        c_def.close()

        # ---------------------------------------------------------------------
        print("\n--- 3. Owner-Only Rights (filetimeown) & FEAT Advertising ---")
        # ---------------------------------------------------------------------
        cfg.reset_to_original()
        cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
        cfg.set_directive(
            "filetimeown",
            "filetimeown /site/mfmt_test/allowed/* *\nfiletimeown /mfmt_test/allowed/* *",
        )
        cfg.set_directive("noretrieve", "noretrieve mfmt_secret.dat")
        cfg.set_directive("privpath", "privpath /site/mfmt_test/priv 1\nprivpath /mfmt_test/priv 1")
        time.sleep(0.2)

        ca = make_client(host, port)
        ca.login(user_a, user_pass)

        c_feat2, r_feat2 = ca.send_cmd("FEAT")
        feat_tokens2 = [line.strip().upper() for line in (r_feat2 or "").splitlines()]
        check_cond(
            suite,
            "FEAT advertises MFMT when filetimeown is configured",
            c_feat2 == 211 and "MFMT" in feat_tokens2,
            f"code={c_feat2}",
        )

        # User A uploads files in allowed and denied directories
        f_own = f"{test_root}/allowed/user_a_file.txt"
        f_space = f"{test_root}/allowed/file with spaces.txt"
        f_denied = f"{test_root}/denied/user_a_denied.txt"
        f_noret = f"{test_root}/allowed/mfmt_secret.dat"

        ok_u1, _, _ = ftp_upload(ca, f_own, b"owned by user A\n")
        ok_u2, _, _ = ftp_upload(ca, f_space, b"file with spaces\n")
        ok_u3, _, _ = ftp_upload(ca, f_denied, b"in denied dir\n")
        ok_u4, _, _ = ftp_upload(ca, f_noret, b"noretrieve target\n")
        check_cond(suite, "User A uploaded test files via STOR", ok_u1 and ok_u2 and ok_u3 and ok_u4)

        # Set timestamp on own file
        c_m1, r_m1 = ca.send_cmd(f"MFMT 20240501123456 {f_own}")
        check_cond(
            suite,
            "filetimeown allows owner to set mtime via MFMT",
            c_m1 == 213 and f"Modify=20240501123456; {f_own}" in (r_m1 or ""),
            f"code={c_m1}, reply={r_m1}",
        )
        suite.assert_cmd(ca, f"MDTM {f_own}", 213, "20240501123456", "MDTM confirms updated mtime 20240501123456")

        # Leap day + fractional seconds
        c_m2, r_m2 = ca.send_cmd(f"MFMT 20240229235959.123456 {f_own}")
        check_cond(
            suite,
            "MFMT accepts leap day with fractional seconds",
            c_m2 == 213 and f"Modify=20240229235959; {f_own}" in (r_m2 or ""),
            f"code={c_m2}, reply={r_m2}",
        )
        suite.assert_cmd(ca, f"MDTM {f_own}", 213, "20240229235959", "MDTM confirms leap-day mtime 20240229235959")

        # Filename with spaces
        c_m3, r_m3 = ca.send_cmd(f"MFMT 20250615080910 {f_space}")
        check_cond(
            suite,
            "MFMT handles filenames containing spaces",
            c_m3 == 213 and f"Modify=20250615080910; {f_space}" in (r_m3 or ""),
            f"code={c_m3}, reply={r_m3}",
        )
        suite.assert_cmd(ca, f"MDTM {f_space}", 213, "20250615080910", "MDTM confirms spaced filename mtime")

        # Path restriction: User A denied in /mfmt_test/denied
        suite.assert_cmd(
            ca,
            f"MFMT 20240101000000 {f_denied}",
            550,
            None,
            "filetimeown denied outside configured pathmask",
        )

        # User B (has filetimeown, NOT filetime) must be denied on User A's file
        cb = make_client(host, port)
        cb.login(user_b, user_pass)
        suite.assert_cmd(
            cb,
            f"MFMT 20200101000000 {f_own}",
            550,
            None,
            "filetimeown denies non-owner User B on User A's file",
        )
        suite.assert_cmd(cb, f"MDTM {f_own}", 213, "20240229235959", "MDTM confirms User A's file mtime unchanged after User B denial")
        cb.close()

        # ---------------------------------------------------------------------
        print("\n--- 4. Syntax, Calendar & Range Validation (501) ---")
        # ---------------------------------------------------------------------
        invalid_cmds = [
            ("bare MFMT", "MFMT"),
            ("missing pathname", "MFMT 20240101000000"),
            ("short timestamp", f"MFMT 20240101 {f_own}"),
            ("15 digits without dot", f"MFMT 202401010000001 {f_own}"),
            ("trailing dot without fraction", f"MFMT 20240101000000. {f_own}"),
            ("non-digit in timestamp", f"MFMT 2024010100000a {f_own}"),
            ("non-digit in fraction", f"MFMT 20240101000000.12x {f_own}"),
            ("pre-1970 timestamp", f"MFMT 19691231235959 {f_own}"),
            ("non-leap Feb 29 (2023)", f"MFMT 20230229120000 {f_own}"),
            ("century non-leap Feb 29 (2100)", f"MFMT 21000229120000 {f_own}"),
            ("month 13", f"MFMT 20241301120000 {f_own}"),
            ("day 00", f"MFMT 20240100120000 {f_own}"),
            ("hour 24", f"MFMT 20240101240000 {f_own}"),
            ("minute 60", f"MFMT 20240101006000 {f_own}"),
            ("second 60", f"MFMT 20240101000060 {f_own}"),
        ]
        for label, cmd in invalid_cmds:
            suite.assert_cmd(ca, cmd, 501, None, f"Invalid MFMT rejected with 501 ({label})")

        suite.assert_cmd(ca, f"MFMT 20240101000000 {test_root}/allowed/does_not_exist.txt", 550, None, "MFMT on missing file returns 550")

        # ---------------------------------------------------------------------
        print("\n--- 5. Security: Directories, Symlinks, privpath, noretrieve, Active Uploads ---")
        # ---------------------------------------------------------------------
        suite.assert_cmd(ca, f"MFMT 20240101000000 {test_root}/allowed", 550, None, "MFMT on directory rejected with 550")
        suite.assert_cmd(ca, f"MFMT 20240101000000 {f_noret}", 550, None, "MFMT on noretrieve file rejected with 550")
        suite.assert_cmd(ca, f"MFMT 20240101000000 {test_root}/priv/secret.txt", 553, None, "MFMT inside privpath rejected with 553")

        if has_site_fs:
            # In-home relative symlink pointing to User A's own regular file must be rejected with 550
            symlink_path = os.path.join(fs_root, "allowed", "link_to_own.txt")
            target_fs = os.path.join(fs_root, "allowed", "user_a_file.txt")
            if os.path.lexists(symlink_path):
                os.unlink(symlink_path)
            os.symlink("user_a_file.txt", symlink_path)
            suite.assert_cmd(
                ca,
                f"MFMT 20190101000000 {test_root}/allowed/link_to_own.txt",
                550,
                None,
                "MFMT on in-home symlink rejected with 550",
            )
            suite.assert_cmd(ca, f"MDTM {f_own}", 213, "20240229235959", "Symlink target mtime remains untouched")

            # Out-of-home symlink must be rejected by path confinement with 553
            escape_link = os.path.join(fs_root, "allowed", "link_escape.txt")
            if os.path.lexists(escape_link):
                os.unlink(escape_link)
            os.symlink("/etc/passwd", escape_link)
            suite.assert_cmd(
                ca,
                f"MFMT 20190101000000 {test_root}/allowed/link_escape.txt",
                553,
                None,
                "MFMT on out-of-home symlink rejected with 553",
            )

            # Active upload guard: file with mode 0755 and fresh mtime
            inprog_path = os.path.join(fs_root, "allowed", "in_progress.bin")
            with open(inprog_path, "wb") as f:
                f.write(b"uploading...")
            st_own = os.stat(target_fs)
            os.chown(inprog_path, st_own.st_uid, st_own.st_gid)
            os.chmod(inprog_path, 0o755)
            os.utime(inprog_path, None)
            suite.assert_cmd(
                ca,
                f"MFMT 20190101000000 {test_root}/allowed/in_progress.bin",
                550,
                None,
                "MFMT rejected on in-progress upload (mode 0755, fresh mtime)",
            )
            os.chmod(inprog_path, 0o644)

        ca.close()

        # ---------------------------------------------------------------------
        print("\n--- 6. Non-Owner Rights (filetime) for SiteOps ---")
        # ---------------------------------------------------------------------
        cfg.reset_to_original()
        cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
        cfg.set_directive("filetime", "filetime * 1")
        time.sleep(0.2)

        cop = make_client(host, port)
        cop.login("glftpd", "any")
        c_feat3, r_feat3 = cop.send_cmd("FEAT")
        feat_tokens3 = [line.strip().upper() for line in (r_feat3 or "").splitlines()]
        check_cond(
            suite,
            "FEAT advertises MFMT when only filetime is configured",
            c_feat3 == 211 and "MFMT" in feat_tokens3,
            f"code={c_feat3}",
        )

        # Siteop modifies User A's file mtime using filetime (non-owner root-elevated futimens)
        c_opm, r_opm = cop.send_cmd(f"MFMT 20200102030405 {f_own}")
        check_cond(
            suite,
            "filetime allows siteop to set mtime on another user's file",
            c_opm == 213 and f"Modify=20200102030405; {f_own}" in (r_opm or ""),
            f"code={c_opm}, reply={r_opm}",
        )
        suite.assert_cmd(cop, f"MDTM {f_own}", 213, "20200102030405", "MDTM confirms siteop non-owner MFMT update")
        cop.close()

        # Unprivileged user still denied when only 'filetime * 1' is set
        ca2 = make_client(host, port)
        ca2.login(user_a, user_pass)
        suite.assert_cmd(
            ca2,
            f"MFMT 20210101000000 {f_own}",
            550,
            None,
            "Unprivileged owner denied when only 'filetime * 1' is configured",
        )
        ca2.close()

    finally:
        cfg.reset_to_original()
        if has_site_fs and os.path.exists(fs_root):
            try:
                shutil.rmtree(fs_root)
            except Exception:
                pass
        for u in (user_a, user_b):
            admin.send_cmd(f"SITE DELUSER {u}")
            admin.send_cmd(f"SITE PURGE {u}")
        admin.close()

    return 0 if suite.summary() else 1


if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
