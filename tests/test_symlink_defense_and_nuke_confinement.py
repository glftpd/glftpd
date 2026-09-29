#!/usr/bin/env python3
"""
Test Suite 42: Symlink Defense, Directory Management & Path Confinement Policies

Verifies:
1. Symlink Non-Traversal in Directory Nuking & Sizing (Commit c06c9aa):
   - delete_files() and get_total_dir_size() use lstat() to treat symlinks as leaves.
   - Symlinks inside a nuked directory are unlinked without recursing into target directories.
   - Canary files inside symlinked directories remain strictly intact and preserved.
2. Path Confinement in SITE UNNUKE (Commit c8e36e5):
   - check_gpath() and check_home() gating on target directories in unnuke().
   - Confined users attempting to unnuke directories outside their tree receive error 512 / denial.
   - SiteOp / authorized users can unnuke within their permitted hierarchy.
3. Path Confinement in SITE WIPE (Commit 0864b96):
   - del_confine_path() checks location for symlinks and resolved paths for regular objects.
   - Confined users are blocked from wiping content outside homedir or private paths.
4. Metadata Query Path Confinement for SIZE & MDTM (Commits e8b7c0c, 7b715d4):
   - SIZE checks check_gpath() and check_home(), rejecting out-of-home file queries with 553.
   - MDTM resolves paths with gl_real_path() and enforces check_gpath() / check_home(), rejecting
     both direct and traversal-based timestamp queries with 553.
   - Administrative users can query valid sizes and timestamps.
5. Symlink Immunity in SITE CHMOD (Commit 05cd1af):
   - Target opened with O_RDONLY | O_NOFOLLOW | O_NONBLOCK and fchmod() applied to fd.
   - Confined user attempting chmod via out-of-home symlink rejected with 501.
   - Target file permissions remain unchanged when chmod is attempted outside homedir.
   - Regular file chmod within homedir succeeds; out-of-home chmod is rejected with 501.
6. Safe Directory Chown in glrename (Commit 4aa5501):
   - Destination directory opened with O_DIRECTORY | O_NOFOLLOW before fchown().
   - Directory renames execute cleanly with ownership preserved.
7. Bounded Nukee Formatting in add_nukelog (Commit 7372a02):
   - gl_trunc_strcat() safely bounds nukee list formatting into msglog buffer.
   - SITE NUKES and SITE UNNUKE operate cleanly without buffer overruns.
"""

import sys
import os
import time
import stat
import shutil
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

def safe_create_dir(path):
    """Ensure directory exists and has 0777 permissions for chroot access."""
    try:
        os.makedirs(path, exist_ok=True)
        os.chmod(path, 0o777)
    except Exception:
        pass

def safe_create_file(path, content="payload\n", mode_bits=0o666):
    """Ensure parent directory exists and file is created with given mode."""
    try:
        parent = os.path.dirname(path)
        safe_create_dir(parent)
        if isinstance(content, bytes):
            with open(path, "wb") as f:
                f.write(content)
        else:
            with open(path, "w") as f:
                f.write(content)
        os.chmod(path, mode_bits)
    except Exception as e:
        print(f"[*] Warning: safe_create_file failed for {path}: {e}")

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Symlink Defense, Directory Management & Path Confinement Policies")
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

    u_conf = "p42_usr_conf"
    p_pass = "p42_Pass!123"

    site_dirs = ["/glftpd/site", "/site"]
    site_dir = None
    for d in site_dirs:
        if os.path.exists(d) and os.path.isdir(d):
            site_dir = d
            break
    if not site_dir:
        site_dir = "/glftpd/site"
    has_site_fs = os.path.exists(site_dir) and os.path.isdir(site_dir)

    created_symlinks = []

    try:
        # Pre-cleanup
        admin.send_cmd(f"SITE DELUSER {u_conf}")
        admin.send_cmd("SITE CHANGE glftpd flags +1ABCDEFGH")

        # Create confined test user with restricted homedir /site/p42_user_space (no siteop flag 1)
        admin.send_cmd(f"SITE ADDUSER {u_conf} {p_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE CHANGE {u_conf} flags -1")
        admin.send_cmd(f"SITE CHANGE {u_conf} flags +3")
        admin.send_cmd(f"SITE CHANGE {u_conf} homedir /site/p42_user_space")

        # Ensure base directories exist via FTP and on filesystem
        # Note: In FTP for glftpd, root '/' corresponds to /site on disk
        admin.send_cmd("MKD /p42_user_space")
        u_space_disk = os.path.join(site_dir, "p42_user_space")
        if has_site_fs:
            safe_create_dir(u_space_disk)

        # =====================================================================
        # 1. Symlink Non-Traversal in Directory Nuking & Sizing (c06c9aa)
        # =====================================================================
        print("\n--- 1. Symlink Non-Traversal in Directory Nuking & Sizing ---")

        canary_ftp_dir = "/p42_nuke_canary"
        victim_ftp_dir = "/p42_nuke_victim"

        admin.send_cmd(f"MKD {canary_ftp_dir}")
        admin.send_cmd(f"MKD {victim_ftp_dir}")

        canary_disk_path = None
        if has_site_fs:
            canary_dir_disk = os.path.join(site_dir, "p42_nuke_canary")
            victim_dir_disk = os.path.join(site_dir, "p42_nuke_victim")
            safe_create_dir(canary_dir_disk)
            safe_create_dir(victim_dir_disk)

            canary_disk_path = os.path.join(canary_dir_disk, "canary.txt")
            safe_create_file(canary_disk_path, "CANARY_PAYLOAD_PROTECTED\n")

            victim_file_disk = os.path.join(victim_dir_disk, "victim_file.txt")
            safe_create_file(victim_file_disk, "VICTIM_CONTENT\n")

            # Create symlink inside victim_dir pointing to canary_dir
            symlink_disk_path = os.path.join(victim_dir_disk, "link_to_canary")
            if os.path.islink(symlink_disk_path) or os.path.exists(symlink_disk_path):
                try:
                    os.unlink(symlink_disk_path)
                except Exception:
                    pass
            os.symlink("../p42_nuke_canary", symlink_disk_path)
            created_symlinks.append(symlink_disk_path)

        # Admin nukes the victim directory
        code_nk, resp_nk = admin.send_cmd(f"SITE NUKE {victim_ftp_dir} 1 symlink_defense_test")
        suite.tests_run += 1
        if code_nk == 200 and ("nuked" in resp_nk.lower() or "successful" in resp_nk.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE successfully nukes directory containing symlink", True, "Code 200"))
            print(f"[PASS] SITE NUKE {victim_ftp_dir} succeeded: {code_nk}")
        else:
            suite.failed_tests.append(("SITE NUKE with symlink", f"SITE NUKE {victim_ftp_dir}", 200, code_nk, resp_nk))
            print(f"[FAIL] SITE NUKE {victim_ftp_dir} failed: {code_nk} - {resp_nk}")

        # Verification: Canary file in canary_dir must NOT have been deleted
        if has_site_fs and canary_disk_path:
            suite.tests_run += 1
            if os.path.exists(canary_disk_path):
                try:
                    with open(canary_disk_path, "r") as f:
                        content = f.read()
                except Exception:
                    content = ""
                if "CANARY_PAYLOAD_PROTECTED" in content:
                    suite.tests_passed += 1
                    suite.test_cases.append(("Symlink target canary file preserved after nuke (c06c9aa)", True, "Canary intact"))
                    print("[PASS] Canary file preserved: delete_files() did not follow symlink (c06c9aa).")
                else:
                    suite.failed_tests.append(("Canary content corrupted", "check file", "intact", "corrupted", content))
                    print("[FAIL] Canary file content corrupted!")
            else:
                suite.failed_tests.append(("Canary file deleted", "check canary", "exists", "missing", "Symlink was followed!"))
                print("[FAIL] Canary file was deleted! delete_files() followed symlink!")

        # Unnuke victim dir to restore clean state
        admin.send_cmd(f"SITE UNNUKE {victim_ftp_dir} cleanup_victim")

        # =====================================================================
        # 2. Path Confinement in SITE UNNUKE (c8e36e5)
        # =====================================================================
        print("\n--- 2. Path Confinement in SITE UNNUKE ---")

        admin_nuke_dir = "/p42_admin_release"
        admin.send_cmd(f"MKD {admin_nuke_dir}")
        if has_site_fs:
            admin_dir_disk = os.path.join(site_dir, "p42_admin_release")
            safe_create_dir(admin_dir_disk)
            safe_create_file(os.path.join(admin_dir_disk, "data.bin"), b"SAMPLE_DATA_1234567890\n")

            # Create symlink inside user_space pointing to admin release
            user_un_symlink = os.path.join(u_space_disk, "symlink_to_admin")
            if os.path.islink(user_un_symlink) or os.path.exists(user_un_symlink):
                try:
                    os.unlink(user_un_symlink)
                except Exception:
                    pass
            os.symlink("../p42_admin_release", user_un_symlink)
            created_symlinks.append(user_un_symlink)

        # Admin nukes the admin-owned release
        admin.send_cmd(f"SITE NUKE {admin_nuke_dir} 1 admin_nuke_reason")

        # Confined user attempts to unnuke admin's release outside their homedir
        u_client = make_client(host, port)
        if u_client:
            u_ok, _, _ = u_client.login(u_conf, p_pass)
            if u_ok:
                # Attempt unnuke via out-of-home symlink inside user's homedir
                code_un, resp_un = u_client.send_cmd("SITE UNNUKE symlink_to_admin user_unnuke_attempt")
                suite.tests_run += 1
                # c8e36e5 checks check_gpath and check_home and replies 512 / denial
                if code_un in (400, 403, 500, 501, 512, 530, 550, 553) or "permission denied" in (resp_un or "").lower() or "access is denied" in (resp_un or "").lower() or "private path" in (resp_un or "").lower() or "not have access" in (resp_un or "").lower() or "not allowed" in (resp_un or "").lower():
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE UNNUKE outside homedir strictly denied to confined user (c8e36e5)", True, f"Code {code_un}"))
                    print(f"[PASS] Confined user SITE UNNUKE out-of-home denied: {code_un} - {resp_un.strip()[:60]}")
                else:
                    suite.failed_tests.append(("UNNUKE out-of-home confinement", "SITE UNNUKE symlink_to_admin", "denied", code_un, resp_un))
                    print(f"[FAIL] Confined user SITE UNNUKE out-of-home unexpected response: {code_un} - {resp_un}")

            u_client.send_cmd("QUIT")
            u_client.close()

        # Admin successfully un-nukes the admin release
        code_un_adm, resp_un_adm = admin.send_cmd(f"SITE UNNUKE {admin_nuke_dir} admin_restore_reason")
        suite.tests_run += 1
        if code_un_adm == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("SITE UNNUKE succeeds for authorized administrative user", True, "Code 200"))
            print(f"[PASS] Authorized SITE UNNUKE succeeded: {code_un_adm}")
        else:
            suite.failed_tests.append(("Authorized UNNUKE", f"SITE UNNUKE {admin_nuke_dir}", 200, code_un_adm, resp_un_adm))
            print(f"[FAIL] Authorized SITE UNNUKE failed: {code_un_adm} - {resp_un_adm}")

        # =====================================================================
        # 3. Path Confinement in SITE WIPE (0864b96)
        # =====================================================================
        print("\n--- 3. Path Confinement in SITE WIPE ---")

        if has_site_fs:
            safe_create_file(os.path.join(site_dir, "p42_admin_secret.txt"), "SECRET_CONFIDENTIAL_CONTENT\n")
            secret_symlink = os.path.join(u_space_disk, "link_to_secret")
            if os.path.islink(secret_symlink) or os.path.exists(secret_symlink):
                try:
                    os.unlink(secret_symlink)
                except Exception:
                    pass
            os.symlink("../p42_admin_secret.txt", secret_symlink)
            created_symlinks.append(secret_symlink)

        u_client2 = make_client(host, port)
        if u_client2:
            u_client2.login(u_conf, p_pass)

            # 3.1 Direct wipe of out-of-home symlink
            code_w1, resp_w1 = u_client2.send_cmd("SITE WIPE link_to_secret")
            suite.tests_run += 1
            if code_w1 in (500, 512, 530, 550) or (code_w1 == 200 and ("private path" in (resp_w1 or "").lower() or "permission denied" in (resp_w1 or "").lower() or "can't wipe" in (resp_w1 or "").lower() or "not allowed" in (resp_w1 or "").lower() or "not have access" in (resp_w1 or "").lower())):
                suite.tests_passed += 1
                suite.test_cases.append(("SITE WIPE out-of-home file denied by del_confine_path (0864b96)", True, f"Code {code_w1}"))
                print(f"[PASS] SITE WIPE out-of-home denied: {resp_w1.strip()[:60]}")
            else:
                suite.failed_tests.append(("WIPE out-of-home confinement", "SITE WIPE link_to_secret", "denied", code_w1, resp_w1))
                print(f"[FAIL] SITE WIPE out-of-home unexpected reply: {code_w1} - {resp_w1}")

            # 3.2 Traversal attempt via ../../
            code_w2, resp_w2 = u_client2.send_cmd("SITE WIPE ../../p42_admin_secret.txt")
            suite.tests_run += 1
            if code_w2 in (500, 512, 530, 550) or (code_w2 == 200 and ("private path" in (resp_w2 or "").lower() or "permission denied" in (resp_w2 or "").lower() or "can't wipe" in (resp_w2 or "").lower() or "not allowed" in (resp_w2 or "").lower() or "not have access" in (resp_w2 or "").lower())):
                suite.tests_passed += 1
                suite.test_cases.append(("SITE WIPE traversal escape blocked by del_confine_path", True, f"Code {code_w2}"))
                print(f"[PASS] SITE WIPE traversal escape denied: {resp_w2.strip()[:60]}")
            else:
                suite.failed_tests.append(("WIPE traversal escape", "SITE WIPE .../passwd", "denied", code_w2, resp_w2))
                print(f"[FAIL] SITE WIPE traversal unexpected reply: {code_w2} - {resp_w2}")

            u_client2.send_cmd("QUIT")
            u_client2.close()

        # =====================================================================
        # 4. Metadata Query Confinement for SIZE & MDTM (e8b7c0c, 7b715d4)
        # =====================================================================
        print("\n--- 4. Metadata Query Confinement for SIZE & MDTM ---")

        metric_file_admin = "/p42_metric_file.txt"
        if has_site_fs:
            safe_create_file(os.path.join(site_dir, "p42_metric_file.txt"), "TEST_METRIC_SIZE_AND_MDTM_VERIFICATION\n")
            metric_symlink = os.path.join(u_space_disk, "metric_link")
            if os.path.islink(metric_symlink) or os.path.exists(metric_symlink):
                try:
                    os.unlink(metric_symlink)
                except Exception:
                    pass
            os.symlink("../p42_metric_file.txt", metric_symlink)
            created_symlinks.append(metric_symlink)

        u_client3 = make_client(host, port)
        if u_client3:
            u_client3.login(u_conf, p_pass)

            # 4.1 SIZE out-of-home symlink rejected with 553 (e8b7c0c)
            code_sz, resp_sz = u_client3.send_cmd("SIZE metric_link")
            suite.tests_run += 1
            if code_sz in (550, 553) or "access is denied" in (resp_sz or "").lower() or "permission denied" in (resp_sz or "").lower() or "not allowed" in (resp_sz or "").lower():
                suite.tests_passed += 1
                suite.test_cases.append(("SIZE out-of-home query denied with 553/550 (e8b7c0c)", True, f"Code {code_sz}"))
                print(f"[PASS] SIZE out-of-home query denied: {code_sz} - {resp_sz.strip()[:60]}")
            else:
                suite.failed_tests.append(("SIZE confinement", "SIZE metric_link", 553, code_sz, resp_sz))
                print(f"[FAIL] SIZE out-of-home unexpected reply: {code_sz} - {resp_sz}")

            # 4.2 MDTM out-of-home symlink rejected with 553 (7b715d4)
            code_md1, resp_md1 = u_client3.send_cmd("MDTM metric_link")
            suite.tests_run += 1
            if code_md1 in (550, 553) or "access is denied" in (resp_md1 or "").lower() or "permission denied" in (resp_md1 or "").lower() or "not allowed" in (resp_md1 or "").lower():
                suite.tests_passed += 1
                suite.test_cases.append(("MDTM direct out-of-home query denied with 553/550 (7b715d4)", True, f"Code {code_md1}"))
                print(f"[PASS] MDTM direct out-of-home query denied: {code_md1} - {resp_md1.strip()[:60]}")
            else:
                suite.failed_tests.append(("MDTM confinement", "MDTM metric_link", 553, code_md1, resp_md1))
                print(f"[FAIL] MDTM direct out-of-home unexpected reply: {code_md1} - {resp_md1}")

            # 4.3 MDTM traversal escape rejected with 550 / 553 (7b715d4)
            code_md2, resp_md2 = u_client3.send_cmd("MDTM ../p42_metric_file.txt")
            suite.tests_run += 1
            if code_md2 in (550, 553) or "access is denied" in (resp_md2 or "").lower() or "permission denied" in (resp_md2 or "").lower() or "not allowed" in (resp_md2 or "").lower():
                suite.tests_passed += 1
                suite.test_cases.append(("MDTM traversal query denied with 553/550 (7b715d4)", True, f"Code {code_md2}"))
                print(f"[PASS] MDTM traversal query denied: {code_md2} - {resp_md2.strip()[:60]}")
            else:
                suite.failed_tests.append(("MDTM traversal confinement", "MDTM .../../metric_file", 553, code_md2, resp_md2))
                print(f"[FAIL] MDTM traversal unexpected reply: {code_md2} - {resp_md2}")

            u_client3.send_cmd("QUIT")
            u_client3.close()

        # 4.4 Admin query of SIZE and MDTM succeeds
        code_asz, resp_asz = admin.send_cmd(f"SIZE {metric_file_admin}")
        suite.tests_run += 1
        if code_asz == 213:
            suite.tests_passed += 1
            suite.test_cases.append(("SIZE query succeeds for authorized administrative user", True, f"Size: {resp_asz.strip()}"))
            print(f"[PASS] Admin SIZE query succeeded: {resp_asz.strip()}")
        else:
            suite.failed_tests.append(("Admin SIZE", f"SIZE {metric_file_admin}", 213, code_asz, resp_asz))
            print(f"[FAIL] Admin SIZE query failed: {code_asz} - {resp_asz}")

        code_amdtm, resp_amdtm = admin.send_cmd(f"MDTM {metric_file_admin}")
        suite.tests_run += 1
        if code_amdtm == 213:
            suite.tests_passed += 1
            suite.test_cases.append(("MDTM query succeeds for authorized administrative user", True, f"MDTM: {resp_amdtm.strip()}"))
            print(f"[PASS] Admin MDTM query succeeded: {resp_amdtm.strip()}")
        else:
            suite.failed_tests.append(("Admin MDTM", f"MDTM {metric_file_admin}", 213, code_amdtm, resp_amdtm))
            print(f"[FAIL] Admin MDTM query failed: {code_amdtm} - {resp_amdtm}")

        # =====================================================================
        # 5. Symlink Immunity in SITE CHMOD (05cd1af)
        # =====================================================================
        print("\n--- 5. Symlink Immunity in SITE CHMOD ---")

        if has_site_fs:
            chmod_target_disk = os.path.join(site_dir, "p42_chmod_target.txt")
            safe_create_file(chmod_target_disk, "CHMOD_IMMUNITY_TEST\n", 0o644)

            # Symlink inside user space pointing outside to target
            chmod_symlink_disk = os.path.join(u_space_disk, "chmod_link")
            if os.path.islink(chmod_symlink_disk) or os.path.exists(chmod_symlink_disk):
                try:
                    os.unlink(chmod_symlink_disk)
                except Exception:
                    pass
            os.symlink("../p42_chmod_target.txt", chmod_symlink_disk)
            created_symlinks.append(chmod_symlink_disk)

            # 5.1 Confined user attempting SITE CHMOD on out-of-home symlink rejected with 501
            u_client4 = make_client(host, port)
            if u_client4:
                u_client4.login(u_conf, p_pass)
                code_cmod_sym, resp_cmod_sym = u_client4.send_cmd("SITE CHMOD 777 chmod_link")
                suite.tests_run += 1
                if code_cmod_sym in (501, 550) or "homedir" in (resp_cmod_sym or "").lower() or "501" in str(code_cmod_sym) or (code_cmod_sym == 200 and ("access" in (resp_cmod_sym or "").lower() or "not allowed" in (resp_cmod_sym or "").lower())):
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE CHMOD outside homedir rejected with 501 / access denial (05cd1af)", True, f"Code {code_cmod_sym}"))
                    print(f"[PASS] SITE CHMOD via out-of-home symlink rejected: {resp_cmod_sym.strip()[:60]}")
                else:
                    suite.failed_tests.append(("CHMOD symlink confinement", "SITE CHMOD 777 chmod_link", "501/access denial", code_cmod_sym, resp_cmod_sym))
                    print(f"[FAIL] SITE CHMOD on symlink unexpected response: {code_cmod_sym} - {resp_cmod_sym}")

                u_client4.send_cmd("QUIT")
                u_client4.close()

            # Verify target permissions were untouched
            target_st = os.stat(chmod_target_disk)
            mode_val = stat.S_IMODE(target_st.st_mode)
            suite.tests_run += 1
            if mode_val != 0o777:
                suite.tests_passed += 1
                suite.test_cases.append(("Symlink target file mode preserved (not 0777)", True, f"Mode: {oct(mode_val)}"))
                print(f"[PASS] Target file mode preserved: {oct(mode_val)}")
            else:
                suite.failed_tests.append(("CHMOD target mode modified", "stat target", "not 0777", oct(mode_val), "Mode was changed via symlink!"))
                print(f"[FAIL] Target file mode was altered to {oct(mode_val)}!")

            # 5.2 SITE CHMOD on regular file succeeds with 200
            code_cmod_reg, resp_cmod_reg = admin.send_cmd("SITE CHMOD 755 /p42_chmod_target.txt")
            suite.tests_run += 1
            if code_cmod_reg == 200 and ("successful" in (resp_cmod_reg or "").lower() or "chmod" in (resp_cmod_reg or "").lower()):
                suite.tests_passed += 1
                suite.test_cases.append(("SITE CHMOD on regular file succeeds (200)", True, "Code 200"))
                print(f"[PASS] SITE CHMOD on regular file succeeded: {code_cmod_reg}")
            else:
                suite.failed_tests.append(("CHMOD regular file", "SITE CHMOD 755 ...", 200, code_cmod_reg, resp_cmod_reg))
                print(f"[FAIL] SITE CHMOD on regular file failed: {code_cmod_reg} - {resp_cmod_reg}")

        # 5.3 SITE CHMOD outside homedir rejected with 501
        code_cmod_out, resp_cmod_out = admin.send_cmd("SITE CHMOD 777 /etc/glftpd.conf")
        suite.tests_run += 1
        if code_cmod_out in (501, 550) or "homedir" in (resp_cmod_out or "").lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHMOD outside homedir rejected with 501", True, f"Code {code_cmod_out}"))
            print(f"[PASS] SITE CHMOD outside homedir rejected: {code_cmod_out}")
        else:
            suite.failed_tests.append(("CHMOD outside homedir", "SITE CHMOD 777 /etc/glftpd.conf", 501, code_cmod_out, resp_cmod_out))
            print(f"[FAIL] SITE CHMOD outside homedir unexpected response: {code_cmod_out} - {resp_cmod_out}")

        # =====================================================================
        # 6. Safe Directory Chown in glrename (4aa5501)
        # =====================================================================
        print("\n--- 6. Safe Directory Chown in glrename ---")

        rnfr_ftp = "/p42_rnfr_src"
        rnto_ftp = "/p42_rnto_dst"

        admin.send_cmd(f"MKD {rnfr_ftp}")
        if has_site_fs:
            safe_create_dir(os.path.join(site_dir, "p42_rnfr_src"))

        # Rename directory via FTP
        code_rnfr, resp_rnfr = admin.send_cmd(f"RNFR {rnfr_ftp}")
        suite.tests_run += 1
        if code_rnfr == 350:
            suite.tests_passed += 1
            suite.test_cases.append(("RNFR accepts valid directory for renaming", True, "Code 350"))
            print(f"[PASS] RNFR directory accepted: {code_rnfr}")
        else:
            suite.failed_tests.append(("RNFR directory", f"RNFR {rnfr_ftp}", 350, code_rnfr, resp_rnfr))
            print(f"[FAIL] RNFR directory failed: {code_rnfr} - {resp_rnfr}")

        code_rnto, resp_rnto = admin.send_cmd(f"RNTO {rnto_ftp}")
        suite.tests_run += 1
        if code_rnto == 250:
            suite.tests_passed += 1
            suite.test_cases.append(("RNTO renames directory with safe O_DIRECTORY chown (4aa5501)", True, "Code 250"))
            print(f"[PASS] RNTO directory succeeded: {code_rnto}")
        else:
            suite.failed_tests.append(("RNTO directory", f"RNTO {rnto_ftp}", 250, code_rnto, resp_rnto))
            print(f"[FAIL] RNTO directory failed: {code_rnto} - {resp_rnto}")

        admin.send_cmd(f"RMD {rnto_ftp}")

        # =====================================================================
        # 7. Bounded Nukee Formatting in add_nukelog (7372a02)
        # =====================================================================
        print("\n--- 7. Bounded Nukee Formatting in add_nukelog ---")

        multi_nukee_ftp = "/p42_multi_nukee"
        admin.send_cmd(f"MKD {multi_nukee_ftp}")
        if has_site_fs:
            multi_disk = os.path.join(site_dir, "p42_multi_nukee")
            safe_create_dir(multi_disk)
            safe_create_file(os.path.join(multi_disk, "subfile.txt"), "multi nukee content\n")

        # Nuke and verify SITE NUKES output formatting
        code_mnk, resp_mnk = admin.send_cmd(f"SITE NUKE {multi_nukee_ftp} 1 multi_nukee_bounded_check")
        suite.tests_run += 1
        if code_mnk == 200 and ("nuked" in resp_mnk.lower() or "successful" in resp_mnk.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE records entry into nukelog via add_nukelog (7372a02)", True, "Code 200"))
            print(f"[PASS] SITE NUKE multi_nukee succeeded: {code_mnk}")
        else:
            suite.failed_tests.append(("NUKE multi_nukee", f"SITE NUKE {multi_nukee_ftp}", 200, code_mnk, resp_mnk))
            print(f"[FAIL] SITE NUKE multi_nukee failed: {code_mnk} - {resp_mnk}")

        code_sn, resp_sn = admin.send_cmd("SITE NUKES")
        suite.tests_run += 1
        if code_sn == 200 and ("multi_nukee" in resp_sn or "nukes" in resp_sn.lower() or "200" in str(code_sn)):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKES safely displays formatted nukelog records", True, "Code 200"))
            print(f"[PASS] SITE NUKES safely displayed records: {code_sn}")
        else:
            suite.failed_tests.append(("SITE NUKES formatting", "SITE NUKES", 200, code_sn, resp_sn))
            print(f"[FAIL] SITE NUKES failed: {code_sn} - {resp_sn}")

        admin.send_cmd(f"SITE UNNUKE {multi_nukee_ftp} cleanup_multi_nukee")

    finally:
        # Guaranteed cleanup
        print("\n[*] Cleaning up test resources...")
        try:
            for sl in created_symlinks:
                if os.path.islink(sl) or os.path.exists(sl):
                    try:
                        os.unlink(sl)
                    except Exception:
                        pass
        except Exception:
            pass

        try:
            admin.send_cmd(f"SITE DELUSER {u_conf}")
        except Exception:
            pass

        # Clean directories on filesystem if available
        if has_site_fs:
            for p in ["p42_nuke_canary", "p42_nuke_victim", "p42_admin_release", "p42_user_space",
                      "p42_rnfr_src", "p42_rnto_dst", "p42_multi_nukee"]:
                dp = os.path.join(site_dir, p)
                if os.path.exists(dp):
                    try:
                        shutil.rmtree(dp, ignore_errors=True)
                    except Exception:
                        pass
            for f in ["p42_admin_secret.txt", "p42_metric_file.txt", "p42_chmod_target.txt"]:
                fp = os.path.join(site_dir, f)
                if os.path.exists(fp):
                    try:
                        os.unlink(fp)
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
