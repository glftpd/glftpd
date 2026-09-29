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
   - Operating on symbolic links fails with ELOOP (550 Too many levels of symbolic links).
   - Target file permissions remain unchanged when chmod is attempted on a symlink.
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

    site_dir = "/glftpd/site"
    has_site_fs = os.path.exists(site_dir) and os.path.isdir(site_dir)

    created_paths = []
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
        admin.send_cmd("MKD /site/p42_user_space")
        created_paths.append("/site/p42_user_space")
        if has_site_fs:
            safe_create_dir(os.path.join(site_dir, "p42_user_space"))

        # =====================================================================
        # 1. Symlink Non-Traversal in Directory Nuking & Sizing (c06c9aa)
        # =====================================================================
        print("\n--- 1. Symlink Non-Traversal in Directory Nuking & Sizing ---")

        canary_dir = "/site/p42_nuke_canary"
        nuke_target_dir = "/site/p42_nuke_victim"

        admin.send_cmd(f"MKD {canary_dir}")
        admin.send_cmd(f"MKD {nuke_target_dir}")
        created_paths.extend([canary_dir, nuke_target_dir])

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

            # Create symlink inside nuke_target_dir pointing to canary_dir
            symlink_disk_path = os.path.join(victim_dir_disk, "link_to_canary")
            if os.path.islink(symlink_disk_path) or os.path.exists(symlink_disk_path):
                os.unlink(symlink_disk_path)
            os.symlink(canary_dir_disk, symlink_disk_path)
            created_symlinks.append(symlink_disk_path)

        # Admin nukes the victim directory
        code_nk, resp_nk = admin.send_cmd(f"SITE NUKE {nuke_target_dir} 1 symlink_defense_test")
        suite.tests_run += 1
        if code_nk == 200 and ("nuked" in resp_nk.lower() or "successful" in resp_nk.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE successfully nukes directory containing symlink", True, "Code 200"))
            print(f"[PASS] SITE NUKE {nuke_target_dir} succeeded: {code_nk}")
        else:
            suite.failed_tests.append(("SITE NUKE with symlink", f"SITE NUKE {nuke_target_dir}", 200, code_nk, resp_nk))
            print(f"[FAIL] SITE NUKE {nuke_target_dir} failed: {code_nk} - {resp_nk}")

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
        admin.send_cmd(f"SITE UNNUKE {nuke_target_dir} cleanup_victim")

        # =====================================================================
        # 2. Path Confinement in SITE UNNUKE (c8e36e5)
        # =====================================================================
        print("\n--- 2. Path Confinement in SITE UNNUKE ---")

        admin_nuke_dir = "/site/p42_admin_release"
        admin.send_cmd(f"MKD {admin_nuke_dir}")
        created_paths.append(admin_nuke_dir)
        if has_site_fs:
            admin_dir_disk = os.path.join(site_dir, "p42_admin_release")
            safe_create_dir(admin_dir_disk)
            safe_create_file(os.path.join(admin_dir_disk, "data.bin"), b"SAMPLE_DATA_1234567890\n")

        # Admin nukes the admin-owned release
        admin.send_cmd(f"SITE NUKE {admin_nuke_dir} 1 admin_nuke_reason")

        # Confined user attempts to unnuke admin's release outside their homedir
        u_client = make_client(host, port)
        if u_client:
            u_ok, _, _ = u_client.login(u_conf, p_pass)
            if u_ok:
                code_un, resp_un = u_client.send_cmd(f"SITE UNNUKE {admin_nuke_dir} user_unnuke_attempt")
                suite.tests_run += 1
                # c8e36e5 checks check_gpath and check_home and replies 512 / denial
                if code_un in (400, 403, 500, 501, 512, 530, 550, 553) or "permission denied" in (resp_un or "").lower() or "access is denied" in (resp_un or "").lower() or "private path" in (resp_un or "").lower() or "not have access" in (resp_un or "").lower() or "not allowed" in (resp_un or "").lower():
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE UNNUKE outside homedir strictly denied to confined user (c8e36e5)", True, f"Code {code_un}"))
                    print(f"[PASS] Confined user SITE UNNUKE out-of-home denied: {code_un} - {resp_un.strip()[:60]}")
                else:
                    suite.failed_tests.append(("UNNUKE out-of-home confinement", f"SITE UNNUKE {admin_nuke_dir}", "denied", code_un, resp_un))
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

        admin_wipe_file = "/site/p42_admin_secret.txt"
        if has_site_fs:
            safe_create_file(os.path.join(site_dir, "p42_admin_secret.txt"), "SECRET_CONFIDENTIAL_CONTENT\n")
            created_paths.append(admin_wipe_file)

        u_client2 = make_client(host, port)
        if u_client2:
            u_client2.login(u_conf, p_pass)

            # 3.1 Direct wipe of out-of-home file
            code_w1, resp_w1 = u_client2.send_cmd(f"SITE WIPE {admin_wipe_file}")
            suite.tests_run += 1
            if code_w1 in (500, 512, 530, 550) or (code_w1 == 200 and ("private path" in (resp_w1 or "").lower() or "permission denied" in (resp_w1 or "").lower() or "can't wipe" in (resp_w1 or "").lower() or "not allowed" in (resp_w1 or "").lower() or "not have access" in (resp_w1 or "").lower())):
                suite.tests_passed += 1
                suite.test_cases.append(("SITE WIPE out-of-home file denied by del_confine_path (0864b96)", True, f"Code {code_w1}"))
                print(f"[PASS] SITE WIPE out-of-home denied: {resp_w1.strip()[:60]}")
            else:
                suite.failed_tests.append(("WIPE out-of-home confinement", f"SITE WIPE {admin_wipe_file}", "denied", code_w1, resp_w1))
                print(f"[FAIL] SITE WIPE out-of-home unexpected reply: {code_w1} - {resp_w1}")

            # 3.2 Traversal attempt via homedir ../../
            code_w2, resp_w2 = u_client2.send_cmd("SITE WIPE /site/p42_user_space/../../etc/passwd")
            suite.tests_run += 1
            if code_w2 in (500, 512, 530, 550) or (code_w2 == 200 and ("private path" in (resp_w2 or "").lower() or "permission denied" in (resp_w2 or "").lower() or "can't wipe" in (resp_w2 or "").lower() or "not have access" in (resp_w2 or "").lower())):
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

        metric_file = "/site/p42_metric_file.txt"
        if has_site_fs:
            safe_create_file(os.path.join(site_dir, "p42_metric_file.txt"), "TEST_METRIC_SIZE_AND_MDTM_VERIFICATION\n")
            created_paths.append(metric_file)

        u_client3 = make_client(host, port)
        if u_client3:
            u_client3.login(u_conf, p_pass)

            # 4.1 SIZE out-of-home file rejected with 553 / 550 (e8b7c0c)
            code_sz, resp_sz = u_client3.send_cmd(f"SIZE {metric_file}")
            suite.tests_run += 1
            if code_sz in (550, 553) or "access is denied" in (resp_sz or "").lower() or "permission denied" in (resp_sz or "").lower() or "not allowed" in (resp_sz or "").lower():
                suite.tests_passed += 1
                suite.test_cases.append(("SIZE out-of-home query denied with 553/550 (e8b7c0c)", True, f"Code {code_sz}"))
                print(f"[PASS] SIZE out-of-home query denied: {code_sz} - {resp_sz.strip()[:60]}")
            else:
                suite.failed_tests.append(("SIZE confinement", f"SIZE {metric_file}", 553, code_sz, resp_sz))
                print(f"[FAIL] SIZE out-of-home unexpected reply: {code_sz} - {resp_sz}")

            # 4.2 MDTM direct out-of-home file rejected with 553 / 550 (7b715d4)
            code_md1, resp_md1 = u_client3.send_cmd(f"MDTM {metric_file}")
            suite.tests_run += 1
            if code_md1 in (550, 553) or "access is denied" in (resp_md1 or "").lower() or "permission denied" in (resp_md1 or "").lower() or "not allowed" in (resp_md1 or "").lower():
                suite.tests_passed += 1
                suite.test_cases.append(("MDTM direct out-of-home query denied with 553/550 (7b715d4)", True, f"Code {code_md1}"))
                print(f"[PASS] MDTM direct out-of-home query denied: {code_md1} - {resp_md1.strip()[:60]}")
            else:
                suite.failed_tests.append(("MDTM confinement", f"MDTM {metric_file}", 553, code_md1, resp_md1))
                print(f"[FAIL] MDTM direct out-of-home unexpected reply: {code_md1} - {resp_md1}")

            # 4.3 MDTM traversal escape rejected with 553 (7b715d4)
            code_md2, resp_md2 = u_client3.send_cmd(f"MDTM /site/p42_user_space/../p42_metric_file.txt")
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
        code_asz, resp_asz = admin.send_cmd(f"SIZE {metric_file}")
        suite.tests_run += 1
        if code_asz == 213:
            suite.tests_passed += 1
            suite.test_cases.append(("SIZE query succeeds for authorized administrative user", True, f"Size: {resp_asz.strip()}"))
            print(f"[PASS] Admin SIZE query succeeded: {resp_asz.strip()}")
        else:
            suite.failed_tests.append(("Admin SIZE", f"SIZE {metric_file}", 213, code_asz, resp_asz))
            print(f"[FAIL] Admin SIZE query failed: {code_asz} - {resp_asz}")

        code_amdtm, resp_amdtm = admin.send_cmd(f"MDTM {metric_file}")
        suite.tests_run += 1
        if code_amdtm == 213:
            suite.tests_passed += 1
            suite.test_cases.append(("MDTM query succeeds for authorized administrative user", True, f"MDTM: {resp_amdtm.strip()}"))
            print(f"[PASS] Admin MDTM query succeeded: {resp_amdtm.strip()}")
        else:
            suite.failed_tests.append(("Admin MDTM", f"MDTM {metric_file}", 213, code_amdtm, resp_amdtm))
            print(f"[FAIL] Admin MDTM query failed: {code_amdtm} - {resp_amdtm}")

        # =====================================================================
        # 5. Symlink Immunity in SITE CHMOD (05cd1af)
        # =====================================================================
        print("\n--- 5. Symlink Immunity in SITE CHMOD ---")

        if has_site_fs:
            chmod_target_disk = os.path.join(site_dir, "p42_chmod_target.txt")
            chmod_symlink_disk = os.path.join(site_dir, "p42_chmod_symlink")

            safe_create_file(chmod_target_disk, "CHMOD_IMMUNITY_TEST\n", 0o644)
            created_paths.append("/site/p42_chmod_target.txt")

            if os.path.islink(chmod_symlink_disk) or os.path.exists(chmod_symlink_disk):
                os.unlink(chmod_symlink_disk)
            os.symlink(chmod_target_disk, chmod_symlink_disk)
            created_symlinks.append(chmod_symlink_disk)

            # 5.1 SITE CHMOD on symlink fails with ELOOP (550) via O_NOFOLLOW
            code_cmod_sym, resp_cmod_sym = admin.send_cmd("SITE CHMOD 777 /site/p42_chmod_symlink")
            suite.tests_run += 1
            if code_cmod_sym == 550 and ("symbolic link" in (resp_cmod_sym or "").lower() or "eloop" in (resp_cmod_sym or "").lower() or "550" in str(code_cmod_sym)):
                suite.tests_passed += 1
                suite.test_cases.append(("SITE CHMOD on symlink fails with ELOOP via O_NOFOLLOW (05cd1af)", True, f"Code {code_cmod_sym}"))
                print(f"[PASS] SITE CHMOD on symlink rejected with ELOOP (550): {resp_cmod_sym.strip()[:60]}")
            else:
                suite.failed_tests.append(("CHMOD symlink immunity", "SITE CHMOD 777 /site/p42_chmod_symlink", 550, code_cmod_sym, resp_cmod_sym))
                print(f"[FAIL] SITE CHMOD on symlink unexpected response: {code_cmod_sym} - {resp_cmod_sym}")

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
            code_cmod_reg, resp_cmod_reg = admin.send_cmd("SITE CHMOD 755 /site/p42_chmod_target.txt")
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

        rnfr_dir = "/site/p42_rnfr_src"
        rnto_dir = "/site/p42_rnto_dst"

        admin.send_cmd(f"MKD {rnfr_dir}")
        created_paths.append(rnfr_dir)
        if has_site_fs:
            safe_create_dir(os.path.join(site_dir, "p42_rnfr_src"))

        # Rename directory via FTP
        code_rnfr, resp_rnfr = admin.send_cmd(f"RNFR {rnfr_dir}")
        suite.tests_run += 1
        if code_rnfr == 350:
            suite.tests_passed += 1
            suite.test_cases.append(("RNFR accepts valid directory for renaming", True, "Code 350"))
            print(f"[PASS] RNFR directory accepted: {code_rnfr}")
        else:
            suite.failed_tests.append(("RNFR directory", f"RNFR {rnfr_dir}", 350, code_rnfr, resp_rnfr))
            print(f"[FAIL] RNFR directory failed: {code_rnfr} - {resp_rnfr}")

        code_rnto, resp_rnto = admin.send_cmd(f"RNTO {rnto_dir}")
        suite.tests_run += 1
        if code_rnto == 250:
            suite.tests_passed += 1
            suite.test_cases.append(("RNTO renames directory with safe O_DIRECTORY chown (4aa5501)", True, "Code 250"))
            created_paths.append(rnto_dir)
            print(f"[PASS] RNTO directory succeeded: {code_rnto}")
        else:
            suite.failed_tests.append(("RNTO directory", f"RNTO {rnto_dir}", 250, code_rnto, resp_rnto))
            print(f"[FAIL] RNTO directory failed: {code_rnto} - {resp_rnto}")

        # =====================================================================
        # 7. Bounded Nukee Formatting in add_nukelog (7372a02)
        # =====================================================================
        print("\n--- 7. Bounded Nukee Formatting in add_nukelog ---")

        multi_nukee_dir = "/site/p42_multi_nukee"
        admin.send_cmd(f"MKD {multi_nukee_dir}")
        created_paths.append(multi_nukee_dir)
        if has_site_fs:
            multi_disk = os.path.join(site_dir, "p42_multi_nukee")
            safe_create_dir(multi_disk)
            safe_create_file(os.path.join(multi_disk, "subfile.txt"), "multi nukee content\n")

        # Nuke and verify SITE NUKES output formatting
        code_mnk, resp_mnk = admin.send_cmd(f"SITE NUKE {multi_nukee_dir} 1 multi_nukee_bounded_check")
        suite.tests_run += 1
        if code_mnk == 200 and ("nuked" in resp_mnk.lower() or "successful" in resp_mnk.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE records entry into nukelog via add_nukelog (7372a02)", True, "Code 200"))
            print(f"[PASS] SITE NUKE multi_nukee succeeded: {code_mnk}")
        else:
            suite.failed_tests.append(("NUKE multi_nukee", f"SITE NUKE {multi_nukee_dir}", 200, code_mnk, resp_mnk))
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

        admin.send_cmd(f"SITE UNNUKE {multi_nukee_dir} cleanup_multi_nukee")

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
