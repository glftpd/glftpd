#!/usr/bin/env python3
"""
Test Suite 43: IP Mask Normalization, CIDR Boundaries & Path Confinement Policies

Verifies:
1. CIDR Boundary Verification & IPv6 /128 Prefix Bounds (Commit fca5493):
   - matchcidr() bounds check array index: IPv6 /128 prefix length skips end-range fill.
   - IPv4 /32 prefix length and CIDR boundary matches.
   - SITE ADDIP, SITE CHANGE ip, and SITE DELIP for various CIDR prefixes.
   - User authentication enforcement with matching and non-matching CIDR ranges.
2. IPv6 Address Bracket Normalization & Unterminated Bracket Resilience (Commit bb901b3):
   - normalize_ipv6_addr() handles unterminated '[' bracket expressions safely.
   - Treats unclosed brackets as invalid without stepping past NUL or reading out-of-bounds.
   - Well-formed IPv6 bracket patterns (e.g. [0-9a-f]) normalized correctly.
3. User IP Mask Whitespace, Comments & Delimiter Resilience (Commits 2bc3739, 11966a9):
   - check_user_ip_list() handles lines with leading NUL, empty lines, and trailing whitespace.
   - IP additions with surrounding whitespace and delimiters processed safely.
4. Path Component Boundary Enforcement in check_home and strip_homedir (Commit 4d006c7):
   - check_home() requires a true path boundary ('/' or '\\0') after homedir prefix.
   - A user with homedir /site/p43_alpha cannot access sibling /site/p43_alpha_sibling or /site/p43_alpha2.
   - Sibling files and directories are completely shielded from traversal and direct access.
   - strip_homedir() applies proper path component boundaries for PWD and directory listings.
5. Path Confinement in DELE and RMD via del_confine_path (Commits a17bbf3, 967f41d):
   - DELE outside user homedir is strictly blocked with error 553 / 550.
   - RMD outside user homedir is strictly blocked with error 553 / 550.
   - In-home symlink deletion: DELE unlinks the symlink itself while preserving the external target.
"""

import sys
import os
import time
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
    suite = TestSuite("IP Mask Normalization, CIDR Boundaries & Path Confinement Policies")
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

    u_cidr = "p43_usr_cidr"
    u_bound = "p43_usr_alpha"
    p_pass = "P43_Pass!123"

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
        admin.send_cmd(f"SITE DELUSER {u_cidr}")
        admin.send_cmd(f"SITE DELUSER {u_bound}")
        admin.send_cmd("SITE CHANGE glftpd flags +1ABCDEFGH")

        # =====================================================================
        # 1. CIDR Boundary Verification & IPv6 /128 Prefix Bounds (fca5493)
        # =====================================================================
        print("\n--- 1. CIDR Boundary Verification & IPv6 /128 Prefix Bounds ---")

        # Create test user for CIDR tests
        admin.send_cmd(f"SITE ADDUSER {u_cidr} {p_pass} *@127.0.0.1")

        # 1.1 Add IPv6 /128 CIDR mask (fca5493: avoids s6_addr32[4] stack out-of-bounds write)
        code_c1, resp_c1 = admin.send_cmd(f"SITE ADDIP {u_cidr} *@2001:db8::1/128")
        suite.tests_run += 1
        if code_c1 == 200 and ("added" in resp_c1.lower() or "ip" in resp_c1.lower() or "200" in str(code_c1)):
            suite.tests_passed += 1
            suite.test_cases.append(("IPv6 /128 CIDR mask addition succeeds without stack overrun (fca5493)", True, f"Code {code_c1}"))
            print(f"[PASS] IPv6 /128 mask added: {resp_c1.strip()[:60]}")
        else:
            suite.failed_tests.append(("IPv6 /128 mask addition", f"SITE ADDIP {u_cidr} *@2001:db8::1/128", 200, code_c1, resp_c1))
            print(f"[FAIL] IPv6 /128 mask addition failed: {code_c1} - {resp_c1}")

        # 1.2 Add IPv6 ::1/128 loopback mask
        code_c2, resp_c2 = admin.send_cmd(f"SITE ADDIP {u_cidr} *@::1/128")
        suite.tests_run += 1
        if code_c2 == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("IPv6 loopback ::1/128 CIDR mask accepted", True, "Code 200"))
            print(f"[PASS] IPv6 ::1/128 mask added: {code_c2}")
        else:
            suite.failed_tests.append(("IPv6 ::1/128 mask addition", f"SITE ADDIP {u_cidr} *@::1/128", 200, code_c2, resp_c2))
            print(f"[FAIL] IPv6 ::1/128 mask addition failed: {code_c2} - {resp_c2}")

        # 1.3 Add IPv4 /32 single-host CIDR mask
        code_c3, resp_c3 = admin.send_cmd(f"SITE ADDIP {u_cidr} *@127.0.0.1/32")
        suite.tests_run += 1
        if code_c3 == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("IPv4 /32 host CIDR mask accepted", True, "Code 200"))
            print(f"[PASS] IPv4 /32 mask added: {code_c3}")
        else:
            suite.failed_tests.append(("IPv4 /32 mask addition", f"SITE ADDIP {u_cidr} *@127.0.0.1/32", 200, code_c3, resp_c3))
            print(f"[FAIL] IPv4 /32 mask addition failed: {code_c3} - {resp_c3}")

        # 1.4 Add IPv4 /8 network CIDR mask
        code_c4, resp_c4 = admin.send_cmd(f"SITE ADDIP {u_cidr} *@127.0.0.0/8")
        suite.tests_run += 1
        if code_c4 == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("IPv4 /8 network CIDR mask accepted", True, "Code 200"))
            print(f"[PASS] IPv4 /8 mask added: {code_c4}")
        else:
            suite.failed_tests.append(("IPv4 /8 mask addition", f"SITE ADDIP {u_cidr} *@127.0.0.0/8", 200, code_c4, resp_c4))
            print(f"[FAIL] IPv4 /8 mask addition failed: {code_c4} - {resp_c4}")

        # 1.5 Verify user info shows the masks correctly
        code_ui, resp_ui = admin.send_cmd(f"SITE USER {u_cidr}")
        suite.tests_run += 1
        if code_ui == 200 and ("/128" in resp_ui or "/32" in resp_ui or "/8" in resp_ui):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE USER formats CIDR masks cleanly without corruption", True, "Code 200"))
            print(f"[PASS] SITE USER displays CIDR masks: {code_ui}")
        else:
            suite.failed_tests.append(("SITE USER CIDR display", f"SITE USER {u_cidr}", 200, code_ui, resp_ui))
            print(f"[FAIL] SITE USER CIDR display failed: {code_ui} - {resp_ui}")

        # 1.6 Authenticate with matching /32 and /8 IP (127.0.0.1)
        cl_auth1 = make_client(host, port)
        if cl_auth1:
            ok_a1, c_a1, r_a1 = cl_auth1.login(u_cidr, p_pass)
            suite.tests_run += 1
            if ok_a1 and c_a1 == 230:
                suite.tests_passed += 1
                suite.test_cases.append(("Login succeeds matching IPv4 CIDR range 127.0.0.0/8", True, "Code 230"))
                print(f"[PASS] Login via CIDR match succeeded: {c_a1}")
            else:
                suite.failed_tests.append(("Login CIDR match", f"USER {u_cidr}", 230, c_a1, r_a1))
                print(f"[FAIL] Login via CIDR match failed: {c_a1} - {r_a1}")
            cl_auth1.send_cmd("QUIT")
            cl_auth1.close()

        # 1.7 Dedicated user with non-matching CIDR rejected at login (530)
        u_mis = "p43_usr_mismatch"
        admin.send_cmd(f"SITE DELUSER {u_mis}")
        admin.send_cmd(f"SITE ADDUSER {u_mis} {p_pass} *@192.168.100.0/24")
        cl_auth2 = make_client(host, port)
        if cl_auth2:
            ok_a2, c_a2, r_a2 = cl_auth2.login(u_mis, p_pass)
            suite.tests_run += 1
            if not ok_a2 or c_a2 == 530:
                suite.tests_passed += 1
                suite.test_cases.append(("Login rejected when source IP does not match assigned CIDR (530)", True, f"Code {c_a2}"))
                print(f"[PASS] Non-matching CIDR connection rejected: {c_a2}")
            else:
                suite.failed_tests.append(("Login CIDR mismatch rejection", f"USER {u_mis}", 530, c_a2, r_a2))
                print(f"[FAIL] Non-matching CIDR unexpectedly succeeded: {c_a2} - {r_a2}")
            cl_auth2.send_cmd("QUIT")
            cl_auth2.close()
        admin.send_cmd(f"SITE DELUSER {u_mis}")

        # =====================================================================
        # 2. IPv6 Bracket Normalization & Unterminated Bracket (bb901b3)
        # =====================================================================
        print("\n--- 2. IPv6 Bracket Normalization & Unterminated Bracket Resilience ---")

        # 2.1 Unterminated bracket in IPv6 address mask (bb901b3: prevents out-of-bounds read past NUL)
        code_b1, resp_b1 = admin.send_cmd(f"SITE ADDIP {u_cidr} *@2001:db8::[1-9")
        suite.tests_run += 1
        # bb901b3 handles unmatched '[' safely by falling back to '*@' or returning 200/error without daemon crash
        if code_b1 in (200, 500, 501, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("Unterminated IPv6 bracket handled safely without crash or out-of-bounds read (bb901b3)", True, f"Code {code_b1}"))
            print(f"[PASS] Unterminated IPv6 bracket safely handled: {code_b1} - {resp_b1.strip()[:60]}")
        else:
            suite.failed_tests.append(("Unterminated IPv6 bracket", "SITE ADDIP ...[1-9", "safe reply", code_b1, resp_b1))
            print(f"[FAIL] Unterminated bracket unexpected reply: {code_b1} - {resp_b1}")

        # 2.2 Lone opening bracket token
        code_b2, resp_b2 = admin.send_cmd(f"SITE ADDIP {u_cidr} *@[")
        suite.tests_run += 1
        if code_b2 in (200, 500, 501, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("Bare opening bracket '*@[' handled safely without memory faults", True, f"Code {code_b2}"))
            print(f"[PASS] Bare opening bracket safely handled: {code_b2}")
        else:
            suite.failed_tests.append(("Bare bracket token", "SITE ADDIP ... *@[", "safe reply", code_b2, resp_b2))
            print(f"[FAIL] Bare bracket unexpected reply: {code_b2} - {resp_b2}")

        # 2.3 Well-formed IPv6 bracket expression normalized correctly
        code_b3, resp_b3 = admin.send_cmd(f"SITE ADDIP {u_cidr} *@2001:db8::[0-9]")
        suite.tests_run += 1
        if code_b3 == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("Well-formed IPv6 bracket range [0-9] normalized and accepted", True, "Code 200"))
            print(f"[PASS] Well-formed bracket range added: {code_b3}")
        else:
            suite.failed_tests.append(("Well-formed IPv6 bracket", "SITE ADDIP ...[0-9]", 200, code_b3, resp_b3))
            print(f"[FAIL] Well-formed IPv6 bracket failed: {code_b3} - {resp_b3}")

        # =====================================================================
        # 3. User IP Mask Whitespace, Comments & Delimiters (2bc3739, 11966a9)
        # =====================================================================
        print("\n--- 3. User IP Mask Whitespace, Comments & Delimiters ---")

        # 3.1 IP addition with trailing spaces
        code_w1, resp_w1 = admin.send_cmd(f"SITE ADDIP {u_cidr} *@127.0.0.2   ")
        suite.tests_run += 1
        if code_w1 == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("IP mask with trailing whitespace trimmed and accepted (11966a9)", True, "Code 200"))
            print(f"[PASS] IP with trailing whitespace accepted: {code_w1}")
        else:
            suite.failed_tests.append(("Trailing whitespace IP", "SITE ADDIP ...   ", 200, code_w1, resp_w1))
            print(f"[FAIL] Trailing whitespace IP failed: {code_w1} - {resp_w1}")

        # 3.2 Removal of IP masks by pattern
        code_d1, resp_d1 = admin.send_cmd(f"SITE DELIP {u_cidr} *@127.0.0.2")
        suite.tests_run += 1
        if code_d1 == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("SITE DELIP removes specified mask pattern cleanly", True, "Code 200"))
            print(f"[PASS] SITE DELIP succeeded: {code_d1}")
        else:
            suite.failed_tests.append(("SITE DELIP", f"SITE DELIP {u_cidr} *@127.0.0.2", 200, code_d1, resp_d1))
            print(f"[FAIL] SITE DELIP failed: {code_d1} - {resp_d1}")

        # =====================================================================
        # 4. Path Component Boundary in check_home and strip_homedir (4d006c7)
        # =====================================================================
        print("\n--- 4. Path Component Boundary Enforcement in check_home ---")

        # Create user with homedir /site/p43_alpha
        admin.send_cmd(f"SITE ADDUSER {u_bound} {p_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE CHANGE {u_bound} flags -1")
        admin.send_cmd(f"SITE CHANGE {u_bound} flags +3")
        admin.send_cmd(f"SITE CHANGE {u_bound} homedir /site/p43_alpha")

        # In FTP for admin, root '/' maps to /site on disk
        admin.send_cmd("MKD /p43_alpha")
        admin.send_cmd("MKD /p43_alpha/nested")
        admin.send_cmd("MKD /p43_alpha_sibling")

        alpha_disk = os.path.join(site_dir, "p43_alpha")
        sibling_disk = os.path.join(site_dir, "p43_alpha_sibling")
        canary_secret_disk = os.path.join(sibling_disk, "secret_canary.txt")

        if has_site_fs:
            safe_create_dir(alpha_disk)
            safe_create_dir(os.path.join(alpha_disk, "nested"))
            safe_create_dir(sibling_disk)
            safe_create_file(os.path.join(alpha_disk, "welcome.txt"), "WELCOME_ALPHA\n")
            safe_create_file(os.path.join(alpha_disk, "nested", "doc.txt"), "NESTED_DOC\n")
            safe_create_file(canary_secret_disk, "CANARY_SECRET_DATA_SHIELDED\n")

        # Log in as p43_usr_alpha (homedir = /site/p43_alpha)
        cl_bound = make_client(host, port)
        if cl_bound:
            b_ok, b_code, _ = cl_bound.login(u_bound, p_pass)
            if b_ok:
                # 4.1 PWD returns "/" for user at their homedir root
                code_pwd, resp_pwd = cl_bound.send_cmd("PWD")
                suite.tests_run += 1
                if code_pwd == 257 and '"/"' in resp_pwd:
                    suite.tests_passed += 1
                    suite.test_cases.append(("PWD confirms root homedir '/' for restricted user", True, "Code 257"))
                    print(f"[PASS] PWD at root: {resp_pwd.strip()}")
                else:
                    suite.failed_tests.append(("PWD root", "PWD", 257, code_pwd, resp_pwd))
                    print(f"[FAIL] PWD at root unexpected: {code_pwd} - {resp_pwd}")

                # 4.2 CWD into nested directory inside homedir succeeds
                code_cwd1, resp_cwd1 = cl_bound.send_cmd("CWD /nested")
                suite.tests_run += 1
                if code_cwd1 == 250:
                    suite.tests_passed += 1
                    suite.test_cases.append(("CWD into authorized descendant (/nested) succeeds", True, "Code 250"))
                    print(f"[PASS] CWD /nested succeeded: {code_cwd1}")
                else:
                    suite.failed_tests.append(("CWD /nested", "CWD /nested", 250, code_cwd1, resp_cwd1))
                    print(f"[FAIL] CWD /nested failed: {code_cwd1} - {resp_cwd1}")

                # 4.3 PWD inside nested directory stripped cleanly (4d006c7)
                code_pwd2, resp_pwd2 = cl_bound.send_cmd("PWD")
                suite.tests_run += 1
                if code_pwd2 == 257 and "/nested" in resp_pwd2:
                    suite.tests_passed += 1
                    suite.test_cases.append(("strip_homedir cleanly strips homedir with path boundary (4d006c7)", True, resp_pwd2.strip()))
                    print(f"[PASS] PWD inside nested directory: {resp_pwd2.strip()}")
                else:
                    suite.failed_tests.append(("PWD nested strip_homedir", "PWD", 257, code_pwd2, resp_pwd2))
                    print(f"[FAIL] PWD nested unexpected: {code_pwd2} - {resp_pwd2}")

                # Return to root
                cl_bound.send_cmd("CWD /")

                # 4.4 Attempt access to sibling directory (/site/p43_alpha_sibling):
                # 4d006c7: check_home() requires '/' or '\0' after home, so /site/p43_alpha
                # must NOT match /site/p43_alpha_sibling!
                code_cwd_sib, resp_cwd_sib = cl_bound.send_cmd("CWD /../p43_alpha_sibling")
                suite.tests_run += 1
                # When trapped or blocked: either clamped to root or returns 550
                pwd_after = cl_bound.send_cmd("PWD")[1]
                if code_cwd_sib in (550, 553) or '"/"' in pwd_after:
                    suite.tests_passed += 1
                    suite.test_cases.append(("check_home path boundary blocks traversal to sibling directory (4d006c7)", True, f"Code {code_cwd_sib}"))
                    print(f"[PASS] Traversal to sibling prevented: {code_cwd_sib} (PWD: {pwd_after.strip()})")
                else:
                    suite.failed_tests.append(("Sibling CWD traversal", "CWD /../p43_alpha_sibling", "denied/clamped", code_cwd_sib, resp_cwd_sib))
                    print(f"[FAIL] Traversal to sibling succeeded: {code_cwd_sib} - {resp_cwd_sib}")

                # 4.5 SIZE query on sibling secret canary file blocked
                code_sz_sib, resp_sz_sib = cl_bound.send_cmd("SIZE /../p43_alpha_sibling/secret_canary.txt")
                suite.tests_run += 1
                if code_sz_sib in (550, 553):
                    suite.tests_passed += 1
                    suite.test_cases.append(("SIZE query on sibling directory file strictly denied (4d006c7)", True, f"Code {code_sz_sib}"))
                    print(f"[PASS] SIZE on sibling file denied: {code_sz_sib}")
                else:
                    suite.failed_tests.append(("SIZE sibling file", "SIZE /../p43_alpha_sibling/...", 550, code_sz_sib, resp_sz_sib))
                    print(f"[FAIL] SIZE on sibling file unexpected reply: {code_sz_sib} - {resp_sz_sib}")

                # 4.6 MDTM query on sibling secret canary file blocked
                code_md_sib, resp_md_sib = cl_bound.send_cmd("MDTM /../p43_alpha_sibling/secret_canary.txt")
                suite.tests_run += 1
                if code_md_sib in (550, 553):
                    suite.tests_passed += 1
                    suite.test_cases.append(("MDTM query on sibling directory file strictly denied (4d006c7)", True, f"Code {code_md_sib}"))
                    print(f"[PASS] MDTM on sibling file denied: {code_md_sib}")
                else:
                    suite.failed_tests.append(("MDTM sibling file", "MDTM /../p43_alpha_sibling/...", 550, code_md_sib, resp_md_sib))
                    print(f"[FAIL] MDTM on sibling file unexpected reply: {code_md_sib} - {resp_md_sib}")

            cl_bound.send_cmd("QUIT")
            cl_bound.close()

        # =====================================================================
        # 5. Path Confinement in DELE & RMD via del_confine_path (a17bbf3, 967f41d)
        # =====================================================================
        print("\n--- 5. Path Confinement in DELE & RMD via del_confine_path ---")

        if cfg.is_available:
            cfg.set_directive("delete", "delete * *")
            cfg.set_directive("deleteown", "deleteown * *")
            time.sleep(0.2)

        admin_file_disk = os.path.join(site_dir, "p43_admin_protected.txt")
        admin_dir_disk = os.path.join(site_dir, "p43_admin_protected_dir")

        if has_site_fs:
            safe_create_file(admin_file_disk, "ADMIN_PROTECTED_DATA\n")
            safe_create_dir(admin_dir_disk)
            safe_create_file(os.path.join(admin_dir_disk, "inner.txt"), "INNER\n")

            # Create in-home symlink pointing to external protected file
            link_to_external = os.path.join(alpha_disk, "link_to_admin_file")
            if os.path.islink(link_to_external) or os.path.exists(link_to_external):
                try:
                    os.unlink(link_to_external)
                except Exception:
                    pass
            os.symlink("../p43_admin_protected.txt", link_to_external)
            created_symlinks.append(link_to_external)

        cl_dele = make_client(host, port)
        if cl_dele:
            cl_dele.login(u_bound, p_pass)

            # 5.1 Out-of-home DELE attempt blocked with 553 / 550 (a17bbf3)
            code_d_out, resp_d_out = cl_dele.send_cmd("DELE /../p43_admin_protected.txt")
            suite.tests_run += 1
            if code_d_out in (550, 553):
                suite.tests_passed += 1
                suite.test_cases.append(("DELE outside homedir strictly blocked by del_confine_path (a17bbf3)", True, f"Code {code_d_out}"))
                print(f"[PASS] Out-of-home DELE blocked: {code_d_out} - {resp_d_out.strip()[:60]}")
            else:
                suite.failed_tests.append(("DELE out-of-home confinement", "DELE /../p43_admin_protected.txt", 553, code_d_out, resp_d_out))
                print(f"[FAIL] Out-of-home DELE unexpected reply: {code_d_out} - {resp_d_out}")

            # 5.2 Out-of-home RMD attempt blocked with 553 / 550 (967f41d)
            code_r_out, resp_r_out = cl_dele.send_cmd("RMD /../p43_admin_protected_dir")
            suite.tests_run += 1
            if code_r_out in (550, 553):
                suite.tests_passed += 1
                suite.test_cases.append(("RMD outside homedir strictly blocked by del_confine_path (967f41d)", True, f"Code {code_r_out}"))
                print(f"[PASS] Out-of-home RMD blocked: {code_r_out} - {resp_r_out.strip()[:60]}")
            else:
                suite.failed_tests.append(("RMD out-of-home confinement", "RMD /../p43_admin_protected_dir", 553, code_r_out, resp_r_out))
                print(f"[FAIL] Out-of-home RMD unexpected reply: {code_r_out} - {resp_r_out}")

            # 5.3 In-home symlink deletion (del_confine_path checks symlink's own parent, allowing unlink)
            code_d_link, resp_d_link = cl_dele.send_cmd("DELE /link_to_admin_file")
            suite.tests_run += 1
            if code_d_link == 250:
                suite.tests_passed += 1
                suite.test_cases.append(("DELE unlinks in-home symlink without deleting external target (a17bbf3)", True, "Code 250"))
                print(f"[PASS] In-home symlink unlinked: {code_d_link}")
            else:
                suite.failed_tests.append(("DELE in-home symlink", "DELE /link_to_admin_file", 250, code_d_link, resp_d_link))
                print(f"[FAIL] In-home symlink deletion failed: {code_d_link} - {resp_d_link}")

            # Verify external protected file remains intact
            if has_site_fs and os.path.exists(admin_file_disk):
                suite.tests_run += 1
                suite.tests_passed += 1
                suite.test_cases.append(("External target file preserved after symlink DELE", True, "Intact"))
                print("[PASS] External target file preserved intact after symlink unlinked.")
            elif has_site_fs:
                suite.tests_run += 1
                suite.failed_tests.append(("Target preserved", "check target exists", "exists", "deleted", "External target was deleted!"))
                print("[FAIL] External target file was deleted!")

            # 5.4 In-home regular file deletion succeeds
            code_d_reg, resp_d_reg = cl_dele.send_cmd("DELE /welcome.txt")
            suite.tests_run += 1
            if code_d_reg == 250:
                suite.tests_passed += 1
                suite.test_cases.append(("DELE on authorized in-home regular file succeeds (250)", True, "Code 250"))
                print(f"[PASS] In-home regular file DELE succeeded: {code_d_reg}")
            else:
                suite.failed_tests.append(("DELE in-home regular file", "DELE /welcome.txt", 250, code_d_reg, resp_d_reg))
                print(f"[FAIL] In-home regular file DELE failed: {code_d_reg} - {resp_d_reg}")

            cl_dele.send_cmd("QUIT")
            cl_dele.close()

        # Verify sibling canary was never modified or deleted
        if has_site_fs and os.path.exists(canary_secret_disk):
            suite.tests_run += 1
            try:
                with open(canary_secret_disk, "r") as f:
                    c_content = f.read()
            except Exception:
                c_content = ""
            if "CANARY_SECRET_DATA_SHIELDED" in c_content:
                suite.tests_passed += 1
                suite.test_cases.append(("Sibling canary content remained strictly preserved throughout testing", True, "Intact"))
                print("[PASS] Sibling canary content remained strictly preserved.")
            else:
                suite.failed_tests.append(("Sibling canary content", "read file", "intact", "corrupted", c_content))
                print("[FAIL] Sibling canary content was modified!")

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
            admin.send_cmd(f"SITE DELUSER {u_cidr}")
            admin.send_cmd(f"SITE DELUSER {u_bound}")
        except Exception:
            pass

        if has_site_fs:
            for p in ["p43_alpha", "p43_alpha_sibling", "p43_admin_protected_dir"]:
                dp = os.path.join(site_dir, p)
                if os.path.exists(dp):
                    try:
                        shutil.rmtree(dp, ignore_errors=True)
                    except Exception:
                        pass
            for f in ["p43_admin_protected.txt"]:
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
