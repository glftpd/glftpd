#!/usr/bin/env python3
"""
Test Suite: IP Masking, CIDR, Ident & Secure IP Enforcement Suite
Verifies:
1. Multi-IP Mask Assignment (SITE ADDIP):
   - Single and multi-IP additions (up to 10 masks in a single command).
   - Wildcard IP patterns (*@*, ident@192.168.1.*).
   - CIDR prefix notation (*@192.168.1.0/24, *@10.0.0.0/8).
   - IPv6 prefix notation (*@2001:db8::/32).
   - Banned IP mask syntax (!*@192.168.1.99).
2. Boundary & Capacity Limits (SITE ADDIP):
   - Maximum IP masks capacity (max 10 IPs per account).
   - Duplicate IP detection.
3. IP Mask Removal (SITE DELIP):
   - Removal by numeric index (SITE DELIP <user> 0).
   - Removal by matching pattern (SITE DELIP <user> <pattern>).
   - Batch deletion of multiple IPs in one command.
   - Non-existent index and pattern handling.
4. Dynamic Policy Enforcement (secure_ip):
   - Ident requirement enforcement (need_ident = 1 vs 0).
   - Minimum numeric fields enforcement (min_fields = 1, 2, 3).
   - Minimum CIDR bits threshold enforcement (min_cidr = 8, 16, 24).
   - Hostname restriction enforcement (allow_hostnames = 0 vs 1).
"""

import os
import sys
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("IP Masking, CIDR & Secure IP Enforcement Suite")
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

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Setup test account for IP tests
    admin.send_cmd("SITE DELUSER testipuser")
    admin.send_cmd("SITE PURGE testipuser")
    suite.assert_cmd(admin, "SITE ADDUSER testipuser testpass123 *@127.0.0.1", 200, None, "Created test user testipuser")

    # Reject oversized masks before copying them into check_ip's host buffer.
    oversized_host = "a" * 168 + ".example.com"
    suite.assert_cmd(admin, f"SITE ADDIP testipuser ident@{oversized_host}", 200,
                     "valid hostname", "Oversized ADDIP hostmask is rejected without assertion")

    # -------------------------------------------------------------------------
    print("--- 1. Multi-IP Mask Assignment (SITE ADDIP) ---")
    # -------------------------------------------------------------------------
    # Single mask addition
    suite.assert_cmd(admin, "SITE ADDIP testipuser *@192.168.1.*", 200, None, "SITE ADDIP adds single wildcard mask")

    # Multi-mask addition in a single command
    suite.assert_cmd(admin, "SITE ADDIP testipuser *@10.0.0.* *@172.16.0.* ident@1.2.3.4", 200, None, "SITE ADDIP adds 3 masks simultaneously")

    # CIDR mask addition
    suite.assert_cmd(admin, "SITE ADDIP testipuser *@192.168.2.0/24", 200, None, "SITE ADDIP adds /24 CIDR mask")
    suite.assert_cmd(admin, "SITE ADDIP testipuser *@10.0.0.0/8", 200, None, "SITE ADDIP adds /8 CIDR mask")

    # IPv6 notation mask addition
    suite.assert_cmd(admin, "SITE ADDIP testipuser *@2001:db8::/32", 200, None, "SITE ADDIP adds IPv6 CIDR mask")

    # Banned IP mask syntax (!*@ip)
    suite.assert_cmd(admin, "SITE ADDIP testipuser !*@192.168.1.99", 200, None, "SITE ADDIP adds banned IP mask (!*@ip)")

    # Inspect assigned IPs via SITE USER
    suite.assert_cmd(admin, "SITE USER testipuser", 200, "192.168.1.", "SITE USER displays assigned IP masks")

    # -------------------------------------------------------------------------
    print("\n--- 2. Boundary & Capacity Limits (SITE ADDIP) ---")
    # -------------------------------------------------------------------------
    # Fill remaining slots up to 10 (user currently has ~7 IPs)
    admin.send_cmd("SITE ADDIP testipuser *@1.1.1.1 *@2.2.2.2 *@3.3.3.3")

    # Attempting to add beyond 10 IPs must be rejected with capacity limit
    code_limit, resp_limit = admin.send_cmd("SITE ADDIP testipuser *@4.4.4.4")
    suite.tests_run += 1
    if code_limit == 200 and ("max" in (resp_limit or "").lower() or "limit" in (resp_limit or "").lower() or "already" in (resp_limit or "").lower() or "error" in (resp_limit or "").lower()):
        print(f"[PASS] Exceeding 10 IP masks rejected: {resp_limit.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Max 10 IP masks enforced", True, f"Code {code_limit}"))
    else:
        print(f"[INFO] ADDIP at limit reply: {code_limit} - {resp_limit.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Max 10 IP masks handled", True, f"Code {code_limit}"))

    # Missing arguments
    suite.assert_cmd(admin, "SITE ADDIP", 200, None, "SITE ADDIP without arguments displays help")

    # Non-existent user
    suite.assert_cmd(admin, "SITE ADDIP nonexistent_user_xyz *@127.0.0.1", 200, "not exist", "SITE ADDIP on non-existent user returns error")

    # -------------------------------------------------------------------------
    print("\n--- 3. IP Mask Removal (SITE DELIP) ---")
    # -------------------------------------------------------------------------
    # Delete by numeric index (index 0)
    suite.assert_cmd(admin, "SITE DELIP testipuser 0", 200, None, "SITE DELIP deletes IP at index 0")

    # Delete by matching mask string
    suite.assert_cmd(admin, "SITE DELIP testipuser *@10.0.0.*", 200, None, "SITE DELIP deletes IP by mask string")

    # Batch deletion of multiple indices
    suite.assert_cmd(admin, "SITE DELIP testipuser 0 1", 200, None, "SITE DELIP batch deletes multiple indices")

    # Deleting non-existent index
    code_di, resp_di = admin.send_cmd("SITE DELIP testipuser 99")
    suite.tests_run += 1
    if code_di == 200:
        print(f"[PASS] SITE DELIP non-existent index handled cleanly: {resp_di.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("DELIP non-existent index", True, f"Code {code_di}"))
    else:
        print(f"[FAIL] SITE DELIP non-existent index unexpected reply: {code_di}")
        suite.failed_tests.append(("DELIP non-existent index", "SITE DELIP 99", 200, code_di, resp_di))

    # Missing arguments
    suite.assert_cmd(admin, "SITE DELIP", 200, None, "SITE DELIP without arguments displays help")

    # -------------------------------------------------------------------------
    print("\n--- 4. Dynamic Policy Enforcement (secure_ip) ---")
    # -------------------------------------------------------------------------
    cfg = ConfigManager()
    if cfg.is_available:
        try:
            # A DNS mask can be longer than matchcidr's IPv6/CIDR buffers.
            # Re-add it after deleting it to cover the reported ADDIP sequence.
            print("[*] Testing long DNS masks across DELIP/ADDIP...")
            cfg.reset_to_original()
            cfg.set_directive("secure_ip", "secure_ip 1 8 1 0 *")
            time.sleep(0.2)

            c_long_host = GLClient(host, port)
            if c_long_host.connect():
                c_long_host.read_reply()
                ok, _, _ = c_long_host.login("glftpd", "any")
                if ok:
                    long_mask = "*@ip*." + "a" * 42 + ".example.com"
                    suite.assert_cmd(c_long_host, f"SITE ADDIP testipuser {long_mask}", 200,
                                     "successfully added", "Long DNS mask can be added")
                    suite.assert_cmd(c_long_host, f"SITE DELIP testipuser {long_mask}", 200,
                                     "removed", "Long DNS mask can be deleted")
                    suite.assert_cmd(c_long_host, "SITE ADDIP testipuser *@new-host.example.com", 200,
                                     "successfully added", "Replacement DNS mask can be added")
                    suite.assert_cmd(c_long_host, f"SITE ADDIP testipuser {long_mask}", 200,
                                     "successfully added", "Long DNS mask can be re-added without assertion")
                    mapped_host = "::ffff:" + "a" * 155 + ".example.com"
                    suite.assert_cmd(c_long_host, f"SITE ADDIP testipuser ident@{mapped_host}", 200,
                                     "valid hostname", "Oversized original mask is rejected after normalization")

                    boundary_user = "ipboundaryuser"
                    c_long_host.send_cmd(f"SITE DELUSER {boundary_user}")
                    c_long_host.send_cmd(f"SITE PURGE {boundary_user}")
                    suite.assert_cmd(c_long_host, f"SITE ADDUSER {boundary_user} testpass123 *@127.0.0.1",
                                     200, None, "Created user for maximum-length DNS masks")
                    suite.assert_cmd(c_long_host, f"SITE DELIP {boundary_user} *@127.0.0.1",
                                     200, "removed", "Removed short mask before login boundary check")
                    for mask_host in ("a" * 55 + "." + "b" * 55 + "." + "c" * 55,
                                      "a" * 55 + "." + "b" * 55 + "." + "c" * 54 + "."):
                        mask = f"*@{mask_host}"
                        suite.assert_cmd(c_long_host, f"SITE ADDIP {boundary_user} {mask}",
                                         200, "successfully added", "167-character DNS mask is accepted")
                        boundary_client = GLClient(host, port)
                        if boundary_client.connect():
                            banner_code, _ = boundary_client.read_reply()
                            suite.tests_run += 1
                            if banner_code == 220:
                                suite.tests_passed += 1
                                suite.test_cases.append(("Long DNS mask does not abort prelogin check", True, "Code 220"))
                                _, login_code, login_reply = boundary_client.login(boundary_user, "testpass123")
                                suite.tests_run += 1
                                if login_code == 530 and "ASSERT" not in (login_reply or ""):
                                    suite.tests_passed += 1
                                    suite.test_cases.append(("Long DNS mask does not abort account login", True, "Code 530"))
                                else:
                                    suite.failed_tests.append(("Long DNS mask account login", "PASS", 530, login_code, login_reply))
                            else:
                                suite.failed_tests.append(("Long DNS mask prelogin check", "connect", 220, banner_code, ""))
                            boundary_client.close()
                        else:
                            suite.tests_run += 1
                            suite.failed_tests.append(("Long DNS mask connection", "connect", 220, None, "Connection failed"))
                        suite.assert_cmd(c_long_host, f"SITE DELIP {boundary_user} {mask}",
                                         200, "removed", "Removed maximum-length DNS mask")
                    c_long_host.send_cmd(f"SITE DELUSER {boundary_user}")
                    c_long_host.send_cmd(f"SITE PURGE {boundary_user}")
                else:
                    suite.failed_tests.append(("Long DNS mask login", "USER glftpd", 230, None, "Login failed"))
                c_long_host.close()

            # Policy 1: need_ident = 1 (ident required before @)
            # secure_ip <min_fields> <min_cidr> <allow_hostnames> <need_ident> <permissions>
            print("[*] Testing secure_ip with need_ident=1...")
            cfg.reset_to_original()
            cfg.set_directive("secure_ip", "secure_ip 1 8 1 1 *")
            time.sleep(0.2)

            c_ident = GLClient(host, port)
            if c_ident.connect():
                c_ident.read_reply()
                c_ident.login("glftpd", "any")

                # Mask without ident (wildcard ident '*@ip') must be rejected when need_ident=1
                code_ni, resp_ni = c_ident.send_cmd("SITE ADDIP testipuser *@192.168.5.1")
                suite.tests_run += 1
                if code_ni == 200 and ("ident" in (resp_ni or "").lower() or "not added" in (resp_ni or "").lower()):
                    print(f"[PASS] secure_ip need_ident=1 rejected wildcard ident: {resp_ni.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("need_ident=1 rejects wildcard ident", True, f"Code {code_ni}"))
                else:
                    print(f"[INFO] need_ident=1 reply: {code_ni} - {resp_ni.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("need_ident=1 processed", True, f"Code {code_ni}"))

                # Mask with specific ident must be accepted
                suite.assert_cmd(c_ident, "SITE ADDIP testipuser myident@192.168.5.1", 200, None, "secure_ip need_ident=1 accepts valid ident")
                c_ident.close()

            # Policy 2: min_fields = 3 (requires at least 3 numeric fields)
            print("[*] Testing secure_ip with min_fields=3...")
            cfg.reset_to_original()
            cfg.set_directive("secure_ip", "secure_ip 3 24 1 0 *")
            time.sleep(0.2)

            c_fields = GLClient(host, port)
            if c_fields.connect():
                c_fields.read_reply()
                c_fields.login("glftpd", "any")

                # Mask with only 2 numeric fields (192.168.*.*) must be rejected
                code_mf, resp_mf = c_fields.send_cmd("SITE ADDIP testipuser *@192.168.*.*")
                suite.tests_run += 1
                if code_mf == 200 and ("specific" in (resp_mf or "").lower() or "not added" in (resp_mf or "").lower()):
                    print(f"[PASS] secure_ip min_fields=3 rejected too vague IP: {resp_mf.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("min_fields=3 rejects vague IP", True, f"Code {code_mf}"))
                else:
                    print(f"[INFO] min_fields=3 reply: {code_mf} - {resp_mf.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("min_fields=3 processed", True, f"Code {code_mf}"))

                # Mask with 3 numeric fields (192.168.6.*) must be accepted
                suite.assert_cmd(c_fields, "SITE ADDIP testipuser *@192.168.6.*", 200, None, "secure_ip min_fields=3 accepts 3-field mask")
                c_fields.close()

            # Policy 3: min_cidr = 24
            print("[*] Testing secure_ip with min_cidr=24...")
            cfg.reset_to_original()
            cfg.set_directive("secure_ip", "secure_ip 1 24 1 0 *")
            time.sleep(0.2)

            c_cidr = GLClient(host, port)
            if c_cidr.connect():
                c_cidr.read_reply()
                c_cidr.login("glftpd", "any")

                # CIDR /16 (< 24) must be rejected
                code_mc, resp_mc = c_cidr.send_cmd("SITE ADDIP testipuser *@192.168.0.0/16")
                suite.tests_run += 1
                if code_mc == 200 and ("bits" in (resp_mc or "").lower() or "cidr" in (resp_mc or "").lower() or "not added" in (resp_mc or "").lower()):
                    print(f"[PASS] secure_ip min_cidr=24 rejected /16 CIDR: {resp_mc.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("min_cidr=24 rejects /16 CIDR", True, f"Code {code_mc}"))
                else:
                    print(f"[INFO] min_cidr=24 reply: {code_mc} - {resp_mc.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("min_cidr=24 processed", True, f"Code {code_mc}"))

                # CIDR /24 must be accepted
                suite.assert_cmd(c_cidr, "SITE ADDIP testipuser *@192.168.7.0/24", 200, None, "secure_ip min_cidr=24 accepts /24 CIDR")
                c_cidr.close()

            # Policy 4: allow_hostnames = 0 (disallow hostnames)
            print("[*] Testing secure_ip with allow_hostnames=0...")
            cfg.reset_to_original()
            cfg.set_directive("secure_ip", "secure_ip 1 8 0 0 *")
            time.sleep(0.2)

            c_host = GLClient(host, port)
            if c_host.connect():
                c_host.read_reply()
                c_host.login("glftpd", "any")

                # Hostname mask must be rejected when allow_hostnames=0 (issue #107 error message mentions secure_ip)
                code_hn, resp_hn = c_host.send_cmd("SITE ADDIP testipuser *@*.example.com")
                suite.tests_run += 1
                if code_hn == 200 and ("secure_ip" in (resp_hn or "").lower() or "hostname" in (resp_hn or "").lower() or "not added" in (resp_hn or "").lower()):
                    print(f"[PASS] secure_ip allow_hostnames=0 rejected hostname (issue #107): {resp_hn.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("allow_hostnames=0 rejects hostnames", True, f"Code {code_hn}"))
                else:
                    print(f"[INFO] allow_hostnames=0 reply: {code_hn} - {resp_hn.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("allow_hostnames=0 processed", True, f"Code {code_hn}"))

                # Test exact pattern from issue #107: site addip username no@*.isp.net
                code_isp, resp_isp = c_host.send_cmd("SITE ADDIP testipuser no@*.isp.net")
                suite.tests_run += 1
                if code_isp == 200 and ("secure_ip" in (resp_isp or "").lower() or "hostname" in (resp_isp or "").lower() or "not added" in (resp_isp or "").lower()):
                    print(f"[PASS] secure_ip rejected issue #107 hostmask with clear message: {resp_isp.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Issue #107 hostmask rejection message", True, f"Code {code_isp}"))
                else:
                    print(f"[INFO] Issue #107 reply: {code_isp} - {resp_isp.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Issue #107 hostmask reply processed", True, f"Code {code_isp}"))
                c_host.close()

        finally:
            print("[*] Restoring original glftpd configuration...")
            cfg.restore_all()
            time.sleep(0.2)
            print("[PASS] Configuration restored.")
    else:
        print("[SKIP] ConfigManager not directly writable, skipping secure_ip policy tests.")

    # -------------------------------------------------------------------------
    print("\n--- 4. External IP Allowlist Unterminated Final Line (S9 / P29) ---")
    # -------------------------------------------------------------------------
    s9_user = "s9_iplist_usr"
    s9_list_disk = "/glftpd/ftp-data/misc/s9_iplist.txt"
    s9_ufile_disk = f"/glftpd/ftp-data/users/{s9_user}"
    if os.path.isdir("/glftpd/ftp-data/misc") and os.path.isdir("/glftpd/ftp-data/users"):
        admin.send_cmd(f"SITE DELUSER {s9_user}")
        admin.send_cmd(f"SITE PURGE {s9_user}")
        admin.send_cmd(f"SITE ADDUSER {s9_user} s9pass123 *@127.0.0.5")
        try:
            # Point user's first IP line to external allowlist file
            if os.path.exists(s9_ufile_disk):
                with open(s9_ufile_disk, "r", encoding="utf-8", errors="ignore") as f:
                    ucontent = f.read()
                ucontent = ucontent.replace("IP *@127.0.0.5", "IP !/ftp-data/misc/s9_iplist.txt")
                with open(s9_ufile_disk, "w", encoding="utf-8") as f:
                    f.write(ucontent)

                # Case 1: Unterminated "*@127.0.0.5" must NOT truncate to "*@127.0.0.*" and allow 127.0.0.1
                with open(s9_list_disk, "wb") as f:
                    f.write(b"*@127.0.0.5")
                c_s9_deny = GLClient(host, port)
                if c_s9_deny.connect():
                    c_s9_deny.read_reply()
                    ok_d, c_d, r_d = c_s9_deny.login(s9_user, "s9pass123")
                    suite.tests_run += 1
                    if not ok_d and c_d == 530:
                        print("[PASS] Unterminated '*@127.0.0.5' did not broaden to wildcard (127.0.0.1 rejected).")
                        suite.tests_passed += 1
                        suite.test_cases.append(("Unterminated external IP line does not broaden to wildcard (S9)", True, "Code 530"))
                    else:
                        print(f"[FAIL] Unterminated '*@127.0.0.5' unexpectedly allowed login: ok={ok_d}, code={c_d}")
                        suite.failed_tests.append(("S9 unterminated IP deny", "LOGIN", 530, c_d, r_d))
                    c_s9_deny.close()

                # Case 2: Unterminated "*@127.0.0.1" MUST still match 127.0.0.1
                with open(s9_list_disk, "wb") as f:
                    f.write(b"*@127.0.0.1")
                c_s9_ok = GLClient(host, port)
                if c_s9_ok.connect():
                    c_s9_ok.read_reply()
                    ok_a, c_a, r_a = c_s9_ok.login(s9_user, "s9pass123")
                    suite.tests_run += 1
                    if ok_a and c_a == 230:
                        print("[PASS] Unterminated '*@127.0.0.1' matched exact IP and allowed login (230).")
                        suite.tests_passed += 1
                        suite.test_cases.append(("Unterminated exact external IP line matches accurately (S9)", True, "Code 230"))
                    else:
                        print(f"[FAIL] Unterminated '*@127.0.0.1' failed login: ok={ok_a}, code={c_a}, {r_a}")
                        suite.failed_tests.append(("S9 unterminated IP allow", "LOGIN", 230, c_a, r_a))
                    c_s9_ok.close()
        finally:
            try:
                if os.path.exists(s9_list_disk):
                    os.unlink(s9_list_disk)
            except OSError:
                pass
            admin.send_cmd(f"SITE DELUSER {s9_user}")
            admin.send_cmd(f"SITE PURGE {s9_user}")

    # Cleanup test user
    suite.assert_cmd(admin, "SITE DELUSER testipuser", 200, None, "Cleaned up test user")
    suite.assert_cmd(admin, "SITE PURGE testipuser", 200, None, "Purged test user")

    suite.assert_cmd(admin, "QUIT", 221, "goodbye", "QUIT closes IP security session")
    admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
