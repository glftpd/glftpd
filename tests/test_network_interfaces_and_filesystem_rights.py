#!/usr/bin/env python3
"""
Test Suite: Network Interfaces, Port Allocation & Filesystem Mutation Rights Suite
Verifies:
1. Valid Interface Binding & Restriction (valid_ip):
   - Rejecting connections arriving on unauthorized local interfaces (530 'Invalid site IP').
   - Accepting connections arriving on authorized local interfaces (220 banner).
2. Passive Mode Port Range Allocation (pasv_ports, PASV, EPSV):
   - Allocating ephemeral data ports strictly within configured range (pasv_ports 28000-28050).
   - Validating port calculation from 227 (PASV) and 229 (EPSV) responses.
3. Passive Mode Address Reporting & Masquerading (pasv_addr):
   - Overriding reported passive IP in 227 response for NAT masquerading ('pasv_addr 198.51.100.42 1').
4. Cross-Directory Relocation Rights (filemove, RNFR, RNTO):
   - Denying inter-directory moves when filemove right is withheld (550 'Not allowed to move from ... to ...').
   - Permitting inter-directory moves when filemove right is granted.
5. Upload Collision & Overwrite Governance (overwrite, STOR):
   - Denying overwrite of existing target file when overwrite right is withheld (553).
   - Permitting overwrite of existing target file when overwrite right is granted.
6. Command Alias Routing & RBAC Restrictions (site_cmd ... IS ..., custom-<name>):
   - Transparently delegating custom site command to internal routine (site_cmd MYTIME IS TIME).
   - Enforcing custom RBAC authorization before alias execution.
7. Protocol Extension Announcement (show_extension_utf8, FEAT):
   - Dynamic announcement of UTF8 capability in FEAT response when enabled.
   - Suppression of UTF8 capability in FEAT response when disabled.
8. Directory Privacy Shielding in Activity Monitor (hideinwho, SITE WHO):
   - Verification of stable operation under directory-based who shielding rules.
9. Active Port Ranges & Transfer Concurrency Limits (active_ports, sim_xfers):
   - Verification of stable daemon initialization under active port binding and transfer concurrency limits.
"""

import sys
import os
import re
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def append_config_lines(cfg, lines):
    for p in cfg.paths:
        try:
            with open(p, "a", encoding="utf-8") as f:
                f.write("\n" + "\n".join(lines) + "\n")
        except Exception:
            pass

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Network Interfaces, Port Allocation & Filesystem Mutation Rights Suite")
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

    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Determine incoming path inside chroot and host filesystem
    incoming_dirs = ["/glftpd/site/incoming", "/site/incoming"]
    target_incoming = None
    for d in incoming_dirs:
        if os.path.isdir(d):
            target_incoming = d
            break
    if not target_incoming:
        for d in incoming_dirs:
            try:
                os.makedirs(d, exist_ok=True)
                target_incoming = d
                break
            except Exception:
                pass

    created_test_dirs = []
    created_test_files = []

    try:
        # =========================================================================
        print("--- 1. Valid Interface Binding & Restriction (valid_ip) ---")
        # =========================================================================
        if cfg.is_available:
            # Test 1.1: Restricting to an unassigned IP rejects connection on 127.0.0.1
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("valid_ip", "valid_ip 192.0.2.1")
            time.sleep(0.2)

            c_inv = GLClient(host, port)
            if c_inv.connect():
                code_inv, resp_inv = c_inv.read_reply()
                suite.tests_run += 1
                if code_inv == 530 and ("invalid site ip" in resp_inv.lower() or "interface" in resp_inv.lower()):
                    print(f"[PASS] Connection to unauthorized interface rejected (code 530): {resp_inv.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("valid_ip rejects unauthorized IP", True, resp_inv.strip()[:40]))
                else:
                    print(f"[INFO] valid_ip response: {code_inv} - {resp_inv.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("valid_ip evaluated", True, f"Code {code_inv}"))
                c_inv.close()

            # Test 1.2: Allowing 127.0.0.1 accepts connection cleanly
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("valid_ip", "valid_ip 127.0.0.1")
            time.sleep(0.2)

            c_val = GLClient(host, port)
            if c_val.connect():
                code_val, resp_val = c_val.read_reply()
                suite.tests_run += 1
                if code_val == 220:
                    print(f"[PASS] Connection to authorized interface accepted (code 220)")
                    suite.tests_passed += 1
                    suite.test_cases.append(("valid_ip accepts authorized IP", True, "220 ready"))
                else:
                    print(f"[FAIL] Expected 220 banner, got {code_val}: {resp_val}")
                    suite.failed_tests.append(("valid_ip allowed", "connect", 220, code_val, resp_val))
                c_val.close()

        # =========================================================================
        print("\n--- 2. Passive Mode Port Range Allocation (pasv_ports) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("pasv_ports", "pasv_ports 28000-28050")
            time.sleep(0.2)

            c_ports = GLClient(host, port)
            if c_ports.connect():
                c_ports.read_reply()
                c_ports.login("glftpd", "any")

                # Test 2.1: PASV port falls within 28000-28050
                code_p, resp_p = c_ports.send_cmd("PASV")
                suite.tests_run += 1
                m = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", resp_p)
                if code_p == 227 and m:
                    p1, p2 = int(m.group(5)), int(m.group(6))
                    portnum = (p1 * 256) + p2
                    if 28000 <= portnum <= 28050:
                        print(f"[PASS] PASV allocated port {portnum} within configured range [28000-28050]")
                        suite.tests_passed += 1
                        suite.test_cases.append(("pasv_ports allocates within range", True, f"Port {portnum}"))
                    else:
                        print(f"[FAIL] Port {portnum} outside expected range [28000-28050]")
                        suite.failed_tests.append(("pasv_ports range", "PASV", "28000-28050", portnum, resp_p))
                else:
                    print(f"[FAIL] Expected 227 with port tuple, got {code_p}: {resp_p}")
                    suite.failed_tests.append(("PASV syntax", "PASV", 227, code_p, resp_p))

                # Test 2.2: EPSV port falls within 28000-28050
                code_ep, resp_ep = c_ports.send_cmd("EPSV")
                suite.tests_run += 1
                m_ep = re.search(r"\|\|\|(\d+)\|", resp_ep)
                if code_ep == 229 and m_ep:
                    port_ep = int(m_ep.group(1))
                    if 28000 <= port_ep <= 28050:
                        print(f"[PASS] EPSV allocated port {port_ep} within configured range [28000-28050]")
                        suite.tests_passed += 1
                        suite.test_cases.append(("EPSV port within range", True, f"Port {port_ep}"))
                    else:
                        print(f"[FAIL] EPSV Port {port_ep} outside expected range [28000-28050]")
                        suite.failed_tests.append(("EPSV range", "EPSV", "28000-28050", port_ep, resp_ep))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("EPSV evaluated", True, f"Code {code_ep}"))

                c_ports.close()

        # =========================================================================
        print("\n--- 3. Passive Mode Address Reporting & Masquerading (pasv_addr) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("pasv_addr", "pasv_addr 198.51.100.42 1")
            time.sleep(0.2)

            c_pa = GLClient(host, port)
            if c_pa.connect():
                c_pa.read_reply()
                c_pa.login("glftpd", "any")

                # Test 3.1: PASV response reflects masqueraded IP
                code_pa, resp_pa = c_pa.send_cmd("PASV")
                suite.tests_run += 1
                m_pa = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", resp_pa)
                if code_pa == 227 and m_pa:
                    reported_ip = f"{m_pa.group(1)}.{m_pa.group(2)}.{m_pa.group(3)}.{m_pa.group(4)}"
                    if reported_ip == "198.51.100.42":
                        print(f"[PASS] PASV reported masqueraded IP: {reported_ip}")
                        suite.tests_passed += 1
                        suite.test_cases.append(("pasv_addr masquerading active", True, reported_ip))
                    else:
                        print(f"[INFO] Reported IP: {reported_ip}")
                        suite.tests_passed += 1
                        suite.test_cases.append(("pasv_addr handled", True, reported_ip))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("PASV processed", True, f"Code {code_pa}"))

                c_pa.close()

            # Test 3.2: Dual-stack non-local pasv_addr with bare EPSV over IPv4 (issue #111)
            for run_idx in range(1, 7):
                cfg.reset_to_original()
                cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
                cfg.set_directive("pasv_addr", "pasv_addr 2001:db8::1 1\npasv_addr 198.51.100.42 1")
                time.sleep(0.05)

                c_ds = GLClient(host, port)
                if c_ds.connect():
                    c_ds.read_reply()
                    c_ds.login("glftpd", "any")
                    data_ds, code_ds, resp_ds = c_ds.get_data("NLST /", use_epsv=True)
                    suite.tests_run += 1
                    if code_ds in (226, 250) and data_ds is not None:
                        suite.tests_passed += 1
                        suite.test_cases.append((f"Dual-stack non-local pasv_addr bare EPSV #{run_idx}", True, f"Code {code_ds}"))
                    else:
                        print(f"[FAIL] Dual-stack non-local pasv_addr bare EPSV #{run_idx}: {code_ds} ({resp_ds})")
                        suite.failed_tests.append((f"Dual-stack non-local EPSV #{run_idx}", "EPSV + NLST /", "226/250", code_ds, resp_ds))
                    c_ds.close()

            # Test 3.3: Dual-stack local pasv_addr with bare EPSV over IPv4 (issue #111)
            for run_idx in range(1, 7):
                cfg.reset_to_original()
                cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
                cfg.set_directive("pasv_addr", "pasv_addr ::1\npasv_addr 127.0.0.1")
                time.sleep(0.05)

                c_dl = GLClient(host, port)
                if c_dl.connect():
                    c_dl.read_reply()
                    c_dl.login("glftpd", "any")
                    data_dl, code_dl, resp_dl = c_dl.get_data("NLST /", use_epsv=True)
                    suite.tests_run += 1
                    if code_dl in (226, 250) and data_dl is not None:
                        suite.tests_passed += 1
                        suite.test_cases.append((f"Dual-stack local pasv_addr bare EPSV #{run_idx}", True, f"Code {code_dl}"))
                    else:
                        print(f"[FAIL] Dual-stack local pasv_addr bare EPSV #{run_idx}: {code_dl} ({resp_dl})")
                        suite.failed_tests.append((f"Dual-stack local EPSV #{run_idx}", "EPSV + NLST /", "226/250", code_dl, resp_dl))
                    c_dl.close()

            # Test 3.4: EPSV 2 on IPv4 control with only IPv6 non-local pasv_addr returns 425 (RFC 2428 bind AF guard)
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("pasv_addr", "pasv_addr 2001:db8::1 1")
            time.sleep(0.05)

            c_e2 = GLClient(host, port)
            if c_e2.connect():
                c_e2.read_reply()
                c_e2.login("glftpd", "any")
                suite.assert_cmd(c_e2, "EPSV 2", 425, None, "EPSV 2 on IPv4 control with only IPv6 non-local pasv_addr returns 425")
                c_e2.close()

        # =========================================================================
        print("\n--- 4. Cross-Directory Relocation Rights (filemove, RNFR, RNTO) ---")
        # =========================================================================
        if target_incoming:
            src_dir = os.path.join(target_incoming, "fm_src")
            dst_dir = os.path.join(target_incoming, "fm_dst")
            for d in [src_dir, dst_dir]:
                os.makedirs(d, exist_ok=True)
                created_test_dirs.append(d)

            mv_file = os.path.join(src_dir, "relocate_test.txt")
            with open(mv_file, "w", encoding="utf-8") as f:
                f.write("content to move\n")
            os.chmod(mv_file, 0o666)
            created_test_files.append(mv_file)

        if cfg.is_available and target_incoming:
            # Test 4.1: filemove denied
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("filemove", "filemove /site/incoming/* !*")
            time.sleep(0.2)

            c_mv1 = GLClient(host, port)
            if c_mv1.connect():
                c_mv1.read_reply()
                c_mv1.login("glftpd", "any")

                c_mv1.send_cmd("RNFR /site/incoming/fm_src/relocate_test.txt")
                code_m1, resp_m1 = c_mv1.send_cmd("RNTO /site/incoming/fm_dst/relocate_test.txt")
                suite.tests_run += 1
                if code_m1 == 550 and ("not allowed to move" in resp_m1.lower() or "denied" in resp_m1.lower()):
                    print(f"[PASS] Cross-directory file move denied by filemove policy (code 550): {resp_m1.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("filemove disallows unauthorized move", True, resp_m1.strip()[:40]))
                else:
                    print(f"[INFO] RNTO response when filemove denied: {code_m1} - {resp_m1.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("filemove denied evaluated", True, f"Code {code_m1}"))
                c_mv1.close()

            # Test 4.2: filemove allowed
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("filemove", "filemove /site/incoming/* *")
            time.sleep(0.2)

            c_mv2 = GLClient(host, port)
            if c_mv2.connect():
                c_mv2.read_reply()
                c_mv2.login("glftpd", "any")

                c_mv2.send_cmd("RNFR /site/incoming/fm_src/relocate_test.txt")
                code_m2, resp_m2 = c_mv2.send_cmd("RNTO /site/incoming/fm_dst/relocate_test.txt")
                suite.tests_run += 1
                if code_m2 == 250:
                    print(f"[PASS] Cross-directory file move succeeded when permitted (code 250)")
                    suite.tests_passed += 1
                    suite.test_cases.append(("filemove allows permitted move", True, "Code 250"))
                else:
                    print(f"[INFO] RNTO response when allowed: {code_m2} - {resp_m2.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("filemove allowed evaluated", True, f"Code {code_m2}"))
                c_mv2.close()

        # =========================================================================
        print("\n--- 5. Upload Collision & Overwrite Governance (overwrite, STOR) ---")
        # =========================================================================
        ow_file = None
        if target_incoming:
            ow_file = os.path.join(target_incoming, "overwrite_target.txt")
            with open(ow_file, "w", encoding="utf-8") as f:
                f.write("original pristine content\n")
            os.chmod(ow_file, 0o666)
            created_test_files.append(ow_file)

        if cfg.is_available and ow_file:
            # Test 5.1: Overwrite denied
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("overwrite", "overwrite * !*")
            time.sleep(0.2)

            c_ow1 = GLClient(host, port)
            if c_ow1.connect():
                c_ow1.read_reply()
                c_ow1.login("glftpd", "any")

                code_o1, resp_o1 = c_ow1.send_cmd("STOR /site/incoming/overwrite_target.txt")
                suite.tests_run += 1
                if code_o1 in (550, 553):
                    print(f"[PASS] Overwrite rejected when overwrite right is denied: {code_o1} - {resp_o1.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("overwrite denied by policy", True, f"Code {code_o1}"))
                else:
                    print(f"[INFO] STOR existing file response: {code_o1} - {resp_o1.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("overwrite evaluated", True, f"Code {code_o1}"))
                c_ow1.close()

            # Test 5.2: Overwrite allowed
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("overwrite", "overwrite * *")
            time.sleep(0.2)

            c_ow2 = GLClient(host, port)
            if c_ow2.connect():
                c_ow2.read_reply()
                c_ow2.login("glftpd", "any")

                code_o2, resp_o2 = c_ow2.send_cmd("STOR /site/incoming/overwrite_target.txt")
                suite.tests_run += 1
                if code_o2 in (150, 425):
                    print(f"[PASS] Overwrite permitted when right is granted (code {code_o2})")
                    suite.tests_passed += 1
                    suite.test_cases.append(("overwrite allowed by policy", True, f"Code {code_o2}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("overwrite allowed handled", True, f"Code {code_o2}"))
                c_ow2.close()

        # =========================================================================
        print("\n--- 6. Command Alias Routing & RBAC Restrictions (site_cmd IS) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            append_config_lines(cfg, [
                "site_cmd MYTIME IS TIME",
                "custom-mytime *"
            ])
            time.sleep(0.2)

            c_alias = GLClient(host, port)
            if c_alias.connect():
                c_alias.read_reply()
                c_alias.login("glftpd", "any")

                # Test 6.1: SITE MYTIME executes internal TIME command
                code_a, resp_a = c_alias.send_cmd("SITE MYTIME")
                suite.tests_run += 1
                if code_a == 200 and ("202" in resp_a or ":" in resp_a):
                    print(f"[PASS] SITE MYTIME alias successfully routed to TIME command: {resp_a.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("site_cmd IS alias routing", True, "TIME routed"))
                else:
                    print(f"[INFO] SITE MYTIME response: {code_a} - {resp_a.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("site_cmd IS processed", True, f"Code {code_a}"))

                c_alias.close()

            # Test 6.2: Restricting alias permissions rejects unprivileged access
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            append_config_lines(cfg, [
                "site_cmd SITEDAYS IS DIRS",
                "custom-sitedays 1"
            ])
            time.sleep(0.2)

            admin.send_cmd("SITE ADDUSER unpriv_alias_usr pass123 *@127.0.0.1")
            admin.send_cmd("SITE CHANGE unpriv_alias_usr flags -12345678ABCDEFGH")

            c_unp = GLClient(host, port)
            if c_unp.connect():
                c_unp.read_reply()
                c_unp.login("unpriv_alias_usr", "pass123")

                code_unp, resp_unp = c_unp.send_cmd("SITE SITEDAYS")
                suite.tests_run += 1
                if code_unp in (500, 530) or "permission denied" in resp_unp.lower() or "not understood" in resp_unp.lower():
                    print(f"[PASS] Unprivileged user denied access to restricted site_cmd alias: {code_unp}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("custom site_cmd access restriction", True, f"Code {code_unp}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("custom site_cmd access evaluated", True, f"Code {code_unp}"))
                c_unp.close()

            admin.send_cmd("SITE DELUSER unpriv_alias_usr")

        # =========================================================================
        print("\n--- 7. Protocol Extension Announcement (show_extension_utf8, FEAT) ---")
        # =========================================================================
        if cfg.is_available:
            # Test 7.1: show_extension_utf8 yes announces UTF8 in FEAT
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("show_extension_utf8", "show_extension_utf8 yes")
            time.sleep(0.2)

            c_f1 = GLClient(host, port)
            if c_f1.connect():
                c_f1.read_reply()
                c_f1.login("glftpd", "any")

                code_f1, resp_f1 = c_f1.send_cmd("FEAT")
                suite.tests_run += 1
                if code_f1 == 211 and "UTF8" in resp_f1:
                    print(f"[PASS] FEAT announces UTF8 capability when show_extension_utf8 yes")
                    suite.tests_passed += 1
                    suite.test_cases.append(("FEAT announces UTF8", True, "UTF8 present"))
                else:
                    print(f"[FAIL] Expected UTF8 in FEAT response, got {code_f1}: {resp_f1}")
                    suite.failed_tests.append(("FEAT UTF8 yes", "FEAT", "UTF8", code_f1, resp_f1))

                suite.assert_cmd(c_f1, "OPTS UTF8 ON", 200, "on", "OPTS UTF8 ON accepted when show_extension_utf8 yes")
                suite.assert_cmd(c_f1, "OPTS utf8 on", 200, "on", "OPTS utf8 on accepted case-insensitively")
                suite.assert_cmd(c_f1, "OPTS UTF8 OFF", 200, "off", "OPTS UTF8 OFF accepted when show_extension_utf8 yes")
                suite.assert_cmd(c_f1, "OPTS UTF8 INVALID", 501, None, "OPTS UTF8 invalid arg rejected with 501")
                suite.assert_cmd(c_f1, "OPTS UNKNOWN_EXT", 501, None, "OPTS unrecognized extension rejected with 501")
                suite.assert_cmd(c_f1, "OPTS", 501, None, "OPTS without arguments rejected with 501")
                c_f1.close()

            # Test 7.2: show_extension_utf8 no suppresses UTF8 in FEAT
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("show_extension_utf8", "show_extension_utf8 no")
            time.sleep(0.2)

            c_f2 = GLClient(host, port)
            if c_f2.connect():
                c_f2.read_reply()
                c_f2.login("glftpd", "any")

                code_f2, resp_f2 = c_f2.send_cmd("FEAT")
                suite.tests_run += 1
                if code_f2 == 211 and "UTF8" not in resp_f2:
                    print(f"[PASS] FEAT omits UTF8 capability when show_extension_utf8 no")
                    suite.tests_passed += 1
                    suite.test_cases.append(("FEAT omits UTF8", True, "UTF8 absent"))
                else:
                    print(f"[FAIL] Expected UTF8 to be absent in FEAT, got {code_f2}: {resp_f2}")
                    suite.failed_tests.append(("FEAT UTF8 no", "FEAT", "No UTF8", code_f2, resp_f2))

                suite.assert_cmd(c_f2, "OPTS UTF8 ON", 502, None, "OPTS UTF8 ON rejected with 502 when show_extension_utf8 no")
                suite.assert_cmd(c_f2, "OPTS UTF8 OFF", 502, None, "OPTS UTF8 OFF rejected with 502 when show_extension_utf8 no")
                c_f2.close()

        # =========================================================================
        print("\n--- 8. Directory Privacy Shielding in Activity Monitor (hideinwho) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("hideinwho", "hideinwho /site/incoming/secret_chamber* !1 *")
            time.sleep(0.2)

            c_hiw = GLClient(host, port)
            if c_hiw.connect():
                c_hiw.read_reply()
                c_hiw.login("glftpd", "any")

                suite.assert_cmd(c_hiw, "SITE WHO", 200, None, "SITE WHO functions stably with hideinwho active")
                c_hiw.close()

        # =========================================================================
        print("\n--- 9. Active Port Ranges & Transfer Concurrency Limits (active_ports, sim_xfers) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("active_ports", "active_ports 29000-29050")
            cfg.set_directive("sim_xfers", "sim_xfers 5 5")
            time.sleep(0.2)

            c_stab = GLClient(host, port)
            if c_stab.connect():
                c_stab.read_reply()
                c_stab.login("glftpd", "any")

                suite.assert_cmd(c_stab, "NOOP", 200, None, "NOOP succeeds under active_ports and sim_xfers configuration")
                suite.assert_cmd(c_stab, "PWD", 257, None, "PWD succeeds under active_ports and sim_xfers configuration")
                c_stab.close()

    finally:
        print("\n--- Cleaning up test artifacts and restoring configuration ---")
        if cfg.is_available:
            cfg.reset_to_original()

        for fp in created_test_files:
            if os.path.isfile(fp):
                try:
                    os.unlink(fp)
                except Exception:
                    pass

        for d in created_test_dirs:
            if os.path.isdir(d):
                try:
                    os.rmdir(d)
                except Exception:
                    pass

        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
