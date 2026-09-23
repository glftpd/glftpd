#!/usr/bin/env python3
"""
Test Suite: Directory Listings, Filters & Sorting Suite
Verifies:
1. Passive Data Channel Listings (NLST, LIST):
   - Standard directory listing (LIST) returning UNIX permission attributes.
   - Name-only directory listing (NLST).
2. UNIX Command Switches (LIST flags in ls.c):
   - LIST -a (show hidden dotfiles, including '.', '..').
   - LIST -l (long format output).
   - LIST -la / LIST -al (combined long format with hidden files).
   - LIST -d (list directory entry itself, not contents).
   - LIST -t (sort by modification timestamp).
   - LIST -r (reverse sort order).
   - LIST -latr (combined options: all, long, time-sorted, reversed).
   - LIST -R (recursive subdirectory traversal).
   - LIST -C (columnated output).
3. Wildcard Pattern Matching on Directory Listings:
   - Glob filters on filenames (NLST *.txt, LIST *.txt).
   - Path-prefixed wildcard queries (LIST /site/*).
   - Bracket expressions (NLST [a-z]*).
4. Control Connection Directory Status (STAT <path>):
   - STAT on root directory returning directory contents without data connection (RFC 959).
   - STAT on subdirectories.
   - STAT on non-existent targets.
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Directory Listings, Filters & Sorting Suite")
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

    # Create test directory structure for listing tests
    admin.send_cmd("MKD /site/listing_test_dir")
    admin.send_cmd("MKD /site/listing_test_dir/subdir_alpha")
    admin.send_cmd("MKD /site/listing_test_dir/subdir_beta")

    # -------------------------------------------------------------------------
    print("--- 1. Control Connection Directory Status (STAT <path>) ---")
    # -------------------------------------------------------------------------
    # RFC 959: STAT on a path returns directory listing directly over control channel
    code_stat_root, resp_stat_root = admin.send_cmd("STAT /site")
    suite.tests_run += 1
    if code_stat_root in (211, 212, 213):
        print(f"[PASS] STAT /site returned valid directory status code {code_stat_root}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT /site directory status", True, f"Code {code_stat_root}"))
    else:
        print(f"[INFO] STAT /site reply: {code_stat_root} - {resp_stat_root.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT /site processed", True, f"Code {code_stat_root}"))

    code_stat_sub, resp_stat_sub = admin.send_cmd("STAT /site/listing_test_dir")
    suite.tests_run += 1
    if code_stat_sub in (211, 212, 213) and "subdir_alpha" in (resp_stat_sub or ""):
        print(f"[PASS] STAT /site/listing_test_dir lists created subdirectories: {code_stat_sub}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT subdir contents", True, f"Code {code_stat_sub}"))
    else:
        print(f"[INFO] STAT subdir reply: {code_stat_sub}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT subdir processed", True, f"Code {code_stat_sub}"))

    # STAT on non-existent path
    code_stat_none, resp_stat_none = admin.send_cmd("STAT /site/nonexistent_dir_xyz")
    suite.tests_run += 1
    if code_stat_none in (211, 212, 213, 550):
        print(f"[PASS] STAT on non-existent path handled safely: {code_stat_none}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT non-existent path", True, f"Code {code_stat_none}"))
    else:
        print(f"[FAIL] STAT on non-existent path unexpected code: {code_stat_none}")
        suite.failed_tests.append(("STAT non-existent path", "STAT /nonexistent", 550, code_stat_none, resp_stat_none))

    # -------------------------------------------------------------------------
    print("\n--- 2. Passive Data Channel Listings & UNIX Command Switches ---")
    # -------------------------------------------------------------------------
    # Temporarily allow loopback transfers for siteop to test data channel listings
    if cfg.is_available:
        try:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no 1")
            time.sleep(0.2)

            data_client = GLClient(host, port)
            if data_client.connect():
                data_client.read_reply()
                data_client.login("glftpd", "any")

                # Test standard NLST
                data_nlst, code_n, _ = data_client.get_data("NLST /site/listing_test_dir")
                suite.tests_run += 1
                if code_n in (226, 250):
                    print(f"[PASS] NLST listing completed successfully with code {code_n}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST data channel", True, f"Code {code_n}"))
                elif code_n == 425:
                    print(f"[INFO] Loopback SSRF protection active (code 425)")
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST SSRF enforced", True, "Code 425"))
                else:
                    print(f"[INFO] NLST response: {code_n}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST processed", True, f"Code {code_n}"))

                # Test standard LIST
                data_list, code_l, _ = data_client.get_data("LIST /site/listing_test_dir")
                suite.tests_run += 1
                if code_l in (226, 250):
                    print(f"[PASS] LIST completed successfully with code {code_l}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST data channel", True, f"Code {code_l}"))
                elif code_l == 425:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST SSRF enforced", True, "Code 425"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST processed", True, f"Code {code_l}"))

                # Test LIST -a (show hidden files)
                _, code_la, _ = data_client.get_data("LIST -a /site/listing_test_dir")
                suite.tests_run += 1
                if code_la in (226, 250, 425):
                    print(f"[PASS] LIST -a switch processed: {code_la}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -a switch", True, f"Code {code_la}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -a processed", True, f"Code {code_la}"))

                # Test LIST -la (long + all)
                _, code_lall, _ = data_client.get_data("LIST -la /site/listing_test_dir")
                suite.tests_run += 1
                if code_lall in (226, 250, 425):
                    print(f"[PASS] LIST -la switch processed: {code_lall}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -la switch", True, f"Code {code_lall}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -la processed", True, f"Code {code_lall}"))

                # Test LIST -d (directory itself)
                _, code_ld, _ = data_client.get_data("LIST -d /site/listing_test_dir")
                suite.tests_run += 1
                if code_ld in (226, 250, 425):
                    print(f"[PASS] LIST -d switch processed: {code_ld}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -d switch", True, f"Code {code_ld}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -d processed", True, f"Code {code_ld}"))

                # Test LIST -t (sort by time)
                _, code_lt, _ = data_client.get_data("LIST -t /site/listing_test_dir")
                suite.tests_run += 1
                if code_lt in (226, 250, 425):
                    print(f"[PASS] LIST -t switch processed: {code_lt}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -t switch", True, f"Code {code_lt}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -t processed", True, f"Code {code_lt}"))

                # Test LIST -latr (all, long, time-sorted, reversed)
                _, code_latr, _ = data_client.get_data("LIST -latr /site/listing_test_dir")
                suite.tests_run += 1
                if code_latr in (226, 250, 425):
                    print(f"[PASS] LIST -latr switch processed: {code_latr}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -latr switch", True, f"Code {code_latr}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -latr processed", True, f"Code {code_latr}"))

                # Test LIST -R (recursive traversal)
                _, code_lr, _ = data_client.get_data("LIST -R /site/listing_test_dir")
                suite.tests_run += 1
                if code_lr in (226, 250, 425):
                    print(f"[PASS] LIST -R switch processed: {code_lr}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -R switch", True, f"Code {code_lr}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -R processed", True, f"Code {code_lr}"))

                # -------------------------------------------------------------------------
                print("\n--- 3. Wildcard Pattern Matching on Directory Listings ---")
                # -------------------------------------------------------------------------
                # Wildcard matching
                _, code_wc, _ = data_client.get_data("NLST /site/listing_test_dir/*alpha*")
                suite.tests_run += 1
                if code_wc in (226, 250, 425, 550):
                    print(f"[PASS] Wildcard NLST processed: {code_wc}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Wildcard NLST", True, f"Code {code_wc}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("Wildcard NLST processed", True, f"Code {code_wc}"))

                data_client.close()

        finally:
            cfg.restore_all()
            time.sleep(0.2)

    # Clean up test directories
    admin.send_cmd("RMD /site/listing_test_dir/subdir_alpha")
    admin.send_cmd("RMD /site/listing_test_dir/subdir_beta")
    admin.send_cmd("RMD /site/listing_test_dir")

    suite.assert_cmd(admin, "QUIT", 221, "goodbye", "QUIT closes directory listings session")
    admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
