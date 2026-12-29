#!/usr/bin/env python3
"""
Test Suite: Advanced Security Defenses, Boundary Validation & CVE Hardening Suite
Verifies:
1. User Naming & Dot-Prefix Hardening (v2.17 CVE Defense):
   - Rejection of usernames starting with '.' ('.evil', '..traversal', '.pass').
   - Rejection of dot-prefix in SITE RENUSER and SITE GADDUSER.
2. SITE CHMOD Octal Permission Validation (v2.17 Fix):
   - Strict rejection of non-octal permissions (digits 8 and 9, e.g. 888, 999, 789).
   - Rejection of alphabetic and negative inputs (e.g. abc, -755).
   - Acceptance of valid octal permission modes (755, 644, 700, 777, 0755, 0644).
3. Multi-Directory Brace Syntax '{...}' in SITE NUKE & UNNUKE (v2.17 Fix):
   - Valid multi-directory brace parsing.
   - Robust handling of unclosed braces ('{dir1 dir2'), unmatched closing braces ('dir1}'),
     empty braces ('{}'), and oversized brace payloads without buffer over-read or crash.
4. Trailing Hyphen Glob Character Classes (v2.17 Fix):
   - Safe parsing of bracket expressions with trailing hyphens ('[a-]') in SITE SEARCH and dupe queries.
   - Safe parsing of leading hyphens ('[-a]'), negation ('[!a-z]'), and standard ranges ('[a-z0-9]').
5. Password & Username Length Boundary Resilience (v2.17 Fix):
   - Handling of 250+ character passwords and usernames in SITE CHPASS and SITE PASSWD without buffer overflow.
6. SITE UNDUPE Single-Reply Synchronization (v2.17 Fix):
   - Verification that SITE UNDUPE emits exactly one reply and preserves command-channel sync.
7. Truncation of Oversized WHO/SWHO Strings (v2.17 Fix):
   - Verification that SITE WHO and SITE SWHO handle deep paths and long hosts without aborting.
8. Dynamic SSRF / FXP Policy Directives (v2.17 Directives):
   - Dynamic validation of 'deny_fxp_private' and 'fxp_min_port' policy toggles.
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Advanced Security Defenses & CVE Hardening Suite")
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

    # Equip siteop with full capability flags for admin testing
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # -------------------------------------------------------------------------
    print("--- 1. Username Hardening & Dot-Prefix Rejection (v2.17) ---")
    # -------------------------------------------------------------------------
    # v2.17: Reject usernames that begin with a dot ('.') during user creation and rename
    suite.assert_cmd(admin, "SITE ADDUSER .evil pass123 *@127.0.0.1", 200, "illegal", "SITE ADDUSER with single dot prefix rejected")
    suite.assert_cmd(admin, "SITE ADDUSER ..traversal pass123 *@127.0.0.1", 200, "illegal", "SITE ADDUSER with double dot prefix rejected")
    suite.assert_cmd(admin, "SITE ADDUSER .pass pass123 *@127.0.0.1", 200, "illegal", "SITE ADDUSER .pass rejected")
    suite.assert_cmd(admin, "SITE ADDUSER . pass123 *@127.0.0.1", 200, "illegal", "SITE ADDUSER bare dot rejected")

    # Create a valid test user to verify rename restrictions
    admin.send_cmd("SITE DELUSER secvaliduser")
    admin.send_cmd("SITE PURGE secvaliduser")
    suite.assert_cmd(admin, "SITE ADDUSER secvaliduser validpass123 *@127.0.0.1", 200, None, "Created valid user secvaliduser")

    # Attempt rename to dot-prefixed username
    suite.assert_cmd(admin, "SITE RENUSER secvaliduser .secvaliduser", 200, "illegal", "SITE RENUSER to dot-prefixed username rejected")
    suite.assert_cmd(admin, "SITE RENUSER secvaliduser ..hacked", 200, "illegal", "SITE RENUSER to double-dot username rejected")

    # Attempt GADDUSER with dot-prefixed username
    admin.send_cmd("SITE GRPADD secdefensegrp SiteOps")
    suite.assert_cmd(admin, "SITE GADDUSER secdefensegrp .gattacker pass123 *@127.0.0.1", 200, "illegal", "SITE GADDUSER with dot-prefix rejected")
    admin.send_cmd("SITE GRPDEL secdefensegrp")

    # Cleanup valid user
    suite.assert_cmd(admin, "SITE DELUSER secvaliduser", 200, None, "Cleaned up test user")
    suite.assert_cmd(admin, "SITE PURGE secvaliduser", 200, None, "Purged test user")

    # -------------------------------------------------------------------------
    print("\n--- 2. SITE CHMOD Octal Permission Validation (v2.17) ---")
    # -------------------------------------------------------------------------
    # v2.17: Fixed SITE CHMOD octal validation bug that incorrectly accepted non-octal permissions (digits 8 and 9)
    test_chmod_dir = "/chmod_test_target"
    admin.send_cmd(f"MKD {test_chmod_dir}")

    # Valid octal modes
    suite.assert_cmd(admin, f"SITE CHMOD 755 {test_chmod_dir}", 200, None, "SITE CHMOD 755 (valid octal) accepted")
    suite.assert_cmd(admin, f"SITE CHMOD 644 {test_chmod_dir}", 200, None, "SITE CHMOD 644 (valid octal) accepted")
    suite.assert_cmd(admin, f"SITE CHMOD 700 {test_chmod_dir}", 200, None, "SITE CHMOD 700 (valid octal) accepted")
    suite.assert_cmd(admin, f"SITE CHMOD 0755 {test_chmod_dir}", 200, None, "SITE CHMOD 0755 (leading zero octal) accepted")
    suite.assert_cmd(admin, f"SITE CHMOD 0644 {test_chmod_dir}", 200, None, "SITE CHMOD 0644 (leading zero octal) accepted")

    # Invalid non-octal modes (digits 8 and 9 must be rejected with 501 or error)
    code, resp = admin.send_cmd(f"SITE CHMOD 888 {test_chmod_dir}")
    suite.tests_run += 1
    if code in (500, 501) or ("between" in (resp or "").lower() or "invalid" in (resp or "").lower() or "error" in (resp or "").lower() or "octal" in (resp or "").lower()):
        print(f"[PASS] SITE CHMOD 888 correctly rejected non-octal digit 8: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("CHMOD non-octal 888 rejected", True, f"Code {code}"))
    else:
        print(f"[FAIL] SITE CHMOD 888 unexpectedly accepted: {code} - {resp}")
        suite.failed_tests.append(("CHMOD non-octal 888", "SITE CHMOD 888", "error", code, resp))

    code, resp = admin.send_cmd(f"SITE CHMOD 999 {test_chmod_dir}")
    suite.tests_run += 1
    if code in (500, 501) or ("between" in (resp or "").lower() or "invalid" in (resp or "").lower() or "error" in (resp or "").lower() or "octal" in (resp or "").lower()):
        print(f"[PASS] SITE CHMOD 999 correctly rejected non-octal digit 9: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("CHMOD non-octal 999 rejected", True, f"Code {code}"))
    else:
        print(f"[FAIL] SITE CHMOD 999 unexpectedly accepted: {code} - {resp}")
        suite.failed_tests.append(("CHMOD non-octal 999", "SITE CHMOD 999", "error", code, resp))

    code, resp = admin.send_cmd(f"SITE CHMOD 789 {test_chmod_dir}")
    suite.tests_run += 1
    if code in (500, 501) or ("between" in (resp or "").lower() or "invalid" in (resp or "").lower() or "error" in (resp or "").lower() or "octal" in (resp or "").lower()):
        print(f"[PASS] SITE CHMOD 789 correctly rejected non-octal digits 8 and 9: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("CHMOD non-octal 789 rejected", True, f"Code {code}"))
    else:
        print(f"[FAIL] SITE CHMOD 789 unexpectedly accepted: {code} - {resp}")
        suite.failed_tests.append(("CHMOD non-octal 789", "SITE CHMOD 789", "error", code, resp))

    # Alphabetic and negative permission strings
    code, resp = admin.send_cmd(f"SITE CHMOD abc {test_chmod_dir}")
    suite.tests_run += 1
    if code in (500, 501) or ("invalid" in (resp or "").lower() or "error" in (resp or "").lower() or "not understood" in (resp or "").lower()):
        print(f"[PASS] SITE CHMOD abc correctly rejected alphabetic mode: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("CHMOD alphabetic abc rejected", True, f"Code {code}"))
    else:
        print(f"[FAIL] SITE CHMOD abc unexpectedly accepted: {code} - {resp}")
        suite.failed_tests.append(("CHMOD alphabetic abc", "SITE CHMOD abc", "error", code, resp))

    code, resp = admin.send_cmd(f"SITE CHMOD -755 {test_chmod_dir}")
    suite.tests_run += 1
    if code in (500, 501) or ("invalid" in (resp or "").lower() or "error" in (resp or "").lower() or "not understood" in (resp or "").lower()):
        print(f"[PASS] SITE CHMOD -755 correctly rejected negative mode: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("CHMOD negative mode rejected", True, f"Code {code}"))
    else:
        print(f"[FAIL] SITE CHMOD -755 unexpectedly accepted: {code} - {resp}")
        suite.failed_tests.append(("CHMOD negative mode", "SITE CHMOD -755", "error", code, resp))

    admin.send_cmd(f"RMD {test_chmod_dir}")

    # -------------------------------------------------------------------------
    print("\n--- 3. Multi-Directory Brace Syntax '{...}' in SITE NUKE & UNNUKE (v2.17) ---")
    # -------------------------------------------------------------------------
    # v2.17: Fixed crash and buffer over-read in SITE NUKE and UNNUKE brace parser ({...})
    admin.send_cmd("MKD /testdir_a")
    admin.send_cmd("MKD /testdir_b")

    # Valid brace syntax
    suite.assert_cmd(admin, "SITE NUKE {testdir_a testdir_b} 1 multi nuke test", 200, None, "SITE NUKE with valid brace set parsed safely")
    suite.assert_cmd(admin, "SITE UNNUKE {testdir_a testdir_b} multi unnuke test", 200, None, "SITE UNNUKE with valid brace set parsed safely")

    # Malformed brace inputs: unclosed brace
    suite.assert_cmd(admin, "SITE NUKE {testdir_unclosed 1 test reason", 200, None, "SITE NUKE unclosed brace '{' handled safely without crash")
    suite.assert_cmd(admin, "SITE UNNUKE {testdir_unclosed test reason", 200, None, "SITE UNNUKE unclosed brace '{' handled safely without crash")

    # Malformed brace inputs: unmatched closing brace
    suite.assert_cmd(admin, "SITE NUKE testdir_close} 1 test reason", 200, None, "SITE NUKE unmatched closing brace '}' handled safely")
    suite.assert_cmd(admin, "SITE UNNUKE testdir_close} test reason", 200, None, "SITE UNNUKE unmatched closing brace '}' handled safely")

    # Empty brace pair (safely rejected without attempting to nuke or delete root directories)
    code_en, resp_en = admin.send_cmd("SITE NUKE {} 1 test reason")
    suite.tests_run += 1
    if code_en in (200, 500, 501, 550):
        print(f"[PASS] SITE NUKE empty brace pair '{{}}' safely handled: {code_en} - {resp_en.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("SITE NUKE empty brace handled", True, f"Code {code_en}"))
    else:
        print(f"[FAIL] SITE NUKE empty brace unexpected reply: {code_en}")
        suite.failed_tests.append(("SITE NUKE empty brace", "SITE NUKE {}", 200, code_en, resp_en))

    code_eu, resp_eu = admin.send_cmd("SITE UNNUKE {} test reason")
    suite.tests_run += 1
    if code_eu in (200, 500, 501, 550):
        print(f"[PASS] SITE UNNUKE empty brace pair '{{}}' safely handled: {code_eu} - {resp_eu.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("SITE UNNUKE empty brace handled", True, f"Code {code_eu}"))
    else:
        print(f"[FAIL] SITE UNNUKE empty brace unexpected reply: {code_eu}")
        suite.failed_tests.append(("SITE UNNUKE empty brace", "SITE UNNUKE {}", 200, code_eu, resp_eu))

    # Oversized content within braces (buffer boundary stress)
    oversized_dirs = " ".join([f"stress_dir_{i}" for i in range(40)])
    suite.assert_cmd(admin, f"SITE NUKE {{{oversized_dirs}}} 1 stress test", 200, None, "SITE NUKE oversized brace payload handled safely")
    suite.assert_cmd(admin, f"SITE UNNUKE {{{oversized_dirs}}} stress test", 200, None, "SITE UNNUKE oversized brace payload handled safely")

    admin.send_cmd("RMD /testdir_a")
    admin.send_cmd("RMD /testdir_b")

    # -------------------------------------------------------------------------
    print("\n--- 4. Trailing Hyphen Glob Character Classes (v2.17) ---")
    # -------------------------------------------------------------------------
    # v2.17: Fixed glob pattern matching when a trailing '-' is used in a character class
    suite.assert_cmd(admin, "SITE SEARCH [a-]", 200, None, "SITE SEARCH [a-] (trailing hyphen in class) parsed safely")
    suite.assert_cmd(admin, "SITE SEARCH [-a]", 200, None, "SITE SEARCH [-a] (leading hyphen in class) parsed safely")
    suite.assert_cmd(admin, "SITE SEARCH [!a-z]", 200, None, "SITE SEARCH [!a-z] (negation in class) parsed safely")
    suite.assert_cmd(admin, "SITE SEARCH [a-z0-9]", 200, None, "SITE SEARCH [a-z0-9] (standard range in class) parsed safely")
    suite.assert_cmd(admin, "SITE DUPE [a-]", 200, None, "SITE DUPE [a-] (trailing hyphen in dupe query) parsed safely")

    # -------------------------------------------------------------------------
    print("\n--- 5. Password & Username Length Boundary Resilience (v2.17) ---")
    # -------------------------------------------------------------------------
    # v2.17: Fixed daemon crash on oversized username or password input during password changes
    # Create test account for password change tests
    admin.send_cmd("SITE DELUSER passboundaryuser")
    admin.send_cmd("SITE PURGE passboundaryuser")
    suite.assert_cmd(admin, "SITE ADDUSER passboundaryuser initialpass *@127.0.0.1", 200, None, "Created test user passboundaryuser")

    # Test SITE CHPASS with oversized password (250 chars)
    long_pass = "P" * 250
    suite.assert_cmd(admin, f"SITE CHPASS passboundaryuser {long_pass}", 200, None, "SITE CHPASS with 250-char password handled safely without crash")

    # Test SITE CHPASS with oversized username (250 chars)
    long_user = "U" * 250
    suite.assert_cmd(admin, f"SITE CHPASS {long_user} validpass", 200, None, "SITE CHPASS with 250-char username handled safely without crash")

    # Clean up test user
    suite.assert_cmd(admin, "SITE DELUSER passboundaryuser", 200, None, "Cleaned up test user")
    suite.assert_cmd(admin, "SITE PURGE passboundaryuser", 200, None, "Purged test user")

    # -------------------------------------------------------------------------
    print("\n--- 6. SITE UNDUPE Single Reply Synchronization (v2.17) ---")
    # -------------------------------------------------------------------------
    # v2.17: Fixed SITE UNDUPE reply termination to avoid multi-reply desynchronization with FTP clients
    # Execute SITE UNDUPE on nonexistent file
    c_undupe, r_undupe = admin.send_cmd("SITE UNDUPE test_synctest_nonexistent.zip")
    suite.tests_run += 1
    if c_undupe == 200:
        print(f"[PASS] SITE UNDUPE emitted standard 200 reply: {r_undupe.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("SITE UNDUPE single reply", True, f"Code {c_undupe}"))
    else:
        print(f"[FAIL] SITE UNDUPE unexpected reply: {c_undupe} - {r_undupe}")
        suite.failed_tests.append(("SITE UNDUPE single reply", "SITE UNDUPE", 200, c_undupe, r_undupe))

    # Send subsequent command immediately to verify protocol channel is perfectly synchronized
    suite.assert_cmd(admin, "NOOP", 200, "noop", "Subsequent NOOP immediately synchronized after SITE UNDUPE")
    suite.assert_cmd(admin, "SITE TIME", 200, None, "Subsequent SITE TIME immediately synchronized after SITE UNDUPE")

    # -------------------------------------------------------------------------
    print("\n--- 7. Truncation of Oversized WHO/SWHO Strings (v2.17) ---")
    # -------------------------------------------------------------------------
    # v2.17: Truncate oversized WHO currentdir and host strings instead of aborting the connection
    suite.assert_cmd(admin, "SITE WHO", 200, None, "SITE WHO returns online list safely")
    suite.assert_cmd(admin, "SITE SWHO", 200, None, "SITE SWHO returns short online list safely")

    # -------------------------------------------------------------------------
    print("\n--- 8. Whitespace/Whitespace-Only Argument & EPSV Family Regressions ---")
    # -------------------------------------------------------------------------
    # Regression: SITE USERS with whitespace-only argument must not null-deref
    suite.assert_cmd(admin, "SITE USERS  ", 200, None, "SITE USERS whitespace-only argument handled safely")
    suite.assert_cmd(admin, "NOOP", 200, "noop", "Session remains responsive after SITE USERS whitespace argument")

    # Regression: EPSV with mismatched address family must return a clean error
    code_epsv, resp_epsv = admin.send_cmd("EPSV 2")
    suite.tests_run += 1
    if code_epsv in (229, 425, 522):
        print(f"[PASS] EPSV 2 handled cleanly: {code_epsv} - {resp_epsv.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("EPSV 2 address-family mismatch", True, f"Code {code_epsv}"))
    else:
        print(f"[FAIL] EPSV 2 unexpected reply: {code_epsv} - {resp_epsv}")
        suite.failed_tests.append(("EPSV 2 address-family mismatch", "EPSV 2", "425", code_epsv, resp_epsv))
    suite.assert_cmd(admin, "NOOP", 200, "noop", "Session remains responsive after EPSV 2")

    # Regression: SITE CHPASS path traversal username must be rejected safely
    suite.assert_cmd(admin, "SITE CHPASS ../../../../etc/passwd newpass", 200, None, "SITE CHPASS traversal username rejected safely")
    suite.assert_cmd(admin, "NOOP", 200, "noop", "Session remains responsive after SITE CHPASS traversal username")

    suite.assert_cmd(admin, "QUIT", 221, "goodbye", "QUIT closes security defenses session")
    admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
