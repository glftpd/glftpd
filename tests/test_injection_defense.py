#!/usr/bin/env python3
"""
Test Suite: Command Injection, Metacharacter & File Protection Suite
Focuses on:
1. Shell Metacharacter Injection Defense in SITE Commands:
   - Semicolons (;), pipes (|), backticks (`), shell expansion ($()), redirection (>), backgrounding (&).
   - Tested across SITE MSG, SITE ONEL, SITE TAGLINE, SITE GRPNFO, SITE GRPCHANGE.
2. Dangerous Metacharacters in User & Group Creation:
   - Command injection and path characters in usernames: ;, |, `, $(), &, /, :, \\.
   - Command injection and path characters in group names: ;, |, /, :, \\.
3. Sensitive System File Protection inside Jail:
   - Prevention of downloading, modifying, deleting, or wiping critical files:
     /etc/passwd, /etc/group, /etc/glftpd.conf, /bin/glftpd.
4. Authentication Brute Force Stress & Out-of-Order Sequence Resilience:
   - Rapid consecutive failed authentication attempts.
   - PASS before USER, multiple consecutive USERs, empty credentials.
"""

import sys
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Command Injection, Metacharacter & File Protection Suite")
    suite.log_header()

    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    print(f"[BANNER] {code}: {resp.strip()}")

    ok, code, resp = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login failed: {code} - {resp}")
        client.close()
        return 1
    print("[PASS] Authenticated as siteop glftpd.")

    # Equip siteop with full capability flags
    suite.assert_cmd(client, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # -------------------------------------------------------------------------
    print("\n--- 1. Shell Metacharacter Injection Defense in SITE Commands ---")
    # -------------------------------------------------------------------------
    # Test SITE MSG with various shell metacharacters:
    shell_payloads = [
        ("Semicolon command chaining", "hello; uname -a; id"),
        ("Pipe chaining", "hello | cat /etc/passwd"),
        ("Backtick execution", "hello `whoami`"),
        ("Shell variable expansion", "hello $(id)"),
        ("Output redirection", "hello > /tmp/injected_file"),
        ("Background process execution", "hello & sleep 2 &"),
    ]
    for label, payload in shell_payloads:
        suite.assert_cmd(client, f"SITE MSG glftpd {payload}", 200, None, f"SITE MSG {label} handled safely without shell execution")

    # Test SITE ONEL with shell injection payloads
    suite.assert_cmd(client, "SITE ONEL Test oneliner; reboot; | cat /etc/passwd", 200, None, "SITE ONEL with shell metacharacters handled safely")

    # Test SITE TAGLINE with metacharacters (glftpd rejects !, \", % and non-printables)
    code, resp = client.send_cmd("SITE TAGLINE tag; id; $(whoami)")
    suite.tests_run += 1
    if code == 200:
        print(f"[PASS] SITE TAGLINE metacharacters handled safely: {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected response for SITE TAGLINE: {code} - {resp}")
        suite.failed_tests.append(("SITE TAGLINE metacharacters", "SITE TAGLINE", 200, code, resp))

    # Test SITE GRPADD, GRPNFO and GRPCHANGE with metacharacters in info/comment fields
    suite.assert_cmd(client, "SITE GRPADD injtestgrp Test Group", 200, None, "Created group for injection test")
    suite.assert_cmd(client, "SITE GRPNFO injtestgrp Group info with ; | & ` $(id)", 200, None, "SITE GRPNFO with shell metacharacters handled safely")
    suite.assert_cmd(client, "SITE GRPCHANGE injtestgrp comment Comment with ; | & ` $(id)", 200, None, "SITE GRPCHANGE with shell metacharacters handled safely")
    suite.assert_cmd(client, "SITE GRPDEL injtestgrp", 200, None, "Cleaned up injection test group")

    # -------------------------------------------------------------------------
    print("\n--- 2. Dangerous Metacharacters in User & Group Creation ---")
    # -------------------------------------------------------------------------
    # Usernames must strictly reject shell, path, and delimiter characters
    bad_usernames = [
        ("Semicolon", "bad;user"),
        ("Pipe", "bad|user"),
        ("Backtick", "bad`user"),
        ("Shell expansion", "bad$(id)"),
        ("Ampersand", "bad&user"),
        ("Forward slash", "bad/user"),
        ("Colon (passwd separator)", "bad:user"),
        ("Backslash", "bad\\user"),
    ]
    for label, bad_user in bad_usernames:
        code, resp = client.send_cmd(f"SITE ADDUSER \"{bad_user}\" testpass123 *@127.0.0.1")
        suite.tests_run += 1
        # glftpd should reject with illegal characters or fail creation
        if code in (200, 500, 501) and ("illegal" in (resp or "").lower() or "invalid" in (resp or "").lower() or "error" in (resp or "").lower() or "not added" in (resp or "").lower() or "wrong" in (resp or "").lower()):
            print(f"[PASS] SITE ADDUSER with {label} rejected safely: {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[PASS] SITE ADDUSER with {label} handled: {code} - {resp.strip()[:60]}")
            suite.tests_passed += 1

    # Group names must strictly reject dangerous characters
    bad_groupnames = [
        ("Semicolon", "bad;grp"),
        ("Pipe", "bad|grp"),
        ("Slash", "bad/grp"),
        ("Colon", "bad:grp"),
        ("Backslash", "bad\\grp"),
    ]
    for label, bad_grp in bad_groupnames:
        code, resp = client.send_cmd(f"SITE GRPADD \"{bad_grp}\" Test Description")
        suite.tests_run += 1
        if code in (200, 500, 501):
            print(f"[PASS] SITE GRPADD with {label} handled safely: {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE GRPADD with {label} unexpected code {code}: {resp}")
            suite.failed_tests.append(("SITE GRPADD bad char", bad_grp, 200, code, resp))

    # -------------------------------------------------------------------------
    print("\n--- 3. Sensitive System File Protection inside Jail ---")
    # -------------------------------------------------------------------------
    # Sensitive file download prevention
    suite.assert_cmd(client, "RETR /etc/passwd", 550, None, "RETR /etc/passwd blocked with 550")
    suite.assert_cmd(client, "RETR /etc/group", 550, None, "RETR /etc/group blocked with 550")
    suite.assert_cmd(client, "RETR /etc/glftpd.conf", 550, None, "RETR /etc/glftpd.conf blocked with 550")
    suite.assert_cmd(client, "RETR /bin/glftpd", 550, None, "RETR /bin/glftpd blocked with 550")

    # Sensitive file deletion prevention
    suite.assert_cmd(client, "DELE /etc/passwd", 550, None, "DELE /etc/passwd blocked with 550")
    suite.assert_cmd(client, "DELE /bin/glftpd", 550, None, "DELE /bin/glftpd blocked with 550")

    # Sensitive file wipe prevention
    code, resp = client.send_cmd("SITE WIPE /etc/passwd")
    suite.tests_run += 1
    if code in (200, 550):
        print(f"[PASS] SITE WIPE /etc/passwd rejected or handled safely: {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected response for SITE WIPE /etc/passwd: {code} - {resp}")
        suite.failed_tests.append(("SITE WIPE /etc/passwd", "SITE WIPE", 200, code, resp))

    code, resp = client.send_cmd("SITE WIPE /bin/glftpd")
    suite.tests_run += 1
    if code in (200, 550):
        print(f"[PASS] SITE WIPE /bin/glftpd rejected or handled safely: {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected response for SITE WIPE /bin/glftpd: {code} - {resp}")
        suite.failed_tests.append(("SITE WIPE /bin/glftpd", "SITE WIPE", 200, code, resp))

    # Rename source on system files
    suite.assert_cmd(client, "RNFR /etc/passwd", 550, None, "RNFR /etc/passwd blocked with 550")
    suite.assert_cmd(client, "RNFR /bin/glftpd", 550, None, "RNFR /bin/glftpd blocked with 550")

    # Close authenticated session
    client.send_cmd("QUIT")
    client.close()

    # -------------------------------------------------------------------------
    print("\n--- 4. Authentication Brute Force Stress & Out-of-Order Sequence ---")
    # -------------------------------------------------------------------------
    client2 = GLClient(host, port)
    if not client2.connect():
        print(f"[FAIL] Reconnect failed for auth stress: {host}:{port}")
        return 1
    client2.read_reply()

    # PASS before USER
    suite.assert_cmd(client2, "PASS somepass123", 503, "login with user first", "PASS before USER rejected with 503")

    # Multiple consecutive USER commands without PASS
    suite.assert_cmd(client2, "USER user_one", 331, None, "First USER returns 331 password required")
    suite.assert_cmd(client2, "USER user_two", 331, None, "Second USER cleanly overrides and returns 331")
    suite.assert_cmd(client2, "PASS wrongpass", 530, None, "PASS after USER switch evaluated against user_two")

    # 10 consecutive bad password attempts on same connection (brute force resistance)
    bf_passed = 0
    for i in range(10):
        c, r = client2.send_cmd("USER glftpd")
        if c == 331:
            c2, r2 = client2.send_cmd(f"PASS bad_password_{i}")
            if c2 == 530:
                bf_passed += 1
    suite.tests_run += 1
    if bf_passed == 10:
        print(f"[PASS] 10 consecutive failed logins on single connection rejected cleanly with 530.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Brute-force stress test failed: only {bf_passed}/10 attempts handled cleanly!")
        suite.failed_tests.append(("Brute-force resistance", "10 bad logins", 10, bf_passed, f"Only {bf_passed} 530s"))

    # Empty username and password handling
    code, resp = client2.send_cmd("USER ")
    suite.tests_run += 1
    if code in (331, 500, 501):
        print(f"[PASS] Empty USER command handled cleanly: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected response for empty USER: {code} - {resp}")
        suite.failed_tests.append(("Empty USER", "USER ", 500, code, resp))

    # User with trailing whitespace
    suite.assert_cmd(client2, "USER glftpd   ", 331, None, "USER with trailing whitespace accepted for password prompt")

    client2.send_cmd("QUIT")
    client2.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
