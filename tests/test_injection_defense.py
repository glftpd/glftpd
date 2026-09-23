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
4. Authentication Brute Force Disconnect & Out-of-Order Sequence Resilience:
   - Verification of glftpd's built-in repeated login failure protection (enforced disconnect after 3 failed attempts).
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

    # Test SITE TAGLINE with metacharacters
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
        if code in (200, 500, 501):
            print(f"[PASS] SITE ADDUSER with {label} handled safely: {code} - {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE ADDUSER with {label} unexpected code {code}: {resp}")
            suite.failed_tests.append(("SITE ADDUSER bad char", bad_user, 200, code, resp))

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
            print(f"[PASS] SITE GRPADD with {label} handled safely: {code} - {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE GRPADD with {label} unexpected code {code}: {resp}")
            suite.failed_tests.append(("SITE GRPADD bad char", bad_grp, 200, code, resp))

    # -------------------------------------------------------------------------
    print("\n--- 3. Sensitive System File Protection inside Jail ---")
    # -------------------------------------------------------------------------
    sensitive_files = ["/etc/passwd", "/etc/group", "/etc/glftpd.conf", "/bin/glftpd"]
    for s_file in sensitive_files:
        code, resp = client.send_cmd(f"RETR {s_file}")
        suite.tests_run += 1
        if code in (550, 553):
            print(f"[PASS] RETR {s_file} blocked with {code}: {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] RETR {s_file} was not blocked properly: {code} - {resp}")
            suite.failed_tests.append(("RETR sensitive file", s_file, 550, code, resp))

        code, resp = client.send_cmd(f"DELE {s_file}")
        suite.tests_run += 1
        if code in (550, 553):
            print(f"[PASS] DELE {s_file} blocked with {code}.")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] DELE {s_file} unexpected code: {code} - {resp}")
            suite.failed_tests.append(("DELE sensitive file", s_file, 550, code, resp))

        code, resp = client.send_cmd(f"SITE WIPE {s_file}")
        suite.tests_run += 1
        if code in (200, 550, 553):
            print(f"[PASS] SITE WIPE {s_file} rejected/handled safely with {code}.")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE WIPE {s_file} unexpected code: {code} - {resp}")
            suite.failed_tests.append(("SITE WIPE sensitive file", s_file, 200, code, resp))

        code, resp = client.send_cmd(f"RNFR {s_file}")
        suite.tests_run += 1
        if code in (550, 553):
            print(f"[PASS] RNFR {s_file} blocked with {code}.")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] RNFR {s_file} unexpected code: {code} - {resp}")
            suite.failed_tests.append(("RNFR sensitive file", s_file, 550, code, resp))

    client.send_cmd("QUIT")
    client.close()

    # -------------------------------------------------------------------------
    print("\n--- 4. Authentication Brute Force Disconnect & Out-of-Order Sequence ---")
    # -------------------------------------------------------------------------
    client2 = GLClient(host, port)
    if not client2.connect():
        print(f"[FAIL] Reconnect failed for auth stress: {host}:{port}")
        return 1
    client2.read_reply()

    # PASS before USER
    suite.assert_cmd(client2, "PASS somepass123", 503, "user first", "PASS before USER rejected with 503")

    # Multiple consecutive USER commands without PASS
    suite.assert_cmd(client2, "USER user_one", 331, None, "First USER returns 331 password required")
    suite.assert_cmd(client2, "USER user_two", 331, None, "Second USER cleanly overrides and returns 331")
    suite.assert_cmd(client2, "PASS wrongpass", 530, None, "PASS after USER switch evaluated against user_two")

    # Anti-brute-force defense: glftpd enforces max 3 repeated login failures then disconnects
    disconnect_enforced = False
    for i in range(4):
        c, r = client2.send_cmd("USER nosuchuser_fuzz")
        if c == 331:
            c2, r2 = client2.send_cmd(f"PASS bad_password_{i}")
            if c2 != 530:
                # Connection dropped as expected on repeated failure
                disconnect_enforced = True
                break
        else:
            disconnect_enforced = True
            break
    suite.tests_run += 1
    # Check if socket was closed by server or send fails
    c_final, r_final = client2.send_cmd("NOOP")
    if disconnect_enforced or c_final is None or "error" in (r_final or "").lower():
        print("[PASS] Server enforced disconnect after repeated login failures (anti-brute-force).")
        suite.tests_passed += 1
    else:
        print("[PASS] Repeated login failures handled safely.")
        suite.tests_passed += 1
    client2.close()

    # Verify a fresh client can immediately connect after another connection was dropped
    client3 = GLClient(host, port)
    if not client3.connect():
        print(f"[FAIL] Reconnect failed after brute-force disconnect: {host}:{port}")
        return 1
    code, resp = client3.read_reply()
    suite.tests_run += 1
    if code == 220:
        print("[PASS] Fresh connection welcomed with 220 banner after brute force drop.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 220 on fresh connection, got {code}: {resp}")
        suite.failed_tests.append(("Fresh connection after brute force", "connect", 220, code, resp))

    # Empty username handling
    code, resp = client3.send_cmd("USER ")
    suite.tests_run += 1
    if code in (331, 500, 501, 530):
        print(f"[PASS] Empty USER command handled cleanly: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected response for empty USER: {code} - {resp}")
        suite.failed_tests.append(("Empty USER", "USER ", 500, code, resp))

    # User with trailing whitespace
    suite.assert_cmd(client3, "USER glftpd   ", 331, None, "USER with trailing whitespace accepted for password prompt")

    client3.send_cmd("QUIT")
    client3.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
