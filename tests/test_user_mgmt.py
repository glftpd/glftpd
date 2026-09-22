#!/usr/bin/env python3
"""
Test Suite: User & Group Management Functionality & Security Validation
Verifies:
- User lifecycle: SITE ADDUSER -> authentication verification -> SITE CHPASS -> SITE USER -> SITE DELUSER.
- Path traversal rejection in usernames (../, dot-prefix, .lock, default., .PID).
- Illegal character rejection in usernames (:, /, !).
- Injection protection on SITE USER and SITE DELUSER (cannot target /etc/passwd or /bin/glftpd).
- Duplicate user detection and group inspection commands.
"""

import sys
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("User & Group Management Suite")
    suite.log_header()

    admin = GLClient(host, port)
    if not admin.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = admin.read_reply()
    print(f"[BANNER] {code}: {resp}")
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        admin.close()
        return 1

    ok, c, r = admin.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Authentication as siteop failed: {c} - {r}")
        admin.close()
        return 1
    print("[PASS] Siteop connection ready.\n")

    print("--- 1. Functional User Lifecycle: ADDUSER, AUTH, CHPASS, DELUSER ---")
    suite.assert_cmd(admin, "SITE ADDUSER sectest1 initialpass123 *@127.0.0.1", 200, None, "SITE ADDUSER creates new user")

    # Verify new user can authenticate
    print("\n[*] Verifying new user authentication via secondary connection...")
    client2 = GLClient(host, port)
    if client2.connect():
        client2.read_reply()
        ok, c, r = client2.login("sectest1", "initialpass123")
        suite.tests_run += 1
        if ok and c == 230:
            print("[PASS] New user 'sectest1' logged in successfully!")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] New user login failed: {c} - {r}")
            suite.failed_tests.append(("New user login", "USER/PASS sectest1", 230, c, r))
        client2.close()
    else:
        suite.tests_run += 1
        print("[FAIL] Could not connect secondary client")
        suite.failed_tests.append(("Secondary connect", "connect", 0, None, "Failed"))

    # Query user details
    suite.assert_cmd(admin, "SITE USER sectest1", 200, "sectest1", "SITE USER retrieves user info")

    # Change password
    suite.assert_cmd(admin, "SITE CHPASS sectest1 updatedpass456", 200, None, "SITE CHPASS updates password")

    # Verify old password rejected, new password accepted
    print("\n[*] Verifying password change...")
    client2 = GLClient(host, port)
    if client2.connect():
        client2.read_reply()
        client2.send_cmd("USER sectest1")
        c, r = client2.send_cmd("PASS initialpass123")
        suite.tests_run += 1
        if c == 530:
            print("[PASS] Old password correctly rejected with 530.")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] Expected 530 for old password, got {c} - {r}")
            suite.failed_tests.append(("Old pass rejection", "PASS initialpass123", 530, c, r))
        client2.close()

    client2 = GLClient(host, port)
    if client2.connect():
        client2.read_reply()
        ok, c, r = client2.login("sectest1", "updatedpass456")
        suite.tests_run += 1
        if ok and c == 230:
            print("[PASS] Updated password successfully authenticated!")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] Updated password login failed: {c} - {r}")
            suite.failed_tests.append(("Updated pass login", "PASS updatedpass456", 230, c, r))
        client2.close()

    # Delete user
    suite.assert_cmd(admin, "SITE DELUSER sectest1", 200, None, "SITE DELUSER deletes user")

    # Verify deleted user cannot authenticate
    client2 = GLClient(host, port)
    if client2.connect():
        client2.read_reply()
        client2.send_cmd("USER sectest1")
        c, r = client2.send_cmd("PASS updatedpass456")
        suite.tests_run += 1
        if c == 530:
            print("[PASS] Deleted user correctly rejected with 530.")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] Expected 530 for deleted user, got {c} - {r}")
            suite.failed_tests.append(("Deleted user rejection", "PASS updatedpass456", 530, c, r))
        client2.close()

    print("\n--- 2. Path Traversal & Injection Security on SITE ADDUSER ---")
    suite.assert_cmd(admin, "SITE ADDUSER ../traversal_user testpass *@*", 200, "illegal", "ADDUSER with ../ rejected")
    suite.assert_cmd(admin, "SITE ADDUSER ../../site/hacked testpass *@*", 200, "illegal", "ADDUSER with ../../ rejected")
    suite.assert_cmd(admin, "SITE ADDUSER .dotprefixed testpass *@*", 200, "illegal", "ADDUSER with dot-prefix rejected")
    suite.assert_cmd(admin, "SITE ADDUSER default.user testpass *@*", 200, "illegal", "ADDUSER with default. prefix rejected")
    suite.assert_cmd(admin, "SITE ADDUSER default.SiteOps testpass *@*", 200, "illegal", "ADDUSER with default.group rejected")
    suite.assert_cmd(admin, "SITE ADDUSER victim.lock testpass *@*", 200, "illegal", "ADDUSER with .lock suffix rejected")
    suite.assert_cmd(admin, "SITE ADDUSER victim.12345 testpass *@*", 200, "illegal", "ADDUSER with .PID suffix rejected")

    print("\n--- 3. Disallowed Characters in Usernames ---")
    suite.assert_cmd(admin, "SITE ADDUSER bad:name testpass *@*", 200, "illegal", "ADDUSER with colon rejected")
    suite.assert_cmd(admin, "SITE ADDUSER bad/name testpass *@*", 200, "illegal", "ADDUSER with slash rejected")
    suite.assert_cmd(admin, "SITE ADDUSER bad!name testpass *@*", 200, "illegal", "ADDUSER with exclamation rejected")

    print("\n--- 4. Injection Protection on SITE USER & SITE DELUSER ---")
    suite.assert_cmd(admin, "SITE USER ../../etc/passwd", 200, "not exist", "SITE USER ../../etc/passwd rejected")
    suite.assert_cmd(admin, "SITE USER /etc/shadow", 200, "not exist", "SITE USER /etc/shadow rejected")
    suite.assert_cmd(admin, "SITE DELUSER ../../bin/glftpd", 200, "not exist", "SITE DELUSER ../../bin/glftpd rejected")
    suite.assert_cmd(admin, "SITE DELUSER ../../etc/passwd", 200, "not exist", "SITE DELUSER ../../etc/passwd rejected")

    print("\n--- 5. Duplicate User Detection & Group Commands ---")
    suite.assert_cmd(admin, "SITE ADDUSER glftpd testpass *@*", 200, "already exists", "Adding existing user 'glftpd' rejected")
    suite.assert_cmd(admin, "SITE GROUPS", 200, None, "SITE GROUPS lists available groups")
    suite.assert_cmd(admin, "SITE GROUP SiteOps", 200, None, "SITE GROUP SiteOps returns group info")

    admin.close()
    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
