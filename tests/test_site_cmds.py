#!/usr/bin/env python3
"""
Test Suite: SITE Commands, Utilities, Role-Based Access Control & Injection Security
Verifies:
- Informational & status SITE commands (HELP, TIME, VERS, STATS, STAT, TRAFFIC, RULES, ALIAS, IDLE, XDUPE).
- Oneliner messaging (SITE ONEL, SITE TAGLINE).
- Group management lifecycle (SITE GROUPS, SITE GROUP, SITE GRPADD, SITE GRPNFO, SITE GRPDEL).
- Privilege enforcement & Access Control (unprivileged user blocked from admin commands).
- Parameter length boundaries (>14 char group names, 500-char oneliners/taglines).
- Format string vulnerability probes on SITE commands.
"""

import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("SITE Commands, RBAC & Parameter Security Suite")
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
        print(f"[FAIL] Login as glftpd admin failed: {c} - {r}")
        admin.close()
        return 1
    print("[PASS] Logged in as siteop glftpd.\n")

    print("--- 1. Informational & Utility SITE Commands ---")
    suite.assert_cmd(admin, "SITE HELP", 200, None, "SITE HELP returns help information")
    suite.assert_cmd(admin, "SITE TIME", 200, None, "SITE TIME displays server time")
    suite.assert_cmd(admin, "SITE VERS", 200, None, "SITE VERS displays glftpd version")
    suite.assert_cmd(admin, "SITE STATS", 200, None, "SITE STATS displays traffic statistics")
    suite.assert_cmd(admin, "SITE STAT", 226, None, "SITE STAT displays status info (226)")
    suite.assert_cmd(admin, "SITE TRAFFIC", 200, None, "SITE TRAFFIC returns bandwidth info")
    suite.assert_cmd(admin, "SITE RULES", 200, None, "SITE RULES returns site rules")
    suite.assert_cmd(admin, "SITE ALIAS", 214, None, "SITE ALIAS lists directory aliases (214)")
    suite.assert_cmd(admin, "SITE IDLE", 200, None, "SITE IDLE queries idle limits")
    suite.assert_cmd(admin, "SITE IDLE 600", 200, None, "SITE IDLE sets valid idle timeout")
    suite.assert_cmd(admin, "SITE XDUPE", 200, None, "SITE XDUPE queries dupe settings")

    print("\n--- 2. Oneliner Messaging & Taglines ---")
    test_msg = "Security suite automated oneliner message"
    suite.assert_cmd(admin, f"SITE ONEL {test_msg}", 200, None, "SITE ONEL posts a oneliner")
    suite.assert_cmd(admin, "SITE ONEL", 200, test_msg, "SITE ONEL displays posted message")
    suite.assert_cmd(admin, "SITE TAGLINE Automated Security Test Tagline", 200, None, "SITE TAGLINE sets user tagline")

    print("\n--- 3. Group Administration Lifecycle ---")
    suite.assert_cmd(admin, "SITE GROUPS", 200, None, "SITE GROUPS lists available groups")
    suite.assert_cmd(admin, "SITE GROUP SiteOps", 200, "SiteOps", "SITE GROUP queries existing SiteOps group")
    suite.assert_cmd(admin, "SITE GRPADD testgrp Test Description", 200, None, "SITE GRPADD creates new test group")
    suite.assert_cmd(admin, "SITE GRPNFO testgrp", 200, None, "SITE GRPNFO retrieves group info")
    suite.assert_cmd(admin, "SITE GRPDEL testgrp", 200, None, "SITE GRPDEL removes test group")

    print("\n--- 4. Role-Based Access Control (RBAC) & Non-Siteop Privilege Enforcement ---")
    suite.assert_cmd(admin, "SITE ADDUSER normuser normalpass123 *@127.0.0.1", 200, None, "Admin creates regular unprivileged user")

    print("[*] Connecting unprivileged client to verify permission boundaries...")
    user_client = GLClient(host, port)
    if user_client.connect():
        user_client.read_reply()
        u_ok, u_c, u_r = user_client.login("normuser", "normalpass123")
        if u_ok:
            print("[PASS] Unprivileged client logged in successfully.\n")
            # Verify unprivileged user is blocked from admin commands
            suite.assert_cmd(user_client, "SITE ADDUSER evil evilpass *@127.0.0.1", 200, "not have access", "Normal user cannot ADDUSER")
            suite.assert_cmd(user_client, "SITE DELUSER glftpd", 200, "not have access", "Normal user cannot DELUSER")
            suite.assert_cmd(user_client, "SITE READD glftpd", 200, "not have access", "Normal user cannot READD")
            suite.assert_cmd(user_client, "SITE GRPADD evilgroup desc", 200, "not have access", "Normal user cannot GRPADD")
            suite.assert_cmd(user_client, "SITE GRPDEL SiteOps", 200, "not have access", "Normal user cannot GRPDEL")
            suite.assert_cmd(user_client, "SITE PURGE 30", 200, "not have access", "Normal user cannot PURGE")
            suite.assert_cmd(user_client, "SITE CHPASS glftpd hackedpass", 200, "not have access", "Normal user cannot change another user's password")
        else:
            print(f"[FAIL] Normal user login failed: {u_c} - {u_r}")
            suite.failed_tests.append(("Normal user login", "login normuser", 230, u_c, u_r))
        user_client.close()
    else:
        print("[FAIL] Could not connect unprivileged client")
        suite.failed_tests.append(("Connect normuser", "connect", 0, None, "Failed"))

    # Cleanup normal user
    suite.assert_cmd(admin, "SITE DELUSER normuser", 200, None, "Admin deletes test user normuser")

    print("\n--- 5. Parameter Boundaries & Format String Security on SITE Commands ---")
    suite.assert_cmd(admin, "SITE GRPADD overlylonggroupnameexceedinglimit desc", 200, "at most 14", "Group name > 14 chars rejected")
    long_msg = "A" * 500
    suite.assert_cmd(admin, f"SITE ONEL {long_msg}", 200, None, "500-char message on SITE ONEL handled safely")
    suite.assert_cmd(admin, f"SITE TAGLINE {long_msg}", 200, None, "500-char tagline on SITE TAGLINE handled safely")

    # Format string probes on SITE commands
    suite.assert_cmd(admin, "SITE ONEL %x%x%s%n", 200, None, "SITE ONEL %x%s%n format string probe safe")
    suite.assert_cmd(admin, "SITE TAGLINE %s%s%s%n", 200, None, "SITE TAGLINE %s%n format string probe safe")
    suite.assert_cmd(admin, "SITE GROUP %s%s%n", 200, None, "SITE GROUP %s%n format string probe safe")

    # Resiliency verification
    suite.assert_cmd(admin, "SITE TIME", 200, None, "Server responsive after fuzzing and format string probes")

    suite.assert_cmd(admin, "QUIT", 221, "goodbye", "Admin QUIT cleanly closes session")
    admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
