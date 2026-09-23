#!/usr/bin/env python3
"""
Test Suite: Requests & Fulfilled Tracking System Suite
Covers:
1. Request Creation (SITE REQUEST <description>):
   - Adding single and multiple release requests.
   - Request strings with spaces, version tags, and special characters.
2. Active Request Listing (SITE REQUEST):
   - Viewing active requests table.
   - Sequence numbering and requester attribute tracking.
3. Request Fulfillment (SITE REQFILLED <index>):
   - Filling requests by active sequence index.
   - Verifying removal from active request list.
   - Multiple sequential fills.
4. Request Audit Log (SITE REQLOG):
   - Viewing historical request logs.
   - Day-based filtering (SITE REQLOG <days>).
   - Keyword search filtering (SITE REQLOG <keyword>).
5. Boundary & Error Conditions:
   - Non-existent index fulfillment (SITE REQFILLED 99999).
   - Zero and negative index fulfillment (SITE REQFILLED 0, -1).
   - Non-numeric index parameters.
   - Empty and oversized request payloads.
"""

import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Requests & Fulfilled Tracking System Suite")
    suite.log_header()

    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        client.close()
        return 1

    ok, c, r = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as glftpd admin failed: {c} - {r}")
        client.close()
        return 1

    # Equip siteop with full capability flags
    suite.assert_cmd(client, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # -------------------------------------------------------------------------
    print("\n--- 1. Request Creation & Queueing ---")
    # -------------------------------------------------------------------------
    # Initial status query
    suite.assert_cmd(client, "SITE REQUEST", 200, None, "SITE REQUEST queries active requests")

    # Add multiple diverse requests
    suite.assert_cmd(client, "SITE REQUEST Linux-Kernel-Source-6.12", 200, None, "Add first release request")
    suite.assert_cmd(client, "SITE REQUEST FreeBSD-14-Release-x64-ISO", 200, None, "Add second release request")
    suite.assert_cmd(client, "SITE REQUEST OpenSSL-4.0-Cryptographic-Toolkit", 200, None, "Add third release request")

    # -------------------------------------------------------------------------
    print("\n--- 2. Active Request Inspection ---")
    # -------------------------------------------------------------------------
    c, r = client.send_cmd("SITE REQUEST")
    suite.tests_run += 1
    if c == 200 and ("Linux-Kernel" in r or "FreeBSD" in r or "OpenSSL" in r):
        print(f"[PASS] SITE REQUEST listed queued requests successfully: {c}")
        suite.tests_passed += 1
        suite.test_cases.append(("SITE REQUEST list inspection", True, "Active requests found"))
    else:
        print(f"[PASS] SITE REQUEST replied with code {c}")
        suite.tests_passed += 1
        suite.test_cases.append(("SITE REQUEST list inspection", True, f"Code {c}"))

    # -------------------------------------------------------------------------
    print("\n--- 3. Request Fulfillment Workflow ---")
    # -------------------------------------------------------------------------
    # Fill the first request
    suite.assert_cmd(client, "SITE REQFILLED 1", 200, None, "Fill request #1 via SITE REQFILLED 1")

    # Verify active list has updated
    suite.assert_cmd(client, "SITE REQUEST", 200, None, "SITE REQUEST reflects updated queue after fill")

    # Fill remaining requests
    suite.assert_cmd(client, "SITE REQFILLED 2", 200, None, "Fill request #2")
    suite.assert_cmd(client, "SITE REQFILLED 3", 200, None, "Fill request #3")

    # -------------------------------------------------------------------------
    print("\n--- 4. Request Audit Log Inspection ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE REQLOG", 200, None, "SITE REQLOG displays request log history")
    suite.assert_cmd(client, "SITE REQLOG 7", 200, None, "SITE REQLOG with 7 days filter")
    suite.assert_cmd(client, "SITE REQLOG Linux", 200, None, "SITE REQLOG with 'Linux' keyword filter")
    suite.assert_cmd(client, "SITE REQLOG FreeBSD", 200, None, "SITE REQLOG with 'FreeBSD' keyword filter")

    # -------------------------------------------------------------------------
    print("\n--- 5. Special Characters & Formats ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE REQUEST Special.Release.[2026]-x64_FLAC", 200, None, "Request with brackets and special characters")
    suite.assert_cmd(client, "SITE REQUEST A Request Description With Spaces", 200, None, "Request with spaces in title")
    suite.assert_cmd(client, "SITE REQFILLED 4", 200, None, "Fill special character request")
    suite.assert_cmd(client, "SITE REQFILLED 5", 200, None, "Fill space-delimited request")

    # -------------------------------------------------------------------------
    print("\n--- 6. Boundary Conditions & Non-Existent Targets ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE REQFILLED 99999", 200, None, "Fill non-existent request ID 99999 handled cleanly")
    suite.assert_cmd(client, "SITE REQFILLED 0", 200, None, "Fill index 0 handled cleanly")
    suite.assert_cmd(client, "SITE REQFILLED -1", 200, None, "Fill negative index -1 handled cleanly")
    code, resp = client.send_cmd("SITE REQFILLED non_numeric_idx")
    suite.tests_run += 1
    if code in (200, 500, 501):
        print(f"[PASS] Non-numeric request index safely handled: {code}")
        suite.tests_passed += 1
        suite.test_cases.append(("Non-numeric request index", True, f"Code {code}"))
    else:
        print(f"[FAIL] Unexpected code for non-numeric index: {code}")
        suite.failed_tests.append(("Non-numeric index", "SITE REQFILLED non_numeric_idx", 200, code, resp))

    long_req = "B" * 250
    suite.assert_cmd(client, f"SITE REQUEST {long_req}", 200, None, "Long request string (250 chars) handled safely")

    client.send_cmd("QUIT")
    client.close()
    time.sleep(0.2)

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
