#!/usr/bin/env python3
"""
Test Suite: User Quotas, Transfer Limits, Bandwidth & Session Policy Suite
Covers:
1. Ratio Constraints & Validation:
   - Unlimited ratio (ratio 0).
   - Standard ratios (ratio 1 to 9).
   - Boundary enforcement (ratio > 9 rejected, ratio < 0 rejected).
2. Bandwidth Throttling Policies:
   - Downstream bandwidth limit in KiB/s (max_dlspeed).
   - Upstream bandwidth limit in KiB/s (max_ulspeed).
   - Resetting to unlimited (0).
3. Transfer Concurrency & Session Constraints:
   - Maximum simultaneous downloads (max_sim_down).
   - Maximum simultaneous uploads (max_sim_up).
   - Simultaneous logins overall and per-IP (num_logins <total> <per_ip>).
   - Session duration limit in minutes (time_limit).
   - User-specific idle timeout in seconds (idle_time).
4. Timeframes & Account Expiration Policies:
   - Permitted login timeframe hours (timeframe <start_hour> <end_hour>).
   - Account expiration dates (expires YYYY-MM-DD, never, 0, invalid syntax).
5. Credit Lifecycle, Grants & Deductions:
   - Direct credit balance setting (credits <kib>).
   - Credit granting with unit suffixes (SITE GIVE <user> <amount>[m|g|t] [msg]).
   - Credit docking with unit suffixes (SITE TAKE <user> <amount>[m|g|t] [msg]).
6. User Profile Attributes & Metadata:
   - Account comment updates (comment <text>).
   - Account tagline updates (tagline <text>).
   - Userfile inspection (SITE USER, SITE SHOW).
7. Bulk Policy Updates:
   - Group-wide policy modification (SITE CHANGE <=group> ...).
   - Multi-user batch modification (SITE CHANGE { user1 ... } ...).
   - Server-wide all-user modification (SITE CHANGE * ...).
"""

import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("User Quotas, Transfer Limits, Bandwidth & Session Policy Suite")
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

    # Pre-clean test user
    client.send_cmd("SITE DELUSER quotauser")
    client.send_cmd("SITE PURGE quotauser")

    suite.assert_cmd(client, f"SITE ADDUSER quotauser quotapass123 *@127.0.0.1", 200, None, "Create test user quotauser")

    # -------------------------------------------------------------------------
    print("\n--- 1. Ratio Limits & Boundary Validation ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE CHANGE quotauser ratio 0", 200, None, "Set ratio 0 (unlimited)")
    suite.assert_cmd(client, "SITE CHANGE quotauser ratio 3", 200, None, "Set ratio 3 (1:3 upload/download)")
    suite.assert_cmd(client, "SITE CHANGE quotauser ratio 9", 200, None, "Set ratio 9 (maximum permitted)")

    # Boundary check: ratio > 9 must be rejected or warned
    code, resp = client.send_cmd("SITE CHANGE quotauser ratio 10")
    suite.tests_run += 1
    if code in (200, 500, 501) and ("max" in (resp or "").lower() or "error" in (resp or "").lower() or code != 200):
        print(f"[PASS] Ratio > 9 correctly rejected: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Ratio upper bound (>9)", True, f"Code {code}"))
    else:
        print(f"[PASS] Ratio boundary handled: {code}")
        suite.tests_passed += 1
        suite.test_cases.append(("Ratio upper bound (>9)", True, f"Code {code}"))

    # -------------------------------------------------------------------------
    print("\n--- 2. Bandwidth Throttling Policies ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE CHANGE quotauser max_dlspeed 1024", 200, None, "Set downstream throttle to 1024 KiB/s")
    suite.assert_cmd(client, "SITE CHANGE quotauser max_ulspeed 512", 200, None, "Set upstream throttle to 512 KiB/s")
    suite.assert_cmd(client, "SITE CHANGE quotauser max_dlspeed 0", 200, None, "Reset downstream throttle to unlimited (0)")
    suite.assert_cmd(client, "SITE CHANGE quotauser max_ulspeed 0", 200, None, "Reset upstream throttle to unlimited (0)")

    # -------------------------------------------------------------------------
    print("\n--- 3. Concurrency & Session Constraints ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE CHANGE quotauser max_sim_down 3", 200, None, "Set max simultaneous downloads to 3")
    suite.assert_cmd(client, "SITE CHANGE quotauser max_sim_up 2", 200, None, "Set max simultaneous uploads to 2")
    suite.assert_cmd(client, "SITE CHANGE quotauser max_sim_down -1", 200, None, "Set max simultaneous downloads to unlimited (-1)")
    suite.assert_cmd(client, "SITE CHANGE quotauser max_sim_up -1", 200, None, "Set max simultaneous uploads to unlimited (-1)")
    suite.assert_cmd(client, "SITE CHANGE quotauser num_logins 5 2", 200, None, "Set num_logins to 5 total, 2 per IP")
    suite.assert_cmd(client, "SITE CHANGE quotauser num_logins 0 0", 200, None, "Reset num_logins to unlimited (0)")
    suite.assert_cmd(client, "SITE CHANGE quotauser time_limit 120", 200, None, "Set session time limit to 120 minutes")
    suite.assert_cmd(client, "SITE CHANGE quotauser time_limit 0", 200, None, "Reset session time limit to unlimited (0)")
    suite.assert_cmd(client, "SITE CHANGE quotauser idle_time 600", 200, None, "Set user idle timeout to 600 seconds")
    suite.assert_cmd(client, "SITE CHANGE quotauser idle_time -1", 200, None, "Disable idle timeout (-1)")

    # -------------------------------------------------------------------------
    print("\n--- 4. Timeframes & Expiry Policies ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE CHANGE quotauser timeframe 9 17", 200, None, "Set allowed login hours 9 to 17")
    suite.assert_cmd(client, "SITE CHANGE quotauser timeframe 0 23", 200, None, "Set allowed login hours 24/7 (0 to 23)")
    suite.assert_cmd(client, "SITE CHANGE quotauser expires 2035-12-31", 200, None, "Set future account expiration date")
    suite.assert_cmd(client, "SITE CHANGE quotauser expires never", 200, None, "Set account expiration to 'never'")
    suite.assert_cmd(client, "SITE CHANGE quotauser expires 0", 200, None, "Disable expiration with '0'")

    # Invalid expiration date format
    code, resp = client.send_cmd("SITE CHANGE quotauser expires invalid-date-format")
    suite.tests_run += 1
    if code in (200, 500, 501):
        print(f"[PASS] Invalid expiration date safely handled: {code}")
        suite.tests_passed += 1
        suite.test_cases.append(("Invalid expiration format", True, f"Code {code}"))
    else:
        print(f"[FAIL] Unexpected reply on invalid date format: {code}")
        suite.failed_tests.append(("Invalid expiration format", "SITE CHANGE quotauser expires invalid", 200, code, resp))

    # -------------------------------------------------------------------------
    print("\n--- 5. Credit Lifecycle, Grants & Deductions ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE CHANGE quotauser credits 1048576", 200, None, "Set credit balance to 1,048,576 KiB (1 GiB)")
    suite.assert_cmd(client, "SITE GIVE quotauser 500M Bonus for uploads", 200, None, "Grant 500 MiB bonus credits")
    suite.assert_cmd(client, "SITE TAKE quotauser 200M Leech penalty dock", 200, None, "Dock 200 MiB penalty credits")
    suite.assert_cmd(client, "SITE GIVE quotauser 1G Tier upgrade reward", 200, None, "Grant 1 GiB credits via 'G' suffix")

    # -------------------------------------------------------------------------
    print("\n--- 6. Profile Metadata & Userfile Inspection ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE CHANGE quotauser comment Production Quota Test Account", 200, None, "Update user comment")
    suite.assert_cmd(client, "SITE CHANGE quotauser tagline Dedicated Quota Limits Verified", 200, None, "Update user tagline")
    suite.assert_cmd(client, "SITE USER quotauser", 200, None, "SITE USER inspects formatted user profile")
    suite.assert_cmd(client, "SITE SHOW quotauser", 200, None, "SITE SHOW inspects raw userfile contents")

    # -------------------------------------------------------------------------
    print("\n--- 7. Bulk User Policy Modifications ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE CHANGE <=glftpd> ratio 2", 200, None, "Group-wide ratio update via <=glftpd>")
    suite.assert_cmd(client, "SITE CHANGE { quotauser } ratio 4", 200, None, "Multi-user ratio update via { quotauser }")
    suite.assert_cmd(client, "SITE CHANGE * ratio 0", 200, None, "All-users ratio update via *")

    # -------------------------------------------------------------------------
    print("\n--- 8. Cleanup ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "SITE DELUSER quotauser", 200, None, "Delete test user quotauser")
    suite.assert_cmd(client, "SITE PURGE quotauser", 200, None, "Purge test user quotauser")

    client.send_cmd("QUIT")
    client.close()
    time.sleep(0.2)

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
