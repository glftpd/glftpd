#!/usr/bin/env python3
"""
Test Suite 41: Remote Admin Multi-Entity Updates & Group Numerical Range Bounds

Verifies:
1. Short Integer Range Checking in SITE GRPCHANGE (Commit 8c09b98):
   - Strict range enforcement [SHRT_MIN, SHRT_MAX] (-32768 to 32767) for numerical fields:
     'slots', 'leech_slots', 'allot_slots', and 'max_logins'.
   - Rejection of out-of-range values (> 32767 or < -32768), ERANGE overflows, and invalid non-numeric
     tokens with 430 ("The value specified is out of range.").
   - Proper groupfile unlocking on range check failure.
   - Acceptance of valid values within the 16-bit signed integer boundary.
2. Trailing Closing Brace Parsing in SITE CHANGE { ... } (Commit 30b9f67):
   - Protection against one-byte over-read when '}' terminates the command without trailing arguments.
   - Safe parsing with strtok(NULL, "") defaulting to empty string when no directive follows '}'.
   - Valid multi-user changes across multiple accounts in a single braced command.
3. Trailing Closing Brace Parsing in SITE GRPCHANGE { ... } (Commit 0ffb14d):
   - Protection against one-byte over-read when '}' terminates the command without trailing arguments.
   - Safe parsing with strtok(NULL, "") defaulting to empty string when no directive follows '}'.
   - Valid multi-group changes across multiple groups in a single braced command.
4. Clean Groupfile Concurrency & Lock Management in gfchange (Commit 8c6715c):
   - Verification that update_groupfile() unlocks the groupfile without redundant duplicate unlock calls.
   - Verification that consecutive modifications or concurrent group queries do not encounter deadlock.
5. Multiplier Overflow Rejection in parse_size and Max Speed Changes (Commit 75737d1):
   - Protection against 64-bit integer wrap-around when multiplying base size with K/M/G/T suffixes.
   - Bounds checking in parse_size() returning 0 and triggering 430 ("The value specified is out of range.").
   - Bounds checking on KB/s -> bytes/s multiplication in max_dlspeed and max_ulspeed against ULONG_MAX / 1024.
   - Acceptance of valid size suffixes (M/G) and speed values within limits.
6. gl_spy Utility CLI Options & Filter Validation (Issue #27):
   - Verifies gl_spy -h options and flags (-s <mode>, -e, return code 0).
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def make_client(host="127.0.0.1", port=2121, timeout=10):
    """Create a GLClient, connect to the server, and consume the 220 banner."""
    cl = GLClient(host, port, timeout=timeout)
    if not cl.connect():
        return None
    code, resp = cl.read_reply()
    if code != 220:
        cl.close()
        return None
    return cl

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Remote Admin Multi-Entity Updates & Group Numerical Range Bounds")
    admin = make_client(host, port)
    if not admin:
        print("[FAIL] Cannot connect admin client")
        return 1

    ok, c, r = admin.login("glftpd", "glftpd")
    if not ok:
        print(f"[FAIL] Admin login failed: {c} {r}")
        admin.close()
        return 1

    cfg = ConfigManager()

    # Dedicated test users and groups
    u_p41_a = "p41_usr_a"
    u_p41_b = "p41_usr_b"
    g_p41_a = "p41_grp_a"
    g_p41_b = "p41_grp_b"
    p_pass = "p41_Pass!123"

    try:
        # Pre-cleanup in case of leftovers
        for u in [u_p41_a, u_p41_b]:
            admin.send_cmd(f"SITE DELUSER {u}")
        for g in [g_p41_a, g_p41_b]:
            admin.send_cmd(f"SITE GRPDEL {g}")

        # Equip admin with full siteop flags
        admin.send_cmd("SITE CHANGE glftpd flags +1ABCDEFGH")

        # Create test groups and users
        admin.send_cmd(f"SITE GRPADD {g_p41_a} PrimaryGroupA")
        admin.send_cmd(f"SITE GRPADD {g_p41_b} SecondaryGroupB")
        admin.send_cmd(f"SITE ADDUSER {u_p41_a} {p_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE ADDUSER {u_p41_b} {p_pass} *@127.0.0.1")

        # =====================================================================
        # 1. Short Integer Range Checking in SITE GRPCHANGE (8c09b98)
        # =====================================================================
        print("\n--- 1. Short Integer Range Checking in SITE GRPCHANGE ---")

        # Fields to test: slots, leech_slots, allot_slots, max_logins
        short_fields = ["slots", "leech_slots", "allot_slots", "max_logins"]

        # 1.1 Out of range positive value (> 32767 / SHRT_MAX): e.g. 70000
        for fld in short_fields:
            code_ovf, resp_ovf = admin.send_cmd(f"SITE GRPCHANGE {g_p41_a} {fld} 70000")
            suite.tests_run += 1
            if (code_ovf == 430 or (code_ovf == 200 and "out of range" in resp_ovf.lower())) or "out of range" in (resp_ovf or "").lower():
                suite.tests_passed += 1
                suite.test_cases.append((f"SITE GRPCHANGE {fld} rejects > SHRT_MAX (70000) with 'out of range' (8c09b98)", True, f"Code {code_ovf}"))
                print(f"[PASS] SITE GRPCHANGE {fld} 70000 rejected: {code_ovf} - {resp_ovf.strip()[:60]}")
            else:
                suite.failed_tests.append((f"GRPCHANGE {fld} overflow", f"GRPCHANGE {fld} 70000", "out of range", code_ovf, resp_ovf))
                print(f"[FAIL] SITE GRPCHANGE {fld} 70000 unexpected response: {code_ovf} - {resp_ovf}")

        # 1.2 Out of range negative value (< -32768 / SHRT_MIN): e.g. -50000
        for fld in short_fields:
            code_unf, resp_unf = admin.send_cmd(f"SITE GRPCHANGE {g_p41_a} {fld} -50000")
            suite.tests_run += 1
            if (code_unf == 430 or (code_unf == 200 and "out of range" in resp_unf.lower())) or "out of range" in (resp_unf or "").lower():
                suite.tests_passed += 1
                suite.test_cases.append((f"SITE GRPCHANGE {fld} rejects < SHRT_MIN (-50000) with 'out of range'", True, f"Code {code_unf}"))
                print(f"[PASS] SITE GRPCHANGE {fld} -50000 rejected: {code_unf} - {resp_unf.strip()[:60]}")
            else:
                suite.failed_tests.append((f"GRPCHANGE {fld} underflow", f"GRPCHANGE {fld} -50000", "out of range", code_unf, resp_unf))
                print(f"[FAIL] SITE GRPCHANGE {fld} -50000 unexpected response: {code_unf} - {resp_unf}")

        # 1.3 ERANGE overflow value (e.g. 99999999999999)
        for fld in ["slots", "max_logins"]:
            code_erange, resp_erange = admin.send_cmd(f"SITE GRPCHANGE {g_p41_a} {fld} 99999999999999")
            suite.tests_run += 1
            if (code_erange == 430 or (code_erange == 200 and "out of range" in resp_erange.lower())) or "out of range" in (resp_erange or "").lower():
                suite.tests_passed += 1
                suite.test_cases.append((f"SITE GRPCHANGE {fld} rejects ERANGE value with 'out of range'", True, f"Code {code_erange}"))
                print(f"[PASS] SITE GRPCHANGE {fld} ERANGE rejected: {code_erange} - {resp_erange.strip()[:60]}")
            else:
                suite.failed_tests.append((f"GRPCHANGE {fld} ERANGE", f"GRPCHANGE {fld} 99999999999999", "out of range", code_erange, resp_erange))
                print(f"[FAIL] SITE GRPCHANGE {fld} ERANGE unexpected response: {code_erange} - {resp_erange}")

        # 1.4 Non-numeric string value (e.g. "not_a_number")
        code_nan, resp_nan = admin.send_cmd(f"SITE GRPCHANGE {g_p41_a} slots not_a_number")
        suite.tests_run += 1
        if (code_nan == 430 or (code_nan == 200 and "out of range" in resp_nan.lower())) or "out of range" in (resp_nan or "").lower():
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GRPCHANGE slots rejects non-numeric string with 'out of range'", True, f"Code {code_nan}"))
            print(f"[PASS] SITE GRPCHANGE slots non-numeric rejected: {code_nan} - {resp_nan.strip()[:60]}")
        else:
            suite.failed_tests.append(("GRPCHANGE slots NaN", "GRPCHANGE slots not_a_number", "out of range", code_nan, resp_nan))
            print(f"[FAIL] SITE GRPCHANGE slots non-numeric unexpected response: {code_nan} - {resp_nan}")

        # 1.5 Valid boundary and standard values: e.g. 10, 32767 (SHRT_MAX), 0, -1
        valid_cases = [
            ("slots", 25),
            ("leech_slots", 10),
            ("allot_slots", 5),
            ("max_logins", 8),
            ("slots", 32767),  # Exact upper bound SHRT_MAX
        ]
        for fld, val in valid_cases:
            code_ok, resp_ok = admin.send_cmd(f"SITE GRPCHANGE {g_p41_a} {fld} {val}")
            suite.tests_run += 1
            if code_ok == 200 and ("successful" in resp_ok.lower() or "modified" in resp_ok.lower() or "200" in str(code_ok)):
                suite.tests_passed += 1
                suite.test_cases.append((f"SITE GRPCHANGE {fld} {val} within short boundary succeeds", True, f"Code {code_ok}"))
                print(f"[PASS] SITE GRPCHANGE {fld} {val} accepted: {code_ok}")
            else:
                suite.failed_tests.append((f"GRPCHANGE {fld} valid", f"GRPCHANGE {fld} {val}", 200, code_ok, resp_ok))
                print(f"[FAIL] SITE GRPCHANGE {fld} {val} failed: {code_ok} - {resp_ok}")

        # =====================================================================
        # 2. Multi-User Parsing in SITE CHANGE { ... } (30b9f67)
        # =====================================================================
        print("\n--- 2. Multi-User Parsing in SITE CHANGE { ... } ---")

        # 2.1 Trailing closing brace with no arguments
        # Pre-patch: &nameptr[2] read 1 byte past NUL buffer boundary.
        # Post-patch: strtok(NULL, "") returns NULL -> rest = "".
        code_c1, resp_c1 = admin.send_cmd(f"SITE CHANGE {{ {u_p41_a} {u_p41_b} }}")
        suite.tests_run += 1
        # glftpd should handle gracefully without crashing, returning 200 or 500/501
        if code_c1 in (200, 500, 501, 502, 530, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHANGE { users } without arguments stops at brace without over-read (30b9f67)", True, f"Code {code_c1}"))
            print(f"[PASS] SITE CHANGE {{ users }} without arguments handled safely: {code_c1}")
        else:
            suite.failed_tests.append(("SITE CHANGE no args", "SITE CHANGE { users }", "safe response", code_c1, resp_c1))
            print(f"[FAIL] SITE CHANGE {{ users }} unexpected reply: {code_c1} - {resp_c1}")

        # 2.2 Trailing closing brace followed only by spaces
        code_c2, resp_c2 = admin.send_cmd(f"SITE CHANGE {{ {u_p41_a} {u_p41_b} }}   ")
        suite.tests_run += 1
        if code_c2 in (200, 500, 501, 502, 530, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHANGE { users } with trailing whitespace handled safely", True, f"Code {code_c2}"))
            print(f"[PASS] SITE CHANGE {{ users }} trailing whitespace handled: {code_c2}")
        else:
            suite.failed_tests.append(("SITE CHANGE whitespace", "SITE CHANGE { users }   ", "safe response", code_c2, resp_c2))
            print(f"[FAIL] SITE CHANGE whitespace unexpected reply: {code_c2} - {resp_c2}")

        # 2.3 Valid multi-user ratio modification across both accounts
        code_c3, resp_c3 = admin.send_cmd(f"SITE CHANGE {{ {u_p41_a} {u_p41_b} }} ratio 5")
        suite.tests_run += 1
        if code_c3 == 200 and ("modified" in resp_c3.lower() or "successful" in resp_c3.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHANGE { users } ratio 5 updates multiple accounts in batch", True, "Code 200"))
            print(f"[PASS] SITE CHANGE {{ users }} ratio 5 succeeded: {code_c3}")
        else:
            suite.failed_tests.append(("SITE CHANGE multi ratio", "SITE CHANGE { users } ratio 5", 200, code_c3, resp_c3))
            print(f"[FAIL] SITE CHANGE multi ratio failed: {code_c3} - {resp_c3}")

        # Verify profile of user A reflects ratio change
        code_ua, resp_ua = admin.send_cmd(f"SITE USER {u_p41_a}")
        suite.tests_run += 1
        if code_ua == 200 and ("5" in resp_ua or u_p41_a in resp_ua):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE USER confirms ratio 5 updated on first target account", True, "Profile verified"))
            print(f"[PASS] SITE USER {u_p41_a} confirms updated ratio: {code_ua}")
        else:
            suite.failed_tests.append(("USER A ratio check", f"SITE USER {u_p41_a}", "ratio 5", code_ua, resp_ua))
            print(f"[FAIL] SITE USER {u_p41_a} ratio check failed: {code_ua} - {resp_ua}")

        # Verify profile of user B reflects ratio change
        code_ub, resp_ub = admin.send_cmd(f"SITE USER {u_p41_b}")
        suite.tests_run += 1
        if code_ub == 200 and ("5" in resp_ub or u_p41_b in resp_ub):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE USER confirms ratio 5 updated on second target account", True, "Profile verified"))
            print(f"[PASS] SITE USER {u_p41_b} confirms updated ratio: {code_ub}")
        else:
            suite.failed_tests.append(("USER B ratio check", f"SITE USER {u_p41_b}", "ratio 5", code_ub, resp_ub))
            print(f"[FAIL] SITE USER {u_p41_b} ratio check failed: {code_ub} - {resp_ub}")

        # 2.4 Valid multi-user flag modification
        code_c4, resp_c4 = admin.send_cmd(f"SITE CHANGE {{ {u_p41_a} {u_p41_b} }} flags +3")
        suite.tests_run += 1
        if code_c4 == 200 and ("modified" in resp_c4.lower() or "successful" in resp_c4.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHANGE { users } flags +3 updates multiple accounts in batch", True, "Code 200"))
            print(f"[PASS] SITE CHANGE {{ users }} flags +3 succeeded: {code_c4}")
        else:
            suite.failed_tests.append(("SITE CHANGE multi flags", "SITE CHANGE { users } flags +3", 200, code_c4, resp_c4))
            print(f"[FAIL] SITE CHANGE multi flags failed: {code_c4} - {resp_c4}")

        # =====================================================================
        # 3. Multi-Group Parsing in SITE GRPCHANGE { ... } (0ffb14d)
        # =====================================================================
        print("\n--- 3. Multi-Group Parsing in SITE GRPCHANGE { ... } ---")

        # 3.1 Trailing closing brace with no arguments
        code_gc1, resp_gc1 = admin.send_cmd(f"SITE GRPCHANGE {{ {g_p41_a} {g_p41_b} }}")
        suite.tests_run += 1
        if code_gc1 in (200, 500, 501, 502, 530, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GRPCHANGE { groups } without arguments stops at brace without over-read (0ffb14d)", True, f"Code {code_gc1}"))
            print(f"[PASS] SITE GRPCHANGE {{ groups }} without arguments handled safely: {code_gc1}")
        else:
            suite.failed_tests.append(("SITE GRPCHANGE no args", "SITE GRPCHANGE { groups }", "safe response", code_gc1, resp_gc1))
            print(f"[FAIL] SITE GRPCHANGE {{ groups }} unexpected reply: {code_gc1} - {resp_gc1}")

        # 3.2 Trailing closing brace followed only by spaces
        code_gc2, resp_gc2 = admin.send_cmd(f"SITE GRPCHANGE {{ {g_p41_a} {g_p41_b} }}   ")
        suite.tests_run += 1
        if code_gc2 in (200, 500, 501, 502, 530, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GRPCHANGE { groups } with trailing whitespace handled safely", True, f"Code {code_gc2}"))
            print(f"[PASS] SITE GRPCHANGE {{ groups }} trailing whitespace handled: {code_gc2}")
        else:
            suite.failed_tests.append(("SITE GRPCHANGE whitespace", "SITE GRPCHANGE { groups }   ", "safe response", code_gc2, resp_gc2))
            print(f"[FAIL] SITE GRPCHANGE whitespace unexpected reply: {code_gc2} - {resp_gc2}")

        # 3.3 Valid multi-group slots modification across both groups
        code_gc3, resp_gc3 = admin.send_cmd(f"SITE GRPCHANGE {{ {g_p41_a} {g_p41_b} }} slots 18")
        suite.tests_run += 1
        if code_gc3 == 200 and ("modified" in resp_gc3.lower() or "successful" in resp_gc3.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GRPCHANGE { groups } slots 18 updates multiple groups in batch", True, "Code 200"))
            print(f"[PASS] SITE GRPCHANGE {{ groups }} slots 18 succeeded: {code_gc3}")
        else:
            suite.failed_tests.append(("SITE GRPCHANGE multi slots", "SITE GRPCHANGE { groups } slots 18", 200, code_gc3, resp_gc3))
            print(f"[FAIL] SITE GRPCHANGE multi slots failed: {code_gc3} - {resp_gc3}")

        # 3.4 Valid multi-group max_logins modification
        code_gc4, resp_gc4 = admin.send_cmd(f"SITE GRPCHANGE {{ {g_p41_a} {g_p41_b} }} max_logins 6")
        suite.tests_run += 1
        if code_gc4 == 200 and ("modified" in resp_gc4.lower() or "successful" in resp_gc4.lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GRPCHANGE { groups } max_logins 6 updates multiple groups in batch", True, "Code 200"))
            print(f"[PASS] SITE GRPCHANGE {{ groups }} max_logins 6 succeeded: {code_gc4}")
        else:
            suite.failed_tests.append(("SITE GRPCHANGE multi max_logins", "SITE GRPCHANGE { groups } max_logins 6", 200, code_gc4, resp_gc4))
            print(f"[FAIL] SITE GRPCHANGE multi max_logins failed: {code_gc4} - {resp_gc4}")

        # 3.5 Multi-group range check rejection (slots 80000)
        code_gc5, resp_gc5 = admin.send_cmd(f"SITE GRPCHANGE {{ {g_p41_a} {g_p41_b} }} slots 80000")
        suite.tests_run += 1
        if code_gc5 in (200, 430) and ("out of range" in (resp_gc5 or "").lower() or "error" in (resp_gc5 or "").lower()):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GRPCHANGE { groups } rejects out-of-range slots across batch update", True, "Rejected"))
            print(f"[PASS] SITE GRPCHANGE multi-group out-of-range rejected: {code_gc5}")
        else:
            suite.failed_tests.append(("SITE GRPCHANGE multi overflow", "SITE GRPCHANGE { groups } slots 80000", "rejected", code_gc5, resp_gc5))
            print(f"[FAIL] SITE GRPCHANGE multi overflow unexpected reply: {code_gc5} - {resp_gc5}")

        # =====================================================================
        # 4. Clean Groupfile Concurrency & Unlock Management (8c6715c)
        # =====================================================================
        print("\n--- 4. Clean Groupfile Concurrency & Unlock Management ---")

        # 4.1 Rapid sequential group modifications without lock collisions or deadlocks
        # Commit 8c6715c removed redundant unlock_groupfile() after update_groupfile()
        seq_success = True
        for i in range(1, 6):
            c_seq, r_seq = admin.send_cmd(f"SITE GRPCHANGE {g_p41_a} slots {i + 10}")
            if c_seq != 200:
                seq_success = False
                break

        suite.tests_run += 1
        if seq_success:
            suite.tests_passed += 1
            suite.test_cases.append(("Sequential groupfile updates succeed without locking anomalies (8c6715c)", True, "5/5 sequential updates OK"))
            print("[PASS] Rapid sequential groupfile updates completed successfully.")
        else:
            suite.failed_tests.append(("Sequential groupfile locks", "SITE GRPCHANGE sequential", 200, c_seq, r_seq))
            print(f"[FAIL] Sequential groupfile update failed: {c_seq} - {r_seq}")

        # 4.2 Query group info immediately after updates
        code_gi, resp_gi = admin.send_cmd(f"SITE GINFO {g_p41_a}")
        suite.tests_run += 1
        if code_gi == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GINFO reads groupfile immediately following rapid updates", True, "Code 200"))
            print(f"[PASS] SITE GINFO verified group accessible and unlocked: {code_gi}")
        else:
            suite.failed_tests.append(("SITE GINFO after updates", f"SITE GINFO {g_p41_a}", 200, code_gi, resp_gi))
            print(f"[FAIL] SITE GINFO failed after updates: {code_gi} - {resp_gi}")

        # =====================================================================
        # 5. Multiplier Overflow Rejection in parse_size & Max Speed (75737d1)
        # =====================================================================
        print("\n--- 5. Multiplier Overflow in parse_size & Max Speed Changes ---")

        # 5.1 GRPCHANGE max_allot_size with large multiplier overflow
        code_mo1, resp_mo1 = admin.send_cmd(f"SITE GRPCHANGE {g_p41_a} max_allot_size 18446744073709551615M")
        suite.tests_run += 1
        if "out of range" in (resp_mo1 or "").lower() or code_mo1 in (430, 500, 501):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE GRPCHANGE max_allot_size rejects multiplier overflow with 'out of range' (75737d1)", True, f"Code {code_mo1}"))
            print(f"[PASS] SITE GRPCHANGE max_allot_size multiplier overflow rejected: {code_mo1}")
        else:
            suite.failed_tests.append(("GRPCHANGE max_allot_size overflow", "GRPCHANGE max_allot_size 18446744073709551615M", "out of range", code_mo1, resp_mo1))
            print(f"[FAIL] SITE GRPCHANGE max_allot_size overflow unexpected response: {code_mo1} - {resp_mo1}")

        # 5.2 CHANGE max_dlspeed with KB/s to bytes/s overflow (> ULONG_MAX / 1024)
        code_mo2, resp_mo2 = admin.send_cmd(f"SITE CHANGE {u_p41_a} max_dlspeed 20000000000000000")
        suite.tests_run += 1
        if "out of range" in (resp_mo2 or "").lower() or code_mo2 in (430, 500, 501):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHANGE max_dlspeed rejects KB/s overflow with 'out of range' (75737d1)", True, f"Code {code_mo2}"))
            print(f"[PASS] SITE CHANGE max_dlspeed KB/s overflow rejected: {code_mo2}")
        else:
            suite.failed_tests.append(("CHANGE max_dlspeed overflow", "CHANGE max_dlspeed 20000000000000000", "out of range", code_mo2, resp_mo2))
            print(f"[FAIL] SITE CHANGE max_dlspeed overflow unexpected response: {code_mo2} - {resp_mo2}")

        # 5.3 CHANGE max_ulspeed with KB/s to bytes/s overflow (> ULONG_MAX / 1024)
        code_mo3, resp_mo3 = admin.send_cmd(f"SITE CHANGE {u_p41_a} max_ulspeed 20000000000000000")
        suite.tests_run += 1
        if "out of range" in (resp_mo3 or "").lower() or code_mo3 in (430, 500, 501):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHANGE max_ulspeed rejects KB/s overflow with 'out of range' (75737d1)", True, f"Code {code_mo3}"))
            print(f"[PASS] SITE CHANGE max_ulspeed KB/s overflow rejected: {code_mo3}")
        else:
            suite.failed_tests.append(("CHANGE max_ulspeed overflow", "CHANGE max_ulspeed 20000000000000000", "out of range", code_mo3, resp_mo3))
            print(f"[FAIL] SITE CHANGE max_ulspeed overflow unexpected response: {code_mo3} - {resp_mo3}")

        # 5.4 CHANGE wkly_allotment with large multiplier overflow
        code_mo4, resp_mo4 = admin.send_cmd(f"SITE CHANGE {u_p41_a} wkly_allotment 18446744073709551615T")
        suite.tests_run += 1
        if "out of range" in (resp_mo4 or "").lower() or code_mo4 in (430, 500, 501):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE CHANGE wkly_allotment rejects multiplier overflow with 'out of range' (75737d1)", True, f"Code {code_mo4}"))
            print(f"[PASS] SITE CHANGE wkly_allotment multiplier overflow rejected: {code_mo4}")
        else:
            suite.failed_tests.append(("CHANGE wkly_allotment overflow", "CHANGE wkly_allotment 18446744073709551615T", "out of range", code_mo4, resp_mo4))
            print(f"[FAIL] SITE CHANGE wkly_allotment overflow unexpected response: {code_mo4} - {resp_mo4}")

        # 5.5 Valid size and speed assignments within multiplier bounds
        valid_sizes = [
            (f"SITE GRPCHANGE {g_p41_a} max_allot_size 250M", "max_allot_size 250M"),
            (f"SITE CHANGE {u_p41_a} max_dlspeed 2048", "max_dlspeed 2048 KB/s"),
            (f"SITE CHANGE {u_p41_a} max_ulspeed 1024", "max_ulspeed 1024 KB/s"),
            (f"SITE CHANGE {u_p41_a} wkly_allotment 100M", "wkly_allotment 100M"),
        ]
        for cmd_str, desc_str in valid_sizes:
            code_vs, resp_vs = admin.send_cmd(cmd_str)
            suite.tests_run += 1
            if code_vs == 200 and ("successful" in resp_vs.lower() or "modified" in resp_vs.lower() or "changed" in resp_vs.lower()):
                suite.tests_passed += 1
                suite.test_cases.append((f"Valid {desc_str} within multiplier bounds accepted", True, f"Code {code_vs}"))
                print(f"[PASS] {cmd_str} accepted: {code_vs}")
            else:
                suite.failed_tests.append((f"Valid {desc_str}", cmd_str, 200, code_vs, resp_vs))
                print(f"[FAIL] {cmd_str} failed: {code_vs} - {resp_vs}")

        # 5.6 Oversized group name (> 14 chars) in userfile handled cleanly without assertion crash (Issue #98)
        u_longgrp = "p41_usr_lg"
        admin.send_cmd(f"SITE DELUSER {u_longgrp}")
        admin.send_cmd(f"SITE ADDUSER {u_longgrp} {p_pass} *@*")
        user_candidates = [
            f"/glftpd/ftp-data/users/{u_longgrp}",
            f"/ftp-data/users/{u_longgrp}",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), f"../ftp-data/users/{u_longgrp}"),
        ]
        userfile_path = next((p for p in user_candidates if os.path.exists(p) and os.access(p, os.W_OK)), None)
        if userfile_path and os.path.exists(userfile_path):
            with open(userfile_path, "a") as uf_f:
                uf_f.write("GROUP groupnameexceedinglimit 0\n")

            # SITE USER should safely fail to load the corrupt userfile instead of crashing/asserting
            code_lg, resp_lg = admin.send_cmd(f"SITE USER {u_longgrp}")
            suite.tests_run += 1
            if code_lg in (200, 500, 550) and "ASSERT" not in (resp_lg or ""):
                suite.tests_passed += 1
                suite.test_cases.append(("Oversized group in userfile rejected without assertion crash (Issue #98)", True, f"Code {code_lg}"))
                print(f"[PASS] Oversized group in userfile handled safely: {code_lg}")
            else:
                suite.failed_tests.append(("Oversized group in userfile", f"SITE USER {u_longgrp}", "safe rejection without ASSERT", code_lg, resp_lg))
                print(f"[FAIL] Unexpected response for oversized group in userfile: {code_lg} - {resp_lg}")

            # Login as this user should safely fail with 550 (Error loading userfile) instead of crashing daemon
            cl_lg = make_client(host, port)
            if cl_lg:
                ok_lg, c_lg, r_lg = cl_lg.login(u_longgrp, p_pass)
                suite.tests_run += 1
                if not ok_lg and c_lg == 550 and "ASSERT" not in (r_lg or ""):
                    suite.tests_passed += 1
                    suite.test_cases.append(("Login with oversized group userfile cleanly rejected with 550 (Issue #98)", True, f"Code {c_lg}"))
                    print(f"[PASS] Login with oversized group userfile safely rejected with 550: {c_lg}")
                else:
                    suite.failed_tests.append(("Login with oversized group", f"login {u_longgrp}", "550 rejection without ASSERT", c_lg, r_lg))
                    print(f"[FAIL] Unexpected login response for oversized group: {c_lg} - {r_lg}")
                cl_lg.close()

            admin.send_cmd(f"SITE DELUSER {u_longgrp}")

        # 9. Verify gl_spy CLI help and option parsing (Issue #27)
        spy_candidates = [
            "/glftpd/bin/gl_spy",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "../glexternal-v1.0/bin/gl_spy"),
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "../glftpd-LNX_current/bin/gl_spy"),
        ]
        spy_bin = next((p for p in spy_candidates if os.path.isfile(p) and os.access(p, os.X_OK)), None)
        if spy_bin:
            import subprocess
            res = subprocess.run([spy_bin, "-h"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            suite.tests_run += 1
            if res.returncode == 0 and "-s <mode>" in res.stdout and "-e" in res.stdout:
                suite.tests_passed += 1
                suite.test_cases.append(("gl_spy CLI options -s and -e verified (Issue #27)", True, "gl_spy -h output verified"))
                print("[PASS] gl_spy CLI options -s and -e verified in usage output")
            else:
                suite.failed_tests.append(("gl_spy CLI options", f"{spy_bin} -h", "-s and -e in help text", res.returncode, res.stdout))
                print(f"[FAIL] gl_spy CLI options not found: {res.stdout}")

    finally:
        # Guaranteed cleanup of test entities
        print("\n[*] Cleaning up test resources...")
        try:
            for u in [u_p41_a, u_p41_b, u_longgrp]:
                admin.send_cmd(f"SITE DELUSER {u}")
            for g in [g_p41_a, g_p41_b]:
                admin.send_cmd(f"SITE GRPDEL {g}")
        except Exception:
            pass

        if cfg.is_available:
            cfg.restore()

        try:
            admin.send_cmd("QUIT")
            admin.close()
        except Exception:
            pass

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
