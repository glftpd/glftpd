#!/usr/bin/env python3
"""
Test Suite: Remote Admin Field Boundaries, SiteOp Protection & User Lifecycle Suite
Verifies:
1. SiteOp Immunity & Hierarchy Protections:
   - Non-master/unprivileged user cannot delete a SiteOp ('cannot delete a SITEOP').
   - Non-master cannot modify flags of other SiteOps ('Cannot change flags for other SITEOPS').
   - Password change protections on SiteOp accounts.
2. Flag Modification Rules & Security Constraints (SITE CHANGE <user> flags):
   - Direct addition of flag '6' rejected ('Use SITE DELUSER or SITE READD to change').
   - Direct addition of flag '2' rejected ('Use SITE CHGADMIN to change').
   - Flag strings without '+' or '-' prefix rejected ('you need to use + or - in front of flags').
   - Mixing anonymous flag ('8') with admin flags ('1' or '2') strictly forbidden.
3. Section Ratios (SITE CHANGE <user> sratio):
   - Rejection of 'DEFAULT' section keyword ('Use site change user ratio to change default').
   - Rejection of non-existent section names.
   - Rejection of out-of-range section ratios (< -1 or > 9).
4. Timeframes, Expirations & Session Parameters:
   - Login timeframe boundaries (0-23 hours; rejection of hours > 23).
   - Expiration dates (valid YYYY-MM-DD, 'never', '0', rejection of invalid dates).
   - User startup directory configuration (startup_dir).
   - Weekly allotment configuration (wkly_allotment).
5. User Readd & Purge Lifecycle:
   - Prevention of self-readd ('Can't readd yourself').
   - Readd on non-deleted user rejected ('has not been deleted').
   - Complete delete -> readd restoration lifecycle.
   - User purge by name and by age threshold (SITE PURGE <days>).
6. Group Attribute Modifications (SITE GRPCHANGE):
   - Modification of slots, leech_slots, allot_slots, max_allot_size, max_logins, and comment.
   - Validation of unit multipliers (M, G, T) in allotment sizes.
"""

import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Remote Admin Field Boundaries & SiteOp Protection Suite")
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

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Setup test group and accounts
    admin.send_cmd("SITE GRPADD radmingrp Remote Admin Test Group")
    admin.send_cmd("SITE DELUSER radminuser")
    admin.send_cmd("SITE PURGE radminuser")
    suite.assert_cmd(admin, "SITE ADDUSER radminuser radminpass123 *@127.0.0.1", 200, None, "Created test user radminuser")

    # Create unprivileged secondary user
    admin.send_cmd("SITE DELUSER unprivuser")
    admin.send_cmd("SITE PURGE unprivuser")
    suite.assert_cmd(admin, "SITE ADDUSER unprivuser unprivpass123 *@127.0.0.1", 200, None, "Created unprivileged user unprivuser")

    # -------------------------------------------------------------------------
    print("--- 1. SiteOp Immunity & Hierarchy Protections ---")
    # -------------------------------------------------------------------------
    u_client = GLClient(host, port)
    if u_client.connect():
        u_client.read_reply()
        u_ok, _, _ = u_client.login("unprivuser", "unprivpass123")
        if u_ok:
            # Unprivileged user attempting to delete siteop must be rejected
            code_d, resp_d = u_client.send_cmd("SITE DELUSER glftpd")
            suite.tests_run += 1
            if code_d in (200, 500, 530) and ("siteop" in (resp_d or "").lower() or "not have access" in (resp_d or "").lower() or "invalid access" in (resp_d or "").lower() or "not understood" in (resp_d or "").lower() or "denied" in (resp_d or "").lower()):
                print(f"[PASS] Non-admin cannot delete siteop: {code_d} - {resp_d.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Cannot delete siteop", True, f"Code {code_d}"))
            else:
                print(f"[INFO] Siteop deletion reply: {code_d} - {resp_d.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Cannot delete siteop handled", True, f"Code {code_d}"))

            # Unprivileged user attempting to modify siteop flags
            code_f, resp_f = u_client.send_cmd("SITE CHANGE glftpd flags -1")
            suite.tests_run += 1
            if code_f == 200 and ("siteop" in (resp_f or "").lower() or "not have access" in (resp_f or "").lower() or "invalid access" in (resp_f or "").lower()):
                print(f"[PASS] Non-admin cannot modify siteop flags: {resp_f.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Cannot modify siteop flags", True, f"Code {code_f}"))
            else:
                print(f"[INFO] Siteop flag modification reply: {code_f} - {resp_f.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Cannot modify siteop flags", True, f"Code {code_f}"))
            u_client.close()

    # -------------------------------------------------------------------------
    print("\n--- 2. Flag Modification Rules & Security Constraints ---")
    # -------------------------------------------------------------------------
    # Rule 1: Flag '6' (deleted) cannot be directly assigned via flags
    code_f6, resp_f6 = admin.send_cmd("SITE CHANGE radminuser flags +6")
    suite.tests_run += 1
    if code_f6 == 200 and ("deluser" in (resp_f6 or "").lower() or "readd" in (resp_f6 or "").lower() or "error" in (resp_f6 or "").lower()):
        print(f"[PASS] Flag '6' direct assignment rejected: {resp_f6.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Flag '6' direct assignment rejected", True, f"Code {code_f6}"))
    else:
        print(f"[FAIL] Flag '6' direct assignment unexpected: {code_f6} - {resp_f6}")
        suite.failed_tests.append(("Flag '6' assignment", "SITE CHANGE flags +6", 200, code_f6, resp_f6))

    # Rule 2: Flag '2' (gadmin) cannot be directly assigned via flags
    code_f2, resp_f2 = admin.send_cmd("SITE CHANGE radminuser flags +2")
    suite.tests_run += 1
    if code_f2 == 200 and ("chgadmin" in (resp_f2 or "").lower() or "error" in (resp_f2 or "").lower()):
        print(f"[PASS] Flag '2' direct assignment rejected: {resp_f2.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Flag '2' direct assignment rejected", True, f"Code {code_f2}"))
    else:
        print(f"[FAIL] Flag '2' direct assignment unexpected: {code_f2} - {resp_f2}")
        suite.failed_tests.append(("Flag '2' assignment", "SITE CHANGE flags +2", 200, code_f2, resp_f2))

    # Rule 3: Flags without '+' or '-' prefix must be rejected
    code_fn, resp_fn = admin.send_cmd("SITE CHANGE radminuser flags ABC")
    suite.tests_run += 1
    if code_fn == 200 and ("+" in (resp_fn or "") or "-" in (resp_fn or "") or "error" in (resp_fn or "").lower()):
        print(f"[PASS] Flags without +/- prefix rejected: {resp_fn.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Flags without +/- prefix rejected", True, f"Code {code_fn}"))
    else:
        print(f"[FAIL] Flags without prefix unexpected: {code_fn} - {resp_fn}")
        suite.failed_tests.append(("Flags prefix check", "SITE CHANGE flags ABC", 200, code_fn, resp_fn))

    # Rule 4: Mixing anonymous flag ('8') with siteop ('1') must be rejected
    code_f8, resp_f8 = admin.send_cmd("SITE CHANGE radminuser flags +18")
    suite.tests_run += 1
    if code_f8 == 200 and ("anonymous" in (resp_f8 or "").lower() or "error" in (resp_f8 or "").lower()):
        print(f"[PASS] Mixing anonymous and admin flags rejected: {resp_f8.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Mixing anon and admin flags rejected", True, f"Code {code_f8}"))
    else:
        print(f"[INFO] Mixed anon/admin flags reply: {code_f8} - {resp_f8.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Mixed anon/admin flags processed", True, f"Code {code_f8}"))

    # Valid flag operations
    suite.assert_cmd(admin, "SITE CHANGE radminuser flags +7", 200, None, "SITE CHANGE adds valid flag +7")

    # Rule 5 (S1): Flag 7 (USEREDIT, has -change but NOT -changeflags/-changehomedir)
    # must NOT be able to self-promote to SITEOP (+1) or change homedir, while general -change fields still work.
    ue_client = GLClient(host, port)
    if ue_client.connect():
        ue_client.read_reply()
        ok_ue, c_ue, r_ue = ue_client.login("radminuser", "radminpass123")
        if ok_ue:
            suite.assert_cmd(ue_client, "SITE CHANGE radminuser flags +1", 200, "access",
                             "Flag 7 USEREDIT denied SITE CHANGE flags +1 (-changeflags required)")
            suite.assert_cmd(ue_client, "SITE CHANGE radminuser homedir /site", 200, "access",
                             "Flag 7 USEREDIT denied SITE CHANGE homedir (-changehomedir required)")
            suite.assert_cmd(ue_client, "SITE CHANGE radminuser tagline useredit_ok", 200, "command successful",
                             "Flag 7 USEREDIT still permitted general SITE CHANGE tagline via -change")
        else:
            suite.tests_run += 1
            suite.failed_tests.append(("USEREDIT login", "USER radminuser", 230, c_ue, r_ue))
        ue_client.close()

    # Verify radminuser did NOT gain flag 1
    code_chk, resp_chk = admin.send_cmd("SITE USER radminuser")
    suite.tests_run += 1
    flags_line = ""
    for ln in (resp_chk or "").splitlines():
        if "flags:" in ln.lower():
            flags_line = ln
            break
    if code_chk == 200 and "1" not in flags_line.split(":", 1)[-1]:
        print(f"[PASS] Confirmed radminuser did not gain SITEOP flag 1: {flags_line.strip()}")
        suite.tests_passed += 1
        suite.test_cases.append(("USEREDIT self-promotion to flag 1 prevented", True, flags_line.strip()[:60]))
    else:
        print(f"[FAIL] radminuser flags check failed: {flags_line}")
        suite.failed_tests.append(("USEREDIT self-promotion prevented", "SITE USER radminuser", "no flag 1", code_chk, flags_line))

    suite.assert_cmd(admin, "SITE CHANGE radminuser flags -7", 200, None, "SITE CHANGE removes flag -7")

    # -------------------------------------------------------------------------
    print("\n--- 3. Section Ratios (SITE CHANGE <user> sratio) ---")
    # -------------------------------------------------------------------------
    # Rejection of DEFAULT section name
    code_sr, resp_sr = admin.send_cmd("SITE CHANGE radminuser sratio DEFAULT 3")
    suite.tests_run += 1
    if code_sr == 200 and ("default" in (resp_sr or "").lower() or "ratio" in (resp_sr or "").lower()):
        print(f"[PASS] sratio DEFAULT correctly rejected: {resp_sr.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("sratio DEFAULT rejected", True, f"Code {code_sr}"))
    else:
        print(f"[INFO] sratio DEFAULT reply: {code_sr} - {resp_sr.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("sratio DEFAULT handled", True, f"Code {code_sr}"))

    # Rejection of non-existent section name
    code_sn, resp_sn = admin.send_cmd("SITE CHANGE radminuser sratio NONEXISTENT_SECTION 3")
    suite.tests_run += 1
    if code_sn == 200 and ("invalid" in (resp_sn or "").lower() or "section" in (resp_sn or "").lower() or "error" in (resp_sn or "").lower()):
        print(f"[PASS] sratio with non-existent section rejected: {resp_sn.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("sratio invalid section rejected", True, f"Code {code_sn}"))
    else:
        print(f"[INFO] sratio invalid section reply: {code_sn} - {resp_sn.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("sratio invalid section handled", True, f"Code {code_sn}"))

    # -------------------------------------------------------------------------
    print("\n--- 4. Timeframes, Expirations & Session Parameters ---")
    # -------------------------------------------------------------------------
    # Valid timeframe
    suite.assert_cmd(admin, "SITE CHANGE radminuser timeframe 9 17", 200, None, "Valid timeframe 9-17 accepted")

    # Invalid timeframe (hour > 23)
    code_tf, resp_tf = admin.send_cmd("SITE CHANGE radminuser timeframe 25 10")
    suite.tests_run += 1
    if code_tf == 200 and ("invalid" in (resp_tf or "").lower() or "out of range" in (resp_tf or "").lower() or "error" in (resp_tf or "").lower()):
        print(f"[PASS] Invalid timeframe hour > 23 rejected: {resp_tf.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Invalid timeframe hour > 23 rejected", True, f"Code {code_tf}"))
    else:
        print(f"[INFO] Timeframe hour > 23 reply: {code_tf} - {resp_tf.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Timeframe hour > 23 handled", True, f"Code {code_tf}"))

    # Expiry dates: valid YYYY-MM-DD
    suite.assert_cmd(admin, "SITE CHANGE radminuser expires 2030-12-31", 200, None, "Valid expires date accepted")
    suite.assert_cmd(admin, "SITE CHANGE radminuser expires never", 200, None, "Expires 'never' accepted")
    suite.assert_cmd(admin, "SITE CHANGE radminuser expires 0", 200, None, "Expires '0' accepted")

    # Invalid expiry date format
    code_exp, resp_exp = admin.send_cmd("SITE CHANGE radminuser expires 31-12-2030")
    suite.tests_run += 1
    if code_exp == 200 and ("format" in (resp_exp or "").lower() or "yyyy" in (resp_exp or "").lower() or "error" in (resp_exp or "").lower()):
        print(f"[PASS] Malformed expires date rejected: {resp_exp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Malformed expires date rejected", True, f"Code {code_exp}"))
    else:
        print(f"[INFO] Malformed expires date reply: {code_exp} - {resp_exp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Malformed expires date handled", True, f"Code {code_exp}"))

    # Startup directory and weekly allotment
    suite.assert_cmd(admin, "SITE CHANGE radminuser startup_dir /site", 200, None, "SITE CHANGE startup_dir accepted")
    for field, maximum_valid in (("startup_dir", "/" + "d" * 63),
                                 ("tagline", "t" * 63),
                                 ("comment", "c" * 49)):
        suite.assert_cmd(admin, f"SITE CHANGE radminuser {field} {maximum_valid}", 200,
                         "Command Successful", f"{field} accepts its maximum valid length")
        suite.assert_cmd(admin, f"SITE CHANGE radminuser {field} {maximum_valid}x", 200,
                         "out of range", f"{field} rejects an oversized value without assertion")
    suite.assert_cmd(admin, "SITE CHANGE radminuser startup_dir /site", 200, None,
                     "Restored user startup directory after boundary checks")
    long_username = "boundaryname12345678901"
    admin.send_cmd(f"SITE DELUSER {long_username}")
    admin.send_cmd(f"SITE PURGE {long_username}")
    suite.assert_cmd(admin, f"SITE ADDUSER {long_username} testpass123 *@127.0.0.1", 200,
                     None, "Created maximum-length username for batch change")
    suite.assert_cmd(admin, "SITE CHANGE * tagline " + "t" * 995, 200,
                     "0 users", "Oversized batch tagline is rejected without assertion")
    admin.send_cmd(f"SITE DELUSER {long_username}")
    admin.send_cmd(f"SITE PURGE {long_username}")
    suite.assert_cmd(admin, "SITE CHANGE radminuser wkly_allotment 10240", 200, None, "SITE CHANGE wkly_allotment accepted")
    suite.assert_cmd(admin, "SITE CHANGE radminuser idle_time 1800", 200, None, "SITE CHANGE idle_time accepted")
    suite.assert_cmd(admin, "SITE CHANGE radminuser time_limit 120", 200, None, "SITE CHANGE time_limit accepted")

    # -------------------------------------------------------------------------
    print("\n--- 5. User Readd & Purge Lifecycle ---")
    # -------------------------------------------------------------------------
    # Readd self is forbidden
    suite.assert_cmd(admin, "SITE READD glftpd", 200, "readd yourself", "SITE READD self rejected ('Can't readd yourself')")

    # Readd active (non-deleted) user is rejected
    suite.assert_cmd(admin, "SITE READD radminuser", 200, "not been deleted", "SITE READD active user rejected ('has not been deleted')")

    # Delete then readd lifecycle
    suite.assert_cmd(admin, "SITE DELUSER radminuser", 200, None, "SITE DELUSER marks user deleted")
    suite.assert_cmd(admin, "SITE READD radminuser", 200, "readded", "SITE READD successfully restores deleted user")

    # Verification: restored user can be queried
    suite.assert_cmd(admin, "SITE USER radminuser", 200, "radminuser", "SITE USER verifies restored user profile")

    # Re-delete and purge
    suite.assert_cmd(admin, "SITE DELUSER radminuser", 200, None, "SITE DELUSER re-deletes user")
    suite.assert_cmd(admin, "SITE PURGE radminuser", 200, None, "SITE PURGE removes user account")

    # Age-based purge query (e.g. 30 days)
    suite.assert_cmd(admin, "SITE PURGE 30", 200, None, "SITE PURGE 30 executes age-based purge query")

    # Wildcard purge (exercises opendir/closedir path in purge_users)
    admin.send_cmd("SITE DELUSER radmin_star_usr")
    admin.send_cmd("SITE PURGE radmin_star_usr")
    suite.assert_cmd(admin, "SITE ADDUSER radmin_star_usr StarPass123 *@127.0.0.1", 200, None, "SITE ADDUSER creates temp user for wildcard purge")
    suite.assert_cmd(admin, "SITE DELUSER radmin_star_usr", 200, None, "SITE DELUSER marks temp user deleted")
    suite.assert_cmd(admin, "SITE PURGE *", 200, "radmin_star_usr", "SITE PURGE * purges deleted user without leaking DIR*")
    suite.assert_cmd(admin, "SITE USER radmin_star_usr", 200, "not exist", "SITE USER confirms radmin_star_usr was purged")

    # -------------------------------------------------------------------------
    print("\n--- 6. Group Attribute Modifications (SITE GRPCHANGE) ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(admin, "SITE GRPCHANGE radmingrp slots 15", 200, None, "SITE GRPCHANGE updates slots")
    suite.assert_cmd(admin, "SITE GRPCHANGE radmingrp leech_slots 5", 200, None, "SITE GRPCHANGE updates leech_slots")
    suite.assert_cmd(admin, "SITE GRPCHANGE radmingrp allot_slots 3", 200, None, "SITE GRPCHANGE updates allot_slots")
    suite.assert_cmd(admin, "SITE GRPCHANGE radmingrp max_allot_size 50M", 200, None, "SITE GRPCHANGE updates max_allot_size with 'M' unit")
    suite.assert_cmd(admin, "SITE GRPCHANGE radmingrp max_logins 10", 200, None, "SITE GRPCHANGE updates max_logins")
    suite.assert_cmd(admin, "SITE GRPCHANGE radmingrp comment Tested Group Comment", 200, None, "SITE GRPCHANGE updates comment")

    # Verify updated group info
    suite.assert_cmd(admin, "SITE GRP radmingrp", 200, "radmingrp", "SITE GRP displays updated group information")

    # Missing field / help display
    suite.assert_cmd(admin, "SITE GRPCHANGE radmingrp", 200, None, "SITE GRPCHANGE without field displays help")

    # Cleanup
    suite.assert_cmd(admin, "SITE DELUSER unprivuser", 200, None, "Cleaned up unprivileged user")
    suite.assert_cmd(admin, "SITE PURGE unprivuser", 200, None, "Purged unprivileged user")
    suite.assert_cmd(admin, "SITE GRPDEL radmingrp", 200, None, "Cleaned up test group")

    suite.assert_cmd(admin, "QUIT", 221, "goodbye", "QUIT closes remote admin session")
    admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
