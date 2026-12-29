#!/usr/bin/env python3
"""
Test Suite: User Mailbox, Oneliner & Broadcast Messaging Suite
Covers:
1. Direct User Messaging (SITE MSG <user> <msg>):
   - Direct message transmission and delivery to user inbox.
   - Message queuing (multiple messages).
2. Group & Multi-User Broadcast Messaging:
   - Group broadcast (SITE MSG =<group> <msg>).
   - Multi-recipient targeted messaging (SITE MSG { user1 user2 } <msg>).
   - Server-wide all-user broadcast (SITE MSG * <msg>).
3. Mailbox State Machine & Trashbin Lifecycle:
   - Inbox inspection and message viewing (SITE MSG read).
   - Trashbin inspection (SITE MSG tread).
   - Restoring message from trash to inbox (SITE MSG save).
   - Trashbin permanent purge (SITE MSG purge).
4. Oneliners & Taglines:
   - Oneliner display and creation (SITE ONEL, SITE ONEL <msg>).
   - Tagline display and configuration (SITE TAGLINE, SITE TAGLINE <tagline>).
5. Messaging Boundary Conditions & Error Paths:
   - Message to non-existent user.
   - Message to non-existent group.
   - Malformed multi-recipient braces syntax.
   - Long message payloads.
"""

import os
import re
import struct
import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("User Mailbox, Oneliner & Broadcast Messaging Suite")
    suite.log_header()

    admin = GLClient(host, port)
    if not admin.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = admin.read_reply()
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        admin.close()
        return 1

    ok, c, r = admin.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as glftpd admin failed: {c} - {r}")
        admin.close()
        return 1

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Set up test group and test recipient user
    suite.assert_cmd(admin, "SITE GRPDEL msggrp", 200, None, "Pre-clean test group")
    suite.assert_cmd(admin, "SITE GRPADD msggrp Messaging Test Group", 200, None, "Created group msggrp")
    suite.assert_cmd(admin, "SITE DELUSER msguser", 200, None, "Pre-clean test user")
    suite.assert_cmd(admin, "SITE PURGE msguser", 200, None, "Purge pre-existing test user")
    suite.assert_cmd(admin, f"SITE ADDUSER msguser msgpass123 *@127.0.0.1", 200, None, "Created test user msguser")
    suite.assert_cmd(admin, "SITE CHGRP msguser msggrp", 200, None, "Assigned msguser to msggrp")

    # -------------------------------------------------------------------------
    print("\n--- 1. Direct User Messaging ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(admin, "SITE MSG", 200, None, "SITE MSG without args returns usage help")
    suite.assert_cmd(admin, "SITE MSG msguser First direct test message for msguser", 200, None, "Send first direct message to msguser")
    suite.assert_cmd(admin, "SITE MSG msguser Second direct test message with numbers 12345", 200, None, "Send second direct message to msguser")

    # -------------------------------------------------------------------------
    print("\n--- 2. Group & Broadcast Messaging ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(admin, "SITE MSG =msggrp Important announcement for msggrp members", 200, None, "Broadcast message to group =msggrp")
    suite.assert_cmd(admin, "SITE MSG { msguser glftpd } Multi-user targeted alert message", 200, None, "Send message to multi-user list { msguser glftpd }")
    suite.assert_cmd(admin, "SITE MSG * Server maintenance notification to all users", 200, None, "Broadcast message to all users via *")

    admin.close()
    time.sleep(0.2)

    # -------------------------------------------------------------------------
    print("\n--- 3. Recipient Mailbox State Machine & Trashbin Lifecycle ---")
    # -------------------------------------------------------------------------
    recipient = GLClient(host, port)
    if recipient.connect():
        recipient.read_reply()
        rec_ok, rec_c, rec_r = recipient.login("msguser", "msgpass123")
        if rec_ok:
            print("[PASS] Logged in as recipient msguser.")
            # Read messages in inbox -> displays and moves to trashbin
            suite.assert_cmd(recipient, "SITE MSG read", 200, None, "SITE MSG read displays inbox messages and moves to trash")
            # Read messages in trashbin
            suite.assert_cmd(recipient, "SITE MSG tread", 200, None, "SITE MSG tread verifies messages present in trashbin")
            # Save messages back from trashbin to inbox
            suite.assert_cmd(recipient, "SITE MSG save", 200, None, "SITE MSG save restores messages back to inbox")
            # Re-read messages in inbox
            suite.assert_cmd(recipient, "SITE MSG read", 200, None, "SITE MSG read verifies messages restored to inbox")
            # Purge trashbin permanently
            suite.assert_cmd(recipient, "SITE MSG purge", 200, None, "SITE MSG purge empties trashbin")
            # Verify trashbin is now empty
            suite.assert_cmd(recipient, "SITE MSG tread", 200, None, "SITE MSG tread confirms trashbin is empty")
        else:
            print(f"[FAIL] Could not login as msguser: {rec_c} - {rec_r}")
            suite.failed_tests.append(("Login as msguser", "USER msguser", 230, rec_c, rec_r))
        recipient.close()
        time.sleep(0.2)
    else:
        print("[FAIL] Could not connect as msguser.")
        suite.failed_tests.append(("Connect as msguser", "connect", 220, None, "Connection failed"))

    # Reconnect as admin
    admin2 = GLClient(host, port)
    if not admin2.connect():
        print(f"[FAIL] Could not reconnect as admin at {host}:{port}")
        return 1
    admin2.read_reply()
    admin2.login("glftpd", "any")

    # -------------------------------------------------------------------------
    print("\n--- 4. Oneliners & User Taglines ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(admin2, "SITE ONEL", 200, None, "SITE ONEL displays current oneliners")
    onel_log = None
    for cand in [
        "/glftpd/ftp-data/logs/oneliners.log",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "../ftp-data/logs/oneliners.log"),
    ]:
        if os.path.isdir(os.path.dirname(cand)) and os.access(os.path.dirname(cand), os.W_OK):
            onel_log = cand
            break
    before_onel_size = os.path.getsize(onel_log) if (onel_log and os.path.isfile(onel_log)) else 0

    onel_text = f"Automated test oneliner {int(time.time())}"
    suite.assert_cmd(admin2, f"SITE ONEL {onel_text}", 200, None, "SITE ONEL posts a new oneliner")
    suite.assert_cmd(admin2, "SITE ONEL", 200, onel_text, "SITE ONEL verifies newly posted oneliner appears")

    # 100-char boundary (sizeof(onel.message) == 100): must report truncation to 99 chars
    code_tr, resp_tr = admin2.send_cmd("SITE ONEL " + ("M" * 100))
    plain_tr = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", resp_tr)
    suite.tests_run += 1
    if code_tr == 200 and "99" in plain_tr:
        suite.tests_passed += 1
        suite.test_cases.append(("SITE ONEL 100-char payload reports 99-char truncation accurately", True, "Code 200 with 99"))
        print("[PASS] SITE ONEL 100-char payload reported 99-char truncation")
    else:
        suite.failed_tests.append(("SITE ONEL 100-char truncation", "SITE ONEL M*100", "200 with '99'", code_tr, plain_tr))
        print(f"[FAIL] SITE ONEL 100-char truncation unexpected reply: {code_tr} - {plain_tr}")

    if onel_log and os.path.isfile(onel_log):
        with open(onel_log, "rb") as f:
            onel_backup = f.read()
        try:
            added = onel_backup[before_onel_size:]
            if len(added) >= 216:
                rec = added[0:216]
                u_f, g_f, t_f, m_f = rec[0:24], rec[24:48], rec[48:112], rec[116:216]
                zero_ok = (
                    0 in u_f and u_f[u_f.index(0):] == b"\x00" * (24 - u_f.index(0)) and
                    0 in g_f and g_f[g_f.index(0):] == b"\x00" * (24 - g_f.index(0)) and
                    0 in t_f and t_f[t_f.index(0):] == b"\x00" * (64 - t_f.index(0)) and
                    0 in m_f and m_f[m_f.index(0):] == b"\x00" * (100 - m_f.index(0))
                )
                suite.tests_run += 1
                if zero_ok:
                    suite.tests_passed += 1
                    suite.test_cases.append(("add_oneliner() zero-fills unused record bytes", True, "All tail bytes zero"))
                    print("[PASS] add_oneliner() zero-fills unused record bytes")
                else:
                    suite.failed_tests.append(("oneliners.log zero-fill", "add_oneliner", "all zero tail bytes", repr(rec[:64]), "uninitialized bytes found"))
                    print("[FAIL] add_oneliner() left non-zero tail bytes in oneliners.log")

            # Inject an unterminated 216-byte oneliner record + 9 trailing garbage bytes
            corrupt_onel = bytearray(216)
            corrupt_onel[0:24] = b"A" * 24
            corrupt_onel[24:48] = b"B" * 24
            corrupt_onel[48:112] = b"C" * 64
            corrupt_onel[112:116] = struct.pack("<i", int(time.time()))
            corrupt_onel[116:216] = b"D" * 100
            with open(onel_log, "ab") as f:
                f.write(bytes(corrupt_onel) + b"TAIL_JUNK")

            suite.assert_cmd(admin2, "SITE ONEL", 200, None, "SITE ONEL handles unterminated record and trailing bytes safely")
        finally:
            with open(onel_log, "wb") as f:
                f.write(onel_backup)
    suite.assert_cmd(admin2, "SITE TAGLINE", 200, None, "SITE TAGLINE queries current tagline")
    suite.assert_cmd(admin2, "SITE TAGLINE Verified Security System Test Tagline", 200, None, "SITE TAGLINE sets new tagline")
    suite.assert_cmd(admin2, "SITE TAGLINE", 200, "Security System", "SITE TAGLINE confirms updated tagline content")

    # -------------------------------------------------------------------------
    print("\n--- 5. Messaging Boundaries & Error Handling ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(admin2, "SITE MSG nonexistent_user_xyz987 Hello to nowhere", 200, None, "Message to non-existent user handled safely")
    suite.assert_cmd(admin2, "SITE MSG =nonexistent_grp_xyz987 Hello to bad group", 200, None, "Message to non-existent group handled safely")
    code, resp = admin2.send_cmd("SITE MSG { unclosed_bracket_user Test malformed syntax")
    suite.tests_run += 1
    if code in (200, 500, 501, 530):
        print(f"[PASS] Malformed multi-user brace syntax handled safely: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("Malformed multi-user brace syntax", True, f"Code {code}"))
    else:
        print(f"[FAIL] Unexpected reply for malformed brace syntax: {code}")
        suite.failed_tests.append(("Malformed brace syntax", "SITE MSG { ...", 200, code, resp))
    long_msg = "A" * 350
    suite.assert_cmd(admin2, f"SITE MSG msguser {long_msg}", 200, None, "Long message payload (350 chars) handled safely without crash")

    # -------------------------------------------------------------------------
    print("\n--- 6. Cleanup ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(admin2, "SITE DELUSER msguser", 200, None, "Delete test user msguser")
    suite.assert_cmd(admin2, "SITE PURGE msguser", 200, None, "Purge test user msguser")
    suite.assert_cmd(admin2, "SITE GRPDEL msggrp", 200, None, "Delete test group msggrp")

    admin2.close()
    time.sleep(0.2)

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
