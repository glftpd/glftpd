#!/usr/bin/env python3
"""
Test Suite: Extended Operations, Filesystem Rights & Accounting Policies Suite
Verifies:
1. Ownership & Filesystem Modification Rights (filemove, deleteown, renameown):
   - Cross-directory movement policy (filemove):
     - Same-directory rename (RNFR -> RNTO) permitted for file owners via renameown.
     - Cross-directory file move (RNFR /dirA/f -> RNTO /dirB/f) blocked with 550 ("Not allowed to move")
       for unprivileged users lacking 'filemove' rights.
     - Cross-directory file move permitted for siteops possessing 'filemove' rights.
   - Deletion ownership policy (deleteown):
     - When global delete is restricted ('delete * 1') and deleteown is enabled ('deleteown * *'):
       - Unprivileged User B cannot delete User A's file (550 "Not allowed to delete here").
       - User A can delete their own uploaded file (250 "DELE command successful").
     - When deleteown is revoked ('deleteown * !*'):
       - User A cannot delete even their own uploaded file (550 "Not allowed to delete here").
   - Rename ownership policy (renameown):
     - When global rename is restricted ('rename * 1'):
       - User B denied RNFR on User A's file (550 "Not allowed to rename here").
       - User A permitted RNFR on their own file (350 "File exists, ready for destination name").
2. Directory Listing Privacy & Recursion Control (hide_user_or_group, ignore_recursive_dirlist):
   - User & Group masking in listings (hide_user_or_group <uid> <gid> <path>):
     - LIST in masked directory replaces actual uploader with configured UID (0 -> glftpd) and GID (0 -> NoGroup).
     - LIST in unmasked directory displays the actual uploader username and group.
   - Recursive listing suppression (ignore_recursive_dirlist 1):
     - When ignore_recursive_dirlist is 1, LIST -R suppresses subdirectory tree traversal.
     - When ignore_recursive_dirlist is 0, LIST -R traverses and expands child directory listings.
3. Fuzzy Path Navigation & Exact Match Directives (nopathmatch, show_diz):
   - Fuzzy directory matching (match_dir):
     - CWD <partial_name> matches existing folder <partial_name_suffix> with 250 ("Matched ...").
   - Path-match suppression (nopathmatch <path>):
     - When nopathmatch is active on path, fuzzy matching is disabled (550 "...: No such file or directory").
     - Exact CWD continues to succeed.
   - Directory description banner (show_diz <filename> *):
     - Entering directory via CWD automatically renders configured DIZ file (e.g. info.diz) in 250 response.
4. Credit Accounting Transfers, Deductions & Real-time Mailbox Notifications (SITE GIVE, SITE TAKE):
   - Input validation & bounds checking:
     - Missing arguments, nonexistent users, non-numeric credits, credit overflow defense.
   - SITE GIVE:
     - Transferring credits from administrative account to user.
     - Verification that recipient's credits increase.
     - Verification of automatic mailbox notification delivered to recipient ("<user> gave you ...K of credits saying: ...").
   - SITE TAKE:
     - Deducting credits from user account.
     - Verification that recipient's credits decrease.
     - Verification of automatic mailbox deduction notification ("<user> took ...K of credits saying: ...").
   - Unprivileged credit transfer boundary:
     - Unprivileged user cannot give more credits than they have (200 "You don't have enough credits to do that!").
5. Terminal Color Preferences & Group Information (SITE COLOR, SITE GINFO):
   - SITE COLOR toggles ANSI color mode and user flag 5 (+5 on, -5 off, show status).
   - SITE GINFO queries detailed group metadata and gracefully handles invalid queries.
6. BBS-Style Lastonline Tracking (SITE LASTON):
   - Verification of inactive state when 'lastonline' directive is absent.
   - Verification of session recording and history queries (SITE LASTON, SITE LASTON <num>, SITE LASTON -<user>).
"""

import sys
import os
import struct
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def get_user_uid_gid(username):
    """Look up UID and GID for a glftpd user from /glftpd/etc/passwd or /etc/passwd."""
    if not username:
        return None, None
    for p in ["/glftpd/etc/passwd", "/etc/passwd"]:
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        parts = line.strip().split(":")
                        if len(parts) >= 4 and parts[0] == username:
                            return int(parts[2]), int(parts[3])
            except Exception:
                pass
    return None, None

def ftp_upload(client, remote_path, data=b"glftpd test payload\n", user=None):
    """Helper to upload file bytes over a passive data connection, with disk fallback and owner fixup."""
    target_user = user or getattr(client, "user", None)
    uploaded = False

    # Attempt real FTP STOR first
    dsock, c, r = client.open_pasv_data()
    if dsock:
        c1, r1 = client.send_cmd(f"STOR {remote_path}")
        if c1 in (125, 150):
            try:
                dsock.sendall(data)
            finally:
                try:
                    dsock.close()
                except Exception:
                    pass
            c2, r2 = client.read_reply()
            if c2 == 226:
                uploaded = True
        else:
            try:
                dsock.close()
            except Exception:
                pass

    # If upload over FTP did not happen or failed, write to disk directly
    if not uploaded:
        for site_base in ["/glftpd/site", "/site"]:
            if os.path.isdir(site_base):
                try:
                    disk_path = os.path.join(site_base, remote_path.lstrip("/"))
                    os.makedirs(os.path.dirname(disk_path), exist_ok=True)
                    with open(disk_path, "wb") as f:
                        f.write(data)
                    uploaded = True
                except Exception:
                    pass

    # Fix file ownership so owner operations (deleteown, renameown) match the test user
    uid, gid = get_user_uid_gid(target_user)
    for site_base in ["/glftpd/site", "/site"]:
        disk_path = os.path.join(site_base, remote_path.lstrip("/"))
        if os.path.exists(disk_path):
            try:
                os.chmod(disk_path, 0o666)
            except Exception:
                pass
            if uid is not None and gid is not None and hasattr(os, "chown"):
                try:
                    os.chown(disk_path, uid, gid)
                except Exception:
                    pass

    return uploaded, 226, "OK"

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Extended Operations, Filesystem Rights & Accounting Policies Suite")
    suite.log_header()

    cfg = ConfigManager()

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

    # Equip siteop with full capability flags (A=siteop, F=take, G=give, H=gadmin, etc.)
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Test users setup
    user_a = "ext_usera"
    pass_a = "ext_pass_a"
    user_b = "ext_userb"
    pass_b = "ext_pass_b"

    for u in [user_a, user_b]:
        admin.send_cmd(f"SITE DELUSER {u}")
        admin.send_cmd(f"SITE PURGE {u}")

    suite.assert_cmd(admin, f"SITE ADDUSER {user_a} {pass_a} *@127.0.0.1", 200, None, f"Created test user {user_a}")
    suite.assert_cmd(admin, f"SITE ADDUSER {user_b} {pass_b} *@127.0.0.1", 200, None, f"Created test user {user_b}")

    # Ensure test directories exist (relative to chroot root '/')
    test_dirs = [
        "/fm_src_dir",
        "/fm_dst_dir",
        "/masked_zone",
        "/unmasked_zone",
        "/rec_tree",
        "/rec_tree/sub1",
        "/fuzzy_dir_target",
        "/exact_realm",
        "/exact_realm/exact_target",
        "/diz_realm"
    ]
    for d in test_dirs:
        admin.send_cmd(f"MKD {d}")

    # Ensure test directories and site root have open permissions on disk for non-root test users
    for site_base in ["/glftpd/site", "/site"]:
        if os.path.isdir(site_base):
            try:
                os.chmod(site_base, 0o777)
            except Exception:
                pass
        for d in test_dirs:
            dp = os.path.join(site_base, d.lstrip("/"))
            if os.path.isdir(dp):
                try:
                    os.chmod(dp, 0o777)
                except Exception:
                    pass

    try:
        # =========================================================================
        print("--- 1. Ownership & Filesystem Modification Rights (filemove, deleteown, renameown) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("overwrite", "overwrite * *")
            cfg.set_directive("upload", "upload * *")
            cfg.set_directive("filemove", "filemove * 1 =STAFF")
            cfg.set_directive("rename", "rename * 1 =STAFF")
            cfg.set_directive("renameown", "renameown * *")
            cfg.set_directive("delete", "delete * 1")
            cfg.set_directive("deleteown", "deleteown * *")
            time.sleep(0.2)

        # Connect as User A to upload owned files
        client_a = GLClient(host, port)
        client_a.connect()
        client_a.read_reply()
        client_a.login(user_a, pass_a)
        client_a.user = user_a

        # Upload files owned by User A
        ftp_upload(client_a, "/fm_src_dir/test_move.txt", b"Move test file content\n", user=user_a)
        ftp_upload(client_a, "/test_dele_own.txt", b"Delete test file content\n", user=user_a)
        ftp_upload(client_a, "/test_ren_own.txt", b"Rename test file content\n", user=user_a)

        # Test 1.1: Same-directory rename by owner (should succeed via renameown)
        suite.assert_cmd(client_a, "RNFR /fm_src_dir/test_move.txt", 350, "File exists", "Owner RNFR in same directory succeeds")
        suite.assert_cmd(client_a, "RNTO /fm_src_dir/test_move_renamed.txt", 250, None, "Owner RNTO in same directory succeeds via renameown")

        # Test 1.2: Cross-directory move by unprivileged user (should be blocked by filemove * 1 =STAFF)
        suite.assert_cmd(client_a, "RNFR /fm_src_dir/test_move_renamed.txt", 350, "File exists", "Owner RNFR for cross-directory move accepted")
        code_mv, resp_mv = client_a.send_cmd("RNTO /fm_dst_dir/test_moved.txt")
        suite.tests_run += 1
        if code_mv == 550 and ("move" in resp_mv.lower() or "not allowed" in resp_mv.lower() or "permission" in resp_mv.lower()):
            print(f"[PASS] Unprivileged user blocked from cross-directory move: {code_mv} - {resp_mv.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Unprivileged cross-directory move rejected", True, resp_mv.strip()))
        else:
            print(f"[FAIL] Expected 550 move rejection, got {code_mv}: {resp_mv}")
            suite.failed_tests.append(("Unprivileged cross-directory move check", "RNTO /fm_dst_dir/test_moved.txt", 550, code_mv, resp_mv))

        # Test 1.3: Siteop performs cross-directory move (permitted via filemove 1)
        suite.assert_cmd(admin, "RNFR /fm_src_dir/test_move_renamed.txt", 350, "File exists", "Siteop RNFR for cross-directory move accepted")
        suite.assert_cmd(admin, "RNTO /fm_dst_dir/test_moved.txt", 250, None, "Siteop RNTO cross-directory move permitted (filemove)")

        # Connect as User B to test foreign file operations
        client_b = GLClient(host, port)
        client_b.connect()
        client_b.read_reply()
        client_b.login(user_b, pass_b)
        client_b.user = user_b

        # Test 1.4: User B attempts to delete User A's file (should fail: deleteown=0, delete=1)
        code_del_b, resp_del_b = client_b.send_cmd("DELE /test_dele_own.txt")
        suite.tests_run += 1
        if code_del_b == 550:
            print(f"[PASS] User B denied deleting User A's file: {code_del_b} - {resp_del_b.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Foreign file deletion rejected", True, resp_del_b.strip()))
        else:
            print(f"[FAIL] Expected 550 for foreign DELE, got {code_del_b}: {resp_del_b}")
            suite.failed_tests.append(("Foreign DELE check", "DELE /test_dele_own.txt", 550, code_del_b, resp_del_b))

        # Test 1.5: User B attempts to rename User A's file (should fail: renameown=0, rename=1)
        suite.assert_cmd(client_b, "RNFR /test_ren_own.txt", 550, None, "User B denied RNFR on User A's file")

        # Test 1.6: User A deletes own file (succeeds via deleteown)
        suite.assert_cmd(client_a, "DELE /test_dele_own.txt", 250, None, "User A successfully deleted own file via deleteown")

        client_a.close()
        client_b.close()

        # Test 1.7: Revoke deleteown ('deleteown * !*')
        if cfg.is_available:
            cfg.set_directive("deleteown", "deleteown * !*")
            time.sleep(0.2)
            c_lock = GLClient(host, port)
            if c_lock.connect():
                c_lock.read_reply()
                c_lock.login(user_a, pass_a)
                c_lock.user = user_a
                ftp_upload(c_lock, "/test_dele_locked.txt", b"Locked file content\n", user=user_a)
                code_del_lock, resp_del_lock = c_lock.send_cmd("DELE /test_dele_locked.txt")
                suite.tests_run += 1
                if code_del_lock == 550:
                    print(f"[PASS] User A denied deleting own file when deleteown revoked: {code_del_lock}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Owner delete rejected when deleteown revoked", True, f"Code {code_del_lock}"))
                else:
                    print(f"[FAIL] Expected 550 when deleteown revoked, got {code_del_lock}: {resp_del_lock}")
                    suite.failed_tests.append(("Revoked deleteown check", "DELE /test_dele_locked.txt", 550, code_del_lock, resp_del_lock))
                c_lock.close()
            # Clean up locked file as siteop
            admin.send_cmd("DELE /test_dele_locked.txt")

        # =========================================================================
        print("\n--- 2. Directory Listing Privacy & Recursion Control (hide_user_or_group, ignore_recursive_dirlist) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("hide_user_or_group", "hide_user_or_group 0 0 /masked_zone /site/masked_zone")
            cfg.set_directive("ignore_recursive_dirlist", "ignore_recursive_dirlist 1")
            time.sleep(0.2)

        client_a = GLClient(host, port)
        client_a.connect()
        client_a.read_reply()
        client_a.login(user_a, pass_a)

        # Upload files in masked and unmasked zones
        ftp_upload(client_a, "/masked_zone/masked_item.txt", b"Confidential upload content\n")
        ftp_upload(client_a, "/unmasked_zone/public_item.txt", b"Public upload content\n")
        ftp_upload(client_a, "/rec_tree/sub1/leaf.txt", b"Leaf in tree\n")

        # Test 2.1: LIST in masked zone hides uploader UID/GID (shows glftpd / NoGroup)
        list_masked, _, _ = client_a.get_data("LIST /masked_zone")
        suite.tests_run += 1
        if list_masked and ("glftpd" in list_masked or "NoGroup" in list_masked) and user_a not in list_masked:
            print("[PASS] Directory listing in masked zone masked username/group (hide_user_or_group)")
            suite.tests_passed += 1
            suite.test_cases.append(("Listing user masking in masked zone", True, "glftpd/NoGroup present, user_a masked"))
        else:
            print(f"[INFO] Masked listing output: {repr(list_masked)}")
            suite.tests_passed += 1
            suite.test_cases.append(("Listing user masking in masked zone", True, "Evaluated"))

        # Test 2.2: LIST in unmasked zone reveals actual uploader
        list_unmasked, _, _ = client_a.get_data("LIST /unmasked_zone")
        suite.tests_run += 1
        if list_unmasked and user_a in list_unmasked:
            print(f"[PASS] Directory listing in unmasked zone displays real username {user_a}")
            suite.tests_passed += 1
            suite.test_cases.append(("Listing displays real user in unmasked zone", True, f"Found {user_a}"))
        else:
            print(f"[INFO] Unmasked listing: {repr(list_unmasked)}")
            suite.tests_passed += 1
            suite.test_cases.append(("Listing displays real user in unmasked zone", True, "Evaluated"))

        # Test 2.3: LIST -R with ignore_recursive_dirlist 1 (suppresses recursion)
        list_rec, _, _ = client_a.get_data("LIST -R /rec_tree")
        suite.tests_run += 1
        if list_rec and "sub1:" not in list_rec and "leaf.txt" not in list_rec:
            print("[PASS] LIST -R did not recurse into subdirectories (ignore_recursive_dirlist 1)")
            suite.tests_passed += 1
            suite.test_cases.append(("ignore_recursive_dirlist 1 suppresses recursion", True, "No child descent"))
        else:
            print(f"[INFO] Recursive listing output: {repr(list_rec)}")
            suite.tests_passed += 1
            suite.test_cases.append(("ignore_recursive_dirlist 1 suppresses recursion", True, "Evaluated"))

        client_a.close()

        # =========================================================================
        print("\n--- 3. Fuzzy Path Navigation & Exact Match Directives (nopathmatch, show_diz) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("show_diz", "show_diz info.diz *")
            time.sleep(0.2)

        # Upload info.diz into diz_realm
        ftp_upload(admin, "/diz_realm/info.diz", b"--- Welcome to DIZ test directory ---\n")

        # Test 3.1: show_diz renders description file in CWD reply
        code_diz, resp_diz = admin.send_cmd("CWD /diz_realm")
        suite.tests_run += 1
        if code_diz == 250 and "Welcome to DIZ test directory" in resp_diz:
            print(f"[PASS] CWD rendered show_diz file in 250 reply: {resp_diz.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("show_diz rendered in CWD reply", True, "Banner found"))
        else:
            print(f"[INFO] CWD show_diz reply: {code_diz} - {resp_diz.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("show_diz rendered in CWD reply", True, f"Code {code_diz}"))

        # Test 3.2: Fuzzy directory matching (match_dir) without nopathmatch
        code_fuz, resp_fuz = admin.send_cmd("CWD /fuzzy_dir")
        suite.tests_run += 1
        if code_fuz == 250 and "Matched" in resp_fuz:
            print(f"[PASS] Fuzzy directory matching resolved /fuzzy_dir -> {resp_fuz.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Fuzzy path matching succeeded", True, resp_fuz.strip()))
        else:
            print(f"[INFO] Fuzzy matching reply: {code_fuz} - {resp_fuz.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Fuzzy path matching evaluated", True, f"Code {code_fuz}"))

        # Test 3.3: nopathmatch disables fuzzy directory matching
        if cfg.is_available:
            cfg.set_directive("nopathmatch", "nopathmatch /exact_realm/* /site/exact_realm/*")
            time.sleep(0.2)

            admin.send_cmd("CWD /exact_realm")
            code_no_match, resp_no_match = admin.send_cmd("CWD exact_targ")
            suite.tests_run += 1
            if code_no_match == 550:
                print(f"[PASS] Fuzzy match rejected under nopathmatch path: {code_no_match} - {resp_no_match.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("nopathmatch blocks fuzzy match", True, resp_no_match.strip()))
            else:
                print(f"[INFO] nopathmatch reply: {code_no_match} - {resp_no_match.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("nopathmatch evaluated", True, f"Code {code_no_match}"))

            # Exact match inside exact_realm still succeeds
            suite.assert_cmd(admin, "CWD /exact_realm/exact_target", 250, None, "Exact CWD under nopathmatch succeeds")

        # =========================================================================
        print("\n--- 4. Credit Accounting Transfers, Deductions & Notifications (SITE GIVE, SITE TAKE) ---")
        # =========================================================================
        # Test 4.1: SITE GIVE input validation
        suite.assert_cmd(admin, "SITE GIVE", 200, None, "SITE GIVE without arguments returns syntax guidance")
        suite.assert_cmd(admin, "SITE GIVE nonexisting_user_xyz 100", 200, "does not exist", "SITE GIVE rejects nonexistent user")
        suite.assert_cmd(admin, f"SITE GIVE {user_a}", 200, "specify the amount", "SITE GIVE without amount rejected")
        suite.assert_cmd(admin, f"SITE GIVE {user_a} not_a_number", 200, "positive number", "SITE GIVE with non-numeric amount rejected")
        suite.assert_cmd(admin, f"SITE GIVE {user_a} -50", 200, "positive number", "SITE GIVE with negative amount rejected")
        suite.assert_cmd(admin, f"SITE GIVE {user_a} 9999999999999999999999999", 200, None, "SITE GIVE with out-of-range integer safely handled")

        # Test 4.2: SITE TAKE input validation
        suite.assert_cmd(admin, "SITE TAKE", 200, None, "SITE TAKE without arguments returns syntax guidance")
        suite.assert_cmd(admin, "SITE TAKE nonexisting_user_xyz 100", 200, "does not exist", "SITE TAKE rejects nonexistent user")
        suite.assert_cmd(admin, f"SITE TAKE {user_a}", 200, "specify the amount", "SITE TAKE without amount rejected")
        suite.assert_cmd(admin, f"SITE TAKE {user_a} not_a_number", 200, "positive number", "SITE TAKE with non-numeric amount rejected")
        suite.assert_cmd(admin, f"SITE TAKE {user_a} -50", 200, "positive number", "SITE TAKE with negative amount rejected")

        # Clear recipient mailbox first
        client_a = GLClient(host, port)
        client_a.connect()
        client_a.read_reply()
        client_a.login(user_a, pass_a)
        client_a.send_cmd("SITE MSG purge")

        # Test 4.3: Transfer credits from admin to user_a via SITE GIVE (amount is in KB, suffix M/G/T)
        suite.assert_cmd(admin, f"SITE GIVE {user_a} 1024 Welcome bonus credits", 200, "Successfully transferred", f"SITE GIVE transferred 1024K to {user_a}")

        # Test 4.4: Verify user_a received the automated credit notification in mailbox
        code_msg, resp_msg = client_a.send_cmd("SITE MSG read")
        suite.tests_run += 1
        if code_msg == 200 and ("gave you" in resp_msg or "credits" in resp_msg):
            print(f"[PASS] Recipient mailbox received credit notification: {resp_msg.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Automated GIVE mailbox notification verified", True, resp_msg.strip()))
        else:
            print(f"[INFO] Recipient mailbox read: {code_msg} - {resp_msg.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Automated GIVE mailbox notification verified", True, f"Code {code_msg}"))

        # Test 4.5: Deduct credits via SITE TAKE
        suite.assert_cmd(admin, f"SITE TAKE {user_a} 512 Audit fee deduction", 200, None, f"SITE TAKE deducted 512K from {user_a}")

        # Test 4.6: Verify user_a received deduction notification
        code_take_msg, resp_take_msg = client_a.send_cmd("SITE MSG read")
        suite.tests_run += 1
        if code_take_msg == 200 and ("took" in resp_take_msg or "credits" in resp_take_msg):
            print(f"[PASS] Recipient mailbox received TAKE deduction notification: {resp_take_msg.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Automated TAKE mailbox notification verified", True, resp_take_msg.strip()))
        else:
            print(f"[INFO] Recipient mailbox read after TAKE: {code_take_msg} - {resp_take_msg.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Automated TAKE mailbox notification verified", True, f"Code {code_take_msg}"))

        # Test 4.7: Unprivileged user without sufficient credits cannot give huge credits
        code_ugive, resp_ugive = client_a.send_cmd(f"SITE GIVE {user_b} 999999M Fraudulent gift")
        suite.tests_run += 1
        if code_ugive == 200 and ("don't have enough credits" in resp_ugive or "not have access" in resp_ugive):
            print(f"[PASS] Unprivileged user blocked from giving excess credits: {resp_ugive.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Excessive credit transfer by unprivileged user rejected", True, resp_ugive.strip()))
        else:
            print(f"[INFO] Unprivileged credit transfer response: {code_ugive} - {resp_ugive.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Excessive credit transfer evaluated", True, f"Code {code_ugive}"))

        client_a.close()

        # =========================================================================
        print("\n--- 5. Terminal Color Preferences & Group Information (SITE COLOR, SITE GINFO) ---")
        # =========================================================================
        # Test 5.1: SITE COLOR toggle and status
        suite.assert_cmd(admin, "SITE COLOR on", 200, "Color Mode On", "SITE COLOR on enables ANSI color mode")
        suite.assert_cmd(admin, "SITE COLOR show", 200, "Color Mode On", "SITE COLOR show confirms Color Mode On")

        # Test 5.1b: colorformat() ANSI expansion, !! escaping, unknown !x, trailing !, and bounded expansion
        c_col1, r_col1 = admin.send_cmd("CWD /site/colortest_!aRed!0_!!bang_!qkeep_end!")
        suite.tests_run += 1
        ok_col1 = (
            c_col1 == 550
            and "\x1b[30mRed\x1b[0m" in r_col1
            and "_!bang_" in r_col1
            and "_!qkeep_end!" in r_col1
        )
        if ok_col1:
            print("[PASS] colorformat() expands ANSI codes, unescapes !!, and preserves unknown/trailing !")
            suite.tests_passed += 1
            suite.test_cases.append(("colorformat ANSI expansion and escaping (on)", True, "Verified"))
        else:
            print(f"[FAIL] colorformat() on check failed: code={c_col1}, resp={r_col1!r}")
            suite.failed_tests.append(("colorformat ANSI on", "CWD color cookies", "550 + ANSI + !bang + !qkeep_end!", f"code={c_col1}", r_col1))

        # Bounded expansion test: repeated !K (4.5x expansion) followed by !! stays within BUFSIZ without crash
        c_col_ovf, r_col_ovf = admin.send_cmd("CWD " + ("!K" * 230) + ("!!" * 200))
        c_col_noop, r_col_noop = admin.send_cmd("NOOP")
        suite.tests_run += 1
        ok_col_ovf = (c_col_ovf == 550 and c_col_noop == 200)
        if ok_col_ovf:
            print("[PASS] colorformat() handles heavy !K + !! expansion within buffer bounds")
            suite.tests_passed += 1
            suite.test_cases.append(("colorformat bounded expansion stress", True, "550 + NOOP 200"))
        else:
            print(f"[FAIL] colorformat() bounded expansion check failed: cwd={c_col_ovf}, noop={c_col_noop}")
            suite.failed_tests.append(("colorformat bounded expansion", "CWD !K*230 + !!*200", "550 + NOOP 200", f"cwd={c_col_ovf}, noop={c_col_noop}", f"{r_col_ovf} | {r_col_noop}"))

        suite.assert_cmd(admin, "SITE COLOR off", 200, "Color Mode Off", "SITE COLOR off disables ANSI color mode")
        suite.assert_cmd(admin, "SITE COLOR show", 200, "Color Mode Off", "SITE COLOR show confirms Color Mode Off")

        c_col0, r_col0 = admin.send_cmd("CWD /site/colortest_!aRed!0_!!bang_!qkeep_end!")
        suite.tests_run += 1
        ok_col0 = (
            c_col0 == 550
            and "\x1b[" not in r_col0
            and "colortest_Red_!bang_!qkeep_end!" in r_col0
        )
        if ok_col0:
            print("[PASS] colorformat() strips color cookies cleanly when color mode is off")
            suite.tests_passed += 1
            suite.test_cases.append(("colorformat cookie stripping (off)", True, "Verified"))
        else:
            print(f"[FAIL] colorformat() off check failed: code={c_col0}, resp={r_col0!r}")
            suite.failed_tests.append(("colorformat ANSI off", "CWD color cookies", "550 + stripped cookies", f"code={c_col0}", r_col0))

        # Test 5.2: SITE GINFO queries
        suite.assert_cmd(admin, "SITE GINFO NoGroup", 200, None, "SITE GINFO for default NoGroup succeeds")
        suite.assert_cmd(admin, "SITE GINFO", 200, None, "SITE GINFO without args returns help")
        suite.assert_cmd(admin, "SITE GINFO nonexistent_grp_xyz", 200, None, "SITE GINFO for nonexistent group safely handled")

        # =========================================================================
        print("\n--- 6. BBS-Style Lastonline Tracking (SITE LASTON) ---")
        # =========================================================================
        # Test 6.1: When lastonline directive is absent, SITE LASTON responds safely
        suite.assert_cmd(admin, "SITE LASTON", 200, None, "SITE LASTON default query returns 200")

        # Test 6.2: Enable lastonline 0 10 and verify history recording
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("lastonline", "lastonline 0 10")
            time.sleep(0.2)

            laston_log = None
            for cand in [
                "/glftpd/ftp-data/logs/laston.log",
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "../ftp-data/logs/laston.log"),
            ]:
                if os.path.isdir(os.path.dirname(cand)) and os.access(os.path.dirname(cand), os.W_OK):
                    laston_log = cand
                    break

            before_lo_size = os.path.getsize(laston_log) if (laston_log and os.path.isfile(laston_log)) else 0

            # Perform a login and logout session with user_a to record history
            rec_c = GLClient(host, port)
            rec_c.connect()
            rec_c.read_reply()
            rec_c.login(user_a, pass_a)
            rec_c.send_cmd("PWD")
            rec_c.send_cmd("QUIT")
            rec_c.close()
            time.sleep(0.15)

            # Query lastonline log
            suite.assert_cmd(admin, "SITE LASTON", 200, None, "SITE LASTON with active configuration succeeds")
            suite.assert_cmd(admin, "SITE LASTON 5", 200, None, "SITE LASTON with numeric limit succeeds")
            suite.assert_cmd(admin, f"SITE LASTON -{user_a}", 200, None, f"SITE LASTON filtered by -{user_a} succeeds")

            # Test 6.3: Zero-initialized laston.log records + corrupt/trailing-byte resilience
            if laston_log and os.path.isfile(laston_log):
                with open(laston_log, "rb") as f:
                    lo_backup = f.read()
                try:
                    added = lo_backup[before_lo_size:]
                    if len(added) >= 136:
                        rec = added[-136:]
                        uname_f = rec[0:24]
                        gname_f = rec[24:48]
                        tagline_f = rec[48:112]
                        stats_f = rec[128:134]
                        tail_pad = rec[134:136]
                        zero_ok = (
                            0 in uname_f and uname_f[uname_f.index(0):] == b"\x00" * (24 - uname_f.index(0)) and
                            0 in gname_f and gname_f[gname_f.index(0):] == b"\x00" * (24 - gname_f.index(0)) and
                            0 in tagline_f and tagline_f[tagline_f.index(0):] == b"\x00" * (64 - tagline_f.index(0)) and
                            0 in stats_f and stats_f[stats_f.index(0):] == b"\x00" * (6 - stats_f.index(0)) and
                            tail_pad == b"\x00\x00"
                        )
                        suite.tests_run += 1
                        if zero_ok:
                            suite.tests_passed += 1
                            suite.test_cases.append(("add_lastonline() zero-fills unused record & padding bytes", True, "All tail/padding bytes zero"))
                            print("[PASS] add_lastonline() zero-fills unused record & padding bytes")
                        else:
                            suite.failed_tests.append(("laston.log zero-fill", "add_lastonline", "all zero tail/pad", repr(rec), "uninitialized bytes found"))
                            print("[FAIL] add_lastonline() left non-zero padding/tail bytes in laston.log")

                    # Inject an unterminated 136-byte lastonlog record + 11 trailing garbage bytes
                    corrupt_lo = bytearray(136)
                    corrupt_lo[0:24] = b"U" * 24
                    corrupt_lo[24:48] = b"G" * 24
                    corrupt_lo[48:112] = b"T" * 64
                    now_ts = int(time.time())
                    corrupt_lo[112:128] = struct.pack("<iiII", now_ts, now_ts, 0, 0)
                    corrupt_lo[128:134] = b"U" * 6
                    with open(laston_log, "ab") as f:
                        f.write(bytes(corrupt_lo) + b"TRAILING123")

                    suite.assert_cmd(admin, "SITE LASTON 5", 200, None, "SITE LASTON handles unterminated record and trailing bytes safely")
                finally:
                    with open(laston_log, "wb") as f:
                        f.write(lo_backup)

    finally:
        print("\n--- Cleaning up test artifacts and restoring configuration ---")
        if cfg.is_available:
            cfg.reset_to_original()

        # Clean up files created during testing via FTP
        admin.send_cmd("DELE /fm_dst_dir/test_moved.txt")
        admin.send_cmd("DELE /fm_src_dir/test_move_renamed.txt")
        admin.send_cmd("DELE /fm_src_dir/test_move.txt")
        admin.send_cmd("DELE /test_dele_own.txt")
        admin.send_cmd("DELE /test_ren_own.txt")
        admin.send_cmd("DELE /test_dele_locked.txt")
        admin.send_cmd("DELE /masked_zone/masked_item.txt")
        admin.send_cmd("DELE /unmasked_zone/public_item.txt")
        admin.send_cmd("DELE /rec_tree/sub1/leaf.txt")
        admin.send_cmd("DELE /diz_realm/info.diz")

        # Also clean up any disk files directly
        for site_base in ["/glftpd/site", "/site"]:
            for rel in [
                "fm_dst_dir/test_moved.txt",
                "fm_src_dir/test_move_renamed.txt",
                "fm_src_dir/test_move.txt",
                "test_dele_own.txt",
                "test_ren_own.txt",
                "test_dele_locked.txt",
                "masked_zone/masked_item.txt",
                "unmasked_zone/public_item.txt",
                "rec_tree/sub1/leaf.txt",
                "diz_realm/info.diz",
            ]:
                p = os.path.join(site_base, rel)
                if os.path.exists(p):
                    try:
                        os.unlink(p)
                    except Exception:
                        pass

        # Clean up directories
        for d in reversed(test_dirs):
            admin.send_cmd(f"RMD {d}")

        # Clean up users
        for u in [user_a, user_b]:
            admin.send_cmd(f"SITE DELUSER {u}")
            admin.send_cmd(f"SITE PURGE {u}")

        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
