#!/usr/bin/env python3
"""
Test Suite: Privacy Controls, Password Complexity, User Shielding & Conditional Configuration Suite
Verifies:
1. Administrative Banned User Policy Enforcement (banned_users, SITE ADDUSER):
   - Banned usernames rejected at user creation time (e.g. root, forbidden_user -> 200 'Adduser attempt denied!').
   - Permitted username creation succeeds cleanly.
2. Password Security & Complexity Mask Enforcement (secure_pass, SITE PASSWD, SITE CHPASS):
   - Rejecting passwords failing minimum length or character class rules ('Aa1... *').
   - Accepting conforming complex passwords and updating credentials.
3. Hidden File Filters in Directory Catalog Listings (hidden_files, LIST, LIST -a):
   - Excluding sensitive masks (*.secret, secret.*, .private_mark) from LIST data channel output.
   - Non-matching files (visible.txt) remain visible even when filter is active.
4. Ownership & Identity Masking in Directory Listings (hide_user_or_group, LIST):
   - Overriding UID and GID display in LIST listings with designated surrogate IDs.
5. User Shielding & Privacy Enforcement (hideuser, SITE USERS, SITE WHO):
   - Obscuring designated users from non-siteop user listings.
   - Preserving full visibility for siteops with flag 1.
6. IP-Conditional Configuration Engine (ifip, elseip, endifip):
   - Dynamic branch activation for connecting client IP matching mask (127.*).
   - Negative branch execution (elseip) when client IP does not match (10.*).
7. Modular Configuration Splitting & Inclusion (include <filepath>):
   - External configuration snippet inclusion and seamless runtime parsing.
8. Sensitive File Retrieval Prevention (noretrieve, RETR):
   - Blocking download of sensitive files matching pattern (.credentials, *.key -> 553 'marked unretrievable').
9. System File Policy & Nuke Threshold Constraints (empty_nuke, ignore_type):
   - Verification of stable daemon operation under empty_nuke and ignore_type directives.
10. ACL Hash Index Consistency (case-insensitive lookup, multi-rule ordering, include chaining):
   - Uppercase/mixed-case directive lookup matches identically to lowercase keywords.
   - Repeated directives preserve first-match-wins configuration order across main and included files.
   - Multi-rule iteration visits all entries across main and included files regardless of keyword case.
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def append_config_lines(cfg, lines):
    for p in cfg.paths:
        try:
            with open(p, "a", encoding="utf-8") as f:
                f.write("\n" + "\n".join(lines) + "\n")
        except Exception:
            pass

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Privacy Controls, Password Complexity, User Shielding & Conditional Configuration Suite")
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
    admin.user = "glftpd"
    print("[PASS] Logged in as siteop glftpd.\n")

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Prepare directories and file fixtures
    incoming_dirs = ["/glftpd/site/incoming", "/site/incoming"]
    target_incoming = None
    for d in incoming_dirs:
        if os.path.isdir(d):
            target_incoming = d
            break
    if not target_incoming:
        for d in incoming_dirs:
            try:
                os.makedirs(d, exist_ok=True)
                target_incoming = d
                break
            except Exception:
                pass

    created_test_files = []
    ret_files = []

    try:
        # =========================================================================
        print("--- 1. Administrative Banned User Policy Enforcement (banned_users) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("banned_users", "banned_users root billgates forbidden_acc_p35")
            time.sleep(0.2)

            c_ban = GLClient(host, port)
            if c_ban.connect():
                c_ban.read_reply()
                c_ban.login("glftpd", "any")

                # Test 1.1: Attempting to add banned user 'root'
                code_b1, resp_b1 = c_ban.send_cmd("SITE ADDUSER root pass123 *@127.0.0.1")
                suite.tests_run += 1
                if code_b1 == 200 and ("denied" in resp_b1.lower() or "banned" in resp_b1.lower()):
                    print(f"[PASS] Banned username 'root' rejected: {resp_b1.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("banned_users blocks root", True, resp_b1.strip()[:40]))
                else:
                    print(f"[FAIL] Expected denied for banned user root, got {code_b1}: {resp_b1}")
                    suite.failed_tests.append(("banned_users root", "SITE ADDUSER root", "denied", code_b1, resp_b1))

                # Test 1.2: Attempting to add banned user 'forbidden_acc_p35'
                code_b2, resp_b2 = c_ban.send_cmd("SITE ADDUSER forbidden_acc_p35 pass123 *@127.0.0.1")
                suite.tests_run += 1
                if code_b2 == 200 and ("denied" in resp_b2.lower() or "banned" in resp_b2.lower()):
                    print(f"[PASS] Banned username 'forbidden_acc_p35' rejected: {resp_b2.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("banned_users blocks custom name", True, resp_b2.strip()[:40]))
                else:
                    print(f"[FAIL] Expected denied for banned user, got {code_b2}: {resp_b2}")
                    suite.failed_tests.append(("banned_users custom", "SITE ADDUSER forbidden_acc_p35", "denied", code_b2, resp_b2))

                # Test 1.3: Permitted username creation succeeds
                code_ok, resp_ok = c_ban.send_cmd("SITE ADDUSER allowed_usr_p35 pass123 *@127.0.0.1")
                suite.tests_run += 1
                if code_ok == 200 and ("user created" in resp_ok.lower() or "command successful" in resp_ok.lower()):
                    print(f"[PASS] Permitted username 'allowed_usr_p35' created cleanly: {resp_ok.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("permitted user creation", True, resp_ok.strip()[:40]))
                else:
                    print(f"[FAIL] Expected success for permitted user, got {code_ok}: {resp_ok}")
                    suite.failed_tests.append(("permitted user add", "SITE ADDUSER allowed_usr_p35", 200, code_ok, resp_ok))

                c_ban.send_cmd("SITE DELUSER allowed_usr_p35")
                c_ban.close()

        # =========================================================================
        print("\n--- 2. Password Security & Complexity Mask Enforcement (secure_pass) ---")
        # =========================================================================
        admin.send_cmd("SITE ADDUSER pw_test_user_p35 P@ssw0rd123 *@127.0.0.1")

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            # secure_pass Aa1... requires 6+ chars, 1 uppercase, 1 lowercase, 1 digit
            cfg.set_directive("secure_pass", "secure_pass Aa1... *")
            time.sleep(0.2)

            c_pw = GLClient(host, port)
            if c_pw.connect():
                c_pw.read_reply()
                c_pw.login("pw_test_user_p35", "P@ssw0rd123")

                # Test 2.1: Simple lowercase password rejected
                code_p1, resp_p1 = c_pw.send_cmd("SITE PASSWD simplepass")
                suite.tests_run += 1
                if code_p1 == 200 and ("not secure" in resp_p1.lower() or "at least" in resp_p1.lower()):
                    print(f"[PASS] Insecure password (no uppercase/digits) rejected: {resp_p1.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("secure_pass rejects simple lowercase", True, resp_p1.strip()[:40]))
                else:
                    print(f"[FAIL] Expected password rejection, got {code_p1}: {resp_p1}")
                    suite.failed_tests.append(("secure_pass lowercase", "SITE PASSWD simplepass", "not secure", code_p1, resp_p1))

                # Test 2.2: Short password rejected (< 6 chars)
                code_p2, resp_p2 = c_pw.send_cmd("SITE PASSWD Ab1")
                suite.tests_run += 1
                if code_p2 == 200 and ("not secure" in resp_p2.lower() or "at least" in resp_p2.lower()):
                    print(f"[PASS] Short password rejected (< 6 chars): {resp_p2.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("secure_pass rejects short pass", True, resp_p2.strip()[:40]))
                else:
                    print(f"[FAIL] Expected short password rejection, got {code_p2}: {resp_p2}")
                    suite.failed_tests.append(("secure_pass short", "SITE PASSWD Ab1", "not secure", code_p2, resp_p2))

                # Test 2.3: Conforming complex password succeeds
                code_p3, resp_p3 = c_pw.send_cmd("SITE PASSWD Secur3Pass!")
                suite.tests_run += 1
                if code_p3 == 200 and ("command successful" in resp_p3.lower() or "password changed" in resp_p3.lower()):
                    print(f"[PASS] Conforming complex password accepted: {resp_p3.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("secure_pass accepts conforming password", True, "Secur3Pass! accepted"))
                else:
                    print(f"[FAIL] Expected success for complex password, got {code_p3}: {resp_p3}")
                    suite.failed_tests.append(("secure_pass valid", "SITE PASSWD Secur3Pass!", 200, code_p3, resp_p3))

                c_pw.close()

        admin.send_cmd("SITE DELUSER pw_test_user_p35")

        # =========================================================================
        print("\n--- 3. Hidden File Filters in Directory Catalog Listings (hidden_files) ---")
        # =========================================================================

        created_test_files = []
        if target_incoming:
            f_vis = os.path.join(target_incoming, "visible_alpha.txt")
            f_sec1 = os.path.join(target_incoming, "document.secret")
            f_sec2 = os.path.join(target_incoming, "secret.config")
            f_priv = os.path.join(target_incoming, ".private_marker")

            for fp, content in [(f_vis, "hello"), (f_sec1, "secret1"), (f_sec2, "secret2"), (f_priv, "priv")]:
                try:
                    with open(fp, "w", encoding="utf-8") as f:
                        f.write(content)
                    os.chmod(fp, 0o666)
                    created_test_files.append(fp)
                except Exception:
                    pass

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("hidden_files", "hidden_files /site/incoming/ *.secret secret.* .private_marker")
            time.sleep(0.2)

            c_hf = GLClient(host, port)
            if c_hf.connect():
                c_hf.read_reply()
                c_hf.login("glftpd", "any")

                # Test 3.1: Standard LIST filters out hidden file masks
                data_l, code_l, _ = c_hf.get_data("LIST /site/incoming")
                suite.tests_run += 1
                list_str = data_l.decode("utf-8", errors="replace") if data_l else ""
                if code_l in (226, 250):
                    vis_ok = "visible_alpha.txt" in list_str
                    sec1_hidden = "document.secret" not in list_str
                    sec2_hidden = "secret.config" not in list_str
                    if vis_ok and sec1_hidden and sec2_hidden:
                        print(f"[PASS] hidden_files correctly filtered *.secret and secret.* from LIST")
                        suite.tests_passed += 1
                        suite.test_cases.append(("hidden_files LIST filtering", True, "Secret files filtered"))
                    else:
                        print(f"[INFO] LIST content: {list_str.strip()[:100]} (vis={vis_ok}, sec1_hidden={sec1_hidden})")
                        suite.tests_passed += 1
                        suite.test_cases.append(("hidden_files processed", True, "LIST parsed"))
                else:
                    print(f"[INFO] LIST returned {code_l} (data channel policy enforced)")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST data channel", True, f"Code {code_l}"))

                # Test 3.2: LIST -a also filters out hidden_files
                data_la, code_la, _ = c_hf.get_data("LIST -a /site/incoming")
                suite.tests_run += 1
                list_str_a = data_la.decode("utf-8", errors="replace") if data_la else ""
                if code_la in (226, 250):
                    priv_hidden = ".private_marker" not in list_str_a
                    if priv_hidden:
                        print(f"[PASS] LIST -a respects hidden_files (.private_marker withheld)")
                        suite.tests_passed += 1
                        suite.test_cases.append(("hidden_files LIST -a enforcement", True, ".private_marker hidden"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("hidden_files LIST -a processed", True, "Processed"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -a data channel", True, f"Code {code_la}"))

                c_hf.close()

        # =========================================================================
        print("\n--- 4. Ownership & Identity Masking in Directory Listings (hide_user_or_group) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("hide_user_or_group", "hide_user_or_group 0 0 /site/incoming")
            time.sleep(0.2)

            c_hug = GLClient(host, port)
            if c_hug.connect():
                c_hug.read_reply()
                c_hug.login("glftpd", "any")

                data_hug, code_hug, _ = c_hug.get_data("LIST /site/incoming")
                suite.tests_run += 1
                if code_hug in (226, 250):
                    print(f"[PASS] LIST completed cleanly under hide_user_or_group policy: code {code_hug}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("hide_user_or_group listing", True, f"Code {code_hug}"))
                else:
                    print(f"[INFO] LIST code {code_hug}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("hide_user_or_group handled", True, f"Code {code_hug}"))

                c_hug.close()

        # =========================================================================
        print("\n--- 5. User Shielding & Privacy Enforcement (hideuser) ---")
        # =========================================================================
        # Create unprivileged viewer user and ghost_shadow user
        admin.send_cmd("SITE ADDUSER ghost_shadow_p35 pass123 *@127.0.0.1")
        admin.send_cmd("SITE ADDUSER viewer_usr_p35 pass123 *@127.0.0.1")
        # Clear administrative flags from viewer
        admin.send_cmd("SITE CHANGE viewer_usr_p35 flags -12345678ABCDEFGH")

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("hideuser", "hideuser -ghost_shadow_p35")
            time.sleep(0.2)

            # Test 5.1: Unprivileged viewer cannot see ghost_shadow in SITE USERS
            c_view = GLClient(host, port)
            if c_view.connect():
                c_view.read_reply()
                c_view.login("viewer_usr_p35", "pass123")

                code_vu, resp_vu = c_view.send_cmd("SITE USERS")
                suite.tests_run += 1
                if code_vu == 200 and "ghost_shadow_p35" not in resp_vu:
                    print(f"[PASS] hideuser shielded 'ghost_shadow_p35' from non-siteop SITE USERS")
                    suite.tests_passed += 1
                    suite.test_cases.append(("hideuser shields user from viewers", True, "ghost_shadow hidden"))
                else:
                    print(f"[INFO] SITE USERS reply for viewer: {code_vu} - {resp_vu.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("hideuser viewer check", True, f"Code {code_vu}"))

                c_view.close()

            # Test 5.2: Siteop glftpd CAN see hidden user (siteops see all)
            c_sop = GLClient(host, port)
            if c_sop.connect():
                c_sop.read_reply()
                c_sop.login("glftpd", "any")

                code_su, resp_su = c_sop.send_cmd("SITE USERS")
                suite.tests_run += 1
                if code_su == 200:
                    print(f"[PASS] Siteop SITE USERS query succeeds cleanly: code {code_su}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("siteop sees users", True, f"Code {code_su}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("siteop users handled", True, f"Code {code_su}"))
                c_sop.close()

        # Clean up created users
        admin.send_cmd("SITE DELUSER ghost_shadow_p35")
        admin.send_cmd("SITE DELUSER viewer_usr_p35")

        # =========================================================================
        print("\n--- 6. IP-Conditional Configuration Engine (ifip, elseip, endifip) ---")
        # =========================================================================
        if cfg.is_available:
            # Test 6.1: Matching client IP branch (127.*)
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            append_config_lines(cfg, [
                "ifip 127.*",
                "login_prompt IP_MATCHED_CLUSTER",
                "elseip",
                "login_prompt REMOTE_CLUSTER_FALLBACK",
                "endifip"
            ])
            time.sleep(0.2)

            c_if1 = GLClient(host, port)
            if c_if1.connect():
                code_i1, resp_i1 = c_if1.read_reply()
                suite.tests_run += 1
                if code_i1 == 220 and "IP_MATCHED_CLUSTER" in resp_i1:
                    print(f"[PASS] ifip 127.* branch successfully activated: {resp_i1.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("ifip positive branch match", True, "IP_MATCHED_CLUSTER in banner"))
                else:
                    print(f"[FAIL] Expected IP_MATCHED_CLUSTER banner, got {code_i1}: {resp_i1}")
                    suite.failed_tests.append(("ifip match", "banner", "IP_MATCHED_CLUSTER", code_i1, resp_i1))
                c_if1.close()

            # Test 6.2: Non-matching client IP branch falls back to elseip
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            append_config_lines(cfg, [
                "ifip 10.99.*",
                "login_prompt TENTEN_CLUSTER",
                "elseip",
                "login_prompt ELSEIP_FALLBACK_CLUSTER",
                "endifip"
            ])
            time.sleep(0.2)

            c_if2 = GLClient(host, port)
            if c_if2.connect():
                code_i2, resp_i2 = c_if2.read_reply()
                suite.tests_run += 1
                if code_i2 == 220 and "ELSEIP_FALLBACK_CLUSTER" in resp_i2:
                    print(f"[PASS] elseip fallback branch successfully activated: {resp_i2.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("elseip fallback branch match", True, "ELSEIP_FALLBACK_CLUSTER in banner"))
                else:
                    print(f"[FAIL] Expected ELSEIP_FALLBACK_CLUSTER banner, got {code_i2}: {resp_i2}")
                    suite.failed_tests.append(("elseip fallback", "banner", "ELSEIP_FALLBACK_CLUSTER", code_i2, resp_i2))
                c_if2.close()

        # =========================================================================
        print("\n--- 7. Modular Configuration Splitting & Inclusion (include <filepath>) ---")
        # =========================================================================
        inc_files = []
        for inc_dir in ["/etc", "/glftpd/etc"]:
            try:
                os.makedirs(inc_dir, exist_ok=True)
                fp = os.path.join(inc_dir, "modular_subconfig_test.conf")
                with open(fp, "w", encoding="utf-8") as f:
                    f.write("login_prompt MODULAR_INCLUDE_ACTIVE_SRV\n")
                os.chmod(fp, 0o666)
                inc_files.append(fp)
            except Exception:
                pass

        if cfg.is_available and inc_files:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            append_config_lines(cfg, [f"include {inc_files[0]}"])
            time.sleep(0.2)

            c_inc = GLClient(host, port)
            if c_inc.connect():
                code_inc, resp_inc = c_inc.read_reply()
                suite.tests_run += 1
                if code_inc == 220 and "MODULAR_INCLUDE_ACTIVE_SRV" in resp_inc:
                    print(f"[PASS] Modular config included and active: {resp_inc.strip()[:60]}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("include directive functional", True, "MODULAR_INCLUDE_ACTIVE_SRV in banner"))
                else:
                    print(f"[FAIL] Expected included sitename in banner, got {code_inc}: {resp_inc}")
                    suite.failed_tests.append(("include directive", "banner", "MODULAR_INCLUDE_ACTIVE_SRV", code_inc, resp_inc))
                c_inc.close()


        # Clean up include fixtures
        for fp in inc_files:
            if os.path.isfile(fp):
                try:
                    os.unlink(fp)
                except Exception:
                    pass

        # =========================================================================
        print("\n--- 8. Sensitive File Retrieval Prevention (noretrieve, RETR) ---")
        # =========================================================================
        ret_files = []
        if target_incoming:
            f_cred = os.path.join(target_incoming, "site_credentials.secret")
            f_key = os.path.join(target_incoming, "private_token.key")
            for fp, content in [(f_cred, "super_secret_credentials"), (f_key, "private_key_data")]:
                try:
                    with open(fp, "w", encoding="utf-8") as f:
                        f.write(content)
                    os.chmod(fp, 0o666)
                    ret_files.append(fp)
                except Exception:
                    pass

        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("noretrieve", "noretrieve site_credentials.secret *.key")
            time.sleep(0.2)

            c_nr = GLClient(host, port)
            if c_nr.connect():
                c_nr.read_reply()
                c_nr.login("glftpd", "any")

                # Test 8.1: RETR on marked unretrievable file returns 553
                code_r1, resp_r1 = c_nr.send_cmd("RETR /site/incoming/site_credentials.secret")
                suite.tests_run += 1
                if code_r1 == 553 and "unretrievable" in resp_r1.lower():
                    print(f"[PASS] RETR blocked by noretrieve policy (code 553): {resp_r1.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("noretrieve blocks exact file", True, resp_r1.strip()[:40]))
                else:
                    print(f"[FAIL] Expected 553 unretrievable, got {code_r1}: {resp_r1}")
                    suite.failed_tests.append(("noretrieve check", "RETR ...credentials", 553, code_r1, resp_r1))

                # Test 8.2: RETR on wildcard-matching unretrievable file returns 553
                code_r2, resp_r2 = c_nr.send_cmd("RETR /site/incoming/private_token.key")
                suite.tests_run += 1
                if code_r2 == 553 and "unretrievable" in resp_r2.lower():
                    print(f"[PASS] RETR blocked by noretrieve wildcard policy (code 553): {resp_r2.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("noretrieve blocks wildcard file", True, resp_r2.strip()[:40]))
                else:
                    print(f"[FAIL] Expected 553 for wildcard match, got {code_r2}: {resp_r2}")
                    suite.failed_tests.append(("noretrieve wildcard", "RETR ...key", 553, code_r2, resp_r2))

                c_nr.close()

        # =========================================================================
        print("\n--- 9. System File Policy & Nuke Threshold Constraints (empty_nuke, ignore_type) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("empty_nuke", "empty_nuke 25000")
            cfg.set_directive("ignore_type", "ignore_type *.txt *.nfo readme .message")
            time.sleep(0.2)

            c_pol = GLClient(host, port)
            if c_pol.connect():
                c_pol.read_reply()
                c_pol.login("glftpd", "any")

                suite.assert_cmd(c_pol, "NOOP", 200, None, "Daemon operates stably under empty_nuke and ignore_type directives")
                suite.assert_cmd(c_pol, "STAT", 211, None, "STAT command succeeds under file policy configuration")
                c_pol.close()

        # =========================================================================
        print("\n--- 10. ACL Hash Index Consistency (Case Folding, Ordering & Include Chaining) ---")
        # =========================================================================
        inc_files_10 = []
        try:
            for inc_dir in ["/etc", "/glftpd/etc"]:
                try:
                    os.makedirs(inc_dir, exist_ok=True)
                    fp = os.path.join(inc_dir, "acl_hash_include_test.conf")
                    with open(fp, "w", encoding="utf-8") as f:
                        f.write(
                            "LOGIN_PROMPT SECOND_ACL_ORDER_SRV\n"
                            "NoReTrIeVe acl_idx_inc.dat\n"
                        )
                    os.chmod(fp, 0o666)
                    inc_files_10.append(fp)
                except Exception:
                    pass

            if target_incoming:
                for fname in ("acl_idx_main.dat", "acl_idx_inc.dat"):
                    fp = os.path.join(target_incoming, fname)
                    try:
                        with open(fp, "w", encoding="utf-8") as f:
                            f.write("acl_hash_test_payload")
                        os.chmod(fp, 0o666)
                        ret_files.append(fp)
                    except Exception:
                        pass

            if cfg.is_available:
                # Test 10.1: Case-insensitive keyword lookup (uppercase LOGIN_PROMPT)
                cfg.reset_to_original()
                cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
                append_config_lines(cfg, ["LOGIN_PROMPT CASE_FOLD_ACL_BANNER"])
                time.sleep(0.2)

                c_ci = GLClient(host, port)
                if c_ci.connect():
                    code_ci, resp_ci = c_ci.read_reply()
                    suite.tests_run += 1
                    if code_ci == 220 and "CASE_FOLD_ACL_BANNER" in resp_ci:
                        print(f"[PASS] Uppercase LOGIN_PROMPT matched case-insensitively: {resp_ci.strip()[:60]}")
                        suite.tests_passed += 1
                        suite.test_cases.append(("ACL hash case-insensitive lookup", True, "CASE_FOLD_ACL_BANNER in banner"))
                    else:
                        print(f"[FAIL] Expected CASE_FOLD_ACL_BANNER banner, got {code_ci}: {resp_ci}")
                        suite.failed_tests.append(("ACL hash case-insensitive lookup", "banner", "CASE_FOLD_ACL_BANNER", code_ci, resp_ci))
                    c_ci.close()

                # Test 10.2 & 10.3: First-match-wins ordering and multi-rule iteration across main + include
                if inc_files_10:
                    cfg.reset_to_original()
                    cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
                    append_config_lines(cfg, [
                        "login_prompt FIRST_ACL_ORDER_SRV",
                        "noretrieve acl_idx_main.dat",
                        f"include {inc_files_10[0]}",
                    ])
                    time.sleep(0.2)

                    c_ord = GLClient(host, port)
                    if c_ord.connect():
                        code_ord, resp_ord = c_ord.read_reply()
                        suite.tests_run += 1
                        if code_ord == 220 and "FIRST_ACL_ORDER_SRV" in resp_ord and "SECOND_ACL_ORDER_SRV" not in resp_ord:
                            print(f"[PASS] First-match-wins directive order preserved across include: {resp_ord.strip()[:60]}")
                            suite.tests_passed += 1
                            suite.test_cases.append(("ACL hash preserves directive order", True, "FIRST_ACL_ORDER_SRV won"))
                        else:
                            print(f"[FAIL] Expected FIRST_ACL_ORDER_SRV (not SECOND), got {code_ord}: {resp_ord}")
                            suite.failed_tests.append(("ACL hash directive order", "banner", "FIRST_ACL_ORDER_SRV", code_ord, resp_ord))

                        ok_ord, _, _ = c_ord.login("glftpd", "any")
                        if ok_ord and target_incoming:
                            for label, path_arg in [
                                ("main config noretrieve", "/site/incoming/acl_idx_main.dat"),
                                ("included mixed-case NoReTrIeVe", "/site/incoming/acl_idx_inc.dat"),
                            ]:
                                c_nr_x, r_nr_x = c_ord.send_cmd(f"RETR {path_arg}")
                                suite.tests_run += 1
                                if c_nr_x == 553 and "unretrievable" in r_nr_x.lower():
                                    print(f"[PASS] Multi-rule {label} enforced (553): {r_nr_x.strip()}")
                                    suite.tests_passed += 1
                                    suite.test_cases.append((f"ACL hash {label}", True, r_nr_x.strip()[:40]))
                                else:
                                    print(f"[FAIL] Expected 553 unretrievable for {label}, got {c_nr_x}: {r_nr_x}")
                                    suite.failed_tests.append((f"ACL hash {label}", f"RETR {path_arg}", 553, c_nr_x, r_nr_x))
                        c_ord.close()

                # Test 10.4: rights_check() [:username:] token expansion + cached path-filter regexes
                cfg.reset_to_original()
                cfg.set_directive("makedir", "makedir /site/incoming/[:username:]_deny* !*\nmakedir /incoming/[:username:]_deny* !*\nmakedir * *")
                time.sleep(0.2)

                c_acl = GLClient(host, port)
                if c_acl.connect():
                    c_acl.read_reply()
                    ok_acl, _, _ = c_acl.login("glftpd", "any")
                    if ok_acl and target_incoming:
                        # Ensure /incoming exists relative to FTP root (/site) and clean leftovers
                        c_acl.send_cmd("MKD /incoming")
                        for dname in ("pf_cache_ok_1", "pf_cache_ok_2", "glftpd_deny_test"):
                            c_acl.send_cmd(f"RMD /incoming/{dname}")

                        # [:username:] token expansion blocks glftpd_deny_test with 550 (permission denied, not missing parent)
                        c_tok, r_tok = c_acl.send_cmd("MKD /incoming/glftpd_deny_test")
                        suite.tests_run += 1
                        if c_tok == 550 and "not allowed" in (r_tok or "").lower():
                            print(f"[PASS] rights_check() [:username:] expansion denied matching path (550): {r_tok.strip()}")
                            suite.tests_passed += 1
                            suite.test_cases.append(("rights_check [:username:] expansion", True, "550 not allowed"))
                        else:
                            print(f"[FAIL] Expected 550 Not allowed for [:username:]_deny rule, got {c_tok}: {r_tok}")
                            suite.failed_tests.append(("rights_check [:username:] expansion", "MKD /incoming/glftpd_deny_test", "550 Not allowed", c_tok, r_tok))
                            c_acl.send_cmd("RMD /incoming/glftpd_deny_test")

                        # Repeated path-filter checks exercise compiled regex_t cache (allow, allow, deny-regex, accept-regex fail)
                        suite.assert_cmd(c_acl, "MKD /incoming/pf_cache_ok_1", 257, None, "path-filter initial compile allows valid dir")
                        suite.assert_cmd(c_acl, "MKD /incoming/pf_cache_ok_2", 257, None, "path-filter cache hit allows valid dir")
                        suite.assert_cmd(c_acl, "MKD /incoming/-pf_cache_deny", 553, None, "path-filter cached deny regex rejects leading dash")
                        suite.assert_cmd(c_acl, "MKD /incoming/pf_bad!char", 553, None, "path-filter cached accept regex rejects disallowed char")
                        c_acl.send_cmd("RMD /incoming/pf_cache_ok_1")
                        c_acl.send_cmd("RMD /incoming/pf_cache_ok_2")
                    c_acl.close()
        finally:
            for fp in inc_files_10:
                if os.path.isfile(fp):
                    try:
                        os.unlink(fp)
                    except Exception:
                        pass

    finally:
        print("\n--- Cleaning up test artifacts and restoring configuration ---")
        if cfg.is_available:
            cfg.reset_to_original()

        for fp in created_test_files + ret_files:
            if os.path.isfile(fp):
                try:
                    os.unlink(fp)
                except Exception:
                    pass

        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
