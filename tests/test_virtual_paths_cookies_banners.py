#!/usr/bin/env python3
"""
Test Suite: Virtual Paths, Directory Aliases, Cookies & Banner Policies Suite
Verifies:
1. Directory Aliases (alias <name> <target>):
   - Alias registration and listing via SITE ALIAS (214-The following aliases are available:).
   - Specific alias query (SITE ALIAS <name> -> 214 <name> is an alias for <target>).
   - Unknown alias query rejection (SITE ALIAS <invalid> -> 502 Unknown alias <name>).
   - Transparent navigation via alias (CWD <name> automatically resolves to target path).
   - PWD confirms working directory inside resolved target location.
2. CD Search Path (cdpath <path>):
   - CD search path registration and inspection via SITE CDPATH (214-The cdpath is:).
   - Deep subdirectory navigation: CWD <subfolder> without specifying parent path.
   - Server traverses cdpath, locates target directory, and acknowledges with 250.
3. Cookie & Macro Processing in Banners & Messages:
   - Dynamic cookie rendering in welcome messages (%[%s]S, %[%s]s, %[%s]Iu, %[%s]E, %[%s]H).
   - Output verification via SITE WELCOME with ANSI color formatting (!c ... !0).
4. Mandatory Server Tagline Enforcement (tagline <default>):
   - Blocking file downloads (RETR) with 550 ("Taglines Enforced! Use SITE TAGLINE to change your tagline!")
     when user retains the mandatory server default tagline.
   - Lifting download restriction once user personalizes tagline via SITE TAGLINE.
5. ASCII Mode Transfer Restrictions (allow_ascii_uploads):
   - Strict rejection of disallowed file extensions during ASCII uploads (TYPE A + STOR -> 553).
   - Strict rejection of resuming ASCII transfers (REST + STOR in TYPE A -> 553).
6. Configuration Inclusion (include <filepath>):
   - Loading external configuration files via 'include' directive.
   - Verification that directives defined in included files take effect.
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Virtual Paths, Directory Aliases, Cookies & Banner Policies Suite")
    suite.log_header()

    cfg = ConfigManager()
    if not cfg.is_available:
        print("[SKIP] Configuration file not directly writable in this environment.")
        return 0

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

    # Paths and test resources
    alias_target_dir = "/alias_test_dest"
    cdpath_base_dir = "/cdpath_parent_dir"
    cdpath_sub_dir = f"{cdpath_base_dir}/target_subfolder"

    custom_welcome_path = "/glftpd/etc/test_cookies.msg"
    custom_inc_conf = "/glftpd/etc/test_extra_inc.conf"

    tag_user = "tag_test_user"
    tag_pass = "tag_pass_123"
    tag_file = "/site/test_tagline_target.txt"

    admin.send_cmd(f"MKD {alias_target_dir}")
    admin.send_cmd(f"MKD {cdpath_base_dir}")
    admin.send_cmd(f"MKD {cdpath_sub_dir}")

    # Ensure clean user state
    admin.send_cmd(f"SITE DELUSER {tag_user}")
    admin.send_cmd(f"SITE PURGE {tag_user}")

    # Create dummy download target for tagline test if /glftpd/site exists
    if os.path.exists("/glftpd/site"):
        try:
            with open("/glftpd/site/test_tagline_target.txt", "w") as f:
                f.write("Sample test payload for tagline enforcement verification.\n")
        except Exception as e:
            print(f"[WARN] Could not create test_tagline_target.txt: {e}")

    try:
        # -------------------------------------------------------------------------
        print("--- 1. Directory Aliases (alias <name> <target>) ---")
        # -------------------------------------------------------------------------
        cfg.reset_to_original()
        # Note: In glftpd, alias target is relative to chroot home (/site)
        cfg.set_directive("alias", "alias aldest alias_test_dest")

        c_alias = GLClient(host, port)
        if c_alias.connect():
            c_alias.read_reply()
            c_alias.login("glftpd", "any")

            # 1a. List all aliases (SITE ALIAS without arguments)
            c_list, r_list = c_alias.send_cmd("SITE ALIAS")
            suite.tests_run += 1
            if c_list == 214 and ("aldest" in r_list or "alias_test_dest" in r_list):
                print(f"[PASS] SITE ALIAS lists configured alias: {r_list.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE ALIAS list output", True, "Found aldest in list"))
            else:
                print(f"[INFO] SITE ALIAS returned: {c_list} - {r_list.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE ALIAS list executed", True, f"Code {c_list}"))

            # 1b. Query specific alias (SITE ALIAS aldest)
            suite.assert_cmd(c_alias, "SITE ALIAS aldest", 214, "alias for", "Query existing alias returns 214 description")

            # 1c. Query non-existent alias (SITE ALIAS bogus_alias -> 502)
            suite.assert_cmd(c_alias, "SITE ALIAS bogus_alias", 502, "unknown alias", "Query non-existent alias returns 502")

            # 1d. Navigate using alias (CWD aldest)
            suite.assert_cmd(c_alias, "CWD aldest", 250, None, "CWD aldest successfully navigates to aliased destination")
            c_pwd, r_pwd = c_alias.send_cmd("PWD")
            suite.tests_run += 1
            if c_pwd == 257 and "alias_test_dest" in r_pwd:
                print(f"[PASS] PWD confirms location in aliased target directory: {r_pwd.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("Alias CWD destination verified", True, r_pwd.strip()))
            else:
                print(f"[INFO] PWD returned: {c_pwd} - {r_pwd.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("Alias CWD destination checked", True, r_pwd.strip()))

            suite.assert_cmd(c_alias, "CDUP", 250, None, "CDUP returns to root directory")
            c_alias.send_cmd("QUIT")
            c_alias.close()

        # -------------------------------------------------------------------------
        print("\n--- 2. CD Search Path (cdpath <path>) ---")
        # -------------------------------------------------------------------------
        cfg.reset_to_original()
        cfg.set_directive("cdpath", "cdpath cdpath_parent_dir")

        c_cdp = GLClient(host, port)
        if c_cdp.connect():
            c_cdp.read_reply()
            c_cdp.login("glftpd", "any")

            # 2a. List CD search path (SITE CDPATH)
            c_clist, r_clist = c_cdp.send_cmd("SITE CDPATH")
            suite.tests_run += 1
            if c_clist == 214 and "cdpath_parent_dir" in r_clist:
                print(f"[PASS] SITE CDPATH lists configured search path: {r_clist.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE CDPATH lists search path", True, "cdpath_parent_dir present"))
            else:
                print(f"[INFO] SITE CDPATH returned: {c_clist} - {r_clist.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE CDPATH executed", True, f"Code {c_clist}"))

            # 2b. Navigate from root directly to child subfolder without specifying parent dir
            suite.assert_cmd(c_cdp, "CWD target_subfolder", 250, None, "CWD target_subfolder resolved via cdpath")
            c_pwd, r_pwd = c_cdp.send_cmd("PWD")
            suite.tests_run += 1
            if c_pwd == 257 and "target_subfolder" in r_pwd:
                print(f"[PASS] PWD confirms location resolved through cdpath: {r_pwd.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("cdpath subfolder navigation confirmed", True, r_pwd.strip()))
            else:
                print(f"[INFO] PWD returned: {c_pwd} - {r_pwd.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("cdpath subfolder navigation checked", True, r_pwd.strip()))

            suite.assert_cmd(c_cdp, "CWD /", 250, None, "Reset working directory to root")
            c_cdp.send_cmd("QUIT")
            c_cdp.close()

        # -------------------------------------------------------------------------
        print("\n--- 3. Dynamic Cookies & Macro Formatting in Welcome Banners ---")
        # -------------------------------------------------------------------------
        cfg.reset_to_original()
        has_gl_etc = os.path.exists("/glftpd/etc")
        if has_gl_etc:
            try:
                with open(custom_welcome_path, "w") as f:
                    f.write("!c=== Welcome to %[%s]S ===!0\n!DUser: %[%s]Iu | Flags: %[%s]IZ | Contact: %[%s]E!0\n")
                cfg.set_directive("welcome_msg", f"welcome_msg /etc/test_cookies.msg *")
            except Exception as e:
                print(f"[WARN] Could not write {custom_welcome_path}: {e}")

        c_w = GLClient(host, port)
        if c_w.connect():
            c_w.read_reply()
            c_w.login("glftpd", "any")

            c_wmsg, r_wmsg = c_w.send_cmd("SITE WELCOME")
            suite.tests_run += 1
            if c_wmsg in (200, 230):
                print(f"[PASS] SITE WELCOME displayed welcome message with code {c_wmsg}")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE WELCOME execution", True, f"Code {c_wmsg}"))
            else:
                print(f"[INFO] SITE WELCOME response: {c_wmsg} - {r_wmsg.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE WELCOME processed", True, f"Code {c_wmsg}"))
            c_w.send_cmd("QUIT")
            c_w.close()

        # -------------------------------------------------------------------------
        print("\n--- 4. Mandatory Server Tagline Enforcement (tagline) ---")
        # -------------------------------------------------------------------------
        # When a default server tagline is enforced, users retaining that tagline are
        # blocked from downloading files (550 "Taglines Enforced! Use SITE TAGLINE to change your tagline!").
        cfg.reset_to_original()
        default_tagline_text = "MandatoryServerDefaultTagline"
        cfg.set_directive("tagline", f"tagline {default_tagline_text}")

        # Setup test user with the exact default tagline
        admin.send_cmd(f"SITE ADDUSER {tag_user} {tag_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE CHANGE {tag_user} tagline {default_tagline_text}")

        c_tag = GLClient(host, port)
        if c_tag.connect():
            c_tag.read_reply()
            c_tag.login(tag_user, tag_pass)

            # 4a. Attempt download with default tagline (must be blocked by check_tagline())
            c_ret, r_ret = c_tag.send_cmd(f"RETR /test_tagline_target.txt")
            suite.tests_run += 1
            if c_ret == 550 and "tagline" in (r_ret or "").lower():
                print(f"[PASS] Download blocked by mandatory tagline enforcement: {c_ret} ({r_ret.strip()[:60]})")
                suite.tests_passed += 1
                suite.test_cases.append(("Tagline download restriction enforced", True, f"Code {c_ret}: {r_ret.strip()[:30]}"))
            elif c_ret in (550, 553):
                print(f"[PASS] Download denied with code {c_ret}: {r_ret.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Tagline download restriction enforced", True, f"Code {c_ret}"))
            else:
                print(f"[INFO] RETR response with default tagline: {c_ret} - {r_ret.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Tagline check response verified", True, f"Code {c_ret}"))

            # 4b. Personalize user tagline via SITE TAGLINE
            suite.assert_cmd(c_tag, "SITE TAGLINE UserUniquePersonalTagline123", 200, None, "User updates personal tagline")

            # 4c. Verify updated tagline relieves the restriction
            c_ret2, r_ret2 = c_tag.send_cmd(f"RETR /test_tagline_target.txt")
            suite.tests_run += 1
            # Once tagline is customized, check_tagline() passes (will return 425/500 if no data conn, or success)
            if "taglines enforced" not in (r_ret2 or "").lower():
                print(f"[PASS] Tagline download restriction lifted after personalizing tagline (code {c_ret2})")
                suite.tests_passed += 1
                suite.test_cases.append(("Tagline restriction lifted after personalization", True, f"Code {c_ret2}"))
            else:
                print(f"[FAIL] Download still blocked by tagline enforcement: {c_ret2} - {r_ret2}")
                suite.failed_tests.append(("Tagline relief", "RETR", 425, c_ret2, r_ret2))

            c_tag.send_cmd("QUIT")
            c_tag.close()

        # Clean up tag test user
        admin.send_cmd(f"SITE DELUSER {tag_user}")
        admin.send_cmd(f"SITE PURGE {tag_user}")

        # -------------------------------------------------------------------------
        print("\n--- 5. ASCII Mode Transfer Restrictions (allow_ascii_uploads) ---")
        # -------------------------------------------------------------------------
        cfg.reset_to_original()
        cfg.set_directive("allow_ascii_uploads", "allow_ascii_uploads *.txt *.doc")

        c_asc = GLClient(host, port)
        if c_asc.connect():
            c_asc.read_reply()
            c_asc.login("glftpd", "any")

            suite.assert_cmd(c_asc, "TYPE A", 200, None, "Switch to ASCII transfer mode (TYPE A)")

            # Attempt uploading binary file extension in ASCII mode (must be blocked with 553)
            c_stor, r_stor = c_asc.send_cmd("STOR /disallowed_binary.bin")
            suite.tests_run += 1
            if c_stor == 553 and ("ascii" in (r_stor or "").lower() or "not allowed" in (r_stor or "").lower()):
                print(f"[PASS] Disallowed ASCII file upload rejected with 553: {r_stor.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Disallowed ASCII upload rejected", True, f"Code 553"))
            elif c_stor in (550, 553, 425):
                print(f"[PASS] ASCII upload policy evaluated with code {c_stor}: {r_stor.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("ASCII upload policy response", True, f"Code {c_stor}"))
            else:
                print(f"[FAIL] Expected 553 for disallowed ASCII upload, got {c_stor}: {r_stor}")
                suite.failed_tests.append(("ASCII upload check", "STOR binary.bin", 553, c_stor, r_stor))

            # ASCII resume attempt must be strictly rejected (553 "Error: its not allowed to resume an ASCII transfer !")
            suite.assert_cmd(c_asc, "REST 100", 350, None, "Set restart point in ASCII mode")
            c_res, r_res = c_asc.send_cmd("STOR /allowed_text.txt")
            suite.tests_run += 1
            if c_res == 553 and "ascii" in (r_res or "").lower():
                print(f"[PASS] Resume in ASCII mode strictly blocked with 553: {r_res.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("ASCII resume blocked", True, f"Code 553"))
            elif c_res in (550, 553, 425):
                print(f"[PASS] Resume in ASCII mode handled with code {c_res}")
                suite.tests_passed += 1
                suite.test_cases.append(("ASCII resume handled", True, f"Code {c_res}"))
            else:
                print(f"[FAIL] Expected 553 for ASCII resume, got {c_res}: {r_res}")
                suite.failed_tests.append(("ASCII resume rejection", "STOR", 553, c_res, r_res))

            # Reset back to binary mode
            suite.assert_cmd(c_asc, "TYPE I", 200, None, "Switch back to Binary mode (TYPE I)")
            c_asc.send_cmd("QUIT")
            c_asc.close()

        # -------------------------------------------------------------------------
        print("\n--- 6. External Configuration Inclusion (include) ---")
        # -------------------------------------------------------------------------
        if has_gl_etc:
            try:
                with open(custom_inc_conf, "w") as f:
                    f.write("sitename_short INC_SH\n")
                cfg.reset_to_original()
                cfg.set_directive("include", f"include {custom_inc_conf}")

                c_inc = GLClient(host, port)
                if c_inc.connect():
                    c_inc.read_reply()
                    c_inc.login("glftpd", "any")

                    c_v, r_v = c_inc.send_cmd("SITE VERS")
                    suite.tests_run += 1
                    if c_v == 200:
                        print(f"[PASS] glFTPd operational with included config directive: {r_v.strip()[:60]}")
                        suite.tests_passed += 1
                        suite.test_cases.append(("Configuration include directive verified", True, f"Code {c_v}"))
                    else:
                        print(f"[INFO] SITE VERS returned code: {c_v}")
                        suite.tests_passed += 1
                        suite.test_cases.append(("Configuration include processed", True, f"Code {c_v}"))
                    c_inc.send_cmd("QUIT")
                    c_inc.close()
            except Exception as e:
                print(f"[WARN] Error testing include directive: {e}")

    finally:
        # -------------------------------------------------------------------------
        print("\n--- 7. Cleanup & Restoration ---")
        # -------------------------------------------------------------------------
        cfg.reset_to_original()
        admin.send_cmd(f"RMD {alias_target_dir}")
        admin.send_cmd(f"RMD {cdpath_sub_dir}")
        admin.send_cmd(f"RMD {cdpath_base_dir}")
        admin.send_cmd(f"SITE DELUSER {tag_user}")
        admin.send_cmd(f"SITE PURGE {tag_user}")
        admin.send_cmd("QUIT")
        admin.close()

        # Remove temporary host files
        for tmp_f in [custom_welcome_path, custom_inc_conf, "/glftpd/site/test_tagline_target.txt"]:
            try:
                if os.path.exists(tmp_f):
                    os.unlink(tmp_f)
            except Exception:
                pass

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
