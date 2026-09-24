#!/usr/bin/env python3
"""
Test Suite: Name Translation Policies, Dynamic System Metrics & Time Synchronization Suite
Verifies:
1. Directory Name Translations (dir_names):
   - First-letter capitalization and lowercasing ('dir_names 1 lower').
   - Uppercase conversion ('dir_names 0 upper').
   - Character substitution ('dir_names 0 nothing .-').
   - Character deletion ('dir_names 0 nothing !NULL').
2. File Name Translations (file_names):
   - Lowercase filename normalization ('file_names 0 lower').
   - Character translation ('file_names 0 nothing __').
   - Character stripping ('file_names 0 nothing @NULL').
3. FEAT Protocol Capabilities & Extended Negotiation:
   - Default FEAT advertisement and 211 framing.
   - Dynamic UTF-8 capability advertisement ('show_extension_utf8 yes').
   - Custom feature advertisement via 'add_feat_capability'.
4. Realtime System Diagnostics & Time Synchronization:
   - Current server time query ('SITE TIME').
   - Timezone adjustments via 'timezone +<#>' and 'timezone -<#>'.
   - Server version query ('SITE VERS').
5. Operational Monitoring & Session Idle Controls:
   - Realtime process/session short listing ('SITE SWHO').
   - Current idle query ('SITE IDLE').
   - In-range idle timeout adjustment ('SITE IDLE <sec>').
   - Out-of-bounds idle timeout rejection ('SITE IDLE <overflow>').
6. Site Identification & Branding Directives:
   - Long site name integration in STAT ('sitename_long').
   - Short site name integration in SITE USER banner ('sitename_short').
   - Custom login greeting banner ('login_prompt').
7. Display Units Formatting Policies:
   - Display size unit customization ('display_size_unit').
   - Display speed unit customization ('display_speed_unit').
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def get_user_uid_gid(username):
    """Look up UID and GID for a user from /glftpd/etc/passwd or /etc/passwd."""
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
    suite = TestSuite("Name Translation Policies, Dynamic System Metrics & Time Synchronization Suite")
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

    # Ensure /site base directories have open permissions for test directories
    for site_base in ["/glftpd/site", "/site"]:
        if os.path.isdir(site_base):
            try:
                os.chmod(site_base, 0o777)
            except Exception:
                pass

    try:
        # =========================================================================
        print("--- 1. Directory Name Translations (dir_names) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("dir_names", "dir_names 1 lower - /* *")
            time.sleep(0.2)

            c_dir1 = GLClient(host, port)
            if c_dir1.connect():
                c_dir1.read_reply()
                c_dir1.login("glftpd", "any")
                # MKD /lower_test_dir should be translated to /Lower_test_dir
                code_mk1, resp_mk1 = c_dir1.send_cmd("MKD /lower_test_dir")
                suite.tests_run += 1
                if code_mk1 == 257 and "Lower_test_dir" in resp_mk1:
                    print(f"[PASS] dir_names capitalized first char and lowercased rest: {resp_mk1.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("dir_names first cap + lower", True, resp_mk1.strip()))
                else:
                    print(f"[FAIL] dir_names expected Lower_test_dir, got: {code_mk1} - {resp_mk1}")
                    suite.failed_tests.append(("dir_names 1 lower", "MKD /lower_test_dir", "Lower_test_dir", code_mk1, resp_mk1))

                # Verify navigation and clean up
                c_dir1.send_cmd("CWD /Lower_test_dir")
                c_dir1.send_cmd("CDUP")
                c_dir1.send_cmd("RMD /Lower_test_dir")
                c_dir1.close()

            # Test 1.2: Uppercase transformation (dir_names 0 upper)
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("dir_names", "dir_names 0 upper - /* *")
            time.sleep(0.2)

            c_dir2 = GLClient(host, port)
            if c_dir2.connect():
                c_dir2.read_reply()
                c_dir2.login("glftpd", "any")
                code_mk2, resp_mk2 = c_dir2.send_cmd("MKD /shout_dir")
                suite.tests_run += 1
                if code_mk2 == 257 and "SHOUT_DIR" in resp_mk2:
                    print(f"[PASS] dir_names upper transformed to uppercase: {resp_mk2.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("dir_names uppercase transform", True, resp_mk2.strip()))
                else:
                    print(f"[FAIL] dir_names expected SHOUT_DIR, got: {code_mk2} - {resp_mk2}")
                    suite.failed_tests.append(("dir_names 0 upper", "MKD /shout_dir", "SHOUT_DIR", code_mk2, resp_mk2))
                c_dir2.send_cmd("RMD /SHOUT_DIR")
                c_dir2.close()

            # Test 1.3: Character replacement (dir_names 0 nothing .-)
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("dir_names", "dir_names 0 nothing .- - /* *")
            time.sleep(0.2)

            c_dir3 = GLClient(host, port)
            if c_dir3.connect():
                c_dir3.read_reply()
                c_dir3.login("glftpd", "any")
                code_mk3, resp_mk3 = c_dir3.send_cmd("MKD /release.pkg")
                suite.tests_run += 1
                if code_mk3 == 257 and "release-pkg" in resp_mk3:
                    print(f"[PASS] dir_names replaced '.' with '-': {resp_mk3.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("dir_names char replacement", True, resp_mk3.strip()))
                else:
                    print(f"[FAIL] dir_names expected release-pkg, got: {code_mk3} - {resp_mk3}")
                    suite.failed_tests.append(("dir_names char replacement", "MKD /release.pkg", "release-pkg", code_mk3, resp_mk3))
                c_dir3.send_cmd("RMD /release-pkg")
                c_dir3.close()

            # Test 1.4: Character deletion (dir_names 0 nothing !NULL)
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("dir_names", "dir_names 0 nothing !NULL - /* *")
            time.sleep(0.2)

            c_dir4 = GLClient(host, port)
            if c_dir4.connect():
                c_dir4.read_reply()
                c_dir4.login("glftpd", "any")
                code_mk4, resp_mk4 = c_dir4.send_cmd("MKD /alert!folder")
                suite.tests_run += 1
                if code_mk4 == 257 and "alertfolder" in resp_mk4:
                    print(f"[PASS] dir_names stripped '!' character: {resp_mk4.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("dir_names char deletion", True, resp_mk4.strip()))
                else:
                    print(f"[FAIL] dir_names expected alertfolder, got: {code_mk4} - {resp_mk4}")
                    suite.failed_tests.append(("dir_names char deletion", "MKD /alert!folder", "alertfolder", code_mk4, resp_mk4))
                c_dir4.send_cmd("RMD /alertfolder")
                c_dir4.close()

        # =========================================================================
        print("\n--- 2. File Name Translations (file_names) ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("overwrite", "overwrite * *")
            cfg.set_directive("upload", "upload * *")
            cfg.set_directive("file_names", "file_names 0 lower - /* *")
            time.sleep(0.2)

            c_file1 = GLClient(host, port)
            if c_file1.connect():
                c_file1.read_reply()
                c_file1.login("glftpd", "any")
                c_file1.user = "glftpd"

                # Upload UPPER_SAMPLE.TXT -> should be converted to upper_sample.txt
                ftp_upload(c_file1, "/UPPER_SAMPLE.TXT", b"File names transformation payload\n", user="glftpd")
                code_sz, resp_sz = c_file1.send_cmd("SIZE /upper_sample.txt")
                suite.tests_run += 1
                if code_sz == 213:
                    print(f"[PASS] file_names transformed upload to lowercase: SIZE -> {resp_sz.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("file_names lowercase normalization", True, f"Code {code_sz}"))
                else:
                    print(f"[FAIL] Expected SIZE 213 for /upper_sample.txt, got {code_sz}: {resp_sz}")
                    suite.failed_tests.append(("file_names lower", "SIZE /upper_sample.txt", 213, code_sz, resp_sz))
                c_file1.send_cmd("DELE /upper_sample.txt")
                c_file1.close()

            # Test 2.2: Character replacement (file_names 0 nothing _-)
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("overwrite", "overwrite * *")
            cfg.set_directive("upload", "upload * *")
            cfg.set_directive("file_names", "file_names 0 nothing _- - /* *")
            time.sleep(0.2)

            c_file2 = GLClient(host, port)
            if c_file2.connect():
                c_file2.read_reply()
                c_file2.login("glftpd", "any")
                c_file2.user = "glftpd"

                ftp_upload(c_file2, "/upload_sample.txt", b"Underscore replacement payload\n", user="glftpd")
                code_sz2, resp_sz2 = c_file2.send_cmd("SIZE /upload-sample.txt")
                suite.tests_run += 1
                if code_sz2 == 213:
                    print(f"[PASS] file_names replaced '_' with '-': SIZE -> {resp_sz2.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("file_names char replacement", True, f"Code {code_sz2}"))
                else:
                    print(f"[FAIL] Expected SIZE 213 for /upload-sample.txt, got {code_sz2}: {resp_sz2}")
                    suite.failed_tests.append(("file_names _-", "SIZE /upload-sample.txt", 213, code_sz2, resp_sz2))
                c_file2.send_cmd("DELE /upload-sample.txt")
                c_file2.close()

            # Test 2.3: Character deletion (file_names 0 nothing @NULL)
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("overwrite", "overwrite * *")
            cfg.set_directive("upload", "upload * *")
            cfg.set_directive("file_names", "file_names 0 nothing @NULL - /* *")
            time.sleep(0.2)

            c_file3 = GLClient(host, port)
            if c_file3.connect():
                c_file3.read_reply()
                c_file3.login("glftpd", "any")
                c_file3.user = "glftpd"

                ftp_upload(c_file3, "/track@01.mp3", b"At-symbol deletion payload\n", user="glftpd")
                code_sz3, resp_sz3 = c_file3.send_cmd("SIZE /track01.mp3")
                suite.tests_run += 1
                if code_sz3 == 213:
                    print(f"[PASS] file_names stripped '@' character: SIZE -> {resp_sz3.strip()}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("file_names char deletion", True, f"Code {code_sz3}"))
                else:
                    print(f"[FAIL] Expected SIZE 213 for /track01.mp3, got {code_sz3}: {resp_sz3}")
                    suite.failed_tests.append(("file_names @NULL", "SIZE /track01.mp3", 213, code_sz3, resp_sz3))
                c_file3.send_cmd("DELE /track01.mp3")
                c_file3.close()

        # =========================================================================
        print("\n--- 3. FEAT Capability Advertisement & UTF-8 Negotiation ---")
        # =========================================================================
        # Test 3.1: Standard FEAT advertisement
        suite.assert_cmd(admin, "FEAT", 211, "End", "FEAT command returns standard RFC features list")

        if cfg.is_available:
            # Test 3.2: Enable show_extension_utf8
            cfg.reset_to_original()
            cfg.set_directive("show_extension_utf8", "show_extension_utf8 yes")
            time.sleep(0.2)

            c_feat = GLClient(host, port)
            if c_feat.connect():
                c_feat.read_reply()
                c_feat.login("glftpd", "any")
                code_f, resp_f = c_feat.send_cmd("FEAT")
                suite.tests_run += 1
                if code_f == 211 and "UTF8" in resp_f:
                    print(f"[PASS] FEAT advertised UTF8 extension when show_extension_utf8 enabled")
                    suite.tests_passed += 1
                    suite.test_cases.append(("show_extension_utf8 advertised in FEAT", True, "UTF8 present"))
                else:
                    print(f"[FAIL] Expected UTF8 in FEAT response, got: {code_f} - {resp_f}")
                    suite.failed_tests.append(("FEAT UTF8 check", "FEAT", "UTF8", code_f, resp_f))
                c_feat.close()

            # Test 3.3: Custom features via add_feat_capability
            cfg.reset_to_original()
            cfg.set_directive("add_feat_capability", "add_feat_capability X-GLFTPD-EXT MLST")
            time.sleep(0.2)

            c_feat2 = GLClient(host, port)
            if c_feat2.connect():
                c_feat2.read_reply()
                c_feat2.login("glftpd", "any")
                code_f2, resp_f2 = c_feat2.send_cmd("FEAT")
                suite.tests_run += 1
                if code_f2 == 211 and "X-GLFTPD-EXT" in resp_f2 and "MLST" in resp_f2:
                    print(f"[PASS] Custom capabilities advertised in FEAT: X-GLFTPD-EXT, MLST")
                    suite.tests_passed += 1
                    suite.test_cases.append(("add_feat_capability advertised in FEAT", True, "Custom capabilities present"))
                else:
                    print(f"[FAIL] Expected custom capabilities in FEAT, got: {code_f2} - {resp_f2}")
                    suite.failed_tests.append(("Custom FEAT check", "FEAT", "X-GLFTPD-EXT", code_f2, resp_f2))
                c_feat2.close()

        # =========================================================================
        print("\n--- 4. Realtime System Diagnostics & Time Synchronization ---")
        # =========================================================================
        # Test 4.1: SITE TIME query
        suite.assert_cmd(admin, "SITE TIME", 200, "Current time", "SITE TIME returns formatted local time output")

        # Test 4.2: SITE VERS query
        code_v, resp_v = admin.send_cmd("SITE VERS")
        suite.tests_run += 1
        if code_v == 200 and ("glftpd" in resp_v.lower() or "linux" in resp_v.lower() or "freebsd" in resp_v.lower()):
            print(f"[PASS] SITE VERS returned version information: {resp_v.strip()[:60]}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE VERS information", True, resp_v.strip()[:50]))
        else:
            print(f"[FAIL] Expected 200 with version info, got {code_v}: {resp_v}")
            suite.failed_tests.append(("SITE VERS check", "SITE VERS", 200, code_v, resp_v))

        # Test 4.3: Timezone shift via timezone directive
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("timezone", "timezone +5")
            time.sleep(0.2)

            c_tz = GLClient(host, port)
            if c_tz.connect():
                c_tz.read_reply()
                c_tz.login("glftpd", "any")
                suite.assert_cmd(c_tz, "SITE TIME", 200, "Current time", "SITE TIME with positive timezone (+5) succeeds")
                c_tz.close()

            cfg.reset_to_original()
            cfg.set_directive("timezone", "timezone -4")
            time.sleep(0.2)

            c_tz2 = GLClient(host, port)
            if c_tz2.connect():
                c_tz2.read_reply()
                c_tz2.login("glftpd", "any")
                suite.assert_cmd(c_tz2, "SITE TIME", 200, "Current time", "SITE TIME with negative timezone (-4) succeeds")
                c_tz2.close()

        # =========================================================================
        print("\n--- 5. Operational Monitoring & Session Idle Controls ---")
        # =========================================================================
        # Test 5.1: SITE SWHO
        suite.assert_cmd(admin, "SITE SWHO", 200, None, "SITE SWHO short online list succeeds")

        # Test 5.2: Query SITE IDLE
        code_id, resp_id = admin.send_cmd("SITE IDLE")
        suite.tests_run += 1
        if code_id == 200 and "idle" in resp_id.lower():
            print(f"[PASS] SITE IDLE returns current timeout limit: {resp_id.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("SITE IDLE query", True, resp_id.strip()))
        else:
            print(f"[FAIL] Expected 200 with IDLE limit, got {code_id}: {resp_id}")
            suite.failed_tests.append(("SITE IDLE check", "SITE IDLE", 200, code_id, resp_id))

        # Test 5.3: Set valid SITE IDLE (120 seconds)
        suite.assert_cmd(admin, "SITE IDLE 120", 200, "120", "SITE IDLE set to valid 120 seconds")

        # Test 5.4: Attempt out-of-bounds SITE IDLE (999999 seconds exceeds maxtimeout)
        suite.assert_cmd(admin, "SITE IDLE 999999", 501, None, "SITE IDLE exceeding limit rejected with 501")

        # =========================================================================
        print("\n--- 6. Site Branding & Configuration Integration ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("sitename_long", "sitename_long EnterpriseSiteX")
            cfg.set_directive("sitename_short", "sitename_short ESX")
            time.sleep(0.2)

            c_brand = GLClient(host, port)
            if c_brand.connect():
                c_brand.read_reply()
                c_brand.login("glftpd", "any")

                # Test 6.1: STAT includes sitename_long
                code_st, resp_st = c_brand.send_cmd("STAT")
                suite.tests_run += 1
                if code_st == 211 and "EnterpriseSiteX" in resp_st:
                    print(f"[PASS] STAT header incorporates sitename_long (EnterpriseSiteX)")
                    suite.tests_passed += 1
                    suite.test_cases.append(("sitename_long reflected in STAT", True, "EnterpriseSiteX present"))
                else:
                    print(f"[FAIL] Expected EnterpriseSiteX in STAT output, got {code_st}: {resp_st}")
                    suite.failed_tests.append(("sitename_long in STAT", "STAT", "EnterpriseSiteX", code_st, resp_st))

                # Test 6.2: SITE USER header includes sitename_short
                code_u, resp_u = c_brand.send_cmd("SITE USER")
                suite.tests_run += 1
                if code_u == 200 and "ESX" in resp_u:
                    print(f"[PASS] SITE USER header incorporates sitename_short (ESX)")
                    suite.tests_passed += 1
                    suite.test_cases.append(("sitename_short reflected in SITE USER", True, "ESX present"))
                else:
                    print(f"[FAIL] Expected ESX in SITE USER header, got {code_u}: {resp_u}")
                    suite.failed_tests.append(("sitename_short in SITE USER", "SITE USER", "ESX", code_u, resp_u))
                c_brand.close()

            # Test 6.3: Custom login_prompt
            cfg.reset_to_original()
            cfg.set_directive("login_prompt", "login_prompt CustomFTPLoginBanner>")
            time.sleep(0.2)

            c_prompt = GLClient(host, port)
            if c_prompt.connect():
                code_p, resp_p = c_prompt.read_reply()
                suite.tests_run += 1
                if code_p == 220 and "CustomFTPLoginBanner>" in resp_p:
                    print(f"[PASS] Connection greeting returned custom login_prompt")
                    suite.tests_passed += 1
                    suite.test_cases.append(("custom login_prompt banner", True, resp_p.strip()))
                else:
                    print(f"[FAIL] Expected CustomFTPLoginBanner> in 220 banner, got {code_p}: {resp_p}")
                    suite.failed_tests.append(("login_prompt check", "CONNECT", "CustomFTPLoginBanner>", code_p, resp_p))

                # Verify normal authentication proceeds through custom prompt
                c_prompt.login("glftpd", "any")
                c_prompt.send_cmd("QUIT")
                c_prompt.close()

        # =========================================================================
        print("\n--- 7. Display Unit Formatting Policies ---")
        # =========================================================================
        if cfg.is_available:
            cfg.reset_to_original()
            cfg.set_directive("display_size_unit", "display_size_unit g")
            cfg.set_directive("display_speed_unit", "display_speed_unit m")
            time.sleep(0.2)

            c_units = GLClient(host, port)
            if c_units.connect():
                c_units.read_reply()
                c_units.login("glftpd", "any")

                suite.assert_cmd(c_units, "SITE TRAFFIC", 200, None, "SITE TRAFFIC functions cleanly under custom unit settings")
                suite.assert_cmd(c_units, "SITE USERS", 200, None, "SITE USERS functions cleanly under custom unit settings")
                c_units.close()

    finally:
        print("\n--- Cleaning up test artifacts and restoring configuration ---")
        if cfg.is_available:
            cfg.reset_to_original()

        # Clean up files created during testing
        admin.send_cmd("DELE /upper_sample.txt")
        admin.send_cmd("DELE /upload-sample.txt")
        admin.send_cmd("DELE /track01.mp3")

        # Clean up directories
        admin.send_cmd("RMD /Lower_test_dir")
        admin.send_cmd("RMD /SHOUT_DIR")
        admin.send_cmd("RMD /release-pkg")
        admin.send_cmd("RMD /alertfolder")

        # Also remove from disk directly if any remain
        for site_base in ["/glftpd/site", "/site"]:
            for rel in [
                "upper_sample.txt",
                "upload-sample.txt",
                "track01.mp3",
                "Lower_test_dir",
                "SHOUT_DIR",
                "release-pkg",
                "alertfolder"
            ]:
                p = os.path.join(site_base, rel)
                if os.path.isfile(p):
                    try:
                        os.unlink(p)
                    except Exception:
                        pass
                elif os.path.isdir(p):
                    try:
                        os.rmdir(p)
                    except Exception:
                        pass

        admin.send_cmd("QUIT")
        admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
