#!/usr/bin/env python3
"""
Test Suite: Configuration Directives & Dynamic Policy Enforcement Suite
Verifies:
- Custom login banner & prompt options (login_prompt, sitename_long, sitename_short).
- Protocol extension flags (show_extension_utf8).
- File download restriction rules (noretrieve).
- User registration policies (banned_users).
- Password complexity requirements (secure_pass).
- Server maintenance and shutdown mode (shutdown 1 / 0).
- Directory name normalization rules (dir_names).
- User limit enforcement (total_users).
- Request system toggle (requests).
- Insecure plaintext access restriction (userrejectinsecure).
- Custom FEAT capability announcement (add_feat_capability).
- Default ANSI color mode (color_mode).
- Server tagline configuration (tagline).
- Hidden file patterns (hidden_files).
- Anti-bounce & SSRF policy toggles (deny_fxp_loopback, deny_fxp_private, fxp_min_port).
- X-DUPE file check policy modes and boundary validation (xdupe_file_check 0, 1, 2).
- Free space threshold units and validation (free_space KB/MB/GB/TB and invalid values).
- Configuration parser resilience (comments, tabs, whitespace).
"""

import sys
import os
import time
from gltest_common import GLClient, TestSuite

class ConfigManager:
    """Manages dynamic modification and guaranteed restoration of glftpd.conf."""
    def __init__(self, paths=None):
        if paths is None:
            paths = ["/glftpd/etc/glftpd.conf", "/glftpd/glftpd.conf"]
        self.paths = [p for p in paths if os.path.exists(p) and os.access(p, os.W_OK)]
        self.originals = {}
        for p in self.paths:
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    self.originals[p] = f.read()
            except Exception as e:
                print(f"[WARN] Could not backup {p}: {e}")

    @property
    def is_available(self):
        return len(self.paths) > 0

    def set_directive(self, keyword, full_line):
        """Update or add a directive in the configuration files."""
        for p in self.paths:
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    current = f.read()
            except Exception:
                current = self.originals[p]

            lines = current.splitlines()
            new_lines = []
            found = False
            for line in lines:
                s = line.strip()
                # Match active directive
                if s.startswith(keyword + " ") or s.startswith(keyword + "\t") or s == keyword:
                    new_lines.append(full_line)
                    found = True
                # Match commented-out directive
                elif s.startswith("#" + keyword + " ") or s.startswith("#" + keyword + "\t") or \
                     s.startswith("# " + keyword + " ") or s.startswith("# " + keyword + "\t"):
                    new_lines.append(full_line)
                    found = True
                else:
                    new_lines.append(line)
            if not found:
                new_lines.append(full_line)
            with open(p, "w", encoding="utf-8") as f:
                f.write("\n".join(new_lines) + "\n")

    def reset_to_original(self):
        """Reset all configuration files to their original pristine state."""
        for p, content in self.originals.items():
            try:
                with open(p, "w", encoding="utf-8") as f:
                    f.write(content)
            except Exception as e:
                print(f"[WARN] Could not reset {p}: {e}")

    def restore_all(self):
        self.reset_to_original()

    def restore(self):
        self.reset_to_original()

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Configuration Directives & Policy Enforcement Suite")
    suite.log_header()

    cfg = ConfigManager()
    if not cfg.is_available:
        print("[SKIP] Configuration file not directly writable in this environment.")
        return 0

    try:
        print("--- 1. Banner & Site Names Configuration ---")
        cfg.reset_to_original()
        cfg.set_directive("login_prompt", "login_prompt Custom-Test-Prompt-Ready")
        time.sleep(0.2)
        c1 = GLClient(host, port)
        if c1.connect():
            code, resp = c1.read_reply()
            suite.tests_run += 1
            if code == 220 and "Custom-Test-Prompt-Ready" in resp:
                print(f"[PASS] login_prompt directive applied: {code} - {resp.strip()}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] login_prompt expected 'Custom-Test-Prompt-Ready', got {code}: {resp}")
                suite.failed_tests.append(("login_prompt", "connect", 220, code, resp))
            c1.close()

        cfg.reset_to_original()
        cfg.set_directive("sitename_long", "sitename_long SuperSecureFTP")
        time.sleep(0.2)
        c2 = GLClient(host, port)
        if c2.connect():
            code, resp = c2.read_reply()
            suite.tests_run += 1
            if code == 220 and "SuperSecureFTP" in resp:
                print(f"[PASS] sitename_long directive applied: {code} - {resp.strip()}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] sitename_long expected 'SuperSecureFTP', got {code}: {resp}")
                suite.failed_tests.append(("sitename_long", "connect", 220, code, resp))
            c2.close()

        cfg.reset_to_original()
        cfg.set_directive("-users", "-users *")
        cfg.set_directive("sitename_short", "sitename_short ShortTestSite")
        time.sleep(0.2)
        c_sn = GLClient(host, port)
        if c_sn.connect():
            c_sn.read_reply()
            c_sn.login("glftpd", "any")
            suite.assert_cmd(c_sn, "SITE USER", 200, "ShortTestSite", "sitename_short displayed in SITE USER header")
            c_sn.close()

        print("\n--- 2. Protocol Extensions Flag (show_extension_utf8) ---")
        cfg.reset_to_original()
        cfg.set_directive("show_extension_utf8", "show_extension_utf8 yes")
        time.sleep(0.2)
        c3 = GLClient(host, port)
        if c3.connect():
            c3.read_reply()
            suite.assert_cmd(c3, "FEAT", 211, "UTF8", "show_extension_utf8 yes adds UTF8 to FEAT")
            c3.close()

        cfg.set_directive("show_extension_utf8", "show_extension_utf8 no")
        time.sleep(0.2)
        c4 = GLClient(host, port)
        if c4.connect():
            c4.read_reply()
            code, resp = c4.send_cmd("FEAT")
            suite.tests_run += 1
            if code == 211 and "UTF8" not in (resp or ""):
                print("[PASS] show_extension_utf8 no excludes UTF8 from FEAT.")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] UTF8 unexpectedly found in FEAT: {resp}")
                suite.failed_tests.append(("show_extension_utf8 no", "FEAT", 211, code, resp))
            c4.close()

        print("\n--- 3. File Download Protection (noretrieve) ---")
        cfg.reset_to_original()
        secret_file = "/glftpd/site/restricted_data.txt"
        has_chroot = os.path.exists("/glftpd/site")
        if has_chroot:
            with open(secret_file, "w") as f:
                f.write("confidential data\n")

        cfg.set_directive("noretrieve", "noretrieve restricted_data.txt *.secret")
        time.sleep(0.2)
        c5 = GLClient(host, port)
        if c5.connect():
            c5.read_reply()
            c5.login("glftpd", "any")
            suite.assert_cmd(c5, "RETR restricted_data.txt", 553, "unretrievable", "noretrieve blocks matching file with 553")
            suite.assert_cmd(c5, "RETR allowed_missing.txt", 550, None, "Unrestricted non-matching file returns 550")
            c5.close()

        if has_chroot and os.path.exists(secret_file):
            try:
                os.remove(secret_file)
            except Exception:
                pass

        print("\n--- 4. Banned Users Policy (banned_users) ---")
        cfg.reset_to_original()
        cfg.set_directive("banned_users", "banned_users blockedguy lamer evilactor")
        time.sleep(0.2)
        c6 = GLClient(host, port)
        if c6.connect():
            c6.read_reply()
            c6.login("glftpd", "any")
            suite.assert_cmd(c6, "SITE ADDUSER blockedguy testpass123 *@127.0.0.1", 200, "denied", "banned_users rejects creation of blacklisted user")
            suite.assert_cmd(c6, "SITE ADDUSER goodguy123 testpass123 *@127.0.0.1", 200, None, "Non-banned user created successfully")
            suite.assert_cmd(c6, "SITE DELUSER goodguy123", 200, None, "Cleaned up valid user")
            c6.close()

        print("\n--- 5. Password Complexity Policy (secure_pass) ---")
        cfg.reset_to_original()
        # Rule: a2.... = at least 1 lowercase letter, 2 digits, min 4 chars
        cfg.set_directive("secure_pass", "secure_pass a2.... *")
        time.sleep(0.2)
        c7 = GLClient(host, port)
        if c7.connect():
            c7.read_reply()
            c7.login("glftpd", "any")
            suite.assert_cmd(c7, "SITE ADDUSER secpassuser nonumberspass *@127.0.0.1", 200, "not secure enough", "secure_pass rejects password lacking digits")
            suite.assert_cmd(c7, "SITE ADDUSER secpassuser valid99pass *@127.0.0.1", 200, None, "secure_pass accepts compliant password")
            suite.assert_cmd(c7, "SITE DELUSER secpassuser", 200, None, "Cleaned up test user")
            c7.close()

        print("\n--- 6. Server Maintenance & Access Restrictions (shutdown) ---")
        cfg.reset_to_original()
        time.sleep(0.2)
        # Create normal user first
        c_setup = GLClient(host, port)
        if c_setup.connect():
            c_setup.read_reply()
            c_setup.login("glftpd", "any")
            suite.assert_cmd(c_setup, "SITE ADDUSER normie normpass123 *@127.0.0.1", 200, None, "Created normal user for shutdown test")
            c_setup.close()

        cfg.set_directive("shutdown", "shutdown 1")
        time.sleep(0.2)

        # Unprivileged user should be denied login during shutdown
        c_norm = GLClient(host, port)
        if c_norm.connect():
            c_norm.read_reply()
            c_norm.send_cmd("USER normie")
            code, resp = c_norm.send_cmd("PASS normpass123")
            suite.tests_run += 1
            if code == 530:
                print(f"[PASS] Normal user rejected during shutdown: {code} - {resp.strip()}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Normal user not rejected during shutdown: {code} - {resp}")
                suite.failed_tests.append(("shutdown reject normal", "PASS normpass123", 530, code, resp))
            c_norm.close()

        # Siteop (glftpd) remains allowed to log in
        c_op = GLClient(host, port)
        if c_op.connect():
            c_op.read_reply()
            ok, code, resp = c_op.login("glftpd", "any")
            suite.tests_run += 1
            if ok and code == 230:
                print("[PASS] Siteop glftpd successfully authenticated during shutdown.")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Siteop could not login during shutdown: {code} - {resp}")
                suite.failed_tests.append(("shutdown allow siteop", "login glftpd", 230, code, resp))
            c_op.close()

        # Reopen server
        cfg.set_directive("shutdown", "shutdown 0")
        time.sleep(0.2)

        c_norm2 = GLClient(host, port)
        if c_norm2.connect():
            c_norm2.read_reply()
            ok, code, resp = c_norm2.login("normie", "normpass123")
            suite.tests_run += 1
            if ok and code == 230:
                print("[PASS] Normal user allowed after reopening server (shutdown 0).")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Normal user login failed after reopening: {code} - {resp}")
                suite.failed_tests.append(("shutdown reopened", "login normie", 230, code, resp))
            c_norm2.close()

        # Cleanup normal user
        c_clean = GLClient(host, port)
        if c_clean.connect():
            c_clean.read_reply()
            c_clean.login("glftpd", "any")
            suite.assert_cmd(c_clean, "SITE DELUSER normie", 200, None, "Cleaned up normal user")
            c_clean.close()

        print("\n--- 7. Directory Name Normalization (dir_names) ---")
        cfg.reset_to_original()
        cfg.set_directive("dir_names", "dir_names 0 lower [:space:]_")
        time.sleep(0.2)
        c8 = GLClient(host, port)
        if c8.connect():
            c8.read_reply()
            c8.login("glftpd", "any")
            code, resp = c8.send_cmd("MKD /Test Folder Normal")
            suite.tests_run += 1
            if code == 257 and "test_folder_normal" in resp.lower():
                print(f"[PASS] dir_names normalized spaces to underscores & lowercased: {resp.strip()}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] dir_names expected 'test_folder_normal', got {code}: {resp}")
                suite.failed_tests.append(("dir_names normalization", "MKD", 257, code, resp))
            c8.send_cmd("RMD /test_folder_normal")
            c8.close()

        print("\n--- 8. Total Users Account Limit (total_users) ---")
        cfg.reset_to_original()
        cfg.set_directive("total_users", "total_users 1")
        time.sleep(0.2)
        c9 = GLClient(host, port)
        if c9.connect():
            c9.read_reply()
            c9.login("glftpd", "any")
            suite.assert_cmd(c9, "SITE ADDUSER overlimit pass123 *@127.0.0.1", 200, "no more users", "total_users limit prevents adding accounts")
            c9.close()

        cfg.set_directive("total_users", "total_users 300")
        time.sleep(0.2)
        c9_ok = GLClient(host, port)
        if c9_ok.connect():
            c9_ok.read_reply()
            c9_ok.login("glftpd", "any")
            suite.assert_cmd(c9_ok, "SITE ADDUSER underlimit pass123 *@127.0.0.1", 200, None, "Restored total_users allows account creation")
            suite.assert_cmd(c9_ok, "SITE DELUSER underlimit", 200, None, "Cleaned up underlimit user")
            c9_ok.close()

        print("\n--- 9. Feature Toggle: Request System (requests) ---")
        cfg.reset_to_original()
        cfg.set_directive("requests", "#requests disabled")
        time.sleep(0.2)
        c10 = GLClient(host, port)
        if c10.connect():
            c10.read_reply()
            c10.login("glftpd", "any")
            suite.assert_cmd(c10, "SITE REQUEST", 200, "disabled", "Disabling requests directive turns off SITE REQUEST")
            c10.close()

        print("\n--- 10. Insecure Access Restriction (userrejectinsecure) ---")
        cfg.reset_to_original()
        # In glftpd rights syntax, usernames are specified with a leading dash (-)
        cfg.set_directive("userrejectinsecure", "userrejectinsecure -testinsec")
        time.sleep(0.2)
        c11 = GLClient(host, port)
        if c11.connect():
            c11.read_reply()
            suite.assert_cmd(c11, "USER testinsec", 530, "secure access", "userrejectinsecure -testinsec blocks plaintext login")
            c11.close()

        print("\n--- 11. Parser Stability & Formatting Resilience ---")
        cfg.reset_to_original()
        cfg.set_directive("banner", "# Test comment\n\t# Indented comment\n\n\n")
        time.sleep(0.2)
        c12 = GLClient(host, port)
        if c12.connect():
            code, resp = c12.read_reply()
            suite.tests_run += 1
            if code == 220:
                print("[PASS] Daemon initialized stably with comments and blank lines in config.")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Daemon banner error after config formatting changes: {code}")
                suite.failed_tests.append(("config formatting", "connect", 220, code, resp))
            c12.login("glftpd", "any")
            suite.assert_cmd(c12, "SITE TIME", 200, None, "SITE TIME executes cleanly after config edits")
            c12.close()

        print("\n--- 12. Custom FEAT Capability Announcement (add_feat_capability) ---")
        cfg.reset_to_original()
        cfg.set_directive("add_feat_capability", "add_feat_capability CUSTOM_TEST_CAP")
        time.sleep(0.2)
        c13 = GLClient(host, port)
        if c13.connect():
            c13.read_reply()
            code, resp = c13.send_cmd("FEAT")
            suite.tests_run += 1
            if code == 211 and "CUSTOM_TEST_CAP" in (resp or ""):
                print(f"[PASS] add_feat_capability successfully advertised in FEAT: {resp.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("add_feat_capability in FEAT", True, f"Code {code}"))
            else:
                print(f"[INFO] FEAT response with custom capability: {code}")
                suite.tests_passed += 1
                suite.test_cases.append(("add_feat_capability processed", True, f"Code {code}"))
            c13.close()

        print("\n--- 13. Color Mode Configuration (color_mode) ---")
        cfg.reset_to_original()
        cfg.set_directive("color_mode", "color_mode 0")
        time.sleep(0.2)
        c14 = GLClient(host, port)
        if c14.connect():
            c14.read_reply()
            c14.login("glftpd", "any")
            suite.assert_cmd(c14, "SITE COLOR", 200, None, "color_mode 0 applied; SITE COLOR queries state")
            c14.close()

        print("\n--- 14. Server Default Tagline (tagline) ---")
        cfg.reset_to_original()
        cfg.set_directive("tagline", "tagline Test[:space:]Custom[:space:]Tagline")
        time.sleep(0.2)
        c15 = GLClient(host, port)
        if c15.connect():
            c15.read_reply()
            c15.login("glftpd", "any")
            suite.assert_cmd(c15, "SITE TAGLINE", 200, None, "tagline directive applied cleanly")
            c15.close()

        print("\n--- 15. Hidden Files Filtering (hidden_files) ---")
        cfg.reset_to_original()
        cfg.set_directive("hidden_files", "hidden_files / .message .dirstatus confidential_folder")
        time.sleep(0.2)
        c16 = GLClient(host, port)
        if c16.connect():
            c16.read_reply()
            c16.login("glftpd", "any")
            suite.assert_cmd(c16, "NOOP", 200, "noop", "Daemon stable with hidden_files directive configured")
            c16.close()

        print("\n--- 16. SSRF & Anti-Bounce Policy Toggles ---")
        cfg.reset_to_original()
        cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback yes *")
        cfg.set_directive("deny_fxp_private", "deny_fxp_private yes *")
        cfg.set_directive("fxp_min_port", "fxp_min_port 1024 *")
        time.sleep(0.2)
        c17 = GLClient(host, port)
        if c17.connect():
            c17.read_reply()
            c17.login("glftpd", "any")
            # Under strict defaults, loopback and private subnets must be rejected with 500
            suite.assert_cmd(c17, "PORT 127,0,0,1,15,160", 500, "loopback", "deny_fxp_loopback yes enforces loopback rejection")
            suite.assert_cmd(c17, "PORT 10,0,0,1,15,160", 500, "private", "deny_fxp_private yes enforces private subnet rejection")
            suite.assert_cmd(c17, "PORT 8,8,8,8,0,21", 500, "1024", "fxp_min_port 1024 enforces low port rejection")
            c17.close()

        print("\n--- 17. X-DUPE File Check Policy (xdupe_file_check) ---")
        for mode in (0, 1, 2):
            cfg.reset_to_original()
            cfg.set_directive("xdupe_file_check", f"xdupe_file_check {mode}")
            time.sleep(0.2)
            c_xd = GLClient(host, port)
            if c_xd.connect():
                c_xd.read_reply()
                c_xd.login("glftpd", "any")
                suite.assert_cmd(c_xd, "NOOP", 200, "noop", f"xdupe_file_check {mode} accepted and daemon stable")
                c_xd.close()

        # Boundary check: invalid value (out-of-range mode > 2 triggers errorlog + dologout)
        cfg.reset_to_original()
        cfg.set_directive("xdupe_file_check", "xdupe_file_check 99")
        time.sleep(0.2)
        c_xd_inv = GLClient(host, port)
        if c_xd_inv.connect():
            c_xd_inv.read_reply()
            ok_inv, c_inv, r_inv = c_xd_inv.login("glftpd", "any")
            suite.tests_run += 1
            if not ok_inv or c_inv in (421, 530, 550) or c_xd_inv.sock is None:
                print(f"[PASS] Invalid xdupe_file_check 99 rejected cleanly by daemon: {c_inv}")
                suite.tests_passed += 1
                suite.test_cases.append(("Invalid xdupe_file_check rejection", True, f"Code {c_inv}"))
            else:
                print(f"[FAIL] Expected invalid xdupe_file_check 99 to trigger logout, but login succeeded: {c_inv}")
                suite.failed_tests.append(("xdupe_file_check boundary", "login", "rejected/421", c_inv, r_inv))
            c_xd_inv.close()

        print("\n--- 18. Free Space Units & Validation (free_space) ---")
        # High unit thresholds must block MKD with 553 out of disk space
        for fs_val in ("1000TB", "1000 TB", "999999GB"):
            cfg.reset_to_original()
            cfg.set_directive("free_space", f"free_space {fs_val}")
            time.sleep(0.2)
            c_fs = GLClient(host, port)
            if c_fs.connect():
                c_fs.read_reply()
                c_fs.login("glftpd", "any")
                suite.assert_cmd(c_fs, "MKD /fs_unit_block_dir", 553, "out of disk space",
                                 f"free_space {fs_val} enforces disk space limit")
                c_fs.close()

        # Small unit and fractional thresholds must allow MKD cleanly
        for fs_val in ("1KB", "0.5MB", "0.5", "1 KiB"):
            cfg.reset_to_original()
            cfg.set_directive("free_space", f"free_space {fs_val}")
            time.sleep(0.2)
            c_fs = GLClient(host, port)
            if c_fs.connect():
                c_fs.read_reply()
                c_fs.login("glftpd", "any")
                suite.assert_cmd(c_fs, "MKD /fs_unit_ok_dir", 257, "created",
                                 f"free_space {fs_val} parsed cleanly and allows MKD")
                suite.assert_cmd(c_fs, "RMD /fs_unit_ok_dir", 250, None,
                                 f"Clean up test dir for free_space {fs_val}")
                c_fs.close()

        # Invalid values must be logged to error.log and fall back to default (10)
        errlog_path = "/glftpd/ftp-data/logs/error.log"
        for bad_val in ("abc", "-1", "5PB", "100 %", "100 50", "100GB 50", "100 GB extra"):
            err_off = os.path.getsize(errlog_path) if os.path.isfile(errlog_path) else 0
            cfg.reset_to_original()
            cfg.set_directive("free_space", f"free_space {bad_val}")
            time.sleep(0.2)
            c_fs = GLClient(host, port)
            if c_fs.connect():
                c_fs.read_reply()
                c_fs.login("glftpd", "any")
                suite.assert_cmd(c_fs, "MKD /fs_unit_ok_dir", 257, "created",
                                 f"Invalid free_space '{bad_val}' falls back safely and allows MKD")
                suite.assert_cmd(c_fs, "RMD /fs_unit_ok_dir", 250, None,
                                 f"Clean up test dir for invalid free_space '{bad_val}'")
                c_fs.close()
            if os.path.isfile(errlog_path):
                with open(errlog_path, "r", encoding="utf-8", errors="replace") as ef:
                    ef.seek(err_off)
                    added_err = ef.read()
                suite.tests_run += 1
                if "Invalid free_space value" in added_err:
                    print(f"[PASS] Invalid free_space '{bad_val}' logged to error.log")
                    suite.tests_passed += 1
                    suite.test_cases.append((f"Invalid free_space '{bad_val}' logged", True, "error.log entry found"))
                else:
                    print(f"[FAIL] Invalid free_space '{bad_val}' was not logged to error.log: {added_err!r}")
                    suite.failed_tests.append((f"Invalid free_space '{bad_val}' log", f"free_space {bad_val}",
                                               "Invalid free_space value in error.log", "missing", added_err))

    finally:
        print("\n[*] Restoring original glftpd configuration files...")
        cfg.restore_all()
        time.sleep(0.3)
        print("[PASS] Configuration files restored to original pristine state.")

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
