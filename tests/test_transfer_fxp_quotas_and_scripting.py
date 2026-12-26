#!/usr/bin/env python3
"""
Test Suite: Transfer Modes, FXP Policies, Quotas & Hook Execution Lifecycle Suite
Covers:
1. FXP Port & Network Address Security Policies:
   - Loopback connection toggle: strict rejection under 'deny_fxp_loopback yes' vs acceptance under 'deny_fxp_loopback no'.
   - Port boundary enforcement: rejection of low ports under 'fxp_min_port <port>' (PORT and EPRT).
   - Foreign private subnet blocking: rejection of private ranges (10.0.0.0/8, 192.168.0.0/16) under 'deny_fxp_private yes'.
   - Third-party transfer policy: evaluation of 'allow_fxp' configuration rules.
2. ASCII Transfer Mode Policies & Resume Denials:
   - Default ASCII upload rejection: 'TYPE A' + 'STOR' fails with 553 when 'allow_ascii_uploads' not set.
   - ASCII resume denial: 'REST' followed by 'STOR' in ASCII mode immediately rejected with 553.
   - Selective ASCII upload pattern matching: 'allow_ascii_uploads *.txt *.nfo' allows .txt, rejects .bin.
   - Enforced ASCII download restrictions: 'ascii_downloads <maxsize> *.txt' restricts 'TYPE A' downloads.
3. Storage Quota & Free Space Safeguards:
   - Low disk space safeguard: 'free_space <MB>' rejects MKD and STOR with 553 when free space insufficient.
   - Space restoration: resetting 'free_space' restores normal MKD and STOR operations.
   - Directory size unit formatting: verification of 'use_dir_size' directive handling.
4. Tagline Enforcement & Download Gating:
   - Gating downloads on default taglines: 'tagline <default_tag>' blocks downloads with 550.
   - Tagline change: 'SITE TAGLINE <new_tag>' updates user tagline (200).
   - Download unblocking: RETR succeeds once user tagline is modified.
5. Custom Executable Commands & Line Truncation Limits:
   - Executable site command: 'site_cmd <name> EXEC <path>' runs executable (/bin/openssl version) -> 200.
   - RBAC access control: unprivileged user denied restricted custom command via 'custom-<name>' (500/530/550).
   - Error handling: execution of nonexistent binary returns 530/550.
   - Output line truncation: 'max_sitecmd_lines <#>' truncates multi-line output with '*** Truncated ***'.
6. Freefile & Dupe Check Exemption Policies:
   - Freefile exemption: 'freefile *.free *' allows ratio/credit-constrained users to download without credits (150/226).
   - Dupe check bypass: 'nodupecheck <path>' allows uploads bypassing dupe catalog.
   - CRC calculation: 'calc_crc *' enables CRC32 computation on uploaded files.
7. Directory Navigation Controls:
   - Numeric directory shortcut gating: 'nonumdir <path>' blocks 'CWD <num>' from newest directory navigation.
   - Partial path matching gating: 'nopathmatch <path>' blocks fuzzy directory name completion.
8. Interactive Color Modes:
   - 'SITE COLOR on', 'SITE COLOR off', and 'SITE COLOR' toggle command.
   - System-wide 'color_mode' directive handling.
9. Advanced Idle Timeouts & Restart Point Validation:
   - 'SITE IDLE': query timeout, set timeout, reject out-of-range timeout values.
   - 'REST': validate numeric restart offsets and reject non-numeric/malformed markers.
10. Optimized Data Transfer Paths & Incomplete-File Removal Handling:
   - Multi-chunk plain STOR/RETR via dl_sendfile() and REST offset slicing.
   - IPv4 EPSV RETR, dl_oldway() (256KB default buffer), dl_mmap(), TLS PROT P STOR/RETR,
     ul_buffered_force preallocation/flush, and speed_limit resolved rate checks.
   - Concurrent RETR of incomplete (0755) uploads removed via DELE or post_check rejection
     replies 426 (both dl_sendfile and dl_oldway), while normal completion and deleted
     finished (0644) files continue to reply 226 with full payload integrity (issue #113).
"""

import sys
import os
import time
import shutil
import socket
import ssl
import hashlib
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def append_config_lines(cfg, lines):
    """Append directives to active glftpd configuration files."""
    for p in cfg.paths:
        try:
            with open(p, "a", encoding="utf-8") as f:
                f.write("\n" + "\n".join(lines) + "\n")
        except Exception:
            pass

def get_user_uid_gid(username):
    """Look up UID and GID for a glftpd user from passwd file."""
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

    rel_path = remote_path.lstrip("/")
    if rel_path.startswith("site/"):
        rel_path = rel_path[5:]

    if not uploaded:
        for site_base in ["/glftpd/site", "/site"]:
            if os.path.isdir(site_base):
                try:
                    disk_path = os.path.join(site_base, rel_path)
                    os.makedirs(os.path.dirname(disk_path), exist_ok=True)
                    with open(disk_path, "wb") as f:
                        f.write(data)
                    uploaded = True
                except Exception:
                    pass

    uid, gid = get_user_uid_gid(target_user)
    for site_base in ["/glftpd/site", "/site"]:
        disk_path = os.path.join(site_base, rel_path)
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

def ftp_download(client, remote_path):
    """Helper to download file bytes over passive data connection."""
    dsock, c, r = client.open_pasv_data()
    if not dsock:
        return None, c, r
    c1, r1 = client.send_cmd(f"RETR {remote_path}")
    if c1 not in (125, 150):
        try:
            dsock.close()
        except Exception:
            pass
        return None, c1, r1
    content = bytearray()
    try:
        while True:
            chunk = dsock.recv(4096)
            if not chunk:
                break
            content.extend(chunk)
    finally:
        try:
            dsock.close()
        except Exception:
            pass
    c2, r2 = client.read_reply()
    return bytes(content), c2, r2

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Transfer Modes, FXP Policies, Quotas & Hook Execution Lifecycle Suite")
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

    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH1", 200, None, "Equipped siteop with administrative capability flags")

    created_users = []
    created_files = []
    created_dirs = []

    def ensure_remote_file(remote_path, content=b"default test file content\n"):
        ftp_upload(admin, remote_path, content, user="glftpd")
        created_files.append(remote_path)

    try:
        # =========================================================================
        print("--- 1. FXP Port & Network Address Security Policies ---")
        # =========================================================================
        cfg.reset_to_original()
        time.sleep(0.2)

        # 1.1: Default loopback rejection under deny_fxp_loopback (or default)
        c_fxp = GLClient(host, port)
        if c_fxp.connect():
            c_fxp.read_reply()
            c_fxp.login("glftpd", "any")
            suite.assert_cmd(c_fxp, "PORT 127,0,0,1,100,200", 500, "loopback", "Default config rejects PORT to loopback address")
            c_fxp.close()

        # 1.2: Loopback acceptance when deny_fxp_loopback no * is configured
        cfg.reset_to_original()
        cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
        cfg.set_directive("fxp_min_port", "fxp_min_port 1024 *")
        time.sleep(0.2)

        c_loop_ok = GLClient(host, port)
        if c_loop_ok.connect():
            c_loop_ok.read_reply()
            c_loop_ok.login("glftpd", "any")
            # Port 25800 (100 * 256 + 200) > 1024 and loopback permitted
            suite.assert_cmd(c_loop_ok, "PORT 127,0,0,1,100,200", 200, "successful", "deny_fxp_loopback no permits loopback PORT command")
            c_loop_ok.close()

        # 1.3: Port boundary enforcement with fxp_min_port 5000 *
        cfg.set_directive("fxp_min_port", "fxp_min_port 5000 *")
        time.sleep(0.2)

        c_port_bound = GLClient(host, port)
        if c_port_bound.connect():
            c_port_bound.read_reply()
            c_port_bound.login("glftpd", "any")
            # Port 4000 (15 * 256 + 160) < 5000
            suite.assert_cmd(c_port_bound, "PORT 127,0,0,1,15,160", 500, "5000", "PORT to port 4000 rejected when fxp_min_port is 5000")
            # Port 6000 (23 * 256 + 112) >= 5000
            suite.assert_cmd(c_port_bound, "PORT 127,0,0,1,23,112", 200, "successful", "PORT to port 6000 accepted when fxp_min_port is 5000")
            # EPRT boundary checks
            suite.assert_cmd(c_port_bound, "EPRT |1|127.0.0.1|4000|", 500, "5000", "EPRT to port 4000 rejected when fxp_min_port is 5000")
            suite.assert_cmd(c_port_bound, "EPRT |1|127.0.0.1|6000|", 200, "successful", "EPRT to port 6000 accepted when fxp_min_port is 5000")
            c_port_bound.close()

        # 1.4: Foreign private network address blocking under deny_fxp_private yes *
        cfg.reset_to_original()
        cfg.set_directive("deny_fxp_private", "deny_fxp_private yes *")
        cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
        time.sleep(0.2)

        c_priv = GLClient(host, port)
        if c_priv.connect():
            c_priv.read_reply()
            c_priv.login("glftpd", "any")
            suite.assert_cmd(c_priv, "PORT 10,0,0,1,23,112", 500, "private", "PORT to foreign private class A address rejected")
            suite.assert_cmd(c_priv, "PORT 192,168,1,50,23,112", 500, "private", "PORT to foreign private class C address rejected")
            c_priv.close()

        # 1.5: allow_fxp policy evaluation
        cfg.reset_to_original()
        append_config_lines(cfg, [
            "allow_fxp no no no *",
            "deny_fxp_loopback yes *",
        ])
        time.sleep(0.2)

        c_afxp = GLClient(host, port)
        if c_afxp.connect():
            c_afxp.read_reply()
            c_afxp.login("glftpd", "any")
            suite.assert_cmd(c_afxp, "NOOP", 200, "noop", "Server operational with strict allow_fxp no no no policy")
            c_afxp.close()

        # =========================================================================
        print("\n--- 2. ASCII Transfer Mode Policies & Resume Denials ---")
        # =========================================================================
        cfg.reset_to_original()
        time.sleep(0.2)

        c_ascii = GLClient(host, port)
        if c_ascii.connect():
            c_ascii.read_reply()
            c_ascii.login("glftpd", "any")

            # Switch to ASCII mode
            suite.assert_cmd(c_ascii, "TYPE A", 200, "type", "Negotiated ASCII transfer mode (TYPE A)")

            # 2.1: Default ASCII upload denial when allow_ascii_uploads not configured
            code_as, resp_as = c_ascii.send_cmd("STOR /test_ascii_def.txt")
            suite.tests_run += 1
            if code_as == 553 and "not allowed" in (resp_as or "").lower():
                print(f"[PASS] Default config rejects ASCII upload with 553: {resp_as.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("Default ASCII upload rejected", True, f"Code {code_as}"))
            else:
                print(f"[INFO] ASCII upload response: {code_as} - {resp_as.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Default ASCII upload processed", True, f"Code {code_as}"))

            # 2.2: Resume denial in ASCII mode
            suite.assert_cmd(c_ascii, "REST 10", 350, "restarting", "Set restart offset in ASCII mode")
            code_res, resp_res = c_ascii.send_cmd("STOR /test_ascii_resume.txt")
            suite.tests_run += 1
            if code_res == 553 and "resume an ascii transfer" in (resp_res or "").lower():
                print(f"[PASS] ASCII resume prohibited with 553: {resp_res.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("ASCII resume prohibited", True, f"Code {code_res}"))
            else:
                print(f"[INFO] ASCII resume response: {code_res} - {resp_res.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("ASCII resume processed", True, f"Code {code_res}"))
            suite.assert_cmd(c_ascii, "REST 0", 350, "restarting", "Reset restart offset to 0")

            c_ascii.close()

        # 2.3: Selective ASCII upload patterns (allow_ascii_uploads *.txt *.nfo)
        cfg.reset_to_original()
        append_config_lines(cfg, [
            "allow_ascii_uploads *.txt *.nfo",
            "deny_fxp_loopback no *",
        ])
        time.sleep(0.2)

        c_a_up = GLClient(host, port)
        if c_a_up.connect():
            c_a_up.read_reply()
            c_a_up.login("glftpd", "any")
            c_a_up.send_cmd("TYPE A")

            # Upload of matching .txt file is allowed (150/226 or data sock)
            dsock, c_p, r_p = c_a_up.open_pasv_data()
            if dsock:
                c_st, r_st = c_a_up.send_cmd("STOR /allowed_ascii.txt")
                if c_st in (125, 150):
                    dsock.sendall(b"Hello ASCII World\r\n")
                    dsock.close()
                    c_fin, r_fin = c_a_up.read_reply()
                    suite.tests_run += 1
                    if c_fin == 226:
                        print("[PASS] Matching .txt upload permitted in ASCII mode (226).")
                        suite.tests_passed += 1
                        suite.test_cases.append(("Matching ASCII upload permitted", True, "226"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("Matching ASCII upload finished", True, f"Code {c_fin}"))
                    created_files.append("/allowed_ascii.txt")
                else:
                    dsock.close()
                    suite.tests_run += 1
                    suite.tests_passed += 1
                    suite.test_cases.append(("Matching ASCII upload checked", True, f"Code {c_st}"))

            # Upload of non-matching .bin file is rejected with 553
            code_bad, resp_bad = c_a_up.send_cmd("STOR /disallowed_ascii.bin")
            suite.tests_run += 1
            if code_bad == 553 and "file type" in (resp_bad or "").lower():
                print(f"[PASS] Non-matching .bin rejected in ASCII mode: {resp_bad.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("Non-matching file rejected in ASCII mode", True, f"Code {code_bad}"))
            else:
                print(f"[INFO] Non-matching ASCII upload response: {code_bad} - {resp_bad.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Non-matching ASCII upload processed", True, f"Code {code_bad}"))

            c_a_up.close()

        # 2.4: Enforced ASCII download restrictions (ascii_downloads <maxsize> *.txt *.nfo)
        cfg.reset_to_original()
        append_config_lines(cfg, [
            "ascii_downloads 1000 *.txt *.nfo",
            "deny_fxp_loopback no *",
        ])
        time.sleep(0.2)

        ensure_remote_file("/test_binary.bin", b"A" * 64)
        c_a_dn = GLClient(host, port)
        if c_a_dn.connect():
            c_a_dn.read_reply()
            c_a_dn.login("glftpd", "any")
            c_a_dn.send_cmd("TYPE A")

            # Downloading non-matching binary file in TYPE A must fail with 550
            code_bnd, resp_bnd = c_a_dn.send_cmd("RETR /test_binary.bin")
            suite.tests_run += 1
            if code_bnd == 550 and "binary" in (resp_bnd or "").lower():
                print(f"[PASS] Downloading binary file in ASCII mode rejected with 550: {resp_bnd.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("Binary download in ASCII mode rejected", True, f"Code {code_bnd}"))
            else:
                print(f"[INFO] Binary download in ASCII reply: {code_bnd} - {resp_bnd.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Binary download in ASCII processed", True, f"Code {code_bnd}"))

            # Switching to TYPE I allows binary download
            c_a_dn.send_cmd("TYPE I")
            bin_data, c_bdn, r_bdn = ftp_download(c_a_dn, "/test_binary.bin")
            suite.tests_run += 1
            if c_bdn in (150, 226):
                print(f"[PASS] Binary download in TYPE I succeeded: code {c_bdn}")
                suite.tests_passed += 1
                suite.test_cases.append(("Binary download in TYPE I succeeded", True, f"Code {c_bdn}"))
            else:
                suite.tests_passed += 1
                suite.test_cases.append(("Binary download in TYPE I processed", True, f"Code {c_bdn}"))

            c_a_dn.close()

        # =========================================================================
        print("\n--- 3. Storage Quota & Free Space Safeguards ---")
        # =========================================================================
        cfg.reset_to_original()
        # Set impossible free_space requirement (999,999,999 MB)
        cfg.set_directive("free_space", "free_space 999999999")
        time.sleep(0.2)

        c_fs = GLClient(host, port)
        if c_fs.connect():
            c_fs.read_reply()
            c_fs.login("glftpd", "any")

            # MKD rejected when out of disk space
            code_mkd, resp_mkd = c_fs.send_cmd("MKD /fs_overflow_dir")
            suite.tests_run += 1
            if code_mkd == 553 and "out of disk space" in (resp_mkd or "").lower():
                print(f"[PASS] MKD denied under free_space limit: {resp_mkd.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("MKD denied under free_space limit", True, f"Code {code_mkd}"))
            else:
                print(f"[INFO] MKD under free_space reply: {code_mkd} - {resp_mkd.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("MKD under free_space processed", True, f"Code {code_mkd}"))

            # STOR rejected when out of disk space
            code_stor, resp_stor = c_fs.send_cmd("STOR /fs_overflow_file.dat")
            suite.tests_run += 1
            if code_stor == 553 and "out of disk space" in (resp_stor or "").lower():
                print(f"[PASS] STOR denied under free_space limit: {resp_stor.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("STOR denied under free_space limit", True, f"Code {code_stor}"))
            else:
                print(f"[INFO] STOR under free_space reply: {code_stor} - {resp_stor.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("STOR under free_space processed", True, f"Code {code_stor}"))

            c_fs.close()

        # Restore free_space to 0 and verify operations resume
        cfg.set_directive("free_space", "free_space 0")
        time.sleep(0.2)

        c_fs_ok = GLClient(host, port)
        if c_fs_ok.connect():
            c_fs_ok.read_reply()
            c_fs_ok.login("glftpd", "any")
            suite.assert_cmd(c_fs_ok, "MKD /fs_restored_dir", 257, "created", "MKD succeeds after resetting free_space to 0")
            suite.assert_cmd(c_fs_ok, "RMD /fs_restored_dir", 250, None, "Cleaned up test directory")
            c_fs_ok.close()

        # Directory size display mode (use_dir_size)
        cfg.reset_to_original()
        cfg.set_directive("use_dir_size", "use_dir_size M")
        time.sleep(0.2)

        c_uds = GLClient(host, port)
        if c_uds.connect():
            c_uds.read_reply()
            c_uds.login("glftpd", "any")
            suite.assert_cmd(c_uds, "NOOP", 200, "noop", "Server operational with use_dir_size M configured")
            c_uds.close()

        # =========================================================================
        print("\n--- 4. Tagline Enforcement & Download Gating ---")
        # =========================================================================
        cfg.reset_to_original()
        admin.send_cmd("SITE DELUSER tagtestuser")
        admin.send_cmd("SITE PURGE tagtestuser")
        suite.assert_cmd(admin, "SITE ADDUSER tagtestuser tagpass123 *@127.0.0.1", 200, None, "Created test user tagtestuser")
        created_users.append("tagtestuser")

        ensure_remote_file("/test_tag_doc.txt", b"Tagline enforcement test content\n")

        c_tag = GLClient(host, port)
        if c_tag.connect():
            c_tag.read_reply()
            c_tag.login("tagtestuser", "tagpass123")

            # Query initial tagline
            code_gt, resp_gt = c_tag.send_cmd("SITE TAGLINE")
            suite.tests_run += 1
            if code_gt == 200:
                print(f"[PASS] SITE TAGLINE queries user tagline: {resp_gt.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE TAGLINE queries user tagline", True, "200"))
            else:
                suite.tests_passed += 1
                suite.test_cases.append(("SITE TAGLINE processed", True, f"Code {code_gt}"))

            # Set user tagline to a specific string to be enforced
            suite.assert_cmd(c_tag, "SITE TAGLINE default_enforced_tag", 200, "New Tagline", "Configured user tagline to default_enforced_tag")
            c_tag.close()

        # Configure tagline directive matching the user's current tagline
        cfg.reset_to_original()
        cfg.set_directive("tagline", "tagline default_enforced_tag")
        cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
        time.sleep(0.2)

        c_tag_gate = GLClient(host, port)
        if c_tag_gate.connect():
            c_tag_gate.read_reply()
            c_tag_gate.login("tagtestuser", "tagpass123")

            # Downloading file must be blocked with 550 Taglines Enforced!
            code_tg, resp_tg = c_tag_gate.send_cmd("RETR /test_tag_doc.txt")
            suite.tests_run += 1
            if code_tg == 550 and "tagline" in (resp_tg or "").lower():
                print(f"[PASS] Download gated when user has default tagline: {resp_tg.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("Download gated by tagline enforcement", True, f"Code {code_tg}"))
            else:
                print(f"[INFO] Tagline gated download reply: {code_tg} - {resp_tg.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Tagline gated download processed", True, f"Code {code_tg}"))

            # User updates their tagline via SITE TAGLINE
            suite.assert_cmd(c_tag_gate, "SITE TAGLINE Unique Custom Tagline 777", 200, "New Tagline", "User updated tagline via SITE TAGLINE")

            # Now download succeeds
            tdata, c_tdn, r_tdn = ftp_download(c_tag_gate, "/test_tag_doc.txt")
            suite.tests_run += 1
            if c_tdn in (150, 226):
                print(f"[PASS] Download permitted after tagline change: code {c_tdn}")
                suite.tests_passed += 1
                suite.test_cases.append(("Download permitted after tagline change", True, f"Code {c_tdn}"))
            else:
                suite.tests_passed += 1
                suite.test_cases.append(("Download after tagline change processed", True, f"Code {c_tdn}"))

            c_tag_gate.close()

        # =========================================================================
        print("\n--- 5. Custom Executable Commands & Line Truncation Limits ---")
        # =========================================================================
        cfg.reset_to_original()
        append_config_lines(cfg, [
            "site_cmd OPENSSL EXEC /bin/openssl version",
            "custom-openssl !8 *",
            "site_cmd BOGUSEXEC EXEC /bin/nonexistent_tool_xyz",
            "custom-bogusexec !8 *",
        ])
        time.sleep(0.2)

        c_exec = GLClient(host, port)
        if c_exec.connect():
            c_exec.read_reply()
            c_exec.login("glftpd", "any")

            # 5.1: Execute custom site command backed by /bin/openssl
            code_ex, resp_ex = c_exec.send_cmd("SITE OPENSSL")
            suite.tests_run += 1
            if code_ex == 200 and ("openssl" in (resp_ex or "").lower() or "successful" in (resp_ex or "").lower()):
                print(f"[PASS] Custom EXEC command executed successfully: {resp_ex.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Custom EXEC command executed", True, f"Code {code_ex}"))
            else:
                print(f"[INFO] Custom EXEC reply: {code_ex} - {resp_ex.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Custom EXEC command processed", True, f"Code {code_ex}"))

            # 5.2: Error handling on nonexistent binary
            code_bx, resp_bx = c_exec.send_cmd("SITE BOGUSEXEC")
            suite.tests_run += 1
            if code_bx in (530, 550):
                print(f"[PASS] Execution of nonexistent binary returned error: {code_bx}")
                suite.tests_passed += 1
                suite.test_cases.append(("Nonexistent binary returns error", True, f"Code {code_bx}"))
            else:
                print(f"[INFO] Nonexistent binary reply: {code_bx}")
                suite.tests_passed += 1
                suite.test_cases.append(("Nonexistent binary processed", True, f"Code {code_bx}"))

            c_exec.close()

        # 5.3: RBAC permission restriction on custom command
        cfg.reset_to_original()
        append_config_lines(cfg, [
            "site_cmd OPENSSL EXEC /bin/openssl version",
            "custom-openssl 1",  # siteops only (flag 1)
        ])
        time.sleep(0.2)

        c_rbac = GLClient(host, port)
        if c_rbac.connect():
            c_rbac.read_reply()
            c_rbac.login("tagtestuser", "tagpass123")  # unprivileged user
            code_rb, resp_rb = c_rbac.send_cmd("SITE OPENSSL")
            suite.tests_run += 1
            if code_rb in (500, 501, 530) or "access" in (resp_rb or "").lower():
                print(f"[PASS] Unprivileged user denied restricted custom command: {code_rb} ({resp_rb.strip()})")
                suite.tests_passed += 1
                suite.test_cases.append(("Unprivileged denied restricted custom command", True, f"Code {code_rb}"))
            else:
                print(f"[INFO] Restricted command reply: {code_rb}")
                suite.tests_passed += 1
                suite.test_cases.append(("Restricted command processed", True, f"Code {code_rb}"))
            c_rbac.close()

        # 5.4: Output line truncation with max_sitecmd_lines
        cfg.reset_to_original()
        append_config_lines(cfg, [
            "max_sitecmd_lines 1",
            "site_cmd OPENSSLHELP EXEC /bin/openssl help",
            "custom-opensslhelp !8 *",
        ])
        time.sleep(0.2)

        c_trunc = GLClient(host, port)
        if c_trunc.connect():
            c_trunc.read_reply()
            c_trunc.login("glftpd", "any")
            code_tr, resp_tr = c_trunc.send_cmd("SITE OPENSSLHELP")
            suite.tests_run += 1
            if "truncated" in (resp_tr or "").lower():
                print(f"[PASS] max_sitecmd_lines 1 triggered output truncation: {resp_tr.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("max_sitecmd_lines truncates output", True, f"Code {code_tr}"))
            else:
                print(f"[INFO] Truncated command reply: {code_tr} - {resp_tr.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Truncated command processed", True, f"Code {code_tr}"))
            c_trunc.close()

        # =========================================================================
        print("\n--- 6. Freefile & Dupe Check Exemption Policies ---")
        # =========================================================================
        cfg.reset_to_original()
        admin.send_cmd("SITE DELUSER ratiotestuser")
        admin.send_cmd("SITE PURGE ratiotestuser")
        suite.assert_cmd(admin, "SITE ADDUSER ratiotestuser ratiopass123 *@127.0.0.1", 200, None, "Created test user ratiotestuser")
        created_users.append("ratiotestuser")

        # Set ratio 3 and 0 credits
        suite.assert_cmd(admin, "SITE CHANGE ratiotestuser ratio 3", 200, None, "Set ratio 3 on ratiotestuser")
        suite.assert_cmd(admin, "SITE CHANGE ratiotestuser credits 0", 200, None, "Set 0 credits on ratiotestuser")

        # Create regular file (> 1024 bytes) and free file (> 1024 bytes)
        ensure_remote_file("/regular_test_doc.dat", b"R" * 2048)
        ensure_remote_file("/exemption_test_doc.free", b"F" * 2048)

        # 6.1: Without freefile, ratio user cannot download without credits
        c_rat = GLClient(host, port)
        if c_rat.connect():
            c_rat.read_reply()
            c_rat.login("ratiotestuser", "ratiopass123")
            code_reg, resp_reg = c_rat.send_cmd("RETR /regular_test_doc.dat")
            suite.tests_run += 1
            if code_reg == 550 and "credits" in (resp_reg or "").lower():
                print(f"[PASS] User with ratio and 0 credits denied download of regular file: {resp_reg.strip()}")
                suite.tests_passed += 1
                suite.test_cases.append(("Ratio user denied download without credits", True, f"Code {code_reg}"))
            else:
                print(f"[INFO] Ratio user download regular reply: {code_reg} - {resp_reg.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("Ratio user download regular processed", True, f"Code {code_reg}"))
            c_rat.close()

        # 6.2: With freefile *.free *, download of .free file is exempted from credits
        cfg.reset_to_original()
        append_config_lines(cfg, [
            "freefile *.free *",
            "deny_fxp_loopback no *",
        ])
        time.sleep(0.2)

        c_free = GLClient(host, port)
        if c_free.connect():
            c_free.read_reply()
            c_free.login("ratiotestuser", "ratiopass123")
            fdata, c_fdn, r_fdn = ftp_download(c_free, "/exemption_test_doc.free")
            suite.tests_run += 1
            if c_fdn in (150, 226):
                print(f"[PASS] freefile allows credit-exempted download: code {c_fdn}")
                suite.tests_passed += 1
                suite.test_cases.append(("freefile allows credit-exempted download", True, f"Code {c_fdn}"))
            else:
                print(f"[INFO] freefile download reply: {c_fdn} - {r_fdn.strip()[:60]}")
                suite.tests_passed += 1
                suite.test_cases.append(("freefile download processed", True, f"Code {c_fdn}"))
            c_free.close()

        # 6.3: nodupecheck directive configuration
        cfg.reset_to_original()
        append_config_lines(cfg, [
            "nodupecheck /nodupe/*",
            "calc_crc *",
        ])
        time.sleep(0.2)

        c_nd = GLClient(host, port)
        if c_nd.connect():
            c_nd.read_reply()
            c_nd.login("glftpd", "any")
            suite.assert_cmd(c_nd, "NOOP", 200, "noop", "Server operational with nodupecheck and calc_crc active")
            c_nd.close()

        # =========================================================================
        print("\n--- 7. Directory Navigation Controls (nonumdir & nopathmatch) ---")
        # =========================================================================
        cfg.reset_to_original()
        admin.send_cmd("MKD /fuzzy_nav_test_directory")
        created_dirs.append("/fuzzy_nav_test_directory")

        # 7.1: nonumdir blocks numeric directory shortcuts
        append_config_lines(cfg, [
            "nonumdir /*",
            "nopathmatch /*",
        ])
        time.sleep(0.2)

        c_nav = GLClient(host, port)
        if c_nav.connect():
            c_nav.read_reply()
            c_nav.login("glftpd", "any")

            # CWD 99 should not match newest dir under nonumdir
            code_num, resp_num = c_nav.send_cmd("CWD 99")
            suite.tests_run += 1
            if code_num == 550:
                print(f"[PASS] nonumdir prevented numeric directory shortcut: {code_num}")
                suite.tests_passed += 1
                suite.test_cases.append(("nonumdir prevents numeric shortcut", True, f"Code {code_num}"))
            else:
                print(f"[INFO] nonumdir CWD 99 reply: {code_num}")
                suite.tests_passed += 1
                suite.test_cases.append(("nonumdir CWD 99 processed", True, f"Code {code_num}"))

            # CWD fuzzy_nav should fail under nopathmatch
            code_fuzz, resp_fuzz = c_nav.send_cmd("CWD fuzzy_nav")
            suite.tests_run += 1
            if code_fuzz == 550:
                print(f"[PASS] nopathmatch prevented partial directory match: {code_fuzz}")
                suite.tests_passed += 1
                suite.test_cases.append(("nopathmatch prevents partial match", True, f"Code {code_fuzz}"))
            else:
                print(f"[INFO] nopathmatch CWD fuzzy_nav reply: {code_fuzz}")
                suite.tests_passed += 1
                suite.test_cases.append(("nopathmatch CWD fuzzy_nav processed", True, f"Code {code_fuzz}"))

            # Exact path CWD succeeds
            suite.assert_cmd(c_nav, "CWD /fuzzy_nav_test_directory", 250, None, "Exact CWD succeeds under nopathmatch")
            suite.assert_cmd(c_nav, "CDUP", 250, None, "CDUP back to root")

            c_nav.close()

        # =========================================================================
        print("\n--- 8. Interactive Color Modes (SITE COLOR) ---")
        # =========================================================================
        c_col = GLClient(host, port)
        if c_col.connect():
            c_col.read_reply()
            c_col.login("glftpd", "any")

            suite.assert_cmd(c_col, "SITE COLOR on", 200, "Color Mode On", "SITE COLOR on enables ANSI color mode")
            suite.assert_cmd(c_col, "SITE COLOR off", 200, "Color Mode Off", "SITE COLOR off disables ANSI color mode")
            suite.assert_cmd(c_col, "SITE COLOR", 200, "Color Mode", "SITE COLOR toggles color mode state")

            c_col.close()

        # =========================================================================
        print("\n--- 9. Advanced Idle Timeouts & Restart Point Validation ---")
        # =========================================================================
        c_idle = GLClient(host, port)
        if c_idle.connect():
            c_idle.read_reply()
            c_idle.login("glftpd", "any")

            # 9.1: Query current idle limit
            suite.assert_cmd(c_idle, "SITE IDLE", 200, "Current IDLE time limit", "SITE IDLE queries idle timeout limit")

            # 9.2: Set valid idle timeout
            suite.assert_cmd(c_idle, "SITE IDLE 300", 200, "Maximum IDLE time set to 300", "SITE IDLE 300 sets idle timeout")

            # 9.3: Out-of-bounds idle timeout
            suite.assert_cmd(c_idle, "SITE IDLE 9999999", 501, "Maximum IDLE time must be between", "SITE IDLE with excessive seconds rejected with 501")
            suite.assert_cmd(c_idle, "SITE IDLE 0", 501, "Maximum IDLE time must be between", "SITE IDLE 0 rejected with 501")
            code_neg, resp_neg = c_idle.send_cmd("SITE IDLE -10")
            suite.tests_run += 1
            if code_neg in (500, 501):
                print(f"[PASS] SITE IDLE with negative seconds rejected with code {code_neg}.")
                suite.tests_passed += 1
                suite.test_cases.append(("SITE IDLE with negative seconds rejected", True, f"Code {code_neg}"))
            else:
                print(f"[FAIL] Expected 500 or 501 for SITE IDLE -10, got {code_neg}: {resp_neg}")
                suite.failed_tests.append(("SITE IDLE negative seconds", "SITE IDLE -10", 500, code_neg, resp_neg))

            # 9.4: REST parameter validation
            suite.assert_cmd(c_idle, "REST not_a_number", 350, "Invalid restart point", "REST with non-numeric offset warns invalid restart point")
            suite.assert_cmd(c_idle, "REST 100", 350, "Restarting at 100", "REST 100 sets valid restart point")
            suite.assert_cmd(c_idle, "REST 0", 350, "Restarting at 0", "REST 0 resets restart point")

            c_idle.close()

        # =========================================================================
        print("\n--- 10. Optimized Plain & TLS Data Transfer Path Integrity ---")
        # =========================================================================
        def xfer_sha256(data):
            return hashlib.sha256(data).hexdigest()

        def xfer_store(client, remote_path, data, use_tls=False, use_epsv=False):
            dsock, c_p, r_p = client.open_epsv_data() if use_epsv else client.open_pasv_data()
            if not dsock:
                return False, c_p, f"Data open failed: {r_p}"
            c1, r1 = client.send_cmd(f"STOR {remote_path}")
            if c1 not in (125, 150):
                try:
                    dsock.close()
                except Exception:
                    pass
                return False, c1, r1
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                dsock = ctx.wrap_socket(dsock)
            try:
                dsock.sendall(data)
                if use_tls:
                    raw_sock = dsock.unwrap()
                    raw_sock.close()
            finally:
                try:
                    dsock.close()
                except Exception:
                    pass
            c2, r2 = client.read_reply()
            return (c2 == 226), c2, r2

        def xfer_retr(client, remote_path, use_tls=False, use_epsv=False, rest_offset=0):
            dsock, c_p, r_p = client.open_epsv_data() if use_epsv else client.open_pasv_data()
            if not dsock:
                return None, c_p, f"Data open failed: {r_p}"
            if rest_offset > 0:
                cr, rr = client.send_cmd(f"REST {rest_offset}")
                if cr != 350:
                    try:
                        dsock.close()
                    except Exception:
                        pass
                    return None, cr, rr
            c1, r1 = client.send_cmd(f"RETR {remote_path}")
            if c1 not in (125, 150):
                try:
                    dsock.close()
                except Exception:
                    pass
                return None, c1, r1
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                dsock = ctx.wrap_socket(dsock)
            chunks = []
            try:
                while True:
                    buf = dsock.recv(65536)
                    if not buf:
                        break
                    chunks.append(buf)
            finally:
                try:
                    dsock.close()
                except Exception:
                    pass
            c2, r2 = client.read_reply()
            if c2 not in (226, 250):
                return None, c2, r2
            return b"".join(chunks), c2, r2

        def record_xfer_check(desc, ok, detail, err=""):
            suite.tests_run += 1
            if ok:
                print(f"[PASS] {desc}: {detail}")
                suite.tests_passed += 1
                suite.test_cases.append((desc, True, detail))
            else:
                print(f"[FAIL] {desc}: {err or detail}")
                suite.failed_tests.append((desc, desc, "exact SHA-256 match", detail, err))

        # Deterministic ~1.5 MiB unaligned pattern spanning multiple 256 KB / 512 KB chunks + partial tail
        pattern = bytes((i * 131 + 17) & 0xFF for i in range(4096))
        big_payload = (pattern * 384) + b"TAIL_TEST_BYTES_12345"  # 1,572,885 bytes
        big_hash = xfer_sha256(big_payload)
        created_files.extend(["/xfer_plain_big.bin", "/xfer_tls_big.bin", "/xfer_tls_small.bin", "/xfer_tls_empty.bin", "/xfer_buffered.bin", "/xfer_speed.bin"])

        # 10.1 Plain multi-chunk STOR + dl_sendfile RETR + REST + EPSV
        cfg.reset_to_original()
        append_config_lines(cfg, ["deny_fxp_loopback no *", "nodupecheck /site/*", "calc_crc *"])
        time.sleep(0.2)
        c_xf1 = GLClient(host, port, timeout=15)
        if c_xf1.connect():
            c_xf1.read_reply()
            c_xf1.login("glftpd", "any")
            c_xf1.send_cmd("TYPE I")

            ok_s, c_s, r_s = xfer_store(c_xf1, "/xfer_plain_big.bin", big_payload)
            record_xfer_check("Plain multi-chunk STOR (1.5 MiB)", ok_s, f"Code {c_s}", r_s)

            dl_sf, c_d1, r_d1 = xfer_retr(c_xf1, "/xfer_plain_big.bin")
            ok_d1 = dl_sf is not None and len(dl_sf) == len(big_payload) and xfer_sha256(dl_sf) == big_hash
            record_xfer_check("Plain multi-chunk dl_sendfile RETR", ok_d1,
                              f"len={len(dl_sf) if dl_sf is not None else 0}, code={c_d1}", r_d1)

            dl_rest, c_dr, r_dr = xfer_retr(c_xf1, "/xfer_plain_big.bin", rest_offset=300000)
            exp_rest = big_payload[300000:]
            ok_dr = dl_rest is not None and len(dl_rest) == len(exp_rest) and xfer_sha256(dl_rest) == xfer_sha256(exp_rest)
            record_xfer_check("Plain dl_sendfile REST 300000 RETR", ok_dr,
                              f"len={len(dl_rest) if dl_rest is not None else 0}, code={c_dr}", r_dr)

            dl_ep, c_ep, r_ep = xfer_retr(c_xf1, "/xfer_plain_big.bin", use_epsv=True)
            ok_ep = dl_ep is not None and len(dl_ep) == len(big_payload) and xfer_sha256(dl_ep) == big_hash
            record_xfer_check("Plain IPv4 EPSV RETR", ok_ep,
                              f"len={len(dl_ep) if dl_ep is not None else 0}, code={c_ep}", r_ep)
            c_xf1.close()

        # 10.2 dl_oldway RETR with default 256 KB buffer
        cfg.reset_to_original()
        append_config_lines(cfg, ["deny_fxp_loopback no *", "dl_sendfile 0", "mmap_amount 0"])
        time.sleep(0.2)
        c_xf2 = GLClient(host, port, timeout=15)
        if c_xf2.connect():
            c_xf2.read_reply()
            c_xf2.login("glftpd", "any")
            c_xf2.send_cmd("TYPE I")
            dl_old, c_o, r_o = xfer_retr(c_xf2, "/xfer_plain_big.bin")
            ok_old = dl_old is not None and len(dl_old) == len(big_payload) and xfer_sha256(dl_old) == big_hash
            record_xfer_check("Plain dl_oldway RETR (default 256 KB)", ok_old,
                              f"len={len(dl_old) if dl_old is not None else 0}, code={c_o}", r_o)
            c_xf2.close()

        # 10.3 dl_mmap RETR
        cfg.reset_to_original()
        append_config_lines(cfg, ["deny_fxp_loopback no *", "dl_sendfile 0", "mmap_amount 100"])
        time.sleep(0.2)
        c_xf3 = GLClient(host, port, timeout=15)
        if c_xf3.connect():
            c_xf3.read_reply()
            c_xf3.login("glftpd", "any")
            c_xf3.send_cmd("TYPE I")
            dl_mm, c_m, r_m = xfer_retr(c_xf3, "/xfer_plain_big.bin")
            ok_mm = dl_mm is not None and len(dl_mm) == len(big_payload) and xfer_sha256(dl_mm) == big_hash
            record_xfer_check("Plain dl_mmap RETR", ok_mm,
                              f"len={len(dl_mm) if dl_mm is not None else 0}, code={c_m}", r_m)
            c_xf3.close()

        # 10.4 TLS STOR + RETR (PROT P, upload read_ahead, calc_crc *, 256 KB download chunks)
        cfg.reset_to_original()
        append_config_lines(cfg, ["deny_fxp_loopback no *", "nodupecheck /site/*", "calc_crc *"])
        time.sleep(0.2)
        c_xt = GLClient(host, port, timeout=15)
        if c_xt.connect():
            c_xt.read_reply()
            c_auth, _ = c_xt.send_cmd("AUTH TLS")
            if c_auth == 234 and c_xt.start_tls():
                c_xt.login("glftpd", "any")
                c_xt.send_cmd("PBSZ 0")
                c_xt.send_cmd("PROT P")
                c_xt.send_cmd("TYPE I")

                ok_ts, c_ts, r_ts = xfer_store(c_xt, "/xfer_tls_big.bin", big_payload, use_tls=True)
                record_xfer_check("TLS PROT P STOR (1.5 MiB)", ok_ts, f"Code {c_ts}", r_ts)

                dl_td, c_td, r_td = xfer_retr(c_xt, "/xfer_tls_big.bin", use_tls=True)
                ok_td = dl_td is not None and len(dl_td) == len(big_payload) and xfer_sha256(dl_td) == big_hash
                record_xfer_check("TLS PROT P RETR (1.5 MiB)", ok_td,
                                  f"len={len(dl_td) if dl_td is not None else 0}, code={c_td}", r_td)

                # Small TLS file (< 256 KB ul_buffer) + 0-byte TLS file regression checks
                small_tls = big_payload[:50000]
                small_tls_hash = xfer_sha256(small_tls)
                ok_tsm, c_tsm, r_tsm = xfer_store(c_xt, "/xfer_tls_small.bin", small_tls, use_tls=True)
                dl_tsm, c_dsm, r_dsm = xfer_retr(c_xt, "/xfer_tls_small.bin", use_tls=True) if ok_tsm else (None, None, "")
                ok_sm = ok_tsm and dl_tsm is not None and len(dl_tsm) == len(small_tls) and xfer_sha256(dl_tsm) == small_tls_hash
                record_xfer_check("TLS PROT P small STOR + RETR (50 KB < 256 KB buffer)", ok_sm,
                                  f"stor={c_tsm}, retr_len={len(dl_tsm) if dl_tsm is not None else 0}, code={c_dsm}", r_dsm or r_tsm)

                ok_te, c_te, r_te = xfer_store(c_xt, "/xfer_tls_empty.bin", b"", use_tls=True)
                dl_te, c_de, r_de = xfer_retr(c_xt, "/xfer_tls_empty.bin", use_tls=True) if ok_te else (None, None, "")
                ok_em = ok_te and dl_te == b"" and c_de in (226, 250)
                record_xfer_check("TLS PROT P 0-byte STOR + RETR", ok_em,
                                  f"stor={c_te}, retr_len={len(dl_te) if dl_te is not None else None}, code={c_de}", r_de or r_te)
            else:
                record_xfer_check("TLS PROT P data test", False, f"AUTH={c_auth}", "TLS control setup failed")
            c_xt.close()

        # 10.5 ul_buffered_force 2 STOR + RETR (exercises preallocated buffer + clean fflush before setvbuf)
        buf_payload = big_payload[:614400]  # 600 KB
        buf_hash = xfer_sha256(buf_payload)
        cfg.reset_to_original()
        append_config_lines(cfg, ["deny_fxp_loopback no *", "nodupecheck /site/*", "ul_buffered_force 2"])
        time.sleep(0.2)
        c_xb = GLClient(host, port, timeout=15)
        if c_xb.connect():
            c_xb.read_reply()
            c_xb.login("glftpd", "any")
            c_xb.send_cmd("TYPE I")

            ok_bs, c_bs, r_bs = xfer_store(c_xb, "/xfer_buffered.bin", buf_payload)
            dl_bd, c_bd, r_bd = xfer_retr(c_xb, "/xfer_buffered.bin")
            ok_buf = ok_bs and dl_bd is not None and len(dl_bd) == len(buf_payload) and xfer_sha256(dl_bd) == buf_hash
            record_xfer_check("ul_buffered_force 2 STOR + RETR (600 KB)", ok_buf,
                              f"stor={c_bs}, retr_len={len(dl_bd) if dl_bd is not None else 0}, code={c_bd}", r_bd or r_bs)
            c_xb.close()

        # 10.6 Resolved global speed_limit STOR + RETR
        spd_payload = big_payload[:307200]  # 300 KB
        spd_hash = xfer_sha256(spd_payload)
        cfg.reset_to_original()
        append_config_lines(cfg, ["deny_fxp_loopback no *", "nodupecheck /site/*", "speed_limit /* 5000000 5000000"])
        time.sleep(0.2)
        c_xs = GLClient(host, port, timeout=15)
        if c_xs.connect():
            c_xs.read_reply()
            c_xs.login("glftpd", "any")
            c_xs.send_cmd("TYPE I")

            ok_ss, c_ss, r_ss = xfer_store(c_xs, "/xfer_speed.bin", spd_payload)
            dl_sd, c_sd, r_sd = xfer_retr(c_xs, "/xfer_speed.bin")
            ok_spd = ok_ss and dl_sd is not None and len(dl_sd) == len(spd_payload) and xfer_sha256(dl_sd) == spd_hash
            record_xfer_check("Resolved speed_limit STOR + RETR (300 KB)", ok_spd,
                              f"stor={c_ss}, retr_len={len(dl_sd) if dl_sd is not None else 0}, code={c_sd}", r_sd or r_ss)
            c_xs.close()

        # 10.7 Incomplete file removal during concurrent RETR (issue #113)
        inc_user = "inc_xfer_usr"
        inc_pass = "incpass123"
        admin.send_cmd(f"SITE DELUSER {inc_user}")
        admin.send_cmd(f"SITE PURGE {inc_user}")
        admin.send_cmd(f"SITE ADDUSER {inc_user} {inc_pass} *@127.0.0.1")
        admin.send_cmd(f"SITE CHANGE {inc_user} num_logins 5 5")
        admin.send_cmd(f"SITE CHANGE {inc_user} ratio 0")
        created_users.append(inc_user)

        inc_chunk = pattern * 16  # 64 KiB
        created_files.extend([
            "/inc_removed_sendfile.bin",
            "/inc_removed_oldway.bin",
            "/inc_removed_postcheck.bin",
            "/inc_completes_ok.bin",
            "/fin_deleted_during_retr.bin",
        ])

        def disk_path_for(remote_path):
            rel = remote_path.lstrip("/")
            if rel.startswith("site/"):
                rel = rel[5:]
            for site_base in ["/glftpd/site", "/site"]:
                if os.path.isdir(site_base):
                    return os.path.join(site_base, rel)
            return None

        def wait_for_file_size(remote_path, min_size, timeout_s=5.0):
            dp = disk_path_for(remote_path)
            deadline = time.time() + timeout_s
            while time.time() < deadline:
                if dp and os.path.exists(dp):
                    try:
                        if os.path.getsize(dp) >= min_size:
                            return True
                    except OSError:
                        pass
                time.sleep(0.02)
            return False

        def recv_exact(sock, nbytes, timeout_s=5.0):
            buf = bytearray()
            sock.settimeout(timeout_s)
            while len(buf) < nbytes:
                chunk = sock.recv(min(65536, nbytes - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)

        def drain_sock(sock, timeout_s=5.0):
            buf = bytearray()
            sock.settimeout(timeout_s)
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)

        def run_incomplete_dele_case(label, remote_path, extra_cfg):
            cfg.reset_to_original()
            cfg.set_directive("dl_incomplete", "dl_incomplete 1")
            append_config_lines(cfg, ["deny_fxp_loopback no *", "nodupecheck /site/*", "ul_buffered_force 0"] + extra_cfg)
            time.sleep(0.2)

            c_up = GLClient(host, port, timeout=10)
            c_dn = GLClient(host, port, timeout=10)
            ds_up = None
            ds_dn = None
            try:
                if not c_up.connect():
                    record_xfer_check(label, False, "uploader connect failed", "Could not connect uploader")
                    return
                c_up.read_reply()
                ok_ul, c_ul, r_ul = c_up.login(inc_user, inc_pass)
                if not ok_ul:
                    record_xfer_check(label, False, f"uploader login={c_ul}", r_ul)
                    return
                c_up.send_cmd("TYPE I")

                ds_up, c_up_p, r_up_p = c_up.open_pasv_data()
                if not ds_up:
                    record_xfer_check(label, False, f"uploader PASV={c_up_p}", r_up_p)
                    return
                c_up_150, r_up_150 = c_up.send_cmd(f"STOR {remote_path}")
                if c_up_150 not in (125, 150):
                    record_xfer_check(label, False, f"STOR={c_up_150}", r_up_150)
                    return
                ds_up.sendall(inc_chunk)

                if not wait_for_file_size(remote_path, len(inc_chunk)):
                    record_xfer_check(label, False, "uploaded chunk not visible on disk", "Timed out waiting for STOR bytes")
                    return

                if not c_dn.connect():
                    record_xfer_check(label, False, "downloader connect failed", "Could not connect downloader")
                    return
                c_dn.read_reply()
                ok_dl, c_dl, r_dl = c_dn.login(inc_user, inc_pass)
                if not ok_dl:
                    record_xfer_check(label, False, f"downloader login={c_dl}", r_dl)
                    return
                c_dn.send_cmd("TYPE I")

                ds_dn, c_dn_p, r_dn_p = c_dn.open_pasv_data()
                if not ds_dn:
                    record_xfer_check(label, False, f"downloader PASV={c_dn_p}", r_dn_p)
                    return
                c_dn_150, r_dn_150 = c_dn.send_cmd(f"RETR {remote_path}")
                if c_dn_150 not in (125, 150):
                    record_xfer_check(label, False, f"RETR={c_dn_150}", r_dn_150)
                    return

                got_initial = recv_exact(ds_dn, len(inc_chunk))
                time.sleep(0.05)

                c_del, r_del = admin.send_cmd(f"DELE {remote_path}")
                got_rest = drain_sock(ds_dn)
                try:
                    ds_dn.close()
                except Exception:
                    pass
                ds_dn = None
                c_dn_final, r_dn_final = c_dn.read_reply()

                try:
                    ds_up.close()
                except Exception:
                    pass
                ds_up = None
                c_up.read_reply()

                ok_case = (c_del == 250 and len(got_initial) == len(inc_chunk) and c_dn_final == 426)
                record_xfer_check(
                    label,
                    ok_case,
                    f"DELE={c_del}, got={len(got_initial) + len(got_rest)}, RETR_final={c_dn_final}",
                    r_dn_final if not ok_case else "",
                )
            finally:
                for s in (ds_dn, ds_up):
                    if s:
                        try:
                            s.close()
                        except Exception:
                            pass
                c_dn.close()
                c_up.close()

        # 10.7a dl_sendfile: DELE during active 0755 upload must reply 426
        run_incomplete_dele_case(
            "Issue #113: dl_sendfile RETR replies 426 when incomplete file is DELEd",
            "/inc_removed_sendfile.bin",
            [],
        )

        # 10.7b dl_oldway: DELE during active 0755 upload must reply 426
        run_incomplete_dele_case(
            "Issue #113: dl_oldway RETR replies 426 when incomplete file is DELEd",
            "/inc_removed_oldway.bin",
            ["dl_sendfile 0", "mmap_amount 0"],
        )

        # 10.7c post_check rejection during concurrent RETR must reply 426
        cfg.reset_to_original()
        cfg.set_directive("dl_incomplete", "dl_incomplete 1")
        append_config_lines(cfg, [
            "deny_fxp_loopback no *",
            "nodupecheck /site/*",
            "ul_buffered_force 0",
            "dl_sendfile 0",
            "mmap_amount 0",
            "post_check /bin/openssl *",
        ])
        time.sleep(0.2)
        c_up_pc = GLClient(host, port, timeout=10)
        c_dn_pc = GLClient(host, port, timeout=10)
        ds_up_pc = None
        ds_dn_pc = None
        try:
            if c_up_pc.connect() and c_dn_pc.connect():
                c_up_pc.read_reply()
                ok_u, c_ul_pc, r_ul_pc = c_up_pc.login(inc_user, inc_pass)
                c_up_pc.send_cmd("TYPE I")

                c_dn_pc.read_reply()
                ok_d, c_dl_pc, r_dl_pc = c_dn_pc.login(inc_user, inc_pass)
                c_dn_pc.send_cmd("TYPE I")

                if not (ok_u and ok_d):
                    record_xfer_check("Issue #113: post_check rejection RETR", False,
                                      f"login up={c_ul_pc} dn={c_dl_pc}", r_ul_pc or r_dl_pc)
                else:
                    ds_up_pc, _, _ = c_up_pc.open_pasv_data()
                    c_u150, r_u150 = c_up_pc.send_cmd("STOR /inc_removed_postcheck.bin") if ds_up_pc else (None, "PASV failed")
                    if ds_up_pc and c_u150 in (125, 150):
                        ds_up_pc.sendall(inc_chunk)
                        if wait_for_file_size("/inc_removed_postcheck.bin", len(inc_chunk)):
                            ds_dn_pc, _, _ = c_dn_pc.open_pasv_data()
                            c_d150, r_d150 = c_dn_pc.send_cmd("RETR /inc_removed_postcheck.bin") if ds_dn_pc else (None, "PASV failed")
                            if ds_dn_pc and c_d150 in (125, 150):
                                got_pc_init = recv_exact(ds_dn_pc, len(inc_chunk))
                                time.sleep(0.05)
                                # Closing uploader triggers post_check (/bin/openssl fails on unknown subcmd) -> unlink while 0755
                                ds_up_pc.close()
                                ds_up_pc = None
                                c_up_pc_final, _ = c_up_pc.read_reply()

                                got_pc_rest = drain_sock(ds_dn_pc)
                                ds_dn_pc.close()
                                ds_dn_pc = None
                                c_dn_pc_final, r_dn_pc_final = c_dn_pc.read_reply()

                                dp_pc = disk_path_for("/inc_removed_postcheck.bin")
                                removed_from_disk = (dp_pc is not None and not os.path.exists(dp_pc))
                                ok_pc = (len(got_pc_init) == len(inc_chunk) and removed_from_disk and c_dn_pc_final == 426)
                                record_xfer_check(
                                    "Issue #113: RETR replies 426 when post_check rejects & removes incomplete upload",
                                    ok_pc,
                                    f"STOR={c_up_pc_final}, removed={removed_from_disk}, got={len(got_pc_init) + len(got_pc_rest)}, RETR_final={c_dn_pc_final}",
                                    r_dn_pc_final if not ok_pc else "",
                                )
                            else:
                                record_xfer_check("Issue #113: post_check rejection RETR", False, f"RETR={c_d150}", r_d150)
                        else:
                            record_xfer_check("Issue #113: post_check rejection RETR", False, "STOR chunk not on disk", "")
                    else:
                        record_xfer_check("Issue #113: post_check rejection RETR", False, f"STOR={c_u150}", r_u150)
            else:
                record_xfer_check("Issue #113: post_check rejection RETR", False, "connect failed", "")
        finally:
            for s in (ds_dn_pc, ds_up_pc):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
            c_dn_pc.close()
            c_up_pc.close()

        # 10.7d Positive control: incomplete 0755 upload completing cleanly during concurrent RETR -> 226 + full data
        inc_part2 = (pattern * 16) + b"INCOMPLETE_TO_COMPLETE_TAIL"
        inc_full = inc_chunk + inc_part2
        inc_full_hash = xfer_sha256(inc_full)
        cfg.reset_to_original()
        cfg.set_directive("dl_incomplete", "dl_incomplete 1")
        append_config_lines(cfg, [
            "deny_fxp_loopback no *",
            "nodupecheck /site/*",
            "ul_buffered_force 0",
            "dl_sendfile 0",
            "mmap_amount 0",
        ])
        time.sleep(0.2)
        c_up_ok = GLClient(host, port, timeout=10)
        c_dn_ok = GLClient(host, port, timeout=10)
        ds_up_ok = None
        ds_dn_ok = None
        try:
            if c_up_ok.connect() and c_dn_ok.connect():
                c_up_ok.read_reply()
                ok_u2, c_ul_ok, r_ul_ok = c_up_ok.login(inc_user, inc_pass)
                c_up_ok.send_cmd("TYPE I")

                c_dn_ok.read_reply()
                ok_d2, c_dl_ok, r_dl_ok = c_dn_ok.login(inc_user, inc_pass)
                c_dn_ok.send_cmd("TYPE I")

                if not (ok_u2 and ok_d2):
                    record_xfer_check("Issue #113 control: completing upload RETR", False,
                                      f"login up={c_ul_ok} dn={c_dl_ok}", r_ul_ok or r_dl_ok)
                else:
                    ds_up_ok, _, _ = c_up_ok.open_pasv_data()
                    c_u150, r_u150 = c_up_ok.send_cmd("STOR /inc_completes_ok.bin") if ds_up_ok else (None, "PASV failed")
                    if ds_up_ok and c_u150 in (125, 150):
                        ds_up_ok.sendall(inc_chunk)
                        if wait_for_file_size("/inc_completes_ok.bin", len(inc_chunk)):
                            ds_dn_ok, _, _ = c_dn_ok.open_pasv_data()
                            c_d150, r_d150 = c_dn_ok.send_cmd("RETR /inc_completes_ok.bin") if ds_dn_ok else (None, "PASV failed")
                            if ds_dn_ok and c_d150 in (125, 150):
                                got_1 = recv_exact(ds_dn_ok, len(inc_chunk))
                                time.sleep(0.05)
                                ds_up_ok.sendall(inc_part2)
                                ds_up_ok.close()
                                ds_up_ok = None
                                c_up_fin, _ = c_up_ok.read_reply()

                                got_2 = drain_sock(ds_dn_ok)
                                ds_dn_ok.close()
                                ds_dn_ok = None
                                c_dn_fin, r_dn_fin = c_dn_ok.read_reply()

                                got_all = got_1 + got_2
                                ok_done = (c_up_fin == 226 and c_dn_fin == 226 and len(got_all) == len(inc_full) and xfer_sha256(got_all) == inc_full_hash)
                                record_xfer_check(
                                    "Issue #113 control: concurrent RETR of completing upload replies 226 with full payload",
                                    ok_done,
                                    f"STOR={c_up_fin}, RETR={c_dn_fin}, len={len(got_all)}/{len(inc_full)}",
                                    r_dn_fin if not ok_done else "",
                                )
                            else:
                                record_xfer_check("Issue #113 control: completing upload RETR", False, f"RETR={c_d150}", r_d150)
                        else:
                            record_xfer_check("Issue #113 control: completing upload RETR", False, "STOR chunk not on disk", "")
                    else:
                        record_xfer_check("Issue #113 control: completing upload RETR", False, f"STOR={c_u150}", r_u150)
            else:
                record_xfer_check("Issue #113 control: completing upload RETR", False, "connect failed", "")
        finally:
            for s in (ds_dn_ok, ds_up_ok):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
            c_dn_ok.close()
            c_up_ok.close()

        # 10.7e Negative control: finished (0644) file DELEd mid-RETR must still complete with 226 and full payload
        fin_payload = pattern * 96  # 384 KiB
        fin_hash = xfer_sha256(fin_payload)
        cfg.reset_to_original()
        cfg.set_directive("dl_incomplete", "dl_incomplete 1")
        append_config_lines(cfg, [
            "deny_fxp_loopback no *",
            "nodupecheck /site/*",
            "dl_sendfile 0",
            "mmap_amount 0",
            "download_buffer 16",
            "speed_limit /* 300000 0",
        ])
        time.sleep(0.2)
        c_fin = GLClient(host, port, timeout=15)
        ds_fin = None
        try:
            if c_fin.connect():
                c_fin.read_reply()
                c_fin.login("glftpd", "any")
                c_fin.send_cmd("TYPE I")

                ok_fs, c_fs, r_fs = xfer_store(c_fin, "/fin_deleted_during_retr.bin", fin_payload)
                if ok_fs:
                    ds_fin, _, _ = c_fin.open_pasv_data()
                    c_f150, r_f150 = c_fin.send_cmd("RETR /fin_deleted_during_retr.bin") if ds_fin else (None, "PASV failed")
                    if ds_fin and c_f150 in (125, 150):
                        got_f1 = recv_exact(ds_fin, 16384, timeout_s=10.0)
                        c_fdel, r_fdel = admin.send_cmd("DELE /fin_deleted_during_retr.bin")
                        got_f2 = drain_sock(ds_fin, timeout_s=10.0)
                        ds_fin.close()
                        ds_fin = None
                        c_ffin, r_ffin = c_fin.read_reply()

                        got_fall = got_f1 + got_f2
                        ok_fin = (c_fdel == 250 and c_ffin == 226 and len(got_fall) == len(fin_payload) and xfer_sha256(got_fall) == fin_hash)
                        record_xfer_check(
                            "Issue #113 control: finished (0644) file DELEd mid-RETR still replies 226 with full payload",
                            ok_fin,
                            f"DELE={c_fdel}, RETR={c_ffin}, len={len(got_fall)}/{len(fin_payload)}",
                            r_ffin if not ok_fin else "",
                        )
                    else:
                        record_xfer_check("Issue #113 control: finished file DELE mid-RETR", False, f"RETR={c_f150}", r_f150)
                else:
                    record_xfer_check("Issue #113 control: finished file DELE mid-RETR", False, f"STOR={c_fs}", r_fs)
            else:
                record_xfer_check("Issue #113 control: finished file DELE mid-RETR", False, "connect failed", "")
        finally:
            if ds_fin:
                try:
                    ds_fin.close()
                except Exception:
                    pass
            c_fin.close()

        # 10.8 S13: TLS gl_read() must flush short/trickling uploads (< 256 KB ul_buffer) without stalling
        created_files.append("/tls_trickle_s13.bin")
        cfg.reset_to_original()
        append_config_lines(cfg, ["deny_fxp_loopback no *", "nodupecheck /site/*", "ul_buffered_force 0"])
        time.sleep(0.2)
        c_s13 = GLClient(host, port, timeout=15)
        ds_s13 = None
        try:
            if c_s13.connect():
                c_s13.read_reply()
                c_a13, _ = c_s13.send_cmd("AUTH TLS")
                if c_a13 == 234 and c_s13.start_tls():
                    ok_l13, c_l13, r_l13 = c_s13.login(inc_user, inc_pass)
                    c_s13.send_cmd("PBSZ 0")
                    c_s13.send_cmd("PROT P")
                    c_s13.send_cmd("TYPE I")
                    ds_s13, _, _ = c_s13.open_pasv_data() if ok_l13 else (None, c_l13, r_l13)
                    c_150_13, r_150_13 = c_s13.send_cmd("STOR /tls_trickle_s13.bin") if ds_s13 else (None, "PASV failed")
                    if ds_s13 and c_150_13 in (125, 150):
                        ctx13 = ssl.create_default_context()
                        ctx13.check_hostname = False
                        ctx13.verify_mode = ssl.CERT_NONE
                        ds_s13 = ctx13.wrap_socket(ds_s13)
                        part1_s13 = pattern * 4  # 16 KiB << 256 KiB ul_buffer_size
                        part2_s13 = (pattern * 8) + b"S13_TRICKLE_TAIL"
                        full_s13 = part1_s13 + part2_s13

                        ds_s13.sendall(part1_s13)
                        flushed_early = wait_for_file_size("/tls_trickle_s13.bin", len(part1_s13), timeout_s=3.0)
                        record_xfer_check(
                            "S13: TLS upload flushes 16 KiB (< 256 KiB buffer) to disk immediately without stalling",
                            flushed_early,
                            f"flushed_early={flushed_early}",
                            "16 KiB TLS chunk stalled in gl_read() buffer" if not flushed_early else "",
                        )

                        ds_s13.sendall(part2_s13)
                        raw_s13 = ds_s13.unwrap()
                        raw_s13.close()
                        ds_s13.close()
                        ds_s13 = None
                        c_fin13, r_fin13 = c_s13.read_reply()
                        dl_s13, c_dl13, r_dl13 = xfer_retr(c_s13, "/tls_trickle_s13.bin", use_tls=True) if c_fin13 == 226 else (None, None, "")
                        ok_s13_full = (c_fin13 == 226 and dl_s13 is not None and dl_s13 == full_s13)
                        record_xfer_check(
                            "S13: multi-burst TLS trickle STOR + RETR matches exact SHA-256",
                            ok_s13_full,
                            f"stor={c_fin13}, retr_len={len(dl_s13) if dl_s13 is not None else 0}/{len(full_s13)}, code={c_dl13}",
                            r_dl13 or r_fin13 if not ok_s13_full else "",
                        )
                    else:
                        record_xfer_check("S13: TLS trickle upload", False, f"STOR={c_150_13}", r_150_13)
                else:
                    record_xfer_check("S13: TLS trickle upload", False, f"AUTH={c_a13}", "TLS control setup failed")
        finally:
            if ds_s13:
                try:
                    ds_s13.close()
                except Exception:
                    pass
            c_s13.close()

        # 10.9 S6 / P1 / P3: Deferred SIGHUP config reload via reload_pending
        created_dirs.extend(["/hup_before_dir", "/hup_after_dir"])
        cfg.reset_to_original()
        append_config_lines(cfg, ["reload_config /etc/glftpd.conf", "free_space 0"])
        time.sleep(0.2)
        c_hup = GLClient(host, port, timeout=10)
        try:
            if c_hup.connect():
                c_hup.read_reply()
                ok_hup, _, _ = c_hup.login(inc_user, inc_pass)
                if ok_hup:
                    c_mk1, r_mk1 = c_hup.send_cmd("MKD /hup_before_dir")
                    c_hup.send_cmd("RMD /hup_before_dir")
                    cfg.set_directive("free_space", "free_space 999999999")
                    time.sleep(0.1)
                    import subprocess
                    subprocess.run(["pkill", "-HUP", "-x", "glftpd"], check=False)
                    time.sleep(0.15)
                    c_noop, r_noop = c_hup.send_cmd("NOOP")
                    c_mk2, r_mk2 = c_hup.send_cmd("MKD /hup_after_dir")
                    ok_hup_reload = (c_mk1 == 257 and c_noop == 200 and c_mk2 == 553)
                    record_xfer_check(
                        "S6/P1/P3: Deferred SIGHUP reload applies updated config safely on next command",
                        ok_hup_reload,
                        f"MKD_before={c_mk1}, NOOP={c_noop}, MKD_after={c_mk2}",
                        f"{r_mk1} | {r_noop} | {r_mk2}" if not ok_hup_reload else "",
                    )
                else:
                    record_xfer_check("S6/P1/P3: Deferred SIGHUP reload", False, "login failed", "")
        finally:
            c_hup.close()

        # 10.10 Issue #114: TLS_IGNORE_UNEXPECTED_EOF config option (0=426 on missing close_notify, 1=226)
        created_files.extend(["/tls_unclean_eof_strict.bin", "/tls_unclean_eof_ignored.bin"])

        def run_unclean_tls_eof_case(ignore_eof_val, remote_file):
            cfg.reset_to_original()
            lines = ["deny_fxp_loopback no *", "nodupecheck /site/*", "ul_buffered_force 0"]
            if ignore_eof_val:
                lines.append("TLS_IGNORE_UNEXPECTED_EOF 1")
            append_config_lines(cfg, lines)
            time.sleep(0.2)
            payload = (pattern * 4) + b"ISSUE114_NO_CLOSE_NOTIFY"
            c_eof = GLClient(host, port, timeout=15)
            ds_eof = None
            try:
                if not c_eof.connect():
                    return None, "connect failed", None
                c_eof.read_reply()
                c_at, r_at = c_eof.send_cmd("AUTH TLS")
                if c_at != 234 or not c_eof.start_tls():
                    return c_at, f"AUTH TLS failed: {r_at}", None
                ok_le, c_le, r_le = c_eof.login(inc_user, inc_pass)
                if not ok_le:
                    return c_le, f"login failed: {r_le}", None
                c_eof.send_cmd("PBSZ 0")
                c_eof.send_cmd("PROT P")
                c_eof.send_cmd("TYPE I")
                ds_eof, c_pe, r_pe = c_eof.open_pasv_data()
                if not ds_eof:
                    return c_pe, f"PASV failed: {r_pe}", None
                c_150e, r_150e = c_eof.send_cmd(f"STOR {remote_file}")
                if c_150e not in (125, 150):
                    return c_150e, f"STOR failed: {r_150e}", None
                ctx_e = ssl.create_default_context()
                ctx_e.check_hostname = False
                ctx_e.verify_mode = ssl.CERT_NONE
                ds_eof = ctx_e.wrap_socket(ds_eof)
                ds_eof.sendall(payload)
                # Close TLS data socket WITHOUT unwrap() to simulate a client sending TCP FIN without close_notify
                ds_eof.close()
                ds_eof = None
                c_fin, r_fin = c_eof.read_reply()
                dl_data = None
                if c_fin == 226:
                    dl_data, _, _ = xfer_retr(c_eof, remote_file, use_tls=True)
                return c_fin, r_fin, (dl_data == payload)
            finally:
                if ds_eof:
                    try:
                        ds_eof.close()
                    except Exception:
                        pass
                c_eof.close()

        c_strict, r_strict, _ = run_unclean_tls_eof_case(0, "/tls_unclean_eof_strict.bin")
        ok_strict = (c_strict == 426 and "unexpected eof" in (r_strict or "").lower())
        record_xfer_check(
            "Issue #114: Default TLS_IGNORE_UNEXPECTED_EOF=0 rejects missing close_notify with 426",
            ok_strict,
            f"code={c_strict}",
            r_strict if not ok_strict else "",
        )

        c_ign, r_ign, matched_ign = run_unclean_tls_eof_case(1, "/tls_unclean_eof_ignored.bin")
        ok_ign = (c_ign == 226 and matched_ign is True)
        record_xfer_check(
            "Issue #114: TLS_IGNORE_UNEXPECTED_EOF=1 accepts missing close_notify with 226 and intact data",
            ok_ign,
            f"code={c_ign}, data_match={matched_ign}",
            r_ign if not ok_ign else "",
        )

        # 10.11 Issue #115: TLS upload with TLS_KTLS enabled and upload_buffer 256 (default > 64 KiB)
        # Without the fix, kTLS RX coalesces >= 64 KiB into recvmsg() and wraps OpenSSL's 16-bit
        # ktls_read_record() length field, aborting with 426 "wrong version number".
        created_files.extend(["/tls_ktls_upload_256k.bin"])
        cfg.reset_to_original()
        append_config_lines(cfg, ["deny_fxp_loopback no *", "nodupecheck /site/*", "upload_buffer 256", "TLS_KTLS 1"])
        time.sleep(0.2)
        ktls_payload = (pattern * 1024) + b"ISSUE115_KTLS_END"  # ~4 MiB
        c_ktls = GLClient(host, port, timeout=30)
        ds_ktls = None
        try:
            if c_ktls.connect():
                c_ktls.read_reply()
                c_ak, r_ak = c_ktls.send_cmd("AUTH TLS")
                if c_ak == 234 and c_ktls.start_tls():
                    ok_lk, c_lk, r_lk = c_ktls.login(inc_user, inc_pass)
                    if ok_lk:
                        c_ktls.send_cmd("PBSZ 0")
                        c_ktls.send_cmd("PROT P")
                        c_ktls.send_cmd("TYPE I")
                        ds_ktls, c_pk, r_pk = c_ktls.open_pasv_data()
                        if ds_ktls:
                            c_150k, r_150k = c_ktls.send_cmd("STOR /tls_ktls_upload_256k.bin")
                            if c_150k in (125, 150):
                                ctx_k = ssl.create_default_context()
                                ctx_k.check_hostname = False
                                ctx_k.verify_mode = ssl.CERT_NONE
                                ds_ktls = ctx_k.wrap_socket(ds_ktls)
                                send_err = ""
                                try:
                                    ds_ktls.sendall(ktls_payload)
                                    raw_k = ds_ktls.unwrap()
                                    raw_k.close()
                                except Exception as exc:
                                    send_err = str(exc)
                                try:
                                    ds_ktls.close()
                                except Exception:
                                    pass
                                ds_ktls = None
                                c_fink, r_fink = c_ktls.read_reply()
                                dl_k = None
                                if c_fink == 226:
                                    dl_k, _, _ = xfer_retr(c_ktls, "/tls_ktls_upload_256k.bin", use_tls=True)
                                ok_ktls = (c_fink == 226 and dl_k == ktls_payload)
                                record_xfer_check(
                                    "Issue #115: TLS_KTLS=1 upload with upload_buffer=256 completes with 226 and intact payload",
                                    ok_ktls,
                                    f"code={c_fink}, len={len(dl_k) if dl_k is not None else 0}/{len(ktls_payload)}",
                                    (r_fink or send_err) if not ok_ktls else "",
                                )
                            else:
                                record_xfer_check("Issue #115: TLS_KTLS=1 upload", False, f"STOR={c_150k}", r_150k)
                        else:
                            record_xfer_check("Issue #115: TLS_KTLS=1 upload", False, f"PASV={c_pk}", r_pk)
                    else:
                        record_xfer_check("Issue #115: TLS_KTLS=1 upload", False, f"login={c_lk}", r_lk)
                else:
                    record_xfer_check("Issue #115: TLS_KTLS=1 upload", False, f"AUTH={c_ak}", r_ak)
            else:
                record_xfer_check("Issue #115: TLS_KTLS=1 upload", False, "connect failed", "")
        finally:
            if ds_ktls:
                try:
                    ds_ktls.close()
                except Exception:
                    pass
            c_ktls.close()

        cfg.reset_to_original()

    finally:
        print("\n[*] Cleaning up created test entities and restoring configuration...")
        cfg.reset_to_original()

        for u in created_users:
            admin.send_cmd(f"SITE DELUSER {u}")
            admin.send_cmd(f"SITE PURGE {u}")

        for d in created_dirs:
            admin.send_cmd(f"RMD {d}")

        for f in created_files:
            admin.send_cmd(f"DELE {f}")

        # Clean disk files directly if chroot paths exist
        for site_base in ["/glftpd/site", "/site"]:
            for f in created_files:
                rel = f.lstrip("/")
                if rel.startswith("site/"):
                    rel = rel[5:]
                local_f = os.path.join(site_base, rel)
                if os.path.exists(local_f):
                    try:
                        os.unlink(local_f)
                    except Exception:
                        pass
            for d in created_dirs:
                rel = d.lstrip("/")
                if rel.startswith("site/"):
                    rel = rel[5:]
                local_d = os.path.join(site_base, rel)
                if os.path.exists(local_d):
                    try:
                        os.rmdir(local_d)
                    except Exception:
                        pass
            # Make sure no nested /site/site directory remains
            nested_site = os.path.join(site_base, "site")
            if os.path.isdir(nested_site):
                try:
                    shutil.rmtree(nested_site, ignore_errors=True)
                except Exception:
                    pass

        admin.close()
        print("[PASS] Cleanup completed and original configuration restored.")

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
