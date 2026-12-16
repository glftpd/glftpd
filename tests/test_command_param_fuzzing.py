#!/usr/bin/env python3
"""
Test Suite: Command Parameter Validation, Wraparound & Stateful Fuzzing

Verifies strict parameter parsing, state preservation/reset discipline, and crash
immunity across FTP protocol and SITE commands:
1. REST persistence across setup/query commands (PASV, EPSV, TYPE, MODE, STRU,
   ALLO, NOOP, SIZE, MDTM, PWD, SYST, FEAT) for both RETR and STOR resume, and
   explicit reset on transfer, ABOR, CWD, RNFR, and USER/PASS.
2. REST strict digits-only / LLONG_MAX validation: rejects negatives, signs,
   whitespace, non-digits, and >= 2^63 with 350 "Invalid restart point", prevents
   store() lseek < 0 assertion crash, and handles past-EOF RETR cleanly.
3. 32/64-bit integer wraparound and accept/reject boundaries across PBSZ, TYPE,
   STRU, MODE, ALLO, PROT, AUTH, SSCN, CEPR, PORT, EPRT, EPSV, SITE IDLE, and
   SITE CHMOD.
4. SITE CHANGE, SITE GRPCHANGE, SITE NUKE, and SITE XDUPE integer validation and
   wraparound resistance.
5. Stateful protocol sequences (RNFR/RNTO invalidation across intervening
   commands/syntax errors, PORT -> PASV data mode switch, MDTM epoch 1970).
6. Broad deterministic parameter fuzz matrix across control-channel RFC & SITE
   commands enforcing zero crashes/disconnects and semantic rejection invariants.
"""

import os
import sys
import time
import hashlib
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager


def _make_client(host, port, timeout=10, login_user="glftpd", login_pass="any"):
    cl = GLClient(host, port, timeout=timeout)
    if not cl.connect():
        print(f"    [WARN] connect({host}:{port}) failed")
        return None
    code, resp = cl.read_reply()
    if code != 220:
        print(f"    [WARN] banner failed: code={code} resp={resp!r}")
        cl.close()
        return None
    if login_user is not None:
        ok, code, resp = cl.login(login_user, login_pass)
        if not ok:
            print(f"    [WARN] login({login_user!r}) failed: code={code} resp={resp!r}")
            cl.close()
            return None
    return cl


def _upload_bytes(client, remote_path, data, rest_offset=None, pre_pasv_setup=None):
    """Upload payload optionally issuing REST (after PASV or before PASV)."""
    dsock, c_p, r_p = client.open_pasv_data()
    if not dsock:
        return False, c_p, f"PASV failed: {r_p}"
    if rest_offset is not None:
        cr, rr = client.send_cmd(f"REST {rest_offset}")
        if cr != 350:
            dsock.close()
            return False, cr, rr
    if pre_pasv_setup:
        for cmd in pre_pasv_setup:
            client.send_cmd(cmd)
    c1, r1 = client.send_cmd(f"STOR {remote_path}")
    if c1 not in (125, 150):
        dsock.close()
        return False, c1, r1
    try:
        dsock.sendall(data)
    finally:
        dsock.close()
    c2, r2 = client.read_reply()
    return (c2 == 226), c2, r2


def _download_bytes(client, remote_path, use_epsv=False, setup_cmds=None):
    """Run optional setup_cmds, open PASV/EPSV data socket, and RETR bytes."""
    if setup_cmds:
        for cmd in setup_cmds:
            client.send_cmd(cmd)
    dsock, c_p, r_p = client.open_epsv_data() if use_epsv else client.open_pasv_data()
    if not dsock:
        return None, c_p, f"Data open failed: {r_p}"
    c1, r1 = client.send_cmd(f"RETR {remote_path}")
    if c1 not in (125, 150):
        dsock.close()
        return None, c1, r1
    chunks = []
    try:
        while True:
            buf = dsock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
    finally:
        dsock.close()
    c2, r2 = client.read_reply()
    if c2 not in (226, 250):
        return None, c2, r2
    return b"".join(chunks), c2, r2


def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Command Parameter Validation, Wraparound & Stateful Fuzzing Suite")
    suite.log_header()

    cfg = ConfigManager()
    temp_files = [
        "/param_fuzz_rest.bin",
        "/param_fuzz_rest_up.bin",
        "/param_fuzz_after_neg_rest.bin",
        "/pfuzz_rn_a",
        "/pfuzz_rn_b",
        "/pfuzz_rn_c",
        "/param_fuzz_epoch.bin",
    ]
    temp_dirs = ["/pfuzz_nuke_dir"]
    temp_user = "pfuzz_u"
    temp_group = "pfuzz_g"

    def record(desc, ok, expected, got, resp=""):
        suite.tests_run += 1
        suite.test_cases.append((desc, ok, f"got={got}"))
        if ok:
            print(f"[PASS] {desc}: {got}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] {desc}: expected {expected}, got {got} ({(resp or '').strip()[:80]})")
            suite.failed_tests.append((desc, desc, expected, got, resp))

    def expect_code_range(client, cmd, allowed_codes, desc, substr=None, forbid_substr=None):
        c, r = client.send_cmd(cmd)
        rl = (r or "").lower()
        ok = c in allowed_codes if isinstance(allowed_codes, (tuple, list, set)) else (c == allowed_codes)
        if substr:
            ok = ok and (substr.lower() in rl)
        if forbid_substr:
            ok = ok and (forbid_substr.lower() not in rl)
        record(desc, ok, f"{allowed_codes} sub={substr!r} !={forbid_substr!r}", c, r)
        return c, r

    admin = _make_client(host, port)
    if not admin:
        print(f"[FAIL] Could not connect and login to {host}:{port}")
        return 1

    try:
        if cfg.is_available:
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
            cfg.set_directive("nodupecheck", "nodupecheck /site/*")
            cfg.set_directive("overwrite", "overwrite * *")
            cfg.set_directive("resume", "resume * *")
            time.sleep(0.2)

        # Refresh session after config update so config directives apply cleanly
        admin.close()
        admin = _make_client(host, port)
        if not admin:
            print("[FAIL] Could not reconnect after config update")
            return 1

        admin.send_cmd("SITE CHANGE glftpd flags +1ABCDEFGH")
        admin.send_cmd("TYPE I")

        payload = hashlib.sha256(b"glftpd-param-fuzz-seed").digest() * 2048  # 65536 bytes

        # -----------------------------------------------------------------
        print("\n--- 1. REST Persistence Across Setup/Query Commands & Reset Discipline ---")
        # -----------------------------------------------------------------
        ok_up, c_up, r_up = _upload_bytes(admin, "/param_fuzz_rest.bin", payload)
        record("Upload 64 KiB REST reference payload", ok_up, 226, c_up, r_up)

        # REST before PASV
        c_rest, r_rest = admin.send_cmd("REST 16384")
        dl1, c1, r1 = _download_bytes(admin, "/param_fuzz_rest.bin")
        record("REST 16384 before PASV preserves offset on RETR",
               c_rest == 350 and dl1 == payload[16384:],
               f"len={len(payload) - 16384}",
               f"code={c1}, len={len(dl1) if dl1 is not None else None}", r1)

        # REST before EPSV
        c_rest, _ = admin.send_cmd("REST 20000")
        dl2, c2, r2 = _download_bytes(admin, "/param_fuzz_rest.bin", use_epsv=True)
        record("REST 20000 before EPSV preserves offset on RETR",
               c_rest == 350 and dl2 == payload[20000:],
               f"len={len(payload) - 20000}",
               f"code={c2}, len={len(dl2) if dl2 is not None else None}", r2)

        # REST across TYPE/MODE/STRU/ALLO/NOOP/SIZE/MDTM/PWD/SYST/FEAT + PASV
        c_rest, _ = admin.send_cmd("REST 10000")
        setup_chain = [
            "TYPE I", "MODE S", "STRU F", "ALLO 65536", "NOOP",
            "SIZE /param_fuzz_rest.bin", "MDTM /param_fuzz_rest.bin",
            "PWD", "SYST", "FEAT",
        ]
        dl3, c3, r3 = _download_bytes(admin, "/param_fuzz_rest.bin", setup_cmds=setup_chain)
        record("REST 10000 preserved across TYPE/MODE/STRU/ALLO/NOOP/SIZE/MDTM/PWD/SYST/FEAT + PASV",
               c_rest == 350 and dl3 == payload[10000:],
               f"len={len(payload) - 10000}",
               f"code={c3}, len={len(dl3) if dl3 is not None else None}", r3)

        # Next RETR without REST returns full file (cleared after RETR)
        dl4, c4, r4 = _download_bytes(admin, "/param_fuzz_rest.bin")
        record("RETR resets restart_point for subsequent transfer",
               dl4 == payload, f"len={len(payload)}",
               f"code={c4}, len={len(dl4) if dl4 is not None else None}", r4)

        # STOR resume with REST before PASV
        ok_p1, c_p1, r_p1 = _upload_bytes(admin, "/param_fuzz_rest_up.bin", payload[:16384])
        c_sr, _ = admin.send_cmd("REST 16384")
        dsock, c_ps, r_ps = admin.open_pasv_data()
        ok_p2 = False
        if dsock and c_sr == 350:
            c_s1, r_s1 = admin.send_cmd("STOR /param_fuzz_rest_up.bin")
            if c_s1 in (125, 150):
                try:
                    dsock.sendall(payload[16384:])
                finally:
                    dsock.close()
                c_s2, r_s2 = admin.read_reply()
                ok_p2 = (c_s2 == 226)
            else:
                dsock.close()
        dl_up, c_du, r_du = _download_bytes(admin, "/param_fuzz_rest_up.bin")
        record("REST 16384 before PASV + STOR resumes without truncating prefix",
               ok_p1 and ok_p2 and dl_up == payload,
               "exact 64 KiB match",
               f"p1={c_p1}, p2={ok_p2}, len={len(dl_up) if dl_up is not None else None}", r_du)

        # REST cleared on CWD
        admin.send_cmd("REST 16384")
        admin.send_cmd("CWD /")
        dl_cwd, c_cwd, r_cwd = _download_bytes(admin, "/param_fuzz_rest.bin")
        record("CWD clears restart_point",
               dl_cwd == payload, f"len={len(payload)}",
               f"code={c_cwd}, len={len(dl_cwd) if dl_cwd is not None else None}", r_cwd)

        # REST cleared on ABOR after PASV
        admin.send_cmd("REST 16384")
        admin.send_cmd("PASV")
        expect_code_range(admin, "ABOR", 225, "ABOR after PASV returns 225", substr="abor")
        dl_ab, c_ab, r_ab = _download_bytes(admin, "/param_fuzz_rest.bin")
        record("ABOR clears restart_point and closes passive listener",
               dl_ab == payload, f"len={len(payload)}",
               f"code={c_ab}, len={len(dl_ab) if dl_ab is not None else None}", r_ab)

        # Pre-login REST 100 cleared on USER/PASS
        c_pre = _make_client(host, port, login_user=None)
        if c_pre:
            expect_code_range(c_pre, "REST 100", 350, "Pre-login REST 100 still allowed (350)", substr="restarting")
            ok_pl, _, _ = c_pre.login("glftpd", "any")
            dl_pl, c_pl, r_pl = _download_bytes(c_pre, "/param_fuzz_rest.bin") if ok_pl else (None, None, "login failed")
            record("USER/PASS resets pre-login restart_point",
                   ok_pl and dl_pl == payload, f"len={len(payload)}",
                   f"code={c_pl}, len={len(dl_pl) if dl_pl is not None else None}", r_pl)
            c_pre.send_cmd("QUIT")
            c_pre.close()
        else:
            record("Pre-login REST client connect", False, "connected", None)

        # -----------------------------------------------------------------
        print("\n--- 2. REST Strict Validation, Past-EOF RETR & No-Crash STOR Follow-Up ---")
        # -----------------------------------------------------------------
        for valid_rp in ("0", "1", "4096", "4294967296", "9223372036854775807"):
            expect_code_range(admin, f"REST {valid_rp}", 350,
                              f"REST {valid_rp} accepted", substr=f"restarting at {valid_rp}")

        invalid_rest_vals = [
            "-1", "-2147483648", "-9223372036854775808",
            "+100", "+0", " 100", "100 ", "100abc", "abc", "0x10",
            "9223372036854775808", "18446744073709551615",
            "18446744073709551616", "99999999999999999999999999999999999999",
        ]
        for bad_rp in invalid_rest_vals:
            expect_code_range(admin, f"REST {bad_rp}", 350,
                              f"REST {bad_rp!r} rejected as invalid",
                              substr="invalid", forbid_substr="restarting at")

        expect_code_range(admin, "REST", 500, "REST with missing argument returns 500")

        # Invalid REST must reset prior restart_point (1000 -> -1 -> 0) and not crash STOR!
        admin.send_cmd("REST 1000")
        expect_code_range(admin, "REST -1", 350, "REST -1 after REST 1000 rejected",
                          substr="invalid", forbid_substr="restarting at")
        small_4k = payload[:4096]
        ok_neg_st, c_ns, r_ns = _upload_bytes(admin, "/param_fuzz_after_neg_rest.bin", small_4k)
        dl_neg_st, _, _ = _download_bytes(admin, "/param_fuzz_after_neg_rest.bin") if ok_neg_st else (None, None, "")
        record("REST -1 + STOR does not crash and writes at offset 0",
               ok_neg_st and dl_neg_st == small_4k,
               "226 + exact 4 KiB", f"code={c_ns}, len={len(dl_neg_st) if dl_neg_st is not None else None}", r_ns)

        # Past-EOF RETR must complete cleanly with 0 bytes (not 426)
        admin.send_cmd("REST 100000")
        dl_eof, c_eof, r_eof = _download_bytes(admin, "/param_fuzz_rest.bin")
        record("REST 100000 (> filesize) + RETR transfers 0 bytes cleanly",
               dl_eof == b"" and c_eof in (226, 250),
               "0 bytes + 226", f"code={c_eof}, len={len(dl_eof) if dl_eof is not None else None}", r_eof)

        # REST > 0 on non-existent STOR target must be rejected with 553 (no sparse NUL-padded file)
        admin.send_cmd("REST 1000")
        c_rn, r_rn = admin.send_cmd("STOR /param_fuzz_nonexistent_rest.bin")
        record("REST 1000 + STOR on non-existent file rejected with 553",
               c_rn == 553, 553, c_rn, r_rn)
        c_sz_rn, r_sz_rn = admin.send_cmd("SIZE /param_fuzz_nonexistent_rest.bin")
        record("Rejected REST STOR did not create sparse file",
               c_sz_rn == 550, 550, c_sz_rn, r_sz_rn)

        # REST > filesize on existing STOR target must be rejected with 553 and preserve file
        admin.send_cmd("REST 100000")
        c_re, r_re = admin.send_cmd("STOR /param_fuzz_rest.bin")
        record("REST 100000 (> filesize) + STOR rejected with 553",
               c_re == 553, 553, c_re, r_re)
        dl_intact, c_intact, r_intact = _download_bytes(admin, "/param_fuzz_rest.bin")
        record("Existing file remains intact after rejected past-EOF REST STOR",
               dl_intact == payload, f"len={len(payload)}",
               f"code={c_intact}, len={len(dl_intact) if dl_intact is not None else None}", r_intact)

        # -----------------------------------------------------------------
        print("\n--- 3. Wraparound & Accept/Reject Matrix Across RFC Commands ---")
        # -----------------------------------------------------------------
        # PBSZ
        expect_code_range(admin, "PBSZ 0", 200, "PBSZ 0 accepted (200)")
        for bad_pbsz in ("1", "1024", "-1", "2147483647", "2147483648", "4294967296",
                         "4294967297", "8589934592", "99999999999999999999", "abc", "", "0 extra"):
            cmd = f"PBSZ {bad_pbsz}".rstrip() if bad_pbsz != "" else "PBSZ"
            expect_code_range(admin, cmd, (500, 501, 504), f"{cmd} rejected with 5xx")

        # TYPE
        for good_type in ("A", "A N", "I", "L", "L 8", "L8"):
            expect_code_range(admin, f"TYPE {good_type}", 200, f"TYPE {good_type} accepted (200)")
        for bad_type in ("E", "E N", "A T", "A C", "L 0", "L 7", "L 9", "L 16", "L -8",
                         "L 4294967304", "L 8589934600", "L 99999999999999999999", "X", "", "I extra"):
            cmd = f"TYPE {bad_type}".rstrip() if bad_type != "" else "TYPE"
            expect_code_range(admin, cmd, (500, 501, 504), f"{cmd} rejected with 5xx")
        admin.send_cmd("TYPE I")

        # STRU & MODE
        expect_code_range(admin, "STRU F", 200, "STRU F accepted (200)")
        for bad_stru in ("R", "P", "X", "0", "", "F extra"):
            cmd = f"STRU {bad_stru}".rstrip() if bad_stru != "" else "STRU"
            expect_code_range(admin, cmd, (500, 504), f"{cmd} rejected with 5xx")

        expect_code_range(admin, "MODE S", 200, "MODE S accepted (200)")
        for bad_mode in ("B", "C", "X", "0", "", "S extra"):
            cmd = f"MODE {bad_mode}".rstrip() if bad_mode != "" else "MODE"
            expect_code_range(admin, cmd, (500, 502), f"{cmd} rejected with 5xx")

        # ALLO
        for good_allo in ("0", "1024", "2147483647", "1024 R 512"):
            expect_code_range(admin, f"ALLO {good_allo}", 202, f"ALLO {good_allo} accepted (202)")
        for bad_allo in ("-1", "2147483648", "4294967296", "99999999999999999999",
                         "1024 R 4294967296", "abc", ""):
            cmd = f"ALLO {bad_allo}".rstrip() if bad_allo != "" else "ALLO"
            expect_code_range(admin, cmd, (500, 501), f"{cmd} rejected with 5xx")

        # PROT / AUTH / SSCN / CEPR
        for good_prot in ("P", "p", "c", "C"):
            expect_code_range(admin, f"PROT {good_prot}", 200, f"PROT {good_prot} accepted (200)")
        for bad_prot in ("S", "E", "X", "0", "CC", ""):
            cmd = f"PROT {bad_prot}".rstrip() if bad_prot != "" else "PROT"
            expect_code_range(admin, cmd, (500, 504), f"{cmd} rejected with 5xx")

        for bad_auth in ("FOO", "GSSAPI", "123", ""):
            cmd = f"AUTH {bad_auth}".rstrip() if bad_auth != "" else "AUTH"
            expect_code_range(admin, cmd, (500, 504), f"{cmd} rejected with 5xx")

        for good_flag_cmd in ("SSCN", "SSCN ON", "SSCN OFF", "CEPR", "CEPR ON", "CEPR OFF"):
            expect_code_range(admin, good_flag_cmd, 200, f"{good_flag_cmd} accepted (200)")
        for bad_flag_cmd in ("SSCN MAYBE", "SSCN 1", "SSCN ON extra", "CEPR MAYBE", "CEPR 1", "CEPR ON extra"):
            expect_code_range(admin, bad_flag_cmd, 504, f"{bad_flag_cmd} rejected (504)")

        # PORT (non-private/non-loopback 8.8.8.8 avoids SSRF rules while validating syntax & range)
        expect_code_range(admin, "PORT 8,8,8,8,16,0", 200, "PORT valid 8.8.8.8:4096 accepted (200)")
        for bad_port in (
            "256,0,0,1,16,0", "1,2,3,256,16,0", "8,8,8,8,256,0", "8,8,8,8,0,256",
            "8,8,8,8,0,4000", "8,8,8,8,4294967312,0", "8,8,8,8,16,4294967296",
            "4294967304,8,8,8,16,0", "99999999999999999999,0,0,1,16,0",
            "-1,0,0,1,16,0", "8,8,8,8,0,0", "8,8,8,8,0,80",
            "1,2,3,4,5", "1,2,3,4,5,6,7", "abc", ""
        ):
            cmd = f"PORT {bad_port}".rstrip() if bad_port != "" else "PORT"
            expect_code_range(admin, cmd, (500, 501), f"{cmd} rejected with 500/501")

        # EPRT
        expect_code_range(admin, "EPRT |1|8.8.8.8|4096|", 200, "EPRT valid IPv4 port 4096 accepted (200)")
        for bad_eprt, codes in (
            ("|0|8.8.8.8|4000|", 522),
            ("|3|8.8.8.8|4000|", 522),
            ("|4294967297|8.8.8.8|4000|", 522),
            ("|4294967298|2001:db8::1|4000|", 522),
            ("|1|8.8.8.8|0|", 501),
            ("|1|8.8.8.8|-1|", 501),
            ("|1|8.8.8.8|+4000|", 501),
            ("|1|8.8.8.8|65536|", 501),
            ("|1|8.8.8.8|4294971296|", 501),
            ("|1|8.8.8.8|99999999999999999999|", 501),
            ("|1|8.8.8.8|4000|extra", 501),
            ("|1|8.8.8.8|4000", 501),
            ("|1||4000|", 501),
            ("|2|8.8.8.8|4000|", 501),
            ("|1|8.8.8.8|80|", 500),
            ("||||", 522),
            ("", 500),
        ):
            cmd = f"EPRT {bad_eprt}" if bad_eprt else "EPRT"
            expect_code_range(admin, cmd, codes, f"{cmd} rejected ({codes})")

        # Reset passive mode on main session after PORT/EPRT tests
        admin.send_cmd("PASV")
        admin.send_cmd("ABOR")

        # EPSV (separate session so EPSV ALL doesn't lock out admin)
        c_epsv = _make_client(host, port)
        if c_epsv:
            expect_code_range(c_epsv, "EPSV", 229, "EPSV bare returns 229")
            expect_code_range(c_epsv, "EPSV 1", 229, "EPSV 1 returns 229")
            for bad_ep in ("0", "3", "-1", "4294967297", "10", "ALL2", "abc"):
                expect_code_range(c_epsv, f"EPSV {bad_ep}", 522, f"EPSV {bad_ep} returns 522")
            expect_code_range(c_epsv, "EPSV ALL", 200, "EPSV ALL returns 200")
            expect_code_range(c_epsv, "PASV", 503, "PASV rejected after EPSV ALL (503)")
            c_epsv.send_cmd("QUIT")
            c_epsv.close()
        else:
            record("EPSV client connect", False, "connected", None)

        # SITE IDLE
        expect_code_range(admin, "SITE IDLE", 200, "SITE IDLE query returns 200")
        expect_code_range(admin, "SITE IDLE 1", 200, "SITE IDLE 1 accepted (200)")
        expect_code_range(admin, "SITE IDLE 300", 200, "SITE IDLE 300 accepted (200)")
        for bad_idle in ("0", "-1", "9999999", "4294967396", "4294967297", "99999999999999999999", "abc"):
            expect_code_range(admin, f"SITE IDLE {bad_idle}", (500, 501), f"SITE IDLE {bad_idle} rejected with 500/501")

        # SITE CHMOD
        for good_mode in ("644", "0644", "0777", "0644"):
            expect_code_range(admin, f"SITE CHMOD {good_mode} /param_fuzz_rest.bin", 200,
                              f"SITE CHMOD {good_mode} accepted (200)")
        for bad_chmod in ("888", "778", "1000", "7777", "1000000000",
                          "4294967940", "99999999999999999999", "-644", "abc"):
            expect_code_range(admin, f"SITE CHMOD {bad_chmod} /param_fuzz_rest.bin", (500, 501),
                              f"SITE CHMOD {bad_chmod} rejected with 500/501")

        # -----------------------------------------------------------------
        print("\n--- 4. SITE CHANGE, SITE NUKE & SITE XDUPE Wraparound Hardening ---")
        # -----------------------------------------------------------------
        admin.send_cmd(f"SITE DELUSER {temp_user}")
        admin.send_cmd(f"SITE PURGE {temp_user}")
        expect_code_range(admin, f"SITE ADDUSER {temp_user} pfuzzPass1 *@127.0.0.1", 200,
                          f"Create temp user {temp_user}")

        valid_changes = [
            ("ratio 3", "command successful"),
            ("max_sim_up 2", "command successful"),
            ("max_sim_down -1", "command successful"),
            ("timeframe 0 23", "command successful"),
            ("num_logins 5 2", "command successful"),
            ("time_limit 120", "command successful"),
            ("idle_time -1", "command successful"),
            ("idle_time 600", "command successful"),
        ]
        for args, exp in valid_changes:
            expect_code_range(admin, f"SITE CHANGE {temp_user} {args}", 200,
                              f"SITE CHANGE {args} accepted", substr=exp)

        expect_code_range(admin, f"SITE CHANGE {temp_user} tagline {'T' * 100}", 200,
                          "SITE CHANGE tagline 100 chars rejected cleanly without ASSERT",
                          substr="out of range", forbid_substr="command successful")
        expect_code_range(admin, f"SITE CHANGE {temp_user} startup_dir /{'d' * 100}", 200,
                          "SITE CHANGE startup_dir 101 chars rejected cleanly without ASSERT",
                          substr="out of range", forbid_substr="command successful")
        expect_code_range(admin, f"SITE CHANGE {temp_user} comment {'C' * 100}", 200,
                          "SITE CHANGE comment 100 chars rejected cleanly without ASSERT",
                          substr="out of range", forbid_substr="command successful")
        expect_code_range(admin, f"SITE GINFO {'G' * 30}", 200,
                          "SITE GINFO 30 chars rejected cleanly without ASSERT", substr="not a valid group")
        expect_code_range(admin, f"SITE GINFO {'G' * 400}", 200,
                          "SITE GINFO 400 chars rejected cleanly without ASSERT", substr="not a valid group")

        invalid_changes = [
            ("ratio -1", "out of range"),
            ("ratio 10", "out of range"),
            ("ratio 4294967297", "out of range"),
            ("ratio abc", "out of range"),
            ("max_sim_up -2", "out of range"),
            ("max_sim_up 30001", "out of range"),
            ("max_sim_up 4294967296", "out of range"),
            ("max_sim_up abc", "out of range"),
            ("max_sim_down 4294967296", "out of range"),
            ("timeframe 24 0", "invalid hour"),
            ("timeframe -1 12", "invalid hour"),
            ("timeframe 4294967296 17", "invalid hour"),
            ("timeframe 9 17 99", "invalid hour"),
            ("timeframe abc 12", "invalid hour"),
            ("num_logins -1 0", "out of range"),
            ("num_logins 4294967296 1", "out of range"),
            ("num_logins 1 2 3", "out of range"),
            ("time_limit -1", "out of range"),
            ("time_limit 4294967296", "out of range"),
            ("time_limit abc", "out of range"),
            ("idle_time -2", "out of range"),
            ("idle_time 2147483648", "out of range"),
            ("idle_time 4294967296", "out of range"),
            ("idle_time not_a_num", "out of range"),
        ]
        for args, exp in invalid_changes:
            expect_code_range(admin, f"SITE CHANGE {temp_user} {args}", 200,
                              f"SITE CHANGE {args} rejected", substr=exp, forbid_substr="command successful")

        # SITE NUKE wraparound rejection
        expect_code_range(admin, "MKD /pfuzz_nuke_dir", 257, "Create /pfuzz_nuke_dir for nuke wraparound test")
        expect_code_range(admin, "SITE NUKE /pfuzz_nuke_dir 4294967299 wraparound", 200,
                          "SITE NUKE factor 4294967299 rejected without wraparound", substr="invalid nuke factor")
        expect_code_range(admin, "SITE NUKE /pfuzz_nuke_dir 99999999999999999999 wraparound", 200,
                          "SITE NUKE factor overflow rejected", substr="invalid nuke factor")
        expect_code_range(admin, "SITE NUKE /pfuzz_nuke_dir -1 negfactor", 200,
                          "SITE NUKE negative factor rejected", substr="must be a number")
        expect_code_range(admin, "CWD /pfuzz_nuke_dir", 250, "Unnuked directory still exists")
        admin.send_cmd("CWD /")
        admin.send_cmd("RMD /pfuzz_nuke_dir")

        # SITE XDUPE wraparound clamp
        expect_code_range(admin, "SITE XDUPE 4294967296", 200,
                          "SITE XDUPE 4294967296 clamps to mode 3 instead of wrapping to 0",
                          substr="mode 3")
        expect_code_range(admin, "SITE XDUPE 0", 200, "Reset SITE XDUPE 0", substr="disabled")

        # SITE GRPCHANGE integer validation & wraparound rejection
        admin.send_cmd(f"SITE GRPDEL {temp_group}")
        expect_code_range(admin, f"SITE GRPADD {temp_group} Fuzz Group", 200,
                          f"Create temp group {temp_group}")
        for gfld in ("slots", "leech_slots", "allot_slots", "max_logins"):
            expect_code_range(admin, f"SITE GRPCHANGE {temp_group} {gfld} 4294967297", 200,
                              f"SITE GRPCHANGE {gfld} 4294967297 rejected", substr="out of range")
            expect_code_range(admin, f"SITE GRPCHANGE {temp_group} {gfld} not_a_num", 200,
                              f"SITE GRPCHANGE {gfld} not_a_num rejected", substr="out of range")
        expect_code_range(admin, f"SITE GRPCHANGE {temp_group} slots 10", 200,
                          "SITE GRPCHANGE slots 10 accepted", substr="command successful")

        # -----------------------------------------------------------------
        print("\n--- 5. Stateful Protocol Sequences & MDTM Epoch 1970 ---")
        # -----------------------------------------------------------------
        _upload_bytes(admin, "/pfuzz_rn_a", b"rn_a\n")
        _upload_bytes(admin, "/pfuzz_rn_b", b"rn_b\n")

        for seq_cmd in ("NOOP", "REST 10", "PASV", "BOGUSCMD_XYZ"):
            expect_code_range(admin, "RNFR /pfuzz_rn_a", 350, f"RNFR before {seq_cmd} accepted (350)")
            admin.send_cmd(seq_cmd)
            if seq_cmd == "PASV":
                admin.send_cmd("ABOR")
            expect_code_range(admin, "RNTO /pfuzz_rn_c", 503,
                              f"RNFR -> {seq_cmd} -> RNTO invalidated (503)")

        # Sequential RNFR replaces previous fromname cleanly
        expect_code_range(admin, "RNFR /pfuzz_rn_a", 350, "First RNFR /pfuzz_rn_a (350)")
        expect_code_range(admin, "RNFR /pfuzz_rn_b", 350, "Second RNFR /pfuzz_rn_b (350)")
        expect_code_range(admin, "RNTO /pfuzz_rn_c", 250, "RNTO renames second RNFR target (250)")
        expect_code_range(admin, "SIZE /pfuzz_rn_a", 213, "First RNFR target /pfuzz_rn_a left intact (213)")
        expect_code_range(admin, "SIZE /pfuzz_rn_c", 213, "Second target /pfuzz_rn_c exists (213)")

        # Switching PORT -> PASV must reset usedefault = MODE_PASSIVE
        expect_code_range(admin, "PORT 8,8,8,8,16,0", 200, "Set active PORT 8.8.8.8:4096 before PASV")
        dl_sw, c_sw, r_sw = _download_bytes(admin, "/param_fuzz_rest.bin")
        record("PORT -> PASV -> RETR uses passive channel instead of stale PORT",
               dl_sw == payload and c_sw in (226, 250),
               f"len={len(payload)} + 226",
               f"code={c_sw}, len={len(dl_sw) if dl_sw is not None else None}", r_sw)

        # MDTM 1970 century check
        if os.path.isdir("/glftpd/site"):
            _upload_bytes(admin, "/param_fuzz_epoch.bin", b"epoch\n")
            epoch_disk = "/glftpd/site/param_fuzz_epoch.bin"
            if os.path.exists(epoch_disk):
                os.utime(epoch_disk, (0, 0))
                expect_code_range(admin, "MDTM /param_fuzz_epoch.bin", 213,
                                  "MDTM on epoch 0 returns 1970 (not 2070)",
                                  substr="19700101000000", forbid_substr="2070")

        # -----------------------------------------------------------------
        print("\n--- 6. Broad Deterministic Control-Command Parameter Fuzz Matrix ---")
        # -----------------------------------------------------------------
        hostile_args = [
            "", "-1", "0", "1", "255", "256", "65536",
            "2147483647", "-2147483648", "4294967295", "4294967296", "4294967297",
            "9223372036854775807", "9223372036854775808", "18446744073709551615",
            "999999999999999999999999999999", "0x10", "+1", "100abc",
            "%s%n%p", "../" * 10, "A" * 400,
        ]
        control_cmds = [
            "NOOP", "REST", "ALLO", "PBSZ", "PROT", "TYPE", "STRU", "MODE",
            "SSCN", "CEPR", "PORT", "EPRT", "EPSV", "AUTH",
            "SIZE", "MDTM", "PWD", "CWD", "STAT", "HELP", "SYST", "FEAT",
            "ABOR",
            "SITE IDLE", "SITE CHMOD", "SITE NUKE", "SITE WHO", "SITE SWHO", "SITE STAT",
            "SITE STATS", "SITE TRAFFIC", "SITE USER", "SITE USERS",
            "SITE GRP", "SITE GROUPS", "SITE GINFO", "SITE DUPE", "SITE FDUPE",
            "SITE SEARCH", "SITE NEW", "SITE NUKES", "SITE UNNUKES",
            "SITE NUKETOP", "SITE SYSLOG", "SITE ERRLOG", "SITE REQLOG",
            "SITE LOGINS", "SITE SEEN", "SITE LASTON", "SITE ALUP", "SITE ALDN",
            "SITE WKUP", "SITE WKDN", "SITE DAYUP", "SITE DAYDN",
            "SITE MONTHUP", "SITE MONTHDN", "SITE XDUPE", "SITE TIME",
            "SITE VERS", "SITE HELP", "SITE ALIAS", "SITE CDPATH",
        ]
        safe_path_cmds = ["MKD", "RMD", "DELE", "RNFR", "RNTO"]

        fuzz_total = 0
        fuzz_failures = []
        raw_probes = [
            b"\x01\x07\x1b[31m",
            b"\x80\x81\xfe",
        ]

        for base_cmd in control_cmds + safe_path_cmds:
            for arg in hostile_args:
                if base_cmd in safe_path_cmds:
                    cmdline = f"{base_cmd} /pfuzz_no_such_dir/{arg}"
                elif base_cmd == "SITE CHMOD":
                    cmdline = f"SITE CHMOD {arg} /pfuzz_no_such_file".strip() if arg else "SITE CHMOD"
                elif base_cmd == "SITE NUKE":
                    cmdline = f"SITE NUKE /pfuzz_no_such_dir {arg} reason" if arg else "SITE NUKE /pfuzz_no_such_dir"
                else:
                    cmdline = f"{base_cmd} {arg}" if arg != "" else base_cmd

                c, r = admin.send_cmd(cmdline)
                fuzz_total += 1
                rl = (r or "").lower()

                if c is None or not (100 <= c <= 599):
                    fuzz_failures.append((cmdline[:60], f"disconnect/bad code {c}: {r}"))
                elif base_cmd == "REST" and "restarting at" in rl and not (arg.isdigit() and int(arg) <= 9223372036854775807):
                    fuzz_failures.append((cmdline[:60], f"invalid REST accepted: {r}"))
                elif base_cmd == "PBSZ" and c == 200 and arg != "0":
                    fuzz_failures.append((cmdline[:60], f"non-zero PBSZ accepted: {r}"))
                elif base_cmd in ("PORT", "EPRT", "AUTH") and c == 200:
                    fuzz_failures.append((cmdline[:60], f"hostile {base_cmd} accepted: {r}"))
                elif base_cmd == "EPSV" and c == 229 and arg not in ("", "1"):
                    fuzz_failures.append((cmdline[:60], f"invalid EPSV accepted: {r}"))
                elif base_cmd == "EPSV" and c == 229:
                    admin.send_cmd("ABOR")
                elif base_cmd == "SITE IDLE" and c == 200 and not (arg == "" or (arg.isdigit() and 1 <= int(arg) <= 7200)):
                    fuzz_failures.append((cmdline[:60], f"out-of-range SITE IDLE accepted: {r}"))
                elif base_cmd == "CWD":
                    admin.send_cmd("CWD /")

            for raw in raw_probes:
                prefix = f"{base_cmd} /pfuzz_no_such_dir/".encode("ascii") if base_cmd in safe_path_cmds else f"{base_cmd} ".encode("ascii")
                c, r = admin.send_raw(prefix + raw + b"\r\n")
                fuzz_total += 1
                if c is None or not (100 <= c <= 599):
                    fuzz_failures.append((f"{base_cmd} <raw>", f"disconnect/bad code {c}: {r}"))

        # Restore clean session state after fuzz matrix
        admin.send_cmd("CWD /")
        admin.send_cmd("SITE IDLE 900")
        admin.send_cmd("REST 0")
        admin.send_cmd("TYPE I")
        admin.send_cmd("PROT C")
        admin.send_cmd("CEPR OFF")
        admin.send_cmd("SSCN OFF")
        admin.send_cmd("SITE XDUPE 0")
        admin.send_cmd("PASV")
        admin.send_cmd("ABOR")

        record(f"Deterministic parameter fuzz matrix ({fuzz_total} probes across RFC & SITE commands)",
               len(fuzz_failures) == 0,
               "0 failures",
               f"{fuzz_total - len(fuzz_failures)}/{fuzz_total} safe" + (f", first_err={fuzz_failures[0]}" if fuzz_failures else ""))

        expect_code_range(admin, "NOOP", 200, "Session healthy after full parameter fuzz matrix (200)")

    finally:
        try:
            admin.send_cmd("CWD /")
            for rp in temp_files:
                admin.send_cmd(f"DELE {rp}")
                disk_p = os.path.join("/glftpd/site", rp.lstrip("/"))
                if os.path.exists(disk_p):
                    try:
                        os.unlink(disk_p)
                    except Exception:
                        pass
            for dp in temp_dirs:
                admin.send_cmd(f"RMD {dp}")
            admin.send_cmd(f"SITE DELUSER {temp_user}")
            admin.send_cmd(f"SITE PURGE {temp_user}")
            admin.send_cmd(f"SITE GRPDEL {temp_group}")
            admin.send_cmd("QUIT")
        except Exception:
            pass
        admin.close()
        if cfg.is_available:
            cfg.reset_to_original()

    return 0 if suite.summary() else 1


if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
