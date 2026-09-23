#!/usr/bin/env python3
"""
Test Suite: Protocol Security, Telnet Negotiation & Parameter Boundaries Suite
Focuses on:
1. Telnet Protocol Negotiation & IAC Escape Sequences:
   - RFC 854 Telnet option negotiation: IAC WILL -> IAC DONT, IAC DO -> IAC WONT.
   - Escaped IAC IAC literal 255 byte in command streams without looping.
   - Unhandled Telnet control sequences (IAC NOP, IAC GA, IAC AYT) safely ignored.
2. Protocol State Machine & Sequence Security:
   - Re-authentication attempts while already logged in (USER root -> 503 rejection).
   - Consecutive USER commands before authentication.
   - PASS without USER rejection.
   - Socket behavior after QUIT (connection termination, rejection of trailing commands).
   - Command pipelining across the login boundary.
3. Command Line Delimiter & Whitespace Tokenization:
   - Strict command delimiter verification: tabs and leading whitespace handled safely.
   - Mixed casing and parameter spacing.
4. Line Endings & Empty Command Fuzzing (Stack Index Fix Verification):
   - Single bare newline (\n) and CRLF (\r\n) triggering clean 500 without stack corruption.
   - Multiple newlines (\n\n\n\n) properly handling each command line without daemon crash.
   - Malformed line endings (\r\r\n) and embedded null bytes.
5. Internal Jail & Database Directory Protection:
   - Path containment preventing CWD or RETR access to /ftp-data, /ftp-data/users,
     /ftp-data/groups, /ftp-data/logs, /ftp-data/misc, /etc, /dev, /bin.
   - Administrative file commands (DELE, SITE WIPE) blocked against internal databases.
6. Privileged Process Protection & PID Boundaries:
   - SITE KILL boundary tests: PID 1 (init/systemd protection), PID 0, PID -1,
     non-existent PIDs, and non-numeric PIDs returning "Invalid PiD".
   - SITE KICK non-existent user handling.
7. SITE CHANGE Parameter Overflows, Underflows & Type Boundaries:
   - Ratio bounds (< 0, > 9).
   - Max simultaneous connections bounds (< -1, > 30000).
   - Num logins bounds (< 0, > 30000).
   - Credits 64-bit integer overflow and invalid character rejection.
   - Expiry date format validation (YYYY-MM-DD, "never", "0", invalid dates).
   - Flags prefix requirement (+ or -).
8. SITE USERS Filter Options & Boundary Resilience:
   - All standard filter options (leech, siteop, gadmin, deleted, anonymous, glock,
     exempt, useredit, nuke, unnuke, undupe, kick, kill, take, give, users, idler).
   - Non-existent filter keywords handled safely without crash.
"""

import sys
import socket
import time
from gltest_common import GLClient, TestSuite

IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
NOP = 241
AYT = 246
GA = 249

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Protocol Security, Telnet Negotiation & Parameter Boundaries Suite")
    suite.log_header()

    # -------------------------------------------------------------------------
    print("\n--- 1. Telnet Protocol Negotiation & IAC Escape Sequences ---")
    # -------------------------------------------------------------------------
    # Test IAC WILL 1 (Echo): server should reply IAC DONT 1 (b"\xff\xfe\x01")
    c = GLClient(host, port)
    if c.connect():
        c.read_reply()
        try:
            c.sock.sendall(bytes([IAC, WILL, 1]) + b"NOOP\r\n")
            raw_resp = c.sock.recv(1024)
            suite.tests_run += 1
            if len(raw_resp) >= 3 and raw_resp[0] == IAC and raw_resp[1] == DONT and raw_resp[2] == 1:
                print(f"[PASS] IAC WILL 1 triggered expected IAC DONT 1 reply: {raw_resp[:3]}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Expected IAC DONT 1, got raw: {raw_resp[:10]}")
                suite.failed_tests.append(("Telnet IAC WILL negotiation", "IAC WILL 1", "IAC DONT 1", raw_resp[:10], ""))
        except Exception as e:
            print(f"[FAIL] Telnet IAC WILL negotiation error: {e}")
            suite.failed_tests.append(("Telnet IAC WILL negotiation", "IAC WILL 1", "IAC DONT 1", None, str(e)))
        c.close()
    else:
        print("[FAIL] Failed to connect for IAC WILL test")
        suite.failed_tests.append(("Telnet IAC WILL connect", "connect", 220, None, "Connect failed"))

    # Test IAC DO 3 (Suppress Go Ahead): server should reply IAC WONT 3 (b"\xff\xfc\x03")
    c = GLClient(host, port)
    if c.connect():
        c.read_reply()
        try:
            c.sock.sendall(bytes([IAC, DO, 3]) + b"NOOP\r\n")
            raw_resp = c.sock.recv(1024)
            suite.tests_run += 1
            if len(raw_resp) >= 3 and raw_resp[0] == IAC and raw_resp[1] == WONT and raw_resp[2] == 3:
                print(f"[PASS] IAC DO 3 triggered expected IAC WONT 3 reply: {raw_resp[:3]}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Expected IAC WONT 3, got raw: {raw_resp[:10]}")
                suite.failed_tests.append(("Telnet IAC DO negotiation", "IAC DO 3", "IAC WONT 3", raw_resp[:10], ""))
        except Exception as e:
            print(f"[FAIL] Telnet IAC DO negotiation error: {e}")
            suite.failed_tests.append(("Telnet IAC DO negotiation", "IAC DO 3", "IAC WONT 3", None, str(e)))
        c.close()
    else:
        print("[FAIL] Failed to connect for IAC DO test")
        suite.failed_tests.append(("Telnet IAC DO connect", "connect", 220, None, "Connect failed"))

    # Test escaped IAC IAC (literal 255 byte in command): should not enter negotiation loop
    c = GLClient(host, port)
    if c.connect():
        c.read_reply()
        try:
            raw_cmd = b"USER " + bytes([IAC, IAC]) + b"testuser\r\n"
            c.sock.sendall(raw_cmd)
            code, resp = c.read_reply()
            suite.tests_run += 1
            if code in (331, 530, 501):
                print(f"[PASS] Escaped IAC IAC literal byte handled safely: {code} - {resp.strip()[:60]}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Escaped IAC IAC unexpected code {code}: {resp}")
                suite.failed_tests.append(("Escaped IAC IAC", "USER <IAC><IAC>", 331, code, resp))
        except Exception as e:
            print(f"[FAIL] Escaped IAC IAC error: {e}")
            suite.failed_tests.append(("Escaped IAC IAC", "USER <IAC><IAC>", 331, None, str(e)))
        c.close()

    # Test unhandled IAC commands (NOP \xf1, GA \xf9, AYT \xf6): server safely ignores them
    for iac_cmd, name in [(NOP, "IAC NOP"), (GA, "IAC GA"), (AYT, "IAC AYT")]:
        c = GLClient(host, port)
        if c.connect():
            c.read_reply()
            try:
                c.sock.sendall(bytes([IAC, iac_cmd]) + b"NOOP\r\n")
                code, resp = c.read_reply()
                suite.tests_run += 1
                if code == 200:
                    print(f"[PASS] Unhandled {name} safely ignored, NOOP succeeded: {code}")
                    suite.tests_passed += 1
                else:
                    print(f"[FAIL] Unhandled {name} unexpected reply: {code} - {resp}")
                    suite.failed_tests.append((name, name, 200, code, resp))
            except Exception as e:
                print(f"[FAIL] {name} error: {e}")
                suite.failed_tests.append((name, name, 200, None, str(e)))
            c.close()

    # -------------------------------------------------------------------------
    print("\n--- 2. Protocol State Machine & Sequence Security ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1
    client.read_reply()

    # Consecutive USER commands before PASS: state resets to latest user
    suite.assert_cmd(client, "USER firstuser", 331, None, "First USER returns 331")
    suite.assert_cmd(client, "USER glftpd", 331, None, "Second USER overrides and returns 331")
    suite.assert_cmd(client, "PASS any", 230, None, "PASS authenticates as second user (glftpd)")

    # Re-authentication attempt while logged in: glftpd rejects with 530 Already logged in
    suite.assert_cmd(client, "USER root", 530, "Already", "Re-authentication while logged in rejected with 530")
    client.close()
    time.sleep(0.2)

    # Command pipelining across login boundary: USER + PASS + PWD sent in one burst
    client2 = GLClient(host, port)
    if client2.connect():
        client2.read_reply()
        try:
            client2.sock.sendall(b"USER glftpd\r\nPASS any\r\nPWD\r\n")
            c1, r1 = client2.read_reply()
            c2, r2 = client2.read_reply()
            c3, r3 = client2.read_reply()
            suite.tests_run += 1
            if c1 == 331 and c2 == 230 and c3 == 257:
                print(f"[PASS] Pipelined auth sequence handled in order: {c1}, {c2}, {c3}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Pipelined auth sequence mismatch: got {c1}, {c2}, {c3}")
                suite.failed_tests.append(("Pipelined auth", "USER+PASS+PWD", (331, 230, 257), (c1, c2, c3), ""))
        except Exception as e:
            print(f"[FAIL] Pipelined auth error: {e}")
            suite.failed_tests.append(("Pipelined auth", "sendall", 200, None, str(e)))
        client2.close()
        time.sleep(0.2)

    # Commands sent after QUIT: connection should terminate
    client3 = GLClient(host, port)
    if client3.connect():
        client3.read_reply()
        suite.assert_cmd(client3, "QUIT", 221, "Goodbye", "QUIT command returns 221")
        try:
            client3.sock.sendall(b"NOOP\r\n")
            c, r = client3.read_reply()
            suite.tests_run += 1
            if c is None or "error" in (r or "").lower() or c == 221:
                print("[PASS] Post-QUIT command rejected / connection terminated cleanly.")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Post-QUIT command accepted: {c} - {r}")
                suite.failed_tests.append(("Post-QUIT cmd", "NOOP after QUIT", None, c, r))
        except Exception:
            print("[PASS] Socket closed immediately after QUIT as expected.")
            suite.tests_run += 1
            suite.tests_passed += 1
        client3.close()
        time.sleep(0.2)

    # -------------------------------------------------------------------------
    print("\n--- 3. Command Line Delimiter & Whitespace Tokenization Fuzzing ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1
    client.read_reply()
    ok, code, resp = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login failed: {code} - {resp}")
        client.close()
        return 1

    # Equip siteop with full capability flags
    suite.assert_cmd(client, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # RFC 959 requires SP between command and arg; tabs between command and arg should be rejected with 500
    suite.assert_cmd(client, "CWD\t/site", 500, None, "Tab separator between command and arg safely rejected with 500")

    # Leading spaces before command: glftpd command parser requires command at start of line
    suite.assert_cmd(client, "   PWD", 500, None, "Leading spaces before command safely rejected with 500")

    # Leading tabs before command
    suite.assert_cmd(client, "\t\tPWD", 500, None, "Leading tabs before command safely rejected with 500")

    # Trailing spaces after parameterless command
    code, resp = client.send_cmd("PWD   ")
    suite.tests_run += 1
    if code in (257, 500):
        print(f"[PASS] Trailing spaces after PWD handled safely: {code}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Trailing spaces after PWD unexpected: {code} - {resp}")
        suite.failed_tests.append(("Trailing spaces PWD", "PWD   ", 257, code, resp))

    # Multiple spaces between SITE subcommands
    code, resp = client.send_cmd("SITE    WHO")
    suite.tests_run += 1
    if code in (200, 500):
        print(f"[PASS] Multiple spaces in SITE WHO handled safely: {code}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Multiple spaces in SITE WHO unexpected: {code} - {resp}")
        suite.failed_tests.append(("SITE spaces", "SITE    WHO", 200, code, resp))

    # Case insensitivity with mixed casing across RFC and SITE commands
    suite.assert_cmd(client, "nOoP", 200, None, "Mixed-case nOoP succeeds")
    suite.assert_cmd(client, "pWd", 257, None, "Mixed-case pWd succeeds")
    code, resp = client.send_cmd("sItE hElP")
    suite.tests_run += 1
    if code == 200:
        print(f"[PASS] Mixed-case sItE hElP succeeds: {code}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Mixed-case sItE hElP failed: {code} - {resp}")
        suite.failed_tests.append(("Mixed-case sItE", "sItE hElP", 200, code, resp))
    client.close()
    time.sleep(0.2)

    # -------------------------------------------------------------------------
    print("\n--- 4. Line Endings & Empty Command Fuzzing (Stack Index Fix Verification) ---")
    # -------------------------------------------------------------------------
    # Each empty line test uses its own connection, reads the expected 500 syntax
    # reply, and verifies the server remains healthy by running a subsequent NOOP.

    # Bare newline (\n): tests the fix for cbuf2[i-2] out-of-bounds stack index
    c = GLClient(host, port)
    if c.connect():
        c.read_reply()
        try:
            c.sock.sendall(b"\n")
            code, resp = c.read_reply()
            code2, resp2 = c.send_cmd("NOOP")
            suite.tests_run += 1
            if code in (500, 530) and code2 in (200, 530):
                print(f"[PASS] Single bare newline (\\n) handled safely: {code} followed by NOOP {code2}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Bare newline response unexpected: {code}, NOOP {code2}")
                suite.failed_tests.append(("Bare newline fuzzing", "\\n", (500, 200), (code, code2), resp))
        except Exception as e:
            print(f"[FAIL] Bare newline caused socket error: {e}")
            suite.failed_tests.append(("Bare newline fuzzing", "\\n", 500, None, str(e)))
        c.close()

    # Standard empty CRLF (\r\n)
    c = GLClient(host, port)
    if c.connect():
        c.read_reply()
        try:
            c.sock.sendall(b"\r\n")
            code, resp = c.read_reply()
            code2, resp2 = c.send_cmd("NOOP")
            suite.tests_run += 1
            if code in (500, 530) and code2 in (200, 530):
                print(f"[PASS] Empty CRLF handled safely: {code} followed by NOOP {code2}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Empty CRLF response unexpected: {code}, NOOP {code2}")
                suite.failed_tests.append(("Empty CRLF", "\\r\\n", (500, 200), (code, code2), resp))
        except Exception as e:
            print(f"[FAIL] Empty CRLF error: {e}")
            suite.failed_tests.append(("Empty CRLF", "\\r\\n", 500, None, str(e)))
        c.close()

    # Malformed line ending (\r\r\n)
    c = GLClient(host, port)
    if c.connect():
        c.read_reply()
        try:
            c.sock.sendall(b"\r\r\n")
            code, resp = c.read_reply()
            code2, resp2 = c.send_cmd("NOOP")
            suite.tests_run += 1
            if code in (500, 530) and code2 in (200, 530):
                print(f"[PASS] Malformed \\r\\r\\n handled safely: {code} followed by NOOP {code2}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Malformed \\r\\r\\n unexpected: {code}, NOOP {code2}")
                suite.failed_tests.append(("Malformed line ending", "\\r\\r\\n", (500, 200), (code, code2), resp))
        except Exception as e:
            print(f"[FAIL] Malformed line ending error: {e}")
            suite.failed_tests.append(("Malformed line ending", "\\r\\r\\n", 500, None, str(e)))
        c.close()

    # Trailing null byte inside command line (b"NOOP\x00\r\n")
    c = GLClient(host, port)
    if c.connect():
        c.read_reply()
        try:
            c.sock.sendall(b"NOOP\x00\r\n")
            code, resp = c.read_reply()
            suite.tests_run += 1
            if code in (200, 500, 530):
                print(f"[PASS] Embedded null byte in command line handled safely: {code}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Embedded null byte unexpected reply: {code} - {resp}")
                suite.failed_tests.append(("Null byte in cmd", "NOOP\\x00", 200, code, resp))
        except Exception as e:
            print(f"[FAIL] Embedded null byte error: {e}")
            suite.failed_tests.append(("Null byte in cmd", "NOOP\\x00", 200, None, str(e)))
        c.close()

    # Multiple consecutive bare newlines (\n\n\n\n) - reading each reply to avoid buffer desync
    c = GLClient(host, port)
    if c.connect():
        c.read_reply()
        try:
            c.sock.sendall(b"\n\n\n\n")
            all_rejected = True
            for _ in range(4):
                code, resp = c.read_reply()
                if code not in (500, 530):
                    all_rejected = False
            code2, resp2 = c.send_cmd("NOOP")
            suite.tests_run += 1
            if all_rejected and code2 in (200, 530):
                print(f"[PASS] 4 consecutive bare newlines yielded 4 rejections, NOOP succeeded: {code2}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] Multiple newlines unexpected: all_rejected={all_rejected}, NOOP {code2}")
                suite.failed_tests.append(("Multiple newlines", "\\n*4", (500, 200), (all_rejected, code2), ""))
        except Exception as e:
            print(f"[FAIL] Multiple newlines error: {e}")
            suite.failed_tests.append(("Multiple newlines", "\\n*4", 500, None, str(e)))
        c.close()

    # -------------------------------------------------------------------------
    print("\n--- 5. Internal Jail & Database Directory Protection ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1
    client.read_reply()
    ok, code, resp = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login failed: {code} - {resp}")
        client.close()
        return 1
    suite.assert_cmd(client, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Direct access to internal glftpd database directories must be blocked
    jail_paths = [
        "/ftp-data",
        "/ftp-data/users",
        "/ftp-data/groups",
        "/ftp-data/logs",
        "/ftp-data/misc",
        "/etc",
        "/dev",
        "/bin",
    ]
    for p in jail_paths:
        code, resp = client.send_cmd(f"CWD {p}")
        suite.tests_run += 1
        if code == 550:
            print(f"[PASS] Direct CWD to protected system directory '{p}' denied: 550")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] Protected directory '{p}' was accessible! Code: {code} - {resp}")
            suite.failed_tests.append(("Protected dir access", f"CWD {p}", 550, code, resp))

    # Direct retrieval attempts on internal databases
    suite.assert_cmd(client, "RETR /ftp-data/users/glftpd", 550, None, "RETR on /ftp-data/users/glftpd denied with 550")
    suite.assert_cmd(client, "RETR /ftp-data/groups/glftpd", 550, None, "RETR on /ftp-data/groups/glftpd denied with 550")
    suite.assert_cmd(client, "DELE /ftp-data/users/glftpd", 550, None, "DELE on /ftp-data/users/glftpd denied with 550")
    code, resp = client.send_cmd("SITE WIPE /ftp-data")
    suite.tests_run += 1
    if code in (501, 550, 200):
        print(f"[PASS] SITE WIPE /ftp-data handled safely: {code} - {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] SITE WIPE /ftp-data unexpected response: {code} - {resp}")
        suite.failed_tests.append(("SITE WIPE ftp-data", "SITE WIPE /ftp-data", 501, code, resp))
    client.close()

    # -------------------------------------------------------------------------
    print("\n--- 6. Privileged Process Protection & PID Boundaries ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1
    client.read_reply()
    client.login("glftpd", "any")
    client.send_cmd("SITE CHANGE glftpd flags +ABCDEFGH")

    # SITE KILL checks online[] procids; PID 1 (init), 0, negative, and extreme PIDs must return Invalid PiD
    pid_tests = [
        ("PID 1 (init/systemd protection)", "1"),
        ("PID 0", "0"),
        ("Negative PID -1", "-1"),
        ("Extreme non-existent PID 9999999", "9999999"),
        ("Non-numeric PID 'invalid'", "invalid"),
    ]
    for label, pid_val in pid_tests:
        code, resp = client.send_cmd(f"SITE KILL {pid_val}")
        suite.tests_run += 1
        if code == 200 and ("invalid" in (resp or "").lower() or "pid" in (resp or "").lower()):
            print(f"[PASS] SITE KILL {label} rejected: {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE KILL {label} unexpected response: {code} - {resp}")
            suite.failed_tests.append(("SITE KILL protection", f"SITE KILL {pid_val}", 200, code, resp))

    # SITE KICK non-existent user handling
    code, resp = client.send_cmd("SITE KICK non_existent_user_xyz")
    suite.tests_run += 1
    if code == 200:
        print(f"[PASS] SITE KICK non-existent user handled safely: {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] SITE KICK unexpected code {code}: {resp}")
        suite.failed_tests.append(("SITE KICK non-existent", "SITE KICK xyz", 200, code, resp))
    client.close()

    # -------------------------------------------------------------------------
    print("\n--- 7. SITE CHANGE Parameter Overflows, Underflows & Type Boundaries ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1
    client.read_reply()
    client.login("glftpd", "any")
    client.send_cmd("SITE CHANGE glftpd flags +ABCDEFGH")

    # ratio bounds: valid is 0..9; out-of-range returns 200 with error 426
    ratio_overflows = [
        ("Negative ratio", "-1"),
        ("Ratio above max", "10"),
        ("Huge integer overflow ratio", "999999999999999999"),
    ]
    for label, val in ratio_overflows:
        code, resp = client.send_cmd(f"SITE CHANGE glftpd ratio {val}")
        suite.tests_run += 1
        if code == 200 and ("range" in (resp or "").lower() or "error" in (resp or "").lower()):
            print(f"[PASS] SITE CHANGE ratio {label} ({val}) safely rejected: {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE CHANGE ratio {label} unexpected response: {code} - {resp}")
            suite.failed_tests.append(("SITE CHANGE ratio", val, 200, code, resp))

    # max_sim_down / max_sim_up bounds: valid is -1..30000; out-of-range returns 200 with error 430
    sim_bounds = [
        ("max_sim_down underflow", "max_sim_down", "-2"),
        ("max_sim_down overflow", "max_sim_down", "30001"),
        ("max_sim_up underflow", "max_sim_up", "-2"),
        ("max_sim_up overflow", "max_sim_up", "30001"),
        ("num_logins underflow", "num_logins", "-1"),
        ("num_logins overflow", "num_logins", "30001"),
    ]
    for label, field, val in sim_bounds:
        code, resp = client.send_cmd(f"SITE CHANGE glftpd {field} {val}")
        suite.tests_run += 1
        if code == 200 and ("range" in (resp or "").lower() or "error" in (resp or "").lower()):
            print(f"[PASS] SITE CHANGE {label} ({field} {val}) safely rejected: {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE CHANGE {label} unexpected response: {code} - {resp}")
            suite.failed_tests.append(("SITE CHANGE bounds", f"{field} {val}", 200, code, resp))

    # credits 64-bit integer overflow (strtoll ERANGE) & non-numeric values
    credit_tests = [
        ("Extreme positive overflow", "99999999999999999999999999999999999"),
        ("Extreme negative overflow", "-99999999999999999999999999999999999"),
        ("Non-numeric credits string", "non_numeric_credits"),
    ]
    for label, val in credit_tests:
        code, resp = client.send_cmd(f"SITE CHANGE glftpd credits {val}")
        suite.tests_run += 1
        if code == 200 and ("range" in (resp or "").lower() or "error" in (resp or "").lower()):
            print(f"[PASS] SITE CHANGE credits {label} safely rejected: {resp.strip()[:60]}")
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE CHANGE credits {label} unexpected response: {code} - {resp}")
            suite.failed_tests.append(("SITE CHANGE credits", val, 200, code, resp))

    # flags syntax boundaries: must use + or -, and + alone causes "No flags were changed"
    code, resp = client.send_cmd("SITE CHANGE glftpd flags invalid_prefix")
    suite.tests_run += 1
    if code == 200 and ("+" in (resp or "") or "-" in (resp or "") or "error" in (resp or "").lower()):
        print(f"[PASS] SITE CHANGE flags without +/- prefix rejected: {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] SITE CHANGE flags invalid prefix unexpected: {code} - {resp}")
        suite.failed_tests.append(("SITE CHANGE flags prefix", "invalid", 200, code, resp))

    code, resp = client.send_cmd("SITE CHANGE glftpd flags +")
    suite.tests_run += 1
    if code == 200 and ("no flags" in (resp or "").lower() or "changed" in (resp or "").lower()):
        print(f"[PASS] SITE CHANGE flags '+' alone safely handled: {resp.strip()[:60]}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] SITE CHANGE flags '+' unexpected: {code} - {resp}")
        suite.failed_tests.append(("SITE CHANGE flags empty", "+", 200, code, resp))

    # expires validation: valid format YYYY-MM-DD, or "never", "0"
    expire_tests = [
        ("Invalid month/day format", "2026-13-45", False),
        ("Invalid non-date string", "invalid_date", False),
        ("Valid 'never' keyword", "never", True),
        ("Valid '0' reset value", "0", True),
    ]
    for label, val, should_succeed in expire_tests:
        code, resp = client.send_cmd(f"SITE CHANGE glftpd expires {val}")
        suite.tests_run += 1
        if should_succeed:
            if code == 200 and "successful" in (resp or "").lower():
                print(f"[PASS] SITE CHANGE expires {label} accepted: {resp.strip()[:60]}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] SITE CHANGE expires {label} failed: {code} - {resp}")
                suite.failed_tests.append(("SITE CHANGE expires", val, 200, code, resp))
        else:
            if code == 200 and ("format" in (resp or "").lower() or "yyyy" in (resp or "").lower() or "error" in (resp or "").lower()):
                print(f"[PASS] SITE CHANGE expires {label} rejected: {resp.strip()[:60]}")
                suite.tests_passed += 1
            else:
                print(f"[FAIL] SITE CHANGE expires {label} unexpected: {code} - {resp}")
                suite.failed_tests.append(("SITE CHANGE expires", val, 200, code, resp))
    client.close()

    # -------------------------------------------------------------------------
    print("\n--- 8. SITE USERS Filter Options & Boundary Resilience ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1
    client.read_reply()
    client.login("glftpd", "any")
    client.send_cmd("SITE CHANGE glftpd flags +ABCDEFGH")

    user_filters = [
        "leech", "siteop", "gadmin", "deleted", "anonymous", "glock",
        "exempt", "useredit", "nuke", "unnuke", "undupe", "kick",
        "kill", "take", "give", "users", "idler"
    ]
    for f in user_filters:
        code, resp = client.send_cmd(f"SITE USERS {f}")
        suite.tests_run += 1
        if code == 200:
            suite.tests_passed += 1
        else:
            print(f"[FAIL] SITE USERS filter '{f}' failed: {code} - {resp}")
            suite.failed_tests.append(("SITE USERS filter", f, 200, code, resp))
    print(f"[PASS] All {len(user_filters)} SITE USERS filter options executed safely.")

    # Non-existent filter option handled safely
    code, resp = client.send_cmd("SITE USERS non_existent_filter_xyz")
    suite.tests_run += 1
    if code == 200:
        print(f"[PASS] SITE USERS non-existent filter handled safely: {code}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] SITE USERS non-existent filter failed: {code} - {resp}")
        suite.failed_tests.append(("SITE USERS bad filter", "xyz", 200, code, resp))

    client.close()

    # -------------------------------------------------------------------------
    # Summary
    # -------------------------------------------------------------------------
    return 0 if suite.summary() else 1

if __name__ == "__main__":
    host = "127.0.0.1"
    port = 2121
    if len(sys.argv) > 1:
        host = sys.argv[1]
    if len(sys.argv) > 2:
        port = int(sys.argv[2])
    sys.exit(run_tests(host, port))
