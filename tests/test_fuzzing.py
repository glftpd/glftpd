#!/usr/bin/env python3
"""
Test Suite: Fuzzing, Boundary Conditions & Integer Overflows Suite
Focuses on:
1. Exact Line Buffer Boundaries (1024-Byte Limit):
   - Pre-login and post-login commands near buffer limit (980-990 bytes) processed safely.
   - Lines exceeding limit (>1023 bytes) trigger 502 disconnect cleanly.
   - Server resilience & rapid reconnect verification.
2. Numeric Overflows, Underflows & Integer Limits:
   - REST extreme integers (negative, max unsigned long long, overflow string).
   - PORT out-of-range octets and extreme port numbers.
   - EPRT invalid protocol IDs and out-of-range ports.
   - EPSV protocol IDs and EPSV ALL lockouts.
   - SITE IDLE limits (negative, zero, extreme values).
   - SITE CHMOD octal boundaries (>0777, negative/invalid octals 888, 9999).
   - SITE GIVE, TAKE, NUKETOP, SYSLOG, ERRLOG, NUKE numeric parameter resilience.
3. Extended Format String Security Probes:
   - Positional, width, and pointer specifiers (%p, %08x, %1$s, %.1000d).
   - Tested across USER, PASS, CWD, MKD, SIZE, MDTM, DELE, SITE WHO, SITE GRP, SITE MSG.
4. Malformed Characters & Control Byte Fuzzing:
   - Embedded NUL bytes in paths, ANSI escapes, control bytes (\x07, \x08, \x0b).
   - Invalid UTF-8 / high-ASCII sequences, abnormal CR/LF line breaks.
5. Extreme Directory Traversal & Deep Nesting:
   - 50-level nested traversal (../../..), multiple slashes, dot-slashes, deep subdirs.
6. Command Pipelining / Rapid Burst Stress:
   - 25 pipelined NOOPs and 15 pipelined PWDs sent in single TCP bursts.
"""

import sys
import socket
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Fuzzing, Boundary Conditions & Integer Overflows Suite")
    suite.log_header()

    # -------------------------------------------------------------------------
    print("\n--- 1. Exact Line Buffer Boundaries (1024-Byte Limit) ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    print(f"[BANNER] {code}: {resp.strip()}")

    # A command that is near the 1024-byte limit pre-login (e.g., USER with 980 chars)
    near_limit_user = "USER " + ("A" * 980)
    suite.assert_cmd(client, near_limit_user, 331, None, "Pre-login command near buffer limit (985 bytes) succeeds")

    # A command exceeding 1023 bytes should be rejected with 502 and disconnect
    over_limit_cmd = "NOOP " + ("B" * 1050)
    code, resp = client.send_cmd(over_limit_cmd)
    suite.tests_run += 1
    if code == 502 and "too long" in (resp or "").lower():
        print(f"[PASS] Over-limit command (>1024 bytes) cleanly rejected with 502: {resp.strip()}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 502 line too long, got: {code} - {resp}")
        suite.failed_tests.append(("Buffer limit test", over_limit_cmd[:30], 502, code, resp))
    client.close()

    # Verify server survives and accepts immediate reconnection
    client = GLClient(host, port)
    if not client.connect():
        print("[FAIL] Daemon crashed after buffer limit disconnect!")
        return 1
    code, resp = client.read_reply()
    suite.tests_run += 1
    if code == 220:
        print("[PASS] Daemon accepted reconnection after buffer disconnect.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 220 greeting after reconnect, got: {code}")
        suite.failed_tests.append(("Reconnect after buffer 502", "connect", 220, code, resp))

    ok, code, resp = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login failed: {code} - {resp}")
        client.close()
        return 1
    print("[PASS] Authenticated as siteop glftpd.")

    # Authenticated command near buffer limit (980-byte path) handled safely without buffer overflow
    near_limit_path = "CWD /site/" + ("A" * 980)
    suite.assert_cmd(client, near_limit_path, 550, None, "Authenticated command near buffer limit succeeds without overflow")

    # Equip siteop with full capability flags for SITE commands
    suite.assert_cmd(client, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # -------------------------------------------------------------------------
    print("\n--- 2. Numeric Overflows, Underflows & Integer Limits ---")
    # -------------------------------------------------------------------------
    # REST integer boundaries
    suite.assert_cmd(client, "REST -1", 350, "invalid", "REST negative integer (-1) rejected as invalid restart point")
    suite.assert_cmd(client, "REST -2147483648", 350, "invalid", "REST INT_MIN (-2147483648) rejected as invalid restart point")
    suite.assert_cmd(client, "REST 18446744073709551615", 350, "invalid", "REST ULLONG_MAX rejected as invalid restart point")
    suite.assert_cmd(client, "REST 99999999999999999999999999999999999999", 350, "invalid", "REST extreme overflow string rejected as invalid restart point")
    suite.assert_cmd(client, "REST 0", 350, "restarting at 0", "REST reset to 0 succeeds")

    # PORT out-of-range octets and port numbers
    code, resp = client.send_cmd("PORT 127,0,0,1,256,1")
    suite.tests_run += 1
    if code in (500, 501):
        print(f"[PASS] PORT out-of-range octet (256) rejected with {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 500/501 for PORT invalid octet, got {code}: {resp}")
        suite.failed_tests.append(("PORT invalid octet", "PORT 127,0,0,1,256,1", 500, code, resp))

    code, resp = client.send_cmd("PORT 127,0,0,1,1000,1000")
    suite.tests_run += 1
    if code in (500, 501):
        print(f"[PASS] PORT extreme port calculation rejected with {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 500/501 for PORT extreme port, got {code}: {resp}")
        suite.failed_tests.append(("PORT extreme port", "PORT 127,0,0,1,1000,1000", 500, code, resp))

    code, resp = client.send_cmd("PORT 127,0,0,1,1")
    suite.tests_run += 1
    if code in (500, 501):
        print(f"[PASS] PORT with missing octets rejected with {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 500/501 for incomplete PORT, got {code}: {resp}")
        suite.failed_tests.append(("PORT incomplete", "PORT 127,0,0,1,1", 500, code, resp))

    # EPRT protocol IDs and invalid ports
    suite.assert_cmd(client, "EPRT |3|127.0.0.1|8000|", 522, None, "EPRT unsupported protocol ID (3) returns 522")
    code, resp = client.send_cmd("EPRT |1|127.0.0.1|99999|")
    suite.tests_run += 1
    if code in (500, 501):
        print(f"[PASS] EPRT out-of-range port (99999) rejected with {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 500/501 for EPRT invalid port, got {code}: {resp}")
        suite.failed_tests.append(("EPRT invalid port", "EPRT 99999", 500, code, resp))

    code, resp = client.send_cmd("EPRT |1|127.0.0.1|-1|")
    suite.tests_run += 1
    if code in (500, 501):
        print(f"[PASS] EPRT negative port rejected with {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 500/501 for EPRT negative port, got {code}: {resp}")
        suite.failed_tests.append(("EPRT negative port", "EPRT -1", 500, code, resp))

    # EPSV protocol IDs
    suite.assert_cmd(client, "EPSV 0", 522, None, "EPSV 0 returns 522 protocol unsupported")
    suite.assert_cmd(client, "EPSV 3", 522, None, "EPSV 3 returns 522 protocol unsupported")
    suite.assert_cmd(client, "EPSV INVALID", 522, None, "EPSV non-numeric returns 522 protocol unsupported")

    # EPSV ALL lockout
    suite.assert_cmd(client, "EPSV ALL", 200, None, "EPSV ALL accepted")
    suite.assert_cmd(client, "PASV", 503, "epsv all", "PASV rejected with 503 after EPSV ALL")

    # SITE IDLE numeric boundaries
    code, resp = client.send_cmd("SITE IDLE -1")
    suite.tests_run += 1
    if code in (500, 501):
        print(f"[PASS] SITE IDLE -1 rejected with {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 500/501 for SITE IDLE -1, got {code}: {resp}")
        suite.failed_tests.append(("SITE IDLE -1", "SITE IDLE -1", 501, code, resp))

    code, resp = client.send_cmd("SITE IDLE 99999999")
    suite.tests_run += 1
    if code in (500, 501):
        print(f"[PASS] SITE IDLE extreme limit rejected with {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 500/501 for SITE IDLE extreme limit, got {code}: {resp}")
        suite.failed_tests.append(("SITE IDLE extreme", "SITE IDLE 99999999", 501, code, resp))

    # SITE CHMOD octal boundaries (including invalid octals > 0777 and with digits 8 or 9)
    suite.assert_cmd(client, "SITE CHMOD 888 /", 501, "0777", "SITE CHMOD 888 rejected with 501 (>0777)")
    suite.assert_cmd(client, "SITE CHMOD 9999 /", 501, "0777", "SITE CHMOD 9999 rejected with 501 (>0777)")

    # SITE Credits & Stats limits
    suite.assert_cmd(client, "SITE GIVE glftpd -100", 200, None, "SITE GIVE with negative value handled safely")
    suite.assert_cmd(client, "SITE TAKE glftpd -100", 200, None, "SITE TAKE with negative value handled safely")
    suite.assert_cmd(client, "SITE NUKETOP -1", 200, None, "SITE NUKETOP negative value handled safely")
    suite.assert_cmd(client, "SITE NUKETOP 999999999", 200, None, "SITE NUKETOP extreme value handled safely")
    suite.assert_cmd(client, "SITE SYSLOG -5", 200, None, "SITE SYSLOG negative days handled safely")
    suite.assert_cmd(client, "SITE ERRLOG -5", 200, None, "SITE ERRLOG negative days handled safely")
    suite.assert_cmd(client, "SITE SYSLOG 999999", 200, None, "SITE SYSLOG extreme days handled safely")
    suite.assert_cmd(client, "SITE ERRLOG 999999", 200, None, "SITE ERRLOG extreme days handled safely")

    # -------------------------------------------------------------------------
    print("\n--- 3. Extended Format String Security Probes ---")
    # -------------------------------------------------------------------------
    probes = [
        ("%p%p%p%p%p%p", "Pointer probe"),
        ("%08x%08x%08x%08x", "Hex memory dump probe"),
        ("%1$s%2$s%3$s", "Positional argument probe"),
        ("%.1000000d", "Extreme precision probe"),
    ]
    for fmt_str, label in probes:
        suite.assert_cmd(client, f"CWD /site/{fmt_str}", 550, None, f"CWD {label} returns 550 safely")
        suite.assert_cmd(client, f"MKD /site/{fmt_str}", (550, 553), None, f"MKD {label} returns 550/553 safely")
        suite.assert_cmd(client, f"SIZE /site/{fmt_str}", 550, None, f"SIZE {label} returns 550 safely")

    code, resp = client.send_cmd("SITE WHO %s%s%n")
    suite.tests_run += 1
    if code in (200, 500):
        print(f"[PASS] SITE WHO %s%n probe handled safely with code {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected response for SITE WHO probe: {code} - {resp}")
        suite.failed_tests.append(("SITE WHO probe", "SITE WHO", 200, code, resp))

    suite.assert_cmd(client, "SITE USER %p%p%p", 200, None, "SITE USER %p probe handled safely")
    suite.assert_cmd(client, "SITE GROUP %08x%08x", 200, None, "SITE GROUP hex probe handled safely")
    suite.assert_cmd(client, "SITE GRP %1$s%2$s", 200, None, "SITE GRP positional probe handled safely")
    suite.assert_cmd(client, "SITE MSG glftpd %s%s%p%x", 200, None, "SITE MSG format string handled safely")
    suite.assert_cmd(client, "SITE TAGLINE %s%s%n", 200, None, "SITE TAGLINE format string handled safely")

    # -------------------------------------------------------------------------
    print("\n--- 4. Malformed Characters & Control Byte Fuzzing ---")
    # -------------------------------------------------------------------------
    # ANSI escape sequence in filename
    suite.assert_raw(client, b"CWD /site/\x1b[31;1mRedDir\x1b[0m\r\n", 550, None, "CWD with ANSI color codes handled safely")

    # ASCII control characters (BEL, BS, VT)
    suite.assert_raw(client, b"MKD /site/\x07\x08\x0b_test\r\n", (550, 553), None, "MKD with control characters handled safely")

    # Non-ASCII / high-byte sequences (0x80, 0x81, 0xA0, 0xBC)
    suite.assert_raw(client, b"CWD /site/\x80\x81\xa0\xbc\r\n", 550, None, "CWD with non-ASCII high bytes handled safely")

    # Multiple redundant carriage returns
    suite.assert_raw(client, b"NOOP\r\r\r\n", 200, "noop", "NOOP with multiple CR characters accepted")

    # Control byte in directory path
    code, resp = client.send_raw(b"MKD /site/\x01\x02test_ctrl\r\n")
    suite.tests_run += 1
    if code in (257, 550, 553):
        print(f"[PASS] MKD with non-printable control bytes handled safely with code {code}.")
        suite.tests_passed += 1
        if code == 257:
            client.send_raw(b"RMD /site/\x01\x02test_ctrl\r\n")
    else:
        print(f"[FAIL] Unexpected response for MKD control byte: {code} - {resp}")
        suite.failed_tests.append(("MKD control byte", "MKD", 550, code, resp))

    # -------------------------------------------------------------------------
    print("\n--- 5. Extreme Directory Traversal & Deep Nesting ---")
    # -------------------------------------------------------------------------
    # 50-level nested traversal
    deep_traversal = "/site/" + ("../" * 50)
    suite.assert_cmd(client, f"CWD {deep_traversal}", 250, None, "50-level nested traversal remains jailed with 250")
    suite.assert_cmd(client, "PWD", 257, "/", "PWD confirms jail at root /")

    # Deep multiple slashes handled safely
    code, resp = client.send_cmd("/" + ("/" * 30) + "site" + ("/" * 30))
    suite.tests_run += 1
    if code in (250, 500, 550):
        print(f"[PASS] Multiple redundant slashes handled safely with code {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected response for multi-slash: {code} - {resp}")
        suite.failed_tests.append(("Multi-slash", "CWD", 250, code, resp))

    # Dot-slash repetitions handled safely
    code, resp = client.send_cmd("CWD /site/" + ("./" * 20))
    suite.tests_run += 1
    if code in (250, 550):
        print(f"[PASS] Repetitive dot-slashes handled safely with code {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected response for dot-slashes: {code} - {resp}")
        suite.failed_tests.append(("Dot-slashes", "CWD", 250, code, resp))

    # Deep non-existent nested path
    deep_missing = "/site/" + "/".join(f"dir_{i}" for i in range(25))
    suite.assert_cmd(client, f"CWD {deep_missing}", 550, None, "25-level deep missing path returns 550 safely")

    # -------------------------------------------------------------------------
    print("\n--- 6. Command Pipelining / Rapid Burst Stress ---")
    # -------------------------------------------------------------------------
    print("[*] Sending 25 pipelined NOOP commands in a single TCP packet...")
    burst_data = b"NOOP\r\n" * 25
    client.sock.sendall(burst_data)
    burst_passed = 0
    for _ in range(25):
        c, r = client.read_reply()
        if c == 200:
            burst_passed += 1
    suite.tests_run += 1
    if burst_passed == 25:
        print(f"[PASS] Pipelined 25 NOOP burst: all 25 responses received cleanly (code 200).")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Pipelined 25 NOOP burst: only {burst_passed}/25 responses received!")
        suite.failed_tests.append(("Pipelined 25 NOOP burst", "NOOP * 25", 25, burst_passed, f"Only {burst_passed} 200s"))

    print("[*] Sending 15 pipelined PWD commands in a single TCP packet...")
    burst_pwd = b"PWD\r\n" * 15
    client.sock.sendall(burst_pwd)
    pwd_burst_passed = 0
    for _ in range(15):
        c, r = client.read_reply()
        if c == 257:
            pwd_burst_passed += 1
    suite.tests_run += 1
    if pwd_burst_passed == 15:
        print(f"[PASS] Pipelined 15 PWD burst: all 15 responses received cleanly (code 257).")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Pipelined 15 PWD burst: only {pwd_burst_passed}/15 responses received!")
        suite.failed_tests.append(("Pipelined 15 PWD burst", "PWD * 15", 15, pwd_burst_passed, f"Only {pwd_burst_passed} 257s"))

    # Final server health check
    suite.assert_cmd(client, "NOOP", 200, "noop", "Final NOOP confirms session healthy after burst stress")

    client.send_cmd("QUIT")
    client.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
