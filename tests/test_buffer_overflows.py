#!/usr/bin/env python3
"""
Test Suite: Buffer Limits, Format Strings, & Path Traversal Fuzzing
Verifies:
- Oversized line (> 1024 bytes) detection: gl_getline cleanly sends 502 and disconnects without crashing.
- Server resilience: reconnects cleanly after disconnect.
- Parameter length handling (500-char usernames, passwords, and file paths).
- Format string vulnerability probes (%s%s%n, %x) do not corrupt memory or crash the daemon.
- Directory traversal attempts (CWD, SIZE, MDTM, DELE with ../) are safely jailed.
- Protocol variations (bare \\n line termination, leading whitespace).
"""

import sys
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Buffer Limits, Format Strings & Traversal Fuzzing Suite")
    suite.log_header()

    print("\n--- 1. Oversized Command Line Protection (Max Buffer Limit) ---")
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    print(f"[BANNER] {code}: {resp}")
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        client.close()
        return 1

    # Send oversized line (> 1024 bytes)
    oversized_cmd = "NOOP " + ("A" * 2000)
    suite.assert_cmd(client, oversized_cmd, 502, "too long", "Oversized line (> 1024 bytes) returns 502 and logs out")
    client.close()

    # Verify server process is still alive and accepts new connections
    print("\n[*] Verifying server resilience after oversized line disconnect...")
    client = GLClient(host, port)
    if not client.connect():
        print("[FAIL] Server died or refused connection after oversized line test!")
        return 1
    code, resp = client.read_reply()
    suite.tests_run += 1
    if code == 220:
        print("[PASS] Server is healthy and responsive after oversized line test!")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 220 after reconnect, got {code}")
        suite.failed_tests.append(("Reconnect after 502", "connect", 220, code, resp))

    print("\n--- 2. Long Parameter Handling Within Buffer Limit ---")
    long_user = "USER " + ("A" * 500)
    suite.assert_cmd(client, long_user, 331, None, "500-char username handled safely without crash")

    long_pass = "PASS " + ("B" * 500)
    suite.assert_cmd(client, long_pass, 530, None, "500-char password rejected cleanly without crash")

    # Now login properly to test authenticated long arguments
    ok, c, r = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as glftpd failed: {c} - {r}")
        client.close()
        return 1
    print("[PASS] Logged in as glftpd for authenticated parameter tests.")

    long_path = "X" * 500
    suite.assert_cmd(client, f"CWD /site/{long_path}", 550, None, "500-char CWD path handled safely")
    suite.assert_cmd(client, f"MKD /site/{long_path}", 550, None, "500-char MKD path handled safely")
    suite.assert_cmd(client, f"SIZE /site/{long_path}", 550, None, "500-char SIZE path handled safely")
    suite.assert_cmd(client, f"MDTM /site/{long_path}", 550, None, "500-char MDTM path handled safely")
    suite.assert_cmd(client, f"DELE /site/{long_path}", 550, None, "500-char DELE path handled safely")

    print("\n--- 3. Format String Vulnerability Probes ---")
    suite.assert_cmd(client, "CWD /site/%x%x%x%x%x%x", 550, None, "CWD %x format string probe returns 550 safely")
    suite.assert_cmd(client, "MKD /site/%s%s%s%s%n", 550, None, "MKD %s%n format string probe returns 550 safely")
    suite.assert_cmd(client, "SIZE /site/%s%s%s%s", 550, None, "SIZE %s format string probe returns 550 safely")
    suite.assert_cmd(client, "SITE USER %s%s%s%s%n", 200, "not exist", "SITE USER %s%n probe returns safe error")
    suite.assert_cmd(client, "SITE TIME", 200, None, "SITE TIME verifies server health after format string probes")

    print("\n--- 4. Filesystem Directory Traversal Jailing ---")
    suite.assert_cmd(client, "CWD /../../../../../../../../", 250, None, "CWD /../.. jailed safely")
    suite.assert_cmd(client, "PWD", 257, None, "PWD remains within jail root")
    suite.assert_cmd(client, "SIZE ../../../../../etc/passwd", 550, None, "SIZE ../etc/passwd rejected")
    suite.assert_cmd(client, "MDTM ../../../../../glftpd.conf", 550, None, "MDTM ../glftpd.conf rejected")
    suite.assert_cmd(client, "DELE ../../../../../bin/glftpd", 550, None, "DELE ../bin/glftpd rejected")

    print("\n--- 5. Protocol Line Termination & Whitespace Edge Cases ---")
    suite.assert_raw(client, b"NOOP\n", 200, "noop", "Bare LF (\\n) line termination accepted")
    suite.assert_raw(client, b"   NOOP\r\n", 200, "noop", "Leading whitespace before command handled")
    suite.assert_raw(client, b"\r\n\r\n", None, None, "Empty lines ignored gracefully")
    suite.assert_cmd(client, "NOOP", 200, "noop", "Subsequent NOOP succeeds after empty lines")

    client.close()
    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
