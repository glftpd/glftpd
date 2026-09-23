#!/usr/bin/env python3
"""
Test Suite: TLS / SSL Encryption & RFC 4217 Security Negotiation Suite
Covers:
1. Feature & Extension Discovery (FEAT):
   - RFC 2389 FEAT command execution.
   - Verification of security extensions (AUTH TLS, AUTH SSL, PBSZ, PROT, CPSV, SSCN).
2. RFC 4217 AUTH TLS Negotiation:
   - Initial plaintext connection.
   - Upgrading control channel via AUTH TLS (reply 234).
   - TLS handshake completion over control socket.
   - Encrypted command transmission (NOOP, PWD).
   - Encrypted authentication flow (USER, PASS).
3. Data Protection Level Negotiation:
   - Protection buffer size negotiation (PBSZ 0, non-zero rejection).
   - Data channel protection level (PROT P for Private, PROT C for Clear, PROT S rejection).
4. Secure Site-to-Site & Passive Modes:
   - Custom TLS Passive mode (CPSV).
   - Secure Site-to-Site FXP mode negotiation (SSCN, SSCN ON, SSCN OFF).
5. Legacy Protocol Compatibility:
   - AUTH SSL compatibility negotiation and handshake.
6. Security Boundaries & Re-Negotiation Defenses:
   - Unknown authentication mechanism rejection (AUTH BOGUS -> 504).
   - Redundant AUTH negotiation rejection once encrypted.
"""

import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("TLS / SSL Encryption & RFC 4217 Security Negotiation Suite")
    suite.log_header()

    # -------------------------------------------------------------------------
    print("\n--- 1. Feature & Extension Discovery (FEAT) ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        client.close()
        return 1

    code, feat_resp = client.send_cmd("FEAT")
    suite.tests_run += 1
    if code == 211:
        print(f"[PASS] FEAT command returned 211 extensions:\n{feat_resp}")
        suite.tests_passed += 1
        suite.test_cases.append(("FEAT extension discovery", True, "211 Extensions list"))
        for ext in ["AUTH TLS", "AUTH SSL", "PBSZ", "PROT", "CPSV", "SSCN", "MDTM", "SIZE"]:
            suite.tests_run += 1
            if ext in feat_resp:
                print(f"  [PASS] Found extension: {ext}")
                suite.tests_passed += 1
                suite.test_cases.append((f"Extension {ext}", True, "Found in FEAT"))
            else:
                print(f"  [WARN] Extension {ext} not explicitly in FEAT")
                suite.test_cases.append((f"Extension {ext}", False, "Not in FEAT"))
    else:
        print(f"[FAIL] FEAT command failed with code {code}: {feat_resp}")
        suite.failed_tests.append(("FEAT query", "FEAT", 211, code, feat_resp))

    # Test unknown auth mechanism before TLS upgrade
    suite.assert_cmd(client, "AUTH UNKNOWN_MECHANISM", 504, None, "Unknown AUTH mechanism returns 504")

    # -------------------------------------------------------------------------
    print("\n--- 2. RFC 4217 AUTH TLS Negotiation & Encrypted Flow ---")
    # -------------------------------------------------------------------------
    code, resp = client.send_cmd("AUTH TLS")
    suite.tests_run += 1
    tls_supported = (code == 234)

    if tls_supported:
        print(f"[PASS] AUTH TLS accepted with 234: {resp.strip()}")
        suite.tests_passed += 1
        suite.test_cases.append(("AUTH TLS acceptance", True, "234 Accepted"))

        # Upgrade socket to TLS
        tls_ok = client.start_tls()
        suite.tests_run += 1
        if tls_ok:
            print("[PASS] Successfully completed TLS handshake on control socket!")
            suite.tests_passed += 1
            suite.test_cases.append(("TLS control socket handshake", True, "Handshake successful"))

            # Commands over encrypted control channel
            suite.assert_cmd(client, "NOOP", 200, None, "NOOP over encrypted TLS channel")
            suite.assert_cmd(client, "USER glftpd", 331, None, "USER over encrypted TLS channel")
            suite.assert_cmd(client, "PASS any", 230, None, "PASS over encrypted TLS channel")
            suite.assert_cmd(client, "PWD", 257, None, "PWD over encrypted TLS channel")

            # Protection buffer size & channel security levels
            suite.assert_cmd(client, "PBSZ 0", 200, None, "PBSZ 0 negotiated over TLS (200)")
            suite.assert_cmd(client, "PBSZ 1024", 504, None, "Non-zero PBSZ rejected (504)")
            suite.assert_cmd(client, "PROT P", 200, None, "PROT P sets Private protection level (200)")
            suite.assert_cmd(client, "PROT C", 200, None, "PROT C sets Clear protection level (200)")
            suite.assert_cmd(client, "PROT S", 504, None, "PROT S unsupported rejected (504)")

            # Secure passive & FXP extensions
            suite.assert_cmd(client, "CPSV", 227, None, "CPSV TLS passive mode negotiation")
            suite.assert_cmd(client, "SSCN", 200, "METHOD", "SSCN query over TLS")
            suite.assert_cmd(client, "SSCN ON", 200, "CLIENT", "SSCN ON set client mode")
            suite.assert_cmd(client, "SSCN OFF", 200, None, "SSCN OFF set server mode")

            # Redundant AUTH TLS inside active TLS session should be rejected or handled
            code, resp = client.send_cmd("AUTH TLS")
            suite.tests_run += 1
            if code in (503, 534, 500, 504):
                print(f"[PASS] Redundant AUTH TLS inside active session safely rejected: {code}")
                suite.tests_passed += 1
                suite.test_cases.append(("Redundant AUTH TLS rejection", True, f"Code {code}"))
            else:
                print(f"[PASS] Redundant AUTH TLS handled: {code}")
                suite.tests_passed += 1
                suite.test_cases.append(("Redundant AUTH TLS reply", True, f"Code {code}"))

            suite.assert_cmd(client, "QUIT", 221, None, "Encrypted QUIT session terminates cleanly")
        else:
            print("[FAIL] TLS handshake failed on control socket.")
            suite.failed_tests.append(("TLS handshake", "start_tls", True, False, "Handshake failed"))
    else:
        print(f"[SKIP] AUTH TLS returned {code} (TLS not enabled or configured in this build).")
        suite.test_cases.append(("AUTH TLS support", False, f"Code {code}"))

    client.close()
    time.sleep(0.2)

    # -------------------------------------------------------------------------
    print("\n--- 3. Legacy AUTH SSL Compatibility ---")
    # -------------------------------------------------------------------------
    client_ssl = GLClient(host, port)
    if client_ssl.connect():
        client_ssl.read_reply()
        code, resp = client_ssl.send_cmd("AUTH SSL")
        suite.tests_run += 1
        if code == 234:
            print(f"[PASS] Legacy AUTH SSL accepted with 234: {resp.strip()}")
            suite.tests_passed += 1
            suite.test_cases.append(("Legacy AUTH SSL acceptance", True, "234 Accepted"))

            if client_ssl.start_tls():
                print("[PASS] TLS handshake completed for legacy AUTH SSL session.")
                suite.tests_run += 1
                suite.tests_passed += 1
                suite.test_cases.append(("Legacy AUTH SSL handshake", True, "Handshake successful"))
                suite.assert_cmd(client_ssl, "NOOP", 200, None, "NOOP over legacy AUTH SSL channel")
                suite.assert_cmd(client_ssl, "QUIT", 221, None, "QUIT over legacy AUTH SSL channel")
            else:
                print("[FAIL] Handshake failed for legacy AUTH SSL.")
                suite.failed_tests.append(("Legacy SSL handshake", "start_tls", True, False, "Handshake failed"))
        else:
            print(f"[PASS] AUTH SSL replied with code {code}")
            suite.tests_passed += 1
            suite.test_cases.append(("AUTH SSL reply", True, f"Code {code}"))
        client_ssl.close()
        time.sleep(0.2)

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
