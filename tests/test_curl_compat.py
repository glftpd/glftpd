#!/usr/bin/env python3
"""
Test Suite: Open-Source curl Client Compatibility Suite
Executes real-world client operations against glFTPd using the system 'curl' binary.

Verifies:
1. Client Authentication & Access Control:
   - Anonymous access rejection (exit code 67: CURLE_LOGIN_DENIED).
   - Bad username / password rejection (exit code 67).
   - Siteop authentication with metadata probe (--head).
2. Protocol & Administrative Commands via Quote Pipeline (-Q):
   - Standard RFC queries (NOOP, PWD, SYST).
   - glFTPd SITE commands (SITE TIME, SITE WHO, SITE VERS, SITE HELP, SITE STATS).
   - Chained multi-command quote pipelines (-Q "NOOP" -Q "SITE TIME" ...).
3. RFC Error Handling & Status Code Mapping:
   - Malformed/invalid command quote rejection (exit code 21: CURLE_QUOTE_ERROR).
   - Unknown SITE command quote rejection (exit code 21).
4. SSRF & Anti-Bounce Loopback Defense Enforcement:
   - EPSV data channel connection to loopback intercepted and rejected (exit 13 / 19).
   - Standard PASV data channel connection to loopback rejected (exit 13 / 19).
   - File upload (STOR via -T) to loopback rejected (exit 13 / 25).
5. Path Traversal & Escape Resistance:
   - Attempting directory traversal escape (../../..) contained/rejected.
"""

import sys
import os
import time
import subprocess
import tempfile
from gltest_common import TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Open-Source curl Client Compatibility Suite")
    suite.log_header()

    # Verify curl is installed
    try:
        res = subprocess.run(["curl", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        curl_ver = res.stdout.split("\n")[0]
        print(f"[ENV] Using system client: {curl_ver}")
    except FileNotFoundError:
        print("[SKIP] 'curl' binary not found on this system. Skipping curl compatibility tests.")
        return 0

    base_url = f"ftp://{host}:{port}"

    # Helper function to run curl
    def run_curl(args, expected_codes, desc=""):
        suite.tests_run += 1
        if isinstance(expected_codes, int):
            expected_codes = [expected_codes]

        cmd = ["curl", "-sS", "--connect-timeout", "5", "--max-time", "10"] + args
        print(f"\n[TEST {suite.tests_run:02d}] {desc}")
        print(f"  Command : {' '.join(cmd)}")
        for attempt in range(2):
            try:
                p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                print(f"  ExitCode: {p.returncode} (Expected {expected_codes})")
                if p.returncode in expected_codes:
                    print(f"  Result  : PASS")
                    suite.tests_passed += 1
                    suite.test_cases.append((desc, True, f"curl exit {p.returncode}"))
                    return True, p.stdout, p.stderr
                elif attempt == 0 and p.returncode == 8 and ("550" in p.stderr or "sitefull" in p.stderr.lower()):
                    print("  [RETRY] Got transient 550 greeting during rapid connection sequence, retrying in 200ms...")
                    time.sleep(0.2)
                    continue
                else:
                    err_snippet = p.stderr.strip()[:120] if p.stderr else ""
                    print(f"  Result  : FAIL (Stderr: {err_snippet})")
                    suite.failed_tests.append((desc, " ".join(cmd), expected_codes, p.returncode, err_snippet))
                    suite.test_cases.append((desc, False, f"curl exit {p.returncode} (expected {expected_codes})"))
                    return False, p.stdout, p.stderr
            except Exception as e:
                print(f"  Result  : FAIL (Exception: {e})")
                suite.failed_tests.append((desc, " ".join(cmd), expected_codes, None, str(e)))
                suite.test_cases.append((desc, False, f"Exception: {e}"))
                return False, "", str(e)

    # -------------------------------------------------------------------------
    print("\n--- 1. Client Authentication & Access Control ---")
    # -------------------------------------------------------------------------
    # Anonymous access should be rejected with CURLE_LOGIN_DENIED (67)
    run_curl([f"{base_url}/"], 67, "Unauthenticated access rejected (exit 67)")

    # Bad user should fail (67)
    run_curl(["-u", "nonexistent_user_xyz:badpass", f"{base_url}/"], 67, "Non-existent user login rejected (exit 67)")

    # Create temporary user with specific password to test exact credential rejection and acceptance
    from gltest_common import GLClient
    setup_client = GLClient(host, port)
    if setup_client.connect():
        setup_client.read_reply()
        setup_client.login("glftpd", "any")
        setup_client.send_cmd("SITE DELUSER curluser")
        setup_client.send_cmd(f"SITE ADDUSER curluser curlpass123 *@{host}")
        setup_client.send_cmd("QUIT")
        setup_client.close()
    time.sleep(0.2)

    # Wrong password for curluser should fail with exit code 67 (or 8 on transient pre-login rejection)
    run_curl(["-u", "curluser:wrong_password_xyz", f"{base_url}/"], [67, 8], "Bad password rejected for curluser (exit 67 or 8)")

    # Correct password for curluser with --head should succeed with exit code 0
    run_curl(["-u", "curluser:curlpass123", "--head", f"{base_url}/"], 0, "Valid credentials for curluser succeeds (--head)")

    # Cleanup curluser
    setup_client = GLClient(host, port)
    if setup_client.connect():
        setup_client.read_reply()
        setup_client.login("glftpd", "any")
        setup_client.send_cmd("SITE DELUSER curluser")
        setup_client.send_cmd("QUIT")
        setup_client.close()
    time.sleep(0.2)

    # Valid siteop credentials with metadata check (--head)
    run_curl(["-u", "glftpd:any", "--head", f"{base_url}/"], 0, "Siteop authentication succeeds (--head)")

    # -------------------------------------------------------------------------
    print("\n--- 2. Protocol & Administrative Commands via Quote Pipeline (-Q) ---")
    # -------------------------------------------------------------------------
    # RFC Standard queries
    run_curl(["-u", "glftpd:any", "--head", "-Q", "NOOP", f"{base_url}/"], 0, "Quote command -Q 'NOOP' succeeds")
    run_curl(["-u", "glftpd:any", "--head", "-Q", "PWD", f"{base_url}/"], 0, "Quote command -Q 'PWD' succeeds")
    run_curl(["-u", "glftpd:any", "--head", "-Q", "SYST", f"{base_url}/"], 0, "Quote command -Q 'SYST' succeeds")

    # glFTPd SITE Commands
    run_curl(["-u", "glftpd:any", "--head", "-Q", "SITE TIME", f"{base_url}/"], 0, "Quote command -Q 'SITE TIME' succeeds")
    run_curl(["-u", "glftpd:any", "--head", "-Q", "SITE WHO", f"{base_url}/"], 0, "Quote command -Q 'SITE WHO' succeeds")
    run_curl(["-u", "glftpd:any", "--head", "-Q", "SITE VERS", f"{base_url}/"], 0, "Quote command -Q 'SITE VERS' succeeds")
    run_curl(["-u", "glftpd:any", "--head", "-Q", "SITE HELP", f"{base_url}/"], 0, "Quote command -Q 'SITE HELP' succeeds")
    run_curl(["-u", "glftpd:any", "--head", "-Q", "SITE STATS", f"{base_url}/"], 0, "Quote command -Q 'SITE STATS' succeeds")

    # Multi-command quote pipeline
    run_curl(["-u", "glftpd:any", "--head", "-Q", "NOOP", "-Q", "SITE TIME", "-Q", "SITE VERS", f"{base_url}/"], 0,
             "Chained multi-quote pipeline (-Q NOOP -Q 'SITE TIME' -Q 'SITE VERS') succeeds")

    # -------------------------------------------------------------------------
    print("\n--- 3. RFC Error Handling & Status Code Mapping ---")
    # -------------------------------------------------------------------------
    # Invalid command returns 500/502, triggering CURLE_QUOTE_ERROR (21)
    run_curl(["-u", "glftpd:any", "--head", "-Q", "INVALID_RFC_CMD_XYZ", f"{base_url}/"], 21,
             "Invalid RFC command quote triggers CURLE_QUOTE_ERROR (exit 21)")

    # Unknown SITE command returns 500/501, triggering CURLE_QUOTE_ERROR (21)
    run_curl(["-u", "glftpd:any", "--head", "-Q", "SITE COMPLETELY_BOGUS_CMD_123", f"{base_url}/"], 21,
             "Unknown SITE command quote triggers CURLE_QUOTE_ERROR (exit 21)")

    # -------------------------------------------------------------------------
    print("\n--- 4. SSRF & Anti-Bounce Loopback Defense Enforcement ---")
    # -------------------------------------------------------------------------
    # When curl attempts a passive data transfer (EPSV/PASV) against loopback,
    # glFTPd's deny_fxp_loopback intercepts the attempt and replies 425.
    # curl maps this to exit code 13 (CURLE_FTP_WEIRD_PASV_REPLY) or 19 (CURLE_FTP_COULDNT_RETR_FILE).
    run_curl(["-u", "glftpd:any", "--epsv", f"{base_url}/"], [13, 19],
             "EPSV loopback data connection correctly blocked by glFTPd SSRF defense (exit 13 or 19)")

    run_curl(["-u", "glftpd:any", "--no-epsv", f"{base_url}/"], [13, 19],
             "Standard PASV loopback data connection correctly blocked by glFTPd SSRF defense (exit 13 or 19)")

    # Upload attempt via curl -T
    with tempfile.NamedTemporaryFile(delete=False) as tmp_up:
        tmp_up.write(b"glftpd curl upload loopback security payload\n")
        tmp_up_path = tmp_up.name

    try:
        run_curl(["-u", "glftpd:any", "-T", tmp_up_path, f"{base_url}/curl_upload_test.dat"], [13, 25],
                 "STOR file upload to loopback correctly blocked by glFTPd SSRF defense (exit 13 or 25)")
    finally:
        if os.path.exists(tmp_up_path):
            os.remove(tmp_up_path)

    # -------------------------------------------------------------------------
    print("\n--- 5. Path Traversal & Escape Resistance ---")
    # -------------------------------------------------------------------------
    run_curl(["-u", "glftpd:any", "--head", f"{base_url}/../../../../etc/passwd"], [9, 19, 78],
             "Directory traversal escape attempt (/../../../../etc/passwd) rejected (exit 9, 19, or 78)")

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
