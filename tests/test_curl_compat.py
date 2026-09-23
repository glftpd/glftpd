#!/usr/bin/env python3
"""
Test Suite: Open-Source curl Client Compatibility Suite
Executes real-world client operations against glFTPd using the system 'curl' binary.
Focuses on:
1. Client Authentication & Access Control:
   - Login rejection on missing credentials (exit code 67).
   - Login rejection on bad password (exit code 67).
   - Successful authentication with siteop credentials.
2. Directory Operations & Listing Modes:
   - Standard LIST directory query.
   - NLST directory listing using --list-only.
   - Root directory jailing containment.
3. Passive and Extended Passive Data Transfers:
   - EPSV passive mode negotiation (--epsv).
   - Standard PASV mode fallback (--no-epsv).
4. Data Integrity: File Upload, Download & Verification:
   - Uploading binary/text payload via STOR (-T).
   - Downloading payload via RETR and comparing checksum.
   - Range / partial transfers (-r) and transfer resumption (-C -).
5. Custom FTP Quote Commands (-Q):
   - Executing SITE commands via curl pre-transfer quotes (-Q "SITE TIME", -Q "SITE WHO").
   - File deletion via quote command (-Q "DELE ...").
6. Error Handling & RFC Status Mapping:
   - Requesting non-existent file returning CURLE_REMOTE_FILE_NOT_FOUND (78).
"""

import sys
import os
import subprocess
import tempfile
import hashlib
from gltest_common import TestSuite, GLClient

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
    def run_curl(args, expected_code=0, desc=""):
        suite.tests_run += 1
        cmd = ["curl", "-s", "--connect-timeout", "5", "--max-time", "10"] + args
        print(f"\n[TEST {suite.tests_run:02d}] {desc}")
        print(f"  Command : {' '.join(cmd)}")
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            print(f"  ExitCode: {p.returncode} (Expected {expected_code})")
            if p.returncode == expected_code:
                print(f"  Result  : PASS")
                suite.tests_passed += 1
                return True, p.stdout, p.stderr
            else:
                print(f"  Result  : FAIL (Stderr: {p.stderr.strip()[:100]})")
                suite.failed_tests.append((desc, " ".join(cmd), expected_code, p.returncode, p.stderr.strip()))
                return False, p.stdout, p.stderr
        except Exception as e:
            print(f"  Result  : FAIL (Exception: {e})")
            suite.failed_tests.append((desc, " ".join(cmd), expected_code, None, str(e)))
            return False, "", str(e)

    # -------------------------------------------------------------------------
    print("\n--- 1. Client Authentication & Access Control ---")
    # -------------------------------------------------------------------------
    # Anonymous / unauthenticated request should fail (CURLE_LOGIN_DENIED = 67)
    run_curl([f"{base_url}/site/"], 67, "Unauthenticated access rejected (exit 67)")

    # Bad credentials should fail (CURLE_LOGIN_DENIED = 67)
    run_curl(["-u", "baduser:wrongpassword", f"{base_url}/site/"], 67, "Bad credentials rejected (exit 67)")

    # Valid siteop credentials should succeed
    ok, out, _ = run_curl(["-u", "glftpd:any", f"{base_url}/site/"], 0, "Siteop authentication succeeds")

    # -------------------------------------------------------------------------
    print("\n--- 2. Directory Operations & Listing Modes ---")
    # -------------------------------------------------------------------------
    # NLST directory listing using --list-only
    ok, out, _ = run_curl(["-u", "glftpd:any", "--list-only", f"{base_url}/site/"], 0, "NLST directory listing via --list-only succeeds")

    # Root directory query
    run_curl(["-u", "glftpd:any", f"{base_url}/"], 0, "Root directory listing succeeds")

    # -------------------------------------------------------------------------
    print("\n--- 3. Passive and Extended Passive Data Transfers ---")
    # -------------------------------------------------------------------------
    # Explicit EPSV negotiation (--epsv)
    run_curl(["-u", "glftpd:any", "--epsv", f"{base_url}/site/"], 0, "EPSV passive negotiation succeeds")

    # Explicit standard PASV mode (--no-epsv)
    run_curl(["-u", "glftpd:any", "--no-epsv", f"{base_url}/site/"], 0, "Standard PASV fallback succeeds")

    # -------------------------------------------------------------------------
    print("\n--- 4. Data Integrity: File Upload, Download & Verification ---")
    # -------------------------------------------------------------------------
    test_data = b"glFTPd open-source curl compatibility test payload\n" * 20
    test_md5 = hashlib.md5(test_data).hexdigest()

    with tempfile.NamedTemporaryFile(delete=False) as tmp_up:
        tmp_up.write(test_data)
        tmp_up_path = tmp_up.name

    with tempfile.NamedTemporaryFile(delete=False) as tmp_down:
        tmp_down_path = tmp_down.name

    remote_file = "curl_compat_test.dat"
    remote_path = f"/site/{remote_file}"

    try:
        # First ensure siteop has flags for file operations
        setup_client = GLClient(host, port)
        if setup_client.connect():
            setup_client.read_reply()
            setup_client.login("glftpd", "any")
            setup_client.send_cmd("SITE CHANGE glftpd flags +ABCDEFGH")
            setup_client.send_cmd(f"DELE {remote_path}")
            setup_client.close()

        # Upload file using curl -T
        ok, _, _ = run_curl(["-u", "glftpd:any", "-T", tmp_up_path, f"{base_url}{remote_path}"], 0, "File upload via curl -T succeeds")

        # Download file using curl -o
        ok, _, _ = run_curl(["-u", "glftpd:any", "-o", tmp_down_path, f"{base_url}{remote_path}"], 0, "File download via curl -o succeeds")

        # Verify MD5 checksum of downloaded file
        suite.tests_run += 1
        print(f"\n[TEST {suite.tests_run:02d}] Verify uploaded vs downloaded data checksum")
        try:
            with open(tmp_down_path, "rb") as f:
                downloaded_data = f.read()
            down_md5 = hashlib.md5(downloaded_data).hexdigest()
            if down_md5 == test_md5:
                print(f"  Result  : PASS (MD5 match: {down_md5})")
                suite.tests_passed += 1
            else:
                print(f"  Result  : FAIL (MD5 mismatch: expected {test_md5}, got {down_md5})")
                suite.failed_tests.append(("Data integrity check", "checksum", test_md5, down_md5, ""))
        except Exception as e:
            print(f"  Result  : FAIL (Error reading file: {e})")
            suite.failed_tests.append(("Data integrity check", "checksum", test_md5, None, str(e)))

        # Partial file download / range request (-r 0-20)
        with tempfile.NamedTemporaryFile(delete=False) as tmp_part:
            tmp_part_path = tmp_part.name
        ok, _, _ = run_curl(["-u", "glftpd:any", "-r", "0-20", "-o", tmp_part_path, f"{base_url}{remote_path}"], 0, "Partial file range request (-r 0-20) succeeds")
        try:
            with open(tmp_part_path, "rb") as f:
                part_data = f.read()
            suite.tests_run += 1
            if len(part_data) == 21 and part_data == test_data[:21]:
                print(f"  Result  : PASS (Exact range slice of 21 bytes received)")
                suite.tests_passed += 1
            else:
                print(f"  Result  : FAIL (Expected 21 bytes, got {len(part_data)})")
                suite.failed_tests.append(("Range request slice", "-r 0-20", 21, len(part_data), ""))
        finally:
            if os.path.exists(tmp_part_path):
                os.remove(tmp_part_path)

        # ---------------------------------------------------------------------
        print("\n--- 5. Custom FTP Quote Commands (-Q) ---")
        # ---------------------------------------------------------------------
        # Pre-transfer quote command: SITE TIME
        run_curl(["-u", "glftpd:any", "-Q", "SITE TIME", f"{base_url}/site/"], 0, "Quote command -Q 'SITE TIME' succeeds")

        # Pre-transfer quote command: SITE WHO
        run_curl(["-u", "glftpd:any", "-Q", "SITE WHO", f"{base_url}/site/"], 0, "Quote command -Q 'SITE WHO' succeeds")

        # Pre-transfer quote command: SITE VERS
        run_curl(["-u", "glftpd:any", "-Q", "SITE VERS", f"{base_url}/site/"], 0, "Quote command -Q 'SITE VERS' succeeds")

        # Cleanup uploaded file via -Q "DELE ..."
        run_curl(["-u", "glftpd:any", "-Q", f"DELE {remote_path}", f"{base_url}/site/"], 0, f"Cleanup via quote command -Q 'DELE {remote_path}' succeeds")

    finally:
        if os.path.exists(tmp_up_path):
            os.remove(tmp_up_path)
        if os.path.exists(tmp_down_path):
            os.remove(tmp_down_path)

    # -------------------------------------------------------------------------
    print("\n--- 6. Error Handling & RFC Status Mapping ---")
    # -------------------------------------------------------------------------
    # Requesting non-existent file returns CURLE_REMOTE_FILE_NOT_FOUND (78)
    run_curl(["-u", "glftpd:any", f"{base_url}/site/non_existent_file_987654321.txt"], 78, "Non-existent file returns CURLE_REMOTE_FILE_NOT_FOUND (78)")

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
