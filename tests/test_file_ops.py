#!/usr/bin/env python3
"""
Test Suite: File System Operations, Data Channel & Path Traversal Security Suite
Verifies:
- Directory navigation & jailing (PWD, CWD, CDUP).
- Directory lifecycle (MKD, duplicate MKD rejection, RMD, nonexistent RMD).
- File rename protocol sequence (RNFR -> RNTO, RNTO without RNFR, nonexistent RNFR).
- File metadata queries and deletion error paths (SIZE, MDTM, DELE).
- Filesystem path traversal attack rejection (../ in CWD, MKD, DELE, RNFR).
- Filenames with spaces and special characters.
- Transfer modes & parameters (TYPE, STRU, MODE, ALLO, REST, ABOR).
- Passive data connection directory listing (PASV/NLST).
"""

import sys
import time
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("File System Operations & Data Channel Suite")
    suite.log_header()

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

    ok, c, r = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as glftpd failed: {c} - {r}")
        client.close()
        return 1
    print("[PASS] Logged in as glftpd.\n")

    print("--- 1. Directory Navigation & PWD ---")
    suite.assert_cmd(client, "PWD", 257, "/", "PWD returns root homedir")
    suite.assert_cmd(client, "CWD /", 250, None, "CWD / remains at root")
    suite.assert_cmd(client, "PWD", 257, "/", "PWD confirms root directory")

    print("\n--- 2. Directory Creation & Removal Lifecycle ---")
    suite.assert_cmd(client, "MKD /testdir_ops", 257, "created", "MKD creates new directory")
    suite.assert_cmd(client, "MKD /testdir_ops", 550, None, "Duplicate MKD rejected with 550")
    suite.assert_cmd(client, "CWD /testdir_ops", 250, None, "CWD into created directory")
    suite.assert_cmd(client, "PWD", 257, "/testdir_ops", "PWD confirms inside created directory")
    suite.assert_cmd(client, "CDUP", 250, None, "CDUP navigates back to root")
    suite.assert_cmd(client, "PWD", 257, "/", "PWD confirms back at root")
    suite.assert_cmd(client, "RMD /testdir_ops", 250, None, "RMD removes created directory")
    suite.assert_cmd(client, "RMD /testdir_ops", 550, None, "RMD on nonexistent directory returns 550")

    print("\n--- 3. File Rename Sequence (RNFR / RNTO) ---")
    suite.assert_cmd(client, "RNTO /destination", 503, "sequence", "RNTO without RNFR returns 503")
    suite.assert_cmd(client, "RNFR /nonexistent_xyz", 550, None, "RNFR on nonexistent file returns 550")
    # Valid rename flow
    suite.assert_cmd(client, "MKD /ren_src", 257, None, "MKD created source for rename")
    suite.assert_cmd(client, "RNFR /ren_src", 350, "file exists", "RNFR specifies existing source")
    suite.assert_cmd(client, "RNTO /ren_dst", 250, None, "RNTO completes rename")
    suite.assert_cmd(client, "RMD /ren_dst", 250, None, "Cleaned up renamed directory")

    print("\n--- 4. Metadata Queries & Deletion on Nonexistent Targets ---")
    suite.assert_cmd(client, "SIZE /nonexistent_file_abc", 550, None, "SIZE on missing file returns 550")
    suite.assert_cmd(client, "MDTM /nonexistent_file_abc", 550, None, "MDTM on missing file returns 550")
    suite.assert_cmd(client, "DELE /nonexistent_file_abc", 550, None, "DELE on missing file returns 550")

    print("\n--- 5. Path Traversal & Escape Attacks ---")
    suite.assert_cmd(client, "CWD /../../../../../../../../", 250, None, "CWD deep traversal remains jailed")
    suite.assert_cmd(client, "PWD", 257, "/", "PWD confirms trapped at root jail")
    suite.assert_cmd(client, "MKD /../../../../etc/malicious_dir", 550, None, "MKD outside jail rejected")
    suite.assert_cmd(client, "DELE /../../../../etc/passwd", 550, None, "DELE outside jail rejected")
    suite.assert_cmd(client, "RNFR /../../../../etc/passwd", 550, None, "RNFR outside jail rejected")

    print("\n--- 6. Filenames with Spaces & Special Characters ---")
    suite.assert_cmd(client, "MKD /dir with spaces", 257, None, "MKD directory with spaces accepted")
    suite.assert_cmd(client, "RMD /dir with spaces", 250, None, "RMD directory with spaces removed")

    print("\n--- 7. Transfer Parameters & Session Mode Negotiation ---")
    suite.assert_cmd(client, "TYPE A", 200, "type", "TYPE A accepted")
    suite.assert_cmd(client, "TYPE I", 200, "type", "TYPE I accepted")
    suite.assert_cmd(client, "TYPE L 8", 200, "type", "TYPE L 8 accepted")
    suite.assert_cmd(client, "TYPE E", 504, None, "TYPE E unsupported returns 504")
    suite.assert_cmd(client, "STRU F", 200, "stru", "STRU F accepted")
    suite.assert_cmd(client, "STRU P", 504, None, "STRU P unsupported returns 504")
    suite.assert_cmd(client, "MODE S", 200, "mode", "MODE S accepted")
    suite.assert_cmd(client, "MODE B", 502, "unimplemented", "MODE B unsupported returns 502")
    suite.assert_cmd(client, "ALLO 2048", 202, "ignored", "ALLO command ignored with 202")
    suite.assert_cmd(client, "REST 1024", 350, "restarting", "REST 1024 marker set")
    suite.assert_cmd(client, "REST 0", 350, "restarting", "REST 0 reset")
    suite.assert_cmd(client, "REST invalid_offset", 350, "invalid", "REST non-numeric returns invalid warning")
    suite.assert_cmd(client, "ABOR", 225, "abor", "ABOR command accepted")

    print("\n--- 8. Passive Data Channel & SSRF Protection ---")
    suite.assert_cmd(client, "MKD /data_xfer_test", 257, None, "Created directory for listing test")
    print("[*] Retrieving directory listing via PASV data connection...")
    data, code, msg = client.get_data("NLST /")
    suite.tests_run += 1
    # Under deny_fxp_loopback, loopback transfers are strictly blocked with 425
    if code == 425 and "loopback" in (msg or "").lower():
        print(f"[PASS] PASV NLST correctly enforced SSRF protection: code {code} ({msg.strip()})")
        suite.tests_passed += 1
    elif code in (226, 250):
        print(f"[PASS] PASV NLST listing succeeded with code {code}.")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Unexpected PASV NLST response: code={code}, msg={msg}")
        suite.failed_tests.append(("PASV NLST SSRF check", "NLST /", 425, code, msg))
    suite.assert_cmd(client, "RMD /data_xfer_test", 250, None, "Cleaned up data listing directory")

    print("\n--- 9. Legacy Experimental Aliases (RFC 775: XPWD, XMKD, XCWD, XCUP, XRMD) ---")
    suite.assert_cmd(client, "XPWD", 257, None, "XPWD returns current working directory")
    suite.assert_cmd(client, "XMKD /xdir_test", 257, None, "XMKD creates experimental directory")
    suite.assert_cmd(client, "XCWD /xdir_test", 250, None, "XCWD navigates to experimental directory")
    suite.assert_cmd(client, "XCUP", 250, None, "XCUP navigates to parent directory with 250")
    suite.assert_cmd(client, "XRMD /xdir_test", 250, None, "XRMD removes experimental directory")

    print("\n--- 10. System, Extensions & Data Transfer Initiation ---")
    suite.assert_cmd(client, "SYST", 215, "UNIX", "SYST returns UNIX Type: L8")
    suite.assert_cmd(client, "CEPR", 200, "disabled", "CEPR queries status (disabled)")
    suite.assert_cmd(client, "CEPR ON", 200, "enabled", "CEPR ON enables custom extended passive reply")
    suite.assert_cmd(client, "CEPR OFF", 200, "disabled", "CEPR OFF disables custom extended passive reply")
    suite.assert_cmd(client, "CEPR INVALID", 504, None, "CEPR with invalid option returns 504")
    suite.assert_cmd(client, "STOU /stou_test.txt", 504, "supported", "STOU returns 504 unsupported")
    code, resp = client.send_cmd("STOR /no_data_conn.bin")
    suite.tests_run += 1
    if code in (425, 500):
        print(f"[PASS] STOR without active data channel correctly rejected with {code}: {resp.strip()}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 425 or 500 for STOR, got {code}: {resp}")
        suite.failed_tests.append(("STOR data channel check", "STOR", 425, code, resp))

    code, resp = client.send_cmd("APPE /no_data_conn.bin")
    suite.tests_run += 1
    if code in (425, 500):
        print(f"[PASS] APPE without active data channel correctly rejected with {code}: {resp.strip()}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 425 or 500 for APPE, got {code}: {resp}")
        suite.failed_tests.append(("APPE data channel check", "APPE", 425, code, resp))
    
    code, resp = client.send_cmd("LIST /")
    suite.tests_run += 1
    if code in (425, 500):
        print(f"[PASS] LIST without active data channel correctly rejected with {code}: {resp.strip()}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] Expected 425 or 500 for LIST, got {code}: {resp}")
        suite.failed_tests.append(("LIST data channel check", "LIST /", 425, code, resp))

    print("\n--- 11. Security & Data Protection Commands (AUTH, PBSZ, PROT, CPSV, SSCN) ---")
    suite.assert_cmd(client, "AUTH INVALID_MECHANISM", 504, None, "AUTH with invalid mechanism returns 504")
    suite.assert_cmd(client, "PBSZ 0", 200, None, "PBSZ 0 returns 200 successful")
    suite.assert_cmd(client, "PBSZ 100", 504, None, "PBSZ with non-zero buffer returns 504 unsupported")
    suite.assert_cmd(client, "PROT C", 200, None, "PROT C sets protection level to Clear (200)")
    suite.assert_cmd(client, "PROT P", 200, None, "PROT P sets protection level to Private (200)")
    suite.assert_cmd(client, "PROT S", 504, None, "PROT S returns 504 unsupported")
    suite.assert_cmd(client, "CPSV", 227, None, "CPSV initiates TLS passive mode (227)")
    suite.assert_cmd(client, "SSCN", 200, "METHOD", "SSCN queries site-to-site transfer mode")
    suite.assert_cmd(client, "SSCN ON", 200, "CLIENT", "SSCN ON sets client mode")
    suite.assert_cmd(client, "SSCN OFF", 200, "SERVER", "SSCN OFF sets server mode")
    suite.assert_cmd(client, "SSCN INVALID", 504, None, "SSCN with invalid argument returns 504")

    print("\n--- 12. Unimplemented RFC 765/959 Commands (502) ---")
    unimplemented = ["MLFL", "MAIL", "MSND", "MSOM", "MSAM", "MRSQ", "MRCP", "SMNT", "REIN"]
    for ucmd in unimplemented:
        suite.assert_cmd(client, ucmd, 502, "not implemented", f"{ucmd} correctly returns 502 unimplemented")

    suite.assert_cmd(client, "QUIT", 221, "goodbye", "QUIT closes file ops session")
    client.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
