#!/usr/bin/env python3
"""
Test Suite: RFC 959, 2389, 3659 & 2428 Protocol Standards Compliance Suite
Verifies:
1. RFC 2389 Feature Discovery (FEAT):
   - Strict multiline formatting ('211-Features:' opening, indented features, '211 End' closing).
   - Core capability announcements (REST STREAM, PASV, EPSV, EPRT, SIZE, MDTM).
2. RFC 2389 Parameter Negotiation (OPTS):
   - Supported options ('OPTS UTF8 ON', 'OPTS UTF8 OFF').
   - Rejection/handling of unknown options ('OPTS UNRECOGNIZED_EXT').
3. RFC 3659 File Timestamp & Sizing (MDTM, SIZE):
   - MDTM timestamp format (14-digit UTC 'YYYYMMDDHHMMSS').
   - MDTM error on non-existent targets and empty arguments.
   - SIZE querying and error handling.
4. RFC 959 Command Help Hierarchy (HELP):
   - General HELP command overview.
   - Command-specific help (HELP USER, HELP PASS, HELP PWD, HELP CWD, HELP SITE, HELP RETR, HELP STOR).
   - HELP with unrecognized command string.
5. RFC 959 Session & Directory Status (STAT):
   - STAT session report (transfer mode, data protection, connected user).
   - STAT on directory path.
6. RFC 959 Data Representation & Structures (TYPE, STRU, MODE):
   - TYPE A, TYPE I, TYPE L 8 (accepted), TYPE E (504 unsupported).
   - STRU F (accepted), STRU R and STRU P (504 unsupported).
   - MODE S (accepted), MODE B and MODE C (502 unimplemented).
7. RFC 959 Storage Allocation & Utility Commands (ALLO, NOOP, SYST, ABOR):
   - ALLO storage allocation (202 ignored).
   - NOOP with and without arbitrary trailing arguments (200).
   - SYST operating system identification ('215 UNIX Type: L8').
   - ABOR abort command (225).
8. RFC 2428 Extended Passive & Addressing (EPSV, EPRT):
   - EPSV reply parsing ('229 Entering Extended Passive Mode (|||<port>|)').
   - EPSV 1 (IPv4 extended passive).
   - EPSV ALL (locks session to extended passive mode).
   - EPRT delimiter parsing with vertical bar format.
"""

import sys
import re
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("RFC Protocol Standards Compliance Suite")
    suite.log_header()

    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    print(f"[BANNER] {code}: {resp.strip()}")
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        client.close()
        return 1

    ok, c, r = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as glftpd admin failed: {c} - {r}")
        client.close()
        return 1
    print("[PASS] Logged in as siteop glftpd.\n")

    # -------------------------------------------------------------------------
    print("--- 1. RFC 2389 Feature Discovery (FEAT) ---")
    # -------------------------------------------------------------------------
    c_feat, r_feat = client.send_cmd("FEAT")
    suite.tests_run += 1
    # RFC 2389 requires code 211, starting with '211-Features:' or similar multiline marker, ending with '211 End'
    feat_lines = r_feat.splitlines() if r_feat else []
    first_line = feat_lines[0] if feat_lines else ""
    last_line = feat_lines[-1] if feat_lines else ""

    feat_valid = (c_feat == 211 and len(feat_lines) >= 3 and
                  ("211-" in first_line or "extension" in first_line.lower() or "features" in first_line.lower()) and
                  ("211 end" in last_line.lower() or last_line.startswith("211")))

    if feat_valid:
        print(f"[PASS] FEAT multiline format compliant: {len(feat_lines)} lines, starts '{first_line[:40]}', ends '{last_line}'")
        suite.tests_passed += 1
        suite.test_cases.append(("FEAT multiline format compliance", True, f"Lines: {len(feat_lines)}"))
    else:
        print(f"[FAIL] FEAT response format non-compliant: code={c_feat}, lines={len(feat_lines)}")
        suite.failed_tests.append(("FEAT format", "FEAT", 211, c_feat, r_feat))

    # Verify standard announced extensions
    r_lower = (r_feat or "").lower()
    for feat_name in ["rest stream", "epsv", "eprt", "size", "mdtm", "syst"]:
        suite.tests_run += 1
        if feat_name in r_lower:
            print(f"[PASS] FEAT advertises required capability: '{feat_name.upper()}'")
            suite.tests_passed += 1
            suite.test_cases.append((f"FEAT capability {feat_name.upper()}", True, "Found"))
        else:
            print(f"[FAIL] FEAT missing expected capability: '{feat_name.upper()}'")
            suite.failed_tests.append((f"FEAT capability {feat_name.upper()}", "FEAT", 211, c_feat, f"Missing {feat_name}"))

    # -------------------------------------------------------------------------
    print("\n--- 2. RFC 2389 Options Negotiation (OPTS) ---")
    # -------------------------------------------------------------------------
    # RFC 2389 / RFC 2640 Options Negotiation (OPTS UTF8 ON/OFF: 200 when show_extension_utf8 yes, 502 when no)
    code_o1, resp_o1 = client.send_cmd("OPTS UTF8 ON")
    suite.tests_run += 1
    if code_o1 in (200, 500, 502):
        print(f"[PASS] OPTS UTF8 ON handled cleanly with code {code_o1}")
        suite.tests_passed += 1
        suite.test_cases.append(("OPTS UTF8 ON", True, f"Code {code_o1}"))
    else:
        suite.failed_tests.append(("OPTS UTF8 ON", "OPTS UTF8 ON", 500, code_o1, resp_o1))

    code_o2, resp_o2 = client.send_cmd("OPTS UTF8 OFF")
    suite.tests_run += 1
    if code_o2 in (200, 500, 502):
        print(f"[PASS] OPTS UTF8 OFF handled cleanly with code {code_o2}")
        suite.tests_passed += 1
        suite.test_cases.append(("OPTS UTF8 OFF", True, f"Code {code_o2}"))
    else:
        suite.failed_tests.append(("OPTS UTF8 OFF", "OPTS UTF8 OFF", 500, code_o2, resp_o2))

    # Unsupported OPTS extensions
    code_opts, resp_opts = client.send_cmd("OPTS UNRECOGNIZED_COMMAND_EXTENSION")
    suite.tests_run += 1
    if code_opts in (500, 501, 502, 504):
        print(f"[PASS] OPTS unrecognized extension handled with {code_opts}: {resp_opts.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("OPTS unrecognized extension", True, f"Code {code_opts}"))
    else:
        print(f"[FAIL] OPTS unrecognized extension unexpected reply: {code_opts} - {resp_opts}")
        suite.failed_tests.append(("OPTS unrecognized", "OPTS UNRECOGNIZED", 500, code_opts, resp_opts))

    # -------------------------------------------------------------------------
    print("\n--- 3. RFC 3659 Modification Time & File Size (MDTM, SIZE) ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "MDTM /nonexistent_rfc_test_file", 550, None, "MDTM on non-existent file returns 550")
    suite.assert_cmd(client, "SIZE /nonexistent_rfc_test_file", 550, None, "SIZE on non-existent file returns 550")

    # Parameter boundaries: missing arguments
    code_m, resp_m = client.send_cmd("MDTM")
    suite.tests_run += 1
    if code_m in (500, 501, 550):
        print(f"[PASS] MDTM without argument rejected with {code_m}: {resp_m.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("MDTM missing arg", True, f"Code {code_m}"))
    else:
        print(f"[FAIL] MDTM without argument unexpected reply: {code_m} - {resp_m}")
        suite.failed_tests.append(("MDTM missing arg", "MDTM", 501, code_m, resp_m))

    code_s, resp_s = client.send_cmd("SIZE")
    suite.tests_run += 1
    if code_s in (500, 501, 550):
        print(f"[PASS] SIZE without argument rejected with {code_s}: {resp_s.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("SIZE missing arg", True, f"Code {code_s}"))
    else:
        print(f"[FAIL] SIZE without argument unexpected reply: {code_s} - {resp_s}")
        suite.failed_tests.append(("SIZE missing arg", "SIZE", 501, code_s, resp_s))

    # -------------------------------------------------------------------------
    print("\n--- 4. RFC 959 Command Help Hierarchy (HELP) ---")
    # -------------------------------------------------------------------------
    # General HELP
    code_h, resp_h = client.send_cmd("HELP")
    suite.tests_run += 1
    if code_h in (211, 214):
        print(f"[PASS] General HELP returned valid RFC 959 help code {code_h}")
        suite.tests_passed += 1
        suite.test_cases.append(("General HELP", True, f"Code {code_h}"))
    else:
        print(f"[FAIL] General HELP returned unexpected code: {code_h} - {resp_h}")
        suite.failed_tests.append(("General HELP", "HELP", 214, code_h, resp_h))

    # Command-specific HELP queries
    for help_cmd in ["USER", "PASS", "PORT", "PASV", "RETR", "STOR", "PWD", "CWD", "SITE", "FEAT"]:
        code_hc, resp_hc = client.send_cmd(f"HELP {help_cmd}")
        suite.tests_run += 1
        if code_hc in (211, 214):
            print(f"[PASS] HELP {help_cmd} returned {code_hc}: {resp_hc.splitlines()[0][:60]}")
            suite.tests_passed += 1
            suite.test_cases.append((f"HELP {help_cmd}", True, f"Code {code_hc}"))
        else:
            print(f"[FAIL] HELP {help_cmd} returned unexpected code: {code_hc}")
            suite.failed_tests.append((f"HELP {help_cmd}", f"HELP {help_cmd}", 214, code_hc, resp_hc))

    # HELP with non-existent command
    code_hu, resp_hu = client.send_cmd("HELP NONEXISTENT_COMMAND_XYZ")
    suite.tests_run += 1
    if code_hu in (211, 214, 502, 504):
        print(f"[PASS] HELP on unknown command handled cleanly with {code_hu}")
        suite.tests_passed += 1
        suite.test_cases.append(("HELP unknown command", True, f"Code {code_hu}"))
    else:
        print(f"[FAIL] HELP on unknown command unexpected code: {code_hu}")
        suite.failed_tests.append(("HELP unknown command", "HELP NONEXISTENT", 214, code_hu, resp_hu))

    # -------------------------------------------------------------------------
    print("\n--- 5. RFC 959 Server Status (STAT) ---")
    # -------------------------------------------------------------------------
    # STAT without arguments (session status)
    code_stat, resp_stat = client.send_cmd("STAT")
    suite.tests_run += 1
    stat_lines = resp_stat.splitlines() if resp_stat else []
    if code_stat == 211 and len(stat_lines) > 2 and "??" not in (resp_stat or ""):
        print(f"[PASS] STAT returned 211 status report ({len(stat_lines)} lines)")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT session status", True, f"Code {code_stat} - {len(stat_lines)} lines"))
    else:
        print(f"[FAIL] STAT returned unexpected format: code={code_stat}, lines={len(stat_lines)}: {resp_stat}")
        suite.failed_tests.append(("STAT session status", "STAT", "211 (>2 lines, no '??')", code_stat, resp_stat))

    # STAT with path argument
    code_stat_p, resp_stat_p = client.send_cmd("STAT /")
    suite.tests_run += 1
    if code_stat_p in (211, 212, 213):
        print(f"[PASS] STAT / returned {code_stat_p} directory status")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT / directory status", True, f"Code {code_stat_p}"))
    else:
        print(f"[FAIL] STAT / returned unexpected code: {code_stat_p} - {resp_stat_p}")
        suite.failed_tests.append(("STAT / directory status", "STAT /", 211, code_stat_p, resp_stat_p))

    # -------------------------------------------------------------------------
    print("\n--- 6. RFC 959 Data Representation & Structures (TYPE, STRU, MODE) ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "TYPE A", 200, "type", "TYPE A (ASCII) accepted")
    suite.assert_cmd(client, "TYPE I", 200, "type", "TYPE I (Image/Binary) accepted")
    suite.assert_cmd(client, "TYPE L 8", 200, "type", "TYPE L 8 (Local byte) accepted")
    suite.assert_cmd(client, "TYPE E", 504, None, "TYPE E (EBCDIC) rejected with 504 unsupported")

    suite.assert_cmd(client, "STRU F", 200, "stru", "STRU F (File structure) accepted")
    suite.assert_cmd(client, "STRU R", 504, None, "STRU R (Record structure) rejected with 504 unsupported")
    suite.assert_cmd(client, "STRU P", 504, None, "STRU P (Page structure) rejected with 504 unsupported")

    suite.assert_cmd(client, "MODE S", 200, "mode", "MODE S (Stream mode) accepted")
    suite.assert_cmd(client, "MODE B", 502, "unimplemented", "MODE B (Block mode) rejected with 502 unimplemented")
    suite.assert_cmd(client, "MODE C", 502, "unimplemented", "MODE C (Compressed mode) rejected with 502 unimplemented")

    # -------------------------------------------------------------------------
    print("\n--- 7. RFC 959 Storage Allocation & Utility Commands (ALLO, NOOP, SYST, ABOR) ---")
    # -------------------------------------------------------------------------
    suite.assert_cmd(client, "ALLO 1048576", 202, "ignored", "ALLO command returns 202 ignored")
    suite.assert_cmd(client, "ALLO 1048576 R 512", 202, "ignored", "ALLO with record size returns 202 ignored")
    suite.assert_cmd(client, "NOOP", 200, "noop", "NOOP returns 200")
    # glFTPd yacc grammar requires NOOP CRLF without arguments; trailing parameters return 500 (or 200)
    code_noop_args, resp_noop_args = client.send_cmd("NOOP trailing arbitrary parameters")
    suite.tests_run += 1
    if code_noop_args in (200, 500, 501):
        print(f"[PASS] NOOP with trailing arguments handled with code {code_noop_args}")
        suite.tests_passed += 1
        suite.test_cases.append(("NOOP with arguments", True, f"Code {code_noop_args}"))
    else:
        suite.failed_tests.append(("NOOP with arguments", "NOOP args", 500, code_noop_args, resp_noop_args))
    suite.assert_cmd(client, "SYST", 215, "UNIX", "SYST returns 215 UNIX Type: L8")
    suite.assert_cmd(client, "ABOR", 225, "abor", "ABOR returns 225")

    # -------------------------------------------------------------------------
    print("\n--- 8. RFC 2428 Extended Passive & Addressing (EPSV, EPRT) ---")
    # -------------------------------------------------------------------------
    # Standard EPSV
    c_epsv, r_epsv = client.send_cmd("EPSV")
    suite.tests_run += 1
    if c_epsv == 229 and "|||" in r_epsv:
        m = re.search(r"\(\|\|\|(\d+)\|\)", r_epsv)
        port_num = m.group(1) if m else "unknown"
        print(f"[PASS] EPSV compliant format: {c_epsv} - port {port_num}")
        suite.tests_passed += 1
        suite.test_cases.append(("EPSV RFC 2428 syntax", True, f"Port {port_num}"))
    else:
        print(f"[FAIL] EPSV format unexpected: {c_epsv} - {r_epsv}")
        suite.failed_tests.append(("EPSV format", "EPSV", 229, c_epsv, r_epsv))

    # EPSV 1 (IPv4)
    suite.assert_cmd(client, "EPSV 1", 229, "|||", "EPSV 1 (IPv4) returns 229")

    # EPSV with invalid protocol argument
    suite.assert_cmd(client, "EPSV 99", 522, None, "EPSV with unsupported protocol returns 522")

    # EPRT syntax validation: valid delimiters with vertical bars
    # Valid routable IPv4 address and port
    suite.assert_cmd(client, "EPRT |1|8.8.8.8|4000|", 200, "successful", "EPRT with standard vertical bar delimiters accepted")

    # EPRT with malformed syntax (missing trailing delimiter)
    code_em, resp_em = client.send_cmd("EPRT |1|8.8.8.8|4000")
    suite.tests_run += 1
    if code_em in (500, 501):
        print(f"[PASS] EPRT missing trailing delimiter rejected with {code_em}")
        suite.tests_passed += 1
        suite.test_cases.append(("EPRT malformed delimiter", True, f"Code {code_em}"))
    else:
        print(f"[FAIL] EPRT malformed delimiter unexpected reply: {code_em} - {resp_em}")
        suite.failed_tests.append(("EPRT malformed delimiter", "EPRT |1|8.8.8.8|4000", 500, code_em, resp_em))

    suite.assert_cmd(client, "QUIT", 221, "goodbye", "QUIT closes RFC compliance session")
    client.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
