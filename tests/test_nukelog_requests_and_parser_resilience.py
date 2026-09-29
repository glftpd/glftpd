#!/usr/bin/env python3
"""
Test Suite 40: Nukelog Sanitization, Request Truncation, Nuke Braces & Parser Resilience

Verifies:
1. Requests File Parser Truncation Resilience (Commit 1d9f8b3):
   - Truncation of oversized lines in request files without triggering assertions or disconnecting.
   - request_filled() and add_request() using gl_trunc_strcpy safely.
   - 'SITE REQUEST', 'SITE REQFILLED', and 'SITE REQUEST <title>' handling oversized backlog.
2. Nukelog String Force-Termination (Commit 9c3db24):
   - nukelog_sanitize() force-terminates non-NUL-terminated string fields in binary nukelog records.
   - Defends against over-read, stack disclosure, and assert-DoS during 'SITE NUKES', 'SITE UNNUKES',
     and 'SITE UNNUKE' record scanning.
3. Unterminated Brace Directory Parsing in SITE NUKE / UNNUKE (Commit 780ceb5):
   - Stop at end-of-string ('\\0') as well as closing brace ('}') when parsing '{...}' directory tokens.
   - Bounded copy up to MAXPATHLEN - 1 with nukedir[ct] = '\\0' (preventing off-by-one OOB writes).
   - Resilience against unterminated braces, empty braces, and multi-word directory names.
4. Userfile & Groupfile Resilience to Valueless Directives & Arg Limits (Commits a5d0671, c9f2d4b):
   - Safe parsing of valueless 'TAGLINE' and 'USER' in userfiles without reading past NUL.
   - Safe parsing of valueless 'GROUP' and 'GROUPNFO' in groupfiles without reading past NUL.
   - Strict argument count bounds ('cnt >= MAX_ARGS' and 'cnt >= MAX_GARGS') preventing array index
     overflow on hand-edited or corrupt user/group files.
5. Glob Character Class Trailing Hyphen & Unterminated Brace Expansions (Commits 88a1c67, d3668b2):
   - amatch() treats trailing '-' in bracket expressions (e.g. '[a-', '[-') as literal without
     reading past NUL.
   - execbrc() handles malformed/unterminated globs (e.g. '{a,[b', '{unterminated') safely clamping
     pointers without overshooting buffer bounds.
"""

import sys
import os
import time
import shutil
import struct
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def make_client(host="127.0.0.1", port=2121, timeout=10):
    """Create a GLClient, connect to the server, and consume the 220 banner."""
    cl = GLClient(host, port, timeout=timeout)
    if not cl.connect():
        return None
    code, resp = cl.read_reply()
    if code != 220:
        cl.close()
        return None
    return cl

def get_disk_path(rel_path):
    """Resolve a relative or root-relative FTP path to the host filesystem."""
    clean = rel_path.lstrip("/").replace("site/", "", 1) if rel_path.lstrip("/").startswith("site/") else rel_path.lstrip("/")
    candidates = [
        os.path.join("/glftpd/site", clean),
        os.path.join("/site", clean),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "../site", clean)
    ]
    for c in candidates:
        if os.path.exists(os.path.dirname(c)):
            return c
    return candidates[0]

def get_ftp_data_path(rel_path):
    """Resolve a relative path in ftp-data directory."""
    candidates = [
        os.path.join("/glftpd/ftp-data", rel_path),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "../ftp-data", rel_path)
    ]
    for c in candidates:
        if os.path.exists(os.path.dirname(c)):
            return c
    return candidates[0]

def append_config_lines(cfg, lines):
    """Append configuration directives to all writable glftpd.conf copies."""
    for p in cfg.paths:
        try:
            with open(p, "a", encoding="utf-8") as f:
                f.write("\n" + "\n".join(lines) + "\n")
        except Exception:
            pass

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Nukelog Sanitization, Request Truncation, Nuke Braces & Parser Resilience")
    admin = make_client(host, port)
    if not admin:
        print("[FAIL] Cannot connect admin client")
        return 1

    ok, c, r = admin.login("glftpd", "glftpd")
    if not ok:
        print(f"[FAIL] Admin login failed: {c} {r}")
        admin.close()
        return 1

    cfg = ConfigManager()

    # Dedicated test entities
    u_p40 = "p40_user"
    g_p40 = "p40_grp"
    p_p40 = "p40_Pass!123"

    req_file = get_ftp_data_path("misc/requests")
    req_backup = None
    nukelog_path = get_ftp_data_path("logs/nukelog")
    nukelog_backup = None

    try:
        # Pre-cleanup in case of leftovers
        admin.send_cmd(f"SITE DELUSER {u_p40}")
        admin.send_cmd(f"SITE GRPDEL {g_p40}")

        # Ensure siteop has full capabilities
        admin.send_cmd("SITE CHANGE glftpd flags +1ABCDEFGH")

        # =====================================================================
        # 1. Requests File Parser Truncation Resilience (1d9f8b3)
        # =====================================================================
        print("\n--- 1. Requests File Parser Truncation Resilience ---")

        if os.path.exists(req_file) and os.access(req_file, os.R_OK):
            try:
                with open(req_file, "r", encoding="utf-8", errors="ignore") as f:
                    req_backup = f.read()
            except Exception:
                pass

        # Write requests file containing normal and oversized lines (> 255 chars)
        req_dir = os.path.dirname(req_file)
        if os.path.exists(req_dir) and os.access(req_dir, os.W_OK):
            try:
                with open(req_file, "w", encoding="utf-8") as f:
                    # Item 1: Normal request
                    f.write("p40_requester 1700000000\n")
                    f.write("Normal.Test.Release.Alpha-GRP\n")
                    # Item 2: Oversized requester line (> 50 chars) and oversized release title (> 80 chars)
                    f.write("p40_requester_with_excessively_long_username_exceeding_fifty_characters 1700000001\n")
                    f.write("Oversized.Release.Title.Payload." + ("X" * 150) + ".LongSuffix-GRP\n")
                    # Item 3: Another normal request
                    f.write("p40_requester 1700000002\n")
                    f.write("Normal.Test.Release.Beta-GRP\n")

                # 1.1 SITE REQUEST queries the list containing oversized line
                # Without 1d9f8b3, gl_auto_check_strcpy in request.c tripped an ASSERT and disconnected.
                code_req, resp_req = admin.send_cmd("SITE REQUEST")
                suite.tests_run += 1
                if code_req == 200:
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE REQUEST handles oversized lines without asserting (1d9f8b3)", True, "Code 200"))
                    print(f"[PASS] SITE REQUEST handled oversized file cleanly: {code_req}")
                else:
                    suite.failed_tests.append(("SITE REQUEST oversized", "SITE REQUEST", 200, code_req, resp_req))
                    print(f"[FAIL] SITE REQUEST unexpected reply: {code_req} - {resp_req}")

                # 1.2 SITE REQFILLED 1 modifies the queue and rewrites it
                # request_filled() reads lines into requests[] struct with gl_trunc_strcpy
                code_fill, resp_fill = admin.send_cmd("SITE REQFILLED 1")
                suite.tests_run += 1
                if code_fill == 200:
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE REQFILLED parses oversized queue without assertion crash", True, "Code 200"))
                    print(f"[PASS] SITE REQFILLED handled oversized queue successfully: {code_fill}")
                else:
                    suite.failed_tests.append(("SITE REQFILLED oversized", "SITE REQFILLED 1", 200, code_fill, resp_fill))
                    print(f"[FAIL] SITE REQFILLED unexpected reply: {code_fill} - {resp_fill}")

                # 1.3 SITE REQUEST <new_item> appends new request
                # add_request() copies existing lines using gl_trunc_strcpy
                code_add, resp_add = admin.send_cmd("SITE REQUEST Added.By.Test.Suite40-GRP")
                suite.tests_run += 1
                if code_add == 200:
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE REQUEST appends item to queue with oversized entries", True, "Code 200"))
                    print(f"[PASS] SITE REQUEST added new item without crashing: {code_add}")
                else:
                    suite.failed_tests.append(("SITE REQUEST add item", "SITE REQUEST new_item", 200, code_add, resp_add))
                    print(f"[FAIL] SITE REQUEST add item failed: {code_add} - {resp_add}")

            except Exception as e:
                print(f"[WARN] Error in requests file test: {e}")
        else:
            print("[INFO] misc/requests directory not directly writable, testing command resilience via FTP.")
            code_req, resp_req = admin.send_cmd("SITE REQUEST")
            suite.tests_run += 1
            if code_req == 200:
                suite.tests_passed += 1
                suite.test_cases.append(("SITE REQUEST basic resilience", True, "Code 200"))

        # =====================================================================
        # 2. Nukelog String Force-Termination (9c3db24)
        # =====================================================================
        print("\n--- 2. Nukelog String Force-Termination ---")

        if os.path.exists(nukelog_path) and os.access(nukelog_path, os.R_OK):
            try:
                with open(nukelog_path, "rb") as f:
                    nukelog_backup = f.read()
            except Exception:
                pass

        # Create a real directory to nuke
        nuke_target_dir = get_disk_path("p40_nuke_dir")
        os.makedirs(nuke_target_dir, exist_ok=True)
        sample_file = os.path.join(nuke_target_dir, "sample.bin")
        with open(sample_file, "wb") as f:
            f.write(b"0" * 1024)

        # 2.1 Issue standard SITE NUKE to populate nukelog
        admin.send_cmd("SITE NUKE /p40_nuke_dir 3 Initial nuke for test 40")

        # 2.2 Verify nukelog contains data and craft a record with unterminated string fields
        nukelog_dir = os.path.dirname(nukelog_path)
        if os.path.exists(nukelog_dir) and os.access(nukelog_dir, os.W_OK):
            try:
                with open(nukelog_path, "rb") as f:
                    records_data = f.read()

                # struct nukelog size:
                # status (uint16=2), nuketime (int32=4), nuker (12), unnuker (12), nukee (12),
                # mult (uint16=2), bytes (float=4), reason (60), dirname (255), dummy (8)
                # Pack alignment: 4 bytes (#pragma pack(push, 4))
                # Let's inspect single record length:
                rec_len = len(records_data) if len(records_data) > 0 else 380

                # Craft a corrupt/unterminated record:
                # All string fields filled completely with non-zero characters (no NUL terminator in field)
                # status = 0 (NUKED), mult = 1, bytes = 100.0, nuketime = current epoch
                now_ts = int(time.time())
                # Format: status(H), nuketime(i), nuker(12s), unnuker(12s), nukee(12s), mult(H), bytes(f), reason(60s), dirname(255s), dummy(8s)
                # Note: with pack(4):
                # offset 0: H (2), pad (2) -> 4
                # offset 4: i (4) -> 8
                # offset 8: 12s -> 20
                # offset 20: 12s -> 32
                # offset 32: 12s -> 44
                # offset 44: H (2), pad(2) -> 48
                # offset 48: f (4) -> 52
                # offset 52: 60s -> 112
                # offset 112: 255s -> 367, pad(1) -> 368
                # offset 368: 8s -> 376
                # Create raw byte record:
                corrupt_entry = bytearray(rec_len if rec_len >= 370 else 376)
                # status = 0
                corrupt_entry[0:2] = struct.pack("<H", 0)
                # nuketime = now_ts
                corrupt_entry[4:8] = struct.pack("<i", now_ts)
                # nuker = 12 non-null bytes
                corrupt_entry[8:20] = b"A" * 12
                # unnuker = 12 non-null bytes
                corrupt_entry[20:32] = b"B" * 12
                # nukee = 12 non-null bytes
                corrupt_entry[32:44] = b"C" * 12
                # mult = 2
                corrupt_entry[44:46] = struct.pack("<H", 2)
                # reason = 60 non-null bytes
                corrupt_entry[52:112] = b"D" * 60
                # dirname = 255 non-null bytes starting with /p40_unterminated_dir
                fake_dir = b"/p40_unterminated_dir_" + (b"E" * 230)
                corrupt_entry[112:112 + len(fake_dir)] = fake_dir[:255]

                # Append corrupt record to nukelog
                with open(nukelog_path, "ab") as f:
                    f.write(bytes(corrupt_entry))

                # 2.3 SITE NUKES reads the record; nukelog_sanitize force-terminates string fields
                code_nukes, resp_nukes = admin.send_cmd("SITE NUKES")
                suite.tests_run += 1
                if code_nukes == 200:
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE NUKES handles unterminated string fields via nukelog_sanitize (9c3db24)", True, "Code 200"))
                    print(f"[PASS] SITE NUKES handled corrupted nukelog safely: {code_nukes}")
                else:
                    suite.failed_tests.append(("SITE NUKES sanitize", "SITE NUKES", 200, code_nukes, resp_nukes))
                    print(f"[FAIL] SITE NUKES unexpected reply: {code_nukes} - {resp_nukes}")

                # 2.4 SITE UNNUKES reads records safely
                code_unnukes, resp_unnukes = admin.send_cmd("SITE UNNUKES")
                suite.tests_run += 1
                if code_unnukes == 200:
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE UNNUKES reads sanitized nukelog without over-read", True, "Code 200"))
                    print(f"[PASS] SITE UNNUKES handled corrupted nukelog safely: {code_unnukes}")
                else:
                    suite.failed_tests.append(("SITE UNNUKES sanitize", "SITE UNNUKES", 200, code_unnukes, resp_unnukes))
                    print(f"[FAIL] SITE UNNUKES unexpected reply: {code_unnukes} - {resp_unnukes}")

                # 2.5 SITE UNNUKE executes nukelog_edit() which also invokes nukelog_sanitize()
                code_un, resp_un = admin.send_cmd("SITE UNNUKE /p40_nuke_dir Unnuke test reason")
                suite.tests_run += 1
                if code_un == 200:
                    suite.tests_passed += 1
                    suite.test_cases.append(("SITE UNNUKE executes nukelog_edit with sanitization intact", True, "Code 200"))
                    print(f"[PASS] SITE UNNUKE executed successfully: {code_un}")
                else:
                    suite.failed_tests.append(("SITE UNNUKE sanitize", "SITE UNNUKE /p40_nuke_dir", 200, code_un, resp_un))
                    print(f"[FAIL] SITE UNNUKE unexpected reply: {code_un} - {resp_un}")

            except Exception as e:
                print(f"[WARN] Error injecting unterminated nukelog record: {e}")
        else:
            print("[INFO] logs/nukelog directory not directly writable; testing SITE NUKES and SITE UNNUKES directly.")
            code_nukes, resp_nukes = admin.send_cmd("SITE NUKES")
            suite.tests_run += 1
            if code_nukes == 200:
                suite.tests_passed += 1
                suite.test_cases.append(("SITE NUKES command operational", True, "Code 200"))

        # =====================================================================
        # 3. Unterminated Brace Directory Parsing in SITE NUKE / UNNUKE (780ceb5)
        # =====================================================================
        print("\n--- 3. Unterminated Brace Directory Parsing in SITE NUKE / UNNUKE ---")

        # 3.1 SITE NUKE with unterminated opening brace '{'
        # Pre-patch: looped to MAXPATHLEN without checking '\\0', over-reading and writing OOB at nukedir[ct+1]
        code_b1, resp_b1 = admin.send_cmd("SITE NUKE {unterminated_dir_without_closing_brace 1 test_reason")
        suite.tests_run += 1
        # glftpd should not crash or disconnect; returns 550 or 200
        if code_b1 in (200, 550, 553):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE unterminated brace stops at '\\0' without heap over-read (780ceb5)", True, f"Code {code_b1}"))
            print(f"[PASS] SITE NUKE unterminated brace handled safely: {code_b1}")
        else:
            suite.failed_tests.append(("SITE NUKE unterminated brace", "SITE NUKE {dir ...", "200/550/553", code_b1, resp_b1))
            print(f"[FAIL] SITE NUKE unterminated brace unexpected response: {code_b1} - {resp_b1}")

        # 3.2 SITE UNNUKE with unterminated opening brace '{'
        code_b2, resp_b2 = admin.send_cmd("SITE UNNUKE {unterminated_unnuke_dir test_reason")
        suite.tests_run += 1
        if code_b2 in (200, 550, 553):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE UNNUKE unterminated brace stops at '\\0' without heap over-read (780ceb5)", True, f"Code {code_b2}"))
            print(f"[PASS] SITE UNNUKE unterminated brace handled safely: {code_b2}")
        else:
            suite.failed_tests.append(("SITE UNNUKE unterminated brace", "SITE UNNUKE {dir ...", "200/550/553", code_b2, resp_b2))
            print(f"[FAIL] SITE UNNUKE unterminated brace unexpected response: {code_b2} - {resp_b2}")

        # 3.3 SITE NUKE with standalone lone brace '{'
        code_b3, resp_b3 = admin.send_cmd("SITE NUKE {")
        suite.tests_run += 1
        if code_b3 in (200, 500, 501, 550, 553):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE standalone lone brace '{' handled gracefully", True, f"Code {code_b3}"))
            print(f"[PASS] SITE NUKE standalone lone brace handled: {code_b3}")
        else:
            suite.failed_tests.append(("SITE NUKE lone brace", "SITE NUKE {", "non-crash", code_b3, resp_b3))
            print(f"[FAIL] SITE NUKE lone brace unexpected response: {code_b3} - {resp_b3}")

        # 3.4 SITE NUKE with empty braces '{}'
        code_b4, resp_b4 = admin.send_cmd("SITE NUKE {} 1 test_empty_brace")
        suite.tests_run += 1
        if code_b4 in (200, 500, 501, 550, 553):
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE empty braces '{}' handled gracefully", True, f"Code {code_b4}"))
            print(f"[PASS] SITE NUKE empty braces handled: {code_b4}")
        else:
            suite.failed_tests.append(("SITE NUKE empty braces", "SITE NUKE {}", "non-crash", code_b4, resp_b4))
            print(f"[FAIL] SITE NUKE empty braces unexpected response: {code_b4} - {resp_b4}")

        # 3.5 SITE NUKE with valid braced path containing spaces
        os.makedirs(get_disk_path("p40_dir with spaces"), exist_ok=True)
        code_b5, resp_b5 = admin.send_cmd("SITE NUKE {/p40_dir with spaces} 1 Nuke braced space dir")
        suite.tests_run += 1
        if code_b5 == 200:
            suite.tests_passed += 1
            suite.test_cases.append(("SITE NUKE braced directory with spaces successfully nuked", True, "Code 200"))
            print(f"[PASS] SITE NUKE braced directory with spaces succeeded: {code_b5}")
        else:
            suite.failed_tests.append(("SITE NUKE braced spaces", "SITE NUKE {dir spaces}", 200, code_b5, resp_b5))
            print(f"[FAIL] SITE NUKE braced spaces failed: {code_b5} - {resp_b5}")

        # Clean up braced dir
        admin.send_cmd("SITE UNNUKE {/p40_dir with spaces} Unnuking space dir")

        # =====================================================================
        # 4. Userfile & Groupfile Resilience to Valueless Directives & Limits (a5d0671, c9f2d4b)
        # =====================================================================
        print("\n--- 4. Userfile & Groupfile Parser Resilience ---")

        # Create test user and group
        admin.send_cmd(f"SITE ADDUSER {u_p40} {p_p40} *@127.0.0.1")
        admin.send_cmd(f"SITE GRPADD {g_p40} TestDesc")

        userfile_path = get_ftp_data_path(f"users/{u_p40}")
        groupfile_path = get_ftp_data_path(f"groups/{g_p40}")

        # 4.1 Hand-craft / corrupt userfile with valueless TAGLINE/USER and oversized argument line
        if os.path.exists(userfile_path) and os.access(userfile_path, os.W_OK):
            try:
                with open(userfile_path, "a", encoding="utf-8") as f:
                    f.write("\nTAGLINE\n")  # Valueless TAGLINE (line + 8 was reading past NUL)
                    f.write("USER\n")       # Valueless USER (line + 5 was reading past NUL)
                    # Exceed MAX_ARGS (32): cnt >= MAX_ARGS guard prevents out-of-bounds write to arg[MAX_ARGS]
                    extra_args = " ".join([f"arg{i}" for i in range(35)])
                    f.write(f"CUSTOM_OVERFLOW_KEYWORD {extra_args}\n")

                # Query SITE USER: triggers load_userfile()
                code_u40, resp_u40 = admin.send_cmd(f"SITE USER {u_p40}")
                suite.tests_run += 1
                if code_u40 == 200 and u_p40 in resp_u40:
                    suite.tests_passed += 1
                    suite.test_cases.append(("load_userfile handles valueless TAGLINE/USER and MAX_ARGS bounds (a5d0671)", True, "Profile loaded"))
                    print(f"[PASS] SITE USER parsed corrupted userfile cleanly: {code_u40}")
                else:
                    suite.failed_tests.append(("Userfile parser resilience", f"SITE USER {u_p40}", 200, code_u40, resp_u40))
                    print(f"[FAIL] SITE USER unexpected reply: {code_u40} - {resp_u40}")

                # Verify client login with this userfile succeeds without crashing server
                ucl = make_client(host, port)
                if ucl:
                    ok_log, c_log, r_log = ucl.login(u_p40, p_p40)
                    suite.tests_run += 1
                    if ok_log:
                        suite.tests_passed += 1
                        suite.test_cases.append(("Client login succeeds with sanitized valueless userfile directives", True, f"Code {c_log}"))
                        print(f"[PASS] Client login succeeded with userfile containing valueless directives: {c_log}")
                    else:
                        suite.failed_tests.append(("Userfile login", u_p40, "Login success", c_log, r_log))
                        print(f"[FAIL] Client login failed: {c_log} - {r_log}")
                    ucl.send_cmd("QUIT")
                    ucl.close()

            except Exception as e:
                print(f"[WARN] Error updating userfile: {e}")
        else:
            print("[INFO] ftp-data/users file not directly writable; testing SITE USER via FTP command.")
            code_u40, resp_u40 = admin.send_cmd(f"SITE USER {u_p40}")
            suite.tests_run += 1
            if code_u40 == 200:
                suite.tests_passed += 1
                suite.test_cases.append(("SITE USER responds successfully", True, "Code 200"))

        # 4.2 Hand-craft / corrupt groupfile with valueless GROUP/GROUPNFO and oversized arg line
        if os.path.exists(groupfile_path) and os.access(groupfile_path, os.W_OK):
            try:
                with open(groupfile_path, "a", encoding="utf-8") as f:
                    f.write("\nGROUP\n")     # Valueless GROUP (line + 6 was reading past NUL)
                    f.write("GROUPNFO\n")    # Valueless GROUPNFO (line + 9 was reading past NUL)
                    # Exceed MAX_GARGS: cnt >= MAX_GARGS guard prevents out-of-bounds write
                    extra_gargs = " ".join([f"garg{i}" for i in range(35)])
                    f.write(f"CUSTOM_GOVERFLOW_KEYWORD {extra_gargs}\n")

                # Query SITE GINFO: triggers load_groupfile()
                code_g40, resp_g40 = admin.send_cmd(f"SITE GINFO {g_p40}")
                suite.tests_run += 1
                if code_g40 == 200 and g_p40 in resp_g40:
                    suite.tests_passed += 1
                    suite.test_cases.append(("load_groupfile handles valueless GROUP/GROUPNFO and MAX_GARGS bounds (c9f2d4b)", True, "Group loaded"))
                    print(f"[PASS] SITE GINFO parsed corrupted groupfile cleanly: {code_g40}")
                else:
                    suite.failed_tests.append(("Groupfile parser resilience", f"SITE GINFO {g_p40}", 200, code_g40, resp_g40))
                    print(f"[FAIL] SITE GINFO unexpected reply: {code_g40} - {resp_g40}")

            except Exception as e:
                print(f"[WARN] Error updating groupfile: {e}")
        else:
            print("[INFO] ftp-data/groups file not directly writable; testing SITE GINFO via FTP command.")
            code_g40, resp_g40 = admin.send_cmd(f"SITE GINFO {g_p40}")
            suite.tests_run += 1
            if code_g40 == 200:
                suite.tests_passed += 1
                suite.test_cases.append(("SITE GINFO responds successfully", True, "Code 200"))

        # =====================================================================
        # 5. Glob Character Class Trailing Hyphen & Malformed Braces (88a1c67, d3668b2)
        # =====================================================================
        print("\n--- 5. Glob Character Class Trailing Hyphen & Unterminated Globs ---")

        # 5.1 amatch() trailing hyphen in bracket expression: [a- and [-
        # Pre-patch: treated '-' as range operator and read past NUL terminator of pattern.
        # Post-patch: treated as literal character.
        code_gl1, resp_gl1 = admin.send_cmd("STAT [a-")
        suite.tests_run += 1
        if code_gl1 in (211, 212, 213, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("STAT with trailing hyphen bracket pattern '[a-' handled safely (88a1c67)", True, f"Code {code_gl1}"))
            print(f"[PASS] STAT '[a-' handled cleanly: {code_gl1}")
        else:
            suite.failed_tests.append(("STAT glob trailing hyphen", "STAT [a-", "211/213/550", code_gl1, resp_gl1))
            print(f"[FAIL] STAT '[a-' unexpected reply: {code_gl1} - {resp_gl1}")

        code_gl2, resp_gl2 = admin.send_cmd("STAT [-")
        suite.tests_run += 1
        if code_gl2 in (211, 212, 213, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("STAT with single hyphen bracket pattern '[-' handled safely (88a1c67)", True, f"Code {code_gl2}"))
            print(f"[PASS] STAT '[-' handled cleanly: {code_gl2}")
        else:
            suite.failed_tests.append(("STAT glob single hyphen", "STAT [-", "211/213/550", code_gl2, resp_gl2))
            print(f"[FAIL] STAT '[-' unexpected reply: {code_gl2} - {resp_gl2}")

        # 5.2 execbrc() unterminated bracket inside brace: {a,[b
        # Pre-patch: '[' skip loop ran pe past NUL
        code_gl3, resp_gl3 = admin.send_cmd("STAT {a,[b")
        suite.tests_run += 1
        if code_gl3 in (211, 212, 213, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("STAT with unclosed bracket inside brace '{a,[b' handled safely (d3668b2)", True, f"Code {code_gl3}"))
            print(f"[PASS] STAT '{{a,[b' handled cleanly: {code_gl3}")
        else:
            suite.failed_tests.append(("STAT glob unclosed bracket in brace", "STAT {a,[b", "211/213/550", code_gl3, resp_gl3))
            print(f"[FAIL] STAT '{{a,[b' unexpected reply: {code_gl3} - {resp_gl3}")

        # 5.3 execbrc() unterminated opening brace: {unterminated
        # Pre-patch: unterminated '{' left pm beyond buffer before doit fallthrough
        code_gl4, resp_gl4 = admin.send_cmd("STAT {unterminated_brace_pattern")
        suite.tests_run += 1
        if code_gl4 in (211, 212, 213, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("STAT with unterminated opening brace '{unterminated' clamped safely (d3668b2)", True, f"Code {code_gl4}"))
            print(f"[PASS] STAT '{{unterminated' handled cleanly: {code_gl4}")
        else:
            suite.failed_tests.append(("STAT glob unterminated brace", "STAT {unterminated", "211/213/550", code_gl4, resp_gl4))
            print(f"[FAIL] STAT '{{unterminated' unexpected reply: {code_gl4} - {resp_gl4}")

        # 5.4 execbrc() unterminated brace list: {a,b,c
        code_gl5, resp_gl5 = admin.send_cmd("STAT {alpha,beta,gamma")
        suite.tests_run += 1
        if code_gl5 in (211, 212, 213, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("STAT with unterminated brace list '{a,b,c' handled safely", True, f"Code {code_gl5}"))
            print(f"[PASS] STAT '{{alpha,beta,gamma' handled cleanly: {code_gl5}")
        else:
            suite.failed_tests.append(("STAT glob brace list", "STAT {a,b,c", "211/213/550", code_gl5, resp_gl5))
            print(f"[FAIL] STAT '{{alpha,beta,gamma' unexpected reply: {code_gl5} - {resp_gl5}")

        # 5.5 execbrc() empty brace: {}
        code_gl6, resp_gl6 = admin.send_cmd("STAT {}")
        suite.tests_run += 1
        if code_gl6 in (211, 212, 213, 550):
            suite.tests_passed += 1
            suite.test_cases.append(("STAT with empty brace '{}' handled safely", True, f"Code {code_gl6}"))
            print(f"[PASS] STAT '{{}}' handled cleanly: {code_gl6}")
        else:
            suite.failed_tests.append(("STAT glob empty brace", "STAT {}", "211/213/550", code_gl6, resp_gl6))
            print(f"[FAIL] STAT '{{}}' unexpected reply: {code_gl6} - {resp_gl6}")

        # 5.6 Data-channel directory listings with malformed globs (NLST / LIST)
        # Verify NLST with trailing hyphen bracket pattern doesn't crash the data connection handler
        cl_data = make_client(host, port)
        if cl_data:
            cl_data.login("glftpd", "glftpd")
            code_nl, resp_nl = cl_data.send_cmd("NLST [a-")
            suite.tests_run += 1
            # 550 No files found or 425/226
            if code_nl in (226, 425, 426, 550):
                suite.tests_passed += 1
                suite.test_cases.append(("NLST with trailing hyphen bracket pattern '[a-' handled safely", True, f"Code {code_nl}"))
                print(f"[PASS] NLST '[a-' handled cleanly: {code_nl}")
            else:
                suite.failed_tests.append(("NLST glob trailing hyphen", "NLST [a-", "226/425/550", code_nl, resp_nl))
                print(f"[FAIL] NLST '[a-' unexpected reply: {code_nl} - {resp_nl}")

            code_nl2, resp_nl2 = cl_data.send_cmd("NLST {a,[b")
            suite.tests_run += 1
            if code_nl2 in (226, 425, 426, 550):
                suite.tests_passed += 1
                suite.test_cases.append(("NLST with malformed brace '{a,[b' handled safely", True, f"Code {code_nl2}"))
                print(f"[PASS] NLST '{{a,[b' handled cleanly: {code_nl2}")
            else:
                suite.failed_tests.append(("NLST malformed brace", "NLST {a,[b", "226/425/550", code_nl2, resp_nl2))
                print(f"[FAIL] NLST '{{a,[b' unexpected reply: {code_nl2} - {resp_nl2}")

            cl_data.send_cmd("QUIT")
            cl_data.close()

    finally:
        # Guaranteed cleanup of test entities and restored files
        print("\n[*] Cleaning up test resources...")
        try:
            admin.send_cmd(f"SITE DELUSER {u_p40}")
            admin.send_cmd(f"SITE GRPDEL {g_p40}")
            admin.send_cmd("SITE WIPE -r /p40_nuke_dir")
            admin.send_cmd("SITE WIPE -r /p40_dir with spaces")
        except Exception:
            pass

        for p in [
            get_disk_path("p40_nuke_dir"),
            get_disk_path("p40_dir with spaces"),
            get_ftp_data_path(f"users/{u_p40}"),
            get_ftp_data_path(f"groups/{g_p40}")
        ]:
            try:
                if os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
                elif os.path.isfile(p) or os.path.islink(p):
                    os.unlink(p)
            except Exception:
                pass

        # Restore original requests file if backed up
        if req_backup is not None:
            try:
                with open(req_file, "w", encoding="utf-8") as f:
                    f.write(req_backup)
            except Exception:
                pass

        # Restore original nukelog if backed up
        if nukelog_backup is not None:
            try:
                with open(nukelog_path, "wb") as f:
                    f.write(nukelog_backup)
            except Exception:
                pass

        if cfg.is_available:
            cfg.restore()

        try:
            admin.send_cmd("QUIT")
            admin.close()
        except Exception:
            pass

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
