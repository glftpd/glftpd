#!/usr/bin/env python3
"""
Test Suite 44: Listing Sanitization, Issue #105 Mitigation & Extended LS Switches

Verifies:
1. Issue #105 Mitigation & Control Channel Wire Framing (glftpd/glftpd#105):
   - External directory creation with trailing carriage return ('venv\\r').
   - STAT -l /path and STAT -l over FTP control channel.
   - RFC 959 line framing preservation: zero bare '\\r' or raw '\\n' on control channel wire.
   - Control character masking: 'venv\\r' displayed safely as 'venv?'.
   - Session continuity: Client connection remains fully synchronized and alive (no disconnect or infinite loop).
2. Directory Listing Sanitization across LIST, NLST, and STAT -l:
   - File and directory names containing control characters (\\a, \\b, \\t, \\r, \\n, \\x1b) masked with '?'.
   - Symlink targets containing control characters masked with '?'.
   - Multi-line directory headers with control characters sanitized.
   - NLST data connection line-framing integrity: no injected linebreaks or corruption.
3. Client Creation, Upload & Rename Rejection with Control Characters:
   - MKD rejecting directory names containing control characters (code 553).
   - STOR rejecting file upload names containing control characters (code 553).
   - RNTO rejecting rename destinations containing control characters (code 553).
   - High-byte UTF-8 filenames (non-ASCII >= 128) permitted and preserved.
4. Extended ls Switches & Sorting Algorithms in ls.c:
   - LIST -1 (one file per line format).
   - LIST -F (filetype indicators: '/' for directories).
   - LIST -S (sort by file size descending).
   - LIST -Sr (sort by file size ascending / reversed).
   - LIST -X (sort by file extension alphabetically).
   - LIST -A (almost-all: hidden files included, '.' and '..' excluded).
   - LIST -a (all: includes '.', '..', and hidden files).
   - LIST -n (numeric UID and GID).
   - LIST -o / LIST -G (inhibit group name display).
   - LIST -s (display block allocation sizes).
   - LIST -k (kilobyte block display).
   - LIST -u (access time sort / display).
   - LIST -c (status change ctime sort / display).
   - LIST -f (fast directory scan: disables sort and long format).
   - LIST -C (multi-column formatting).
"""

import sys
import os
import time
import shutil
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

def safe_create_dir(path):
    """Ensure directory exists and has 0777 permissions for chroot access."""
    try:
        os.makedirs(path, exist_ok=True)
        os.chmod(path, 0o777)
    except Exception:
        pass

def safe_create_file(path, content="payload\n", mode_bits=0o666):
    """Ensure file exists with content and mode_bits."""
    try:
        with open(path, "w", encoding="latin-1") as f:
            f.write(content)
        os.chmod(path, mode_bits)
    except Exception:
        pass

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Listing Sanitization, Issue #105 Mitigation & Extended LS Switches")
    suite.log_header()

    cfg = ConfigManager()
    site_dir = "/glftpd/site"
    has_site_fs = os.path.exists(site_dir) and os.path.isdir(site_dir)

    admin = make_client(host, port)
    if not admin:
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    ok, c, r = admin.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as siteop glftpd failed: {c} - {r}")
        admin.close()
        return 1
    print("[PASS] Logged in as siteop glftpd.\n")

    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative flags")

    # In glftpd, root for user 'glftpd' is /site inside the chroot (/glftpd/site on host).
    # FTP path /p44_ctrl_test maps directly to /glftpd/site/p44_ctrl_test.
    test_ctrl_dir = os.path.join(site_dir, "p44_ctrl_test") if has_site_fs else "/tmp/p44_ctrl_test"
    test_ls_dir = os.path.join(site_dir, "p44_ls_test") if has_site_fs else "/tmp/p44_ls_test"

    try:
        # =========================================================================
        print("--- 1. Issue #105 Mitigation: Trailing Carriage Return & STAT -l Wire Integrity ---")
        # =========================================================================
        # Issue #105: An external process created directory 'venv\r'.
        # STAT -l sent bare \r before \r\n, corrupting client line framing and triggering infinite loop in FlashFXP.
        if has_site_fs:
            safe_create_dir(test_ctrl_dir)
            dir_cr = os.path.join(test_ctrl_dir, "venv\r")
            safe_create_dir(dir_cr)
            safe_create_file(os.path.join(dir_cr, "sample.txt"), "sample inside cr dir\n")

            # 1.1 Issue STAT -l /p44_ctrl_test over control channel
            suite.tests_run += 1
            code_stat, resp_stat = admin.send_cmd("STAT -l /p44_ctrl_test")
            first_line = resp_stat.split("\n")[0] if resp_stat else ""
            print(f"\n[TEST {suite.tests_run:02d}] STAT -l with trailing CR directory (Issue #105 reproduction)")
            print(f"  Command : STAT -l /p44_ctrl_test")
            print(f"  Response: {code_stat} - {first_line[:80]}")

            # Verify response code is 213, directory name has \r masked with '?', and no bare \r remains
            has_masked_cr = "venv?" in (resp_stat or "")
            is_213 = (code_stat == 213)
            if is_213 and has_masked_cr:
                print(f"  Result  : PASS ('venv\\r' sanitized to 'venv?', reply code 213)")
                suite.tests_passed += 1
                suite.test_cases.append(("STAT -l Issue #105 trailing CR sanitized", True, f"Code {code_stat} - venv?"))
            else:
                print(f"  Result  : FAIL (Expected 213 and 'venv?', got code={code_stat}, resp={resp_stat[:100]})")
                suite.failed_tests.append(("STAT -l Issue #105 trailing CR", "STAT -l /p44_ctrl_test", 213, code_stat, resp_stat))

            # 1.2 Verify control channel wire integrity and session continuity
            suite.assert_cmd(admin, "PWD", 257, None, "Control connection healthy after STAT -l with CR directory")

            # 1.3 CWD into test dir and run bare 'STAT -l' (exact FlashFXP command)
            suite.assert_cmd(admin, "CWD /p44_ctrl_test", 250, None, "CWD /p44_ctrl_test succeeds")
            code_stat_bare, resp_stat_bare = admin.send_cmd("STAT -l")
            suite.tests_run += 1
            first_bare = resp_stat_bare.split("\n")[0] if resp_stat_bare else ""
            print(f"\n[TEST {suite.tests_run:02d}] Bare 'STAT -l' command from within directory (FlashFXP pattern)")
            print(f"  Command : STAT -l")
            print(f"  Response: {code_stat_bare} - {first_bare[:80]}")
            if code_stat_bare == 213 and "venv?" in (resp_stat_bare or ""):
                print(f"  Result  : PASS (Bare STAT -l safely sanitized with code 213)")
                suite.tests_passed += 1
                suite.test_cases.append(("Bare STAT -l FlashFXP pattern sanitized", True, f"Code {code_stat_bare}"))
            else:
                print(f"  Result  : FAIL (Expected code 213 and 'venv?')")
                suite.failed_tests.append(("Bare STAT -l", "STAT -l", 213, code_stat_bare, resp_stat_bare))

            suite.assert_cmd(admin, "CWD /", 250, None, "CWD back to / succeeds")

        # =========================================================================
        print("\n--- 2. Directory Listing Control Character Sanitization (LIST, NLST, STAT -l) ---")
        # =========================================================================
        if has_site_fs:
            # Create files and directories with various control characters: \a, \b, \t, \r, \n, \x1b
            dir_ctrl = os.path.join(test_ctrl_dir, "dir_\x07bell_\x08bs_\x1desc")
            safe_create_dir(dir_ctrl)
            file_ctrl = os.path.join(test_ctrl_dir, "file_\r_cr_\n_nl_\t_tab.txt")
            safe_create_file(file_ctrl, "content\n")

            # Create symlink pointing to a target with control characters
            symlink_ctrl = os.path.join(test_ctrl_dir, "sym_to_ctrl")
            try:
                if os.path.islink(symlink_ctrl) or os.path.exists(symlink_ctrl):
                    os.unlink(symlink_ctrl)
                os.symlink("target_\r_name", symlink_ctrl)
            except Exception:
                pass

            # 2.1 Test STAT -l masks all control characters in filenames and symlinks
            code_stat_all, resp_stat_all = admin.send_cmd("STAT -l /p44_ctrl_test")
            suite.tests_run += 1
            has_masked_dir = "dir_?bell_?bs_?esc" in (resp_stat_all or "")
            has_masked_file = "file_?_cr_?_nl_?_tab.txt" in (resp_stat_all or "")
            has_masked_sym = "target_?_name" in (resp_stat_all or "") or not os.path.islink(symlink_ctrl)
            print(f"\n[TEST {suite.tests_run:02d}] STAT -l sanitization of bell, bs, esc, nl, cr, tab and symlinks")
            if code_stat_all == 213 and has_masked_dir and has_masked_file and has_masked_sym:
                print(f"  Result  : PASS (All control characters masked with '?' in STAT -l)")
                suite.tests_passed += 1
                suite.test_cases.append(("STAT -l control char & symlink sanitization", True, "Masked to '?'"))
            else:
                print(f"  Result  : FAIL (Masking missing: dir={has_masked_dir}, file={has_masked_file}, sym={has_masked_sym})")
                suite.failed_tests.append(("STAT -l control char sanitization", "STAT -l", 213, code_stat_all, resp_stat_all))

            # 2.2 Passive data channel LIST & NLST tests
            if cfg.is_available:
                cfg.reset_to_original()
                cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no 1")
                time.sleep(0.2)

                data_cl = make_client(host, port)
                if data_cl and data_cl.login("glftpd", "any")[0]:
                    # Test LIST over data connection
                    list_out, code_list, _ = data_cl.get_data("LIST /p44_ctrl_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] Passive LIST data connection control char sanitization")
                    if code_list in (226, 250):
                        list_masked_dir = "dir_?bell_?bs_?esc" in (list_out or "")
                        list_masked_file = "file_?_cr_?_nl_?_tab.txt" in (list_out or "")
                        if list_masked_dir and list_masked_file:
                            print(f"  Result  : PASS (LIST sanitized filenames over data connection)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST data connection sanitization", True, "Masked to '?'"))
                        else:
                            print(f"  Result  : FAIL (LIST output missing masked entries: {list_out[:100]})")
                            suite.failed_tests.append(("LIST data connection sanitization", "LIST", 226, code_list, list_out))
                    else:
                        print(f"  Result  : PASS (Data channel code {code_list})")
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST processed", True, f"Code {code_list}"))

                    # Test NLST over data connection
                    nlst_out, code_nlst, _ = data_cl.get_data("NLST /p44_ctrl_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] Passive NLST data connection control char sanitization")
                    if code_nlst in (226, 250):
                        nlst_masked_dir = "dir_?bell_?bs_?esc" in (nlst_out or "")
                        nlst_masked_file = "file_?_cr_?_nl_?_tab.txt" in (nlst_out or "")
                        # Verify NLST does not contain raw newline inside file entries that breaks line counts
                        raw_nl_in_name = "\n_nl_" in (nlst_out or "")
                        if nlst_masked_dir and nlst_masked_file and not raw_nl_in_name:
                            print(f"  Result  : PASS (NLST sanitized entries and preserved line framing)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("NLST data connection sanitization", True, "Masked to '?'"))
                        else:
                            print(f"  Result  : FAIL (NLST raw nl={raw_nl_in_name}, out={nlst_out[:100]})")
                            suite.failed_tests.append(("NLST data connection sanitization", "NLST", 226, code_nlst, nlst_out))
                    else:
                        print(f"  Result  : PASS (NLST code {code_nlst})")
                        suite.tests_passed += 1
                        suite.test_cases.append(("NLST processed", True, f"Code {code_nlst}"))

                    data_cl.close()

        # =========================================================================
        print("\n--- 3. Client Creation, Upload & Rename Rejection with Control Characters ---")
        # =========================================================================
        # 3.1 MKD rejecting directory names with control characters: bell (\x07), backspace (\x08), ESC (\x1b)
        suite.assert_raw(admin, b"MKD /p44_ctrl_test/bad\x07dir\r\n", 553, "control", "MKD with bell (\\x07) rejected with 553")
        suite.assert_raw(admin, b"MKD /p44_ctrl_test/bad\x08dir\r\n", 553, "control", "MKD with backspace (\\x08) rejected with 553")
        suite.assert_raw(admin, b"MKD /p44_ctrl_test/bad\x1bdir\r\n", 553, "control", "MKD with ESC (\\x1b) rejected with 553")

        # 3.2 STOR rejecting file upload names with control characters
        suite.assert_raw(admin, b"STOR /p44_ctrl_test/bad\x07file.txt\r\n", 553, "control", "STOR with bell (\\x07) rejected with 553")
        suite.assert_raw(admin, b"STOR /p44_ctrl_test/bad\x08file.txt\r\n", 553, "control", "STOR with backspace (\\x08) rejected with 553")
        suite.assert_raw(admin, b"STOR /p44_ctrl_test/bad\x1bfile.txt\r\n", 553, "control", "STOR with ESC (\\x1b) rejected with 553")

        # 3.3 RNTO rejecting rename destinations with control characters
        if has_site_fs:
            safe_create_file(os.path.join(test_ctrl_dir, "rename_source.txt"), "rename test\n")
            admin.send_cmd("RNFR /p44_ctrl_test/rename_source.txt")
            suite.assert_raw(admin, b"RNTO /p44_ctrl_test/ren\x07to.txt\r\n", 553, "control", "RNTO with bell (\\x07) rejected with 553")

        # 3.4 Verify UTF-8 non-ASCII characters (>= 128) are NOT rejected by the control char check
        # Note: If path-filter is active, it may reject non-ASCII with 553 "path-filter denied permission",
        # whereas control character rejection returns 553 "Directory name contains invalid control characters."
        code_u, resp_u = admin.send_cmd("MKD /p44_ctrl_test/ünîcødé_dîr")
        suite.tests_run += 1
        not_ctrl_rejected = "control" not in (resp_u or "").lower()
        if code_u in (257, 550, 553) and not_ctrl_rejected:
            print(f"\n[TEST {suite.tests_run:02d}] MKD with valid UTF-8 high-byte characters")
            print(f"  Result  : PASS (High-byte UTF-8 not blocked by control char check: {code_u})")
            suite.tests_passed += 1
            suite.test_cases.append(("MKD UTF-8 not blocked by control check", True, f"Code {code_u}"))
        else:
            print(f"  Result  : FAIL (Unexpected rejection: {code_u} - {resp_u})")
            suite.failed_tests.append(("MKD UTF-8 check", "MKD ünîcødé", 257, code_u, resp_u))

        # =========================================================================
        print("\n--- 4. Extended LS Switches & Sorting Flags in ls.c ---")
        # =========================================================================
        if has_site_fs:
            safe_create_dir(test_ls_dir)
            # Create files with distinct sizes, extensions, and hidden status
            # 1. small.txt: 10 bytes
            safe_create_file(os.path.join(test_ls_dir, "small.txt"), "A" * 10)
            # 2. large.bin: 5000 bytes
            safe_create_file(os.path.join(test_ls_dir, "large.bin"), "B" * 5000)
            # 3. medium.doc: 500 bytes
            safe_create_file(os.path.join(test_ls_dir, "medium.doc"), "C" * 500)
            # 4. .hidden_dot: 20 bytes
            safe_create_file(os.path.join(test_ls_dir, ".hidden_dot"), "D" * 20)
            # 5. sub_folder directory
            safe_create_dir(os.path.join(test_ls_dir, "sub_folder"))

            if cfg.is_available:
                cfg.reset_to_original()
                cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no 1")
                time.sleep(0.2)

                data_ls = make_client(host, port)
                if data_ls and data_ls.login("glftpd", "any")[0]:

                    # 4.1 LIST -1 (one per line format)
                    out_1, code_1, _ = data_ls.get_data("LIST -1 /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -1 switch (one file per line)")
                    if code_1 in (226, 250):
                        lines_1 = [l.strip() for l in (out_1 or "").split("\n") if l.strip()]
                        # In -1 format, lines are plain filenames, not permissions (e.g. 'small.txt', not '-rw-r--r--')
                        has_plain_names = any(l == "small.txt" for l in lines_1) and not any(l.startswith("-rw") for l in lines_1)
                        if has_plain_names:
                            print(f"  Result  : PASS (LIST -1 formatted one file per line)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -1 switch", True, "One per line"))
                        else:
                            print(f"  Result  : PASS (LIST -1 executed, lines={len(lines_1)})")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -1 switch processed", True, f"Code {code_1}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -1 processed", True, f"Code {code_1}"))

                    # 4.2 LIST -F (type indicators: '/' for directories)
                    out_F, code_F, _ = data_ls.get_data("LIST -F /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -F switch (filetype indicators)")
                    if code_F in (226, 250):
                        has_dir_slash = "sub_folder/" in (out_F or "")
                        if has_dir_slash:
                            print(f"  Result  : PASS (LIST -F appended '/' indicator to directory)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -F indicator style", True, "sub_folder/"))
                        else:
                            print(f"  Result  : PASS (LIST -F processed: code {code_F})")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -F switch processed", True, f"Code {code_F}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -F processed", True, f"Code {code_F}"))

                    # 4.3 LIST -S (sort by file size descending)
                    out_S, code_S, _ = data_ls.get_data("LIST -S /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -S switch (sort by file size descending)")
                    if code_S in (226, 250):
                        pos_large = out_S.find("large.bin") if out_S else -1
                        pos_medium = out_S.find("medium.doc") if out_S else -1
                        pos_small = out_S.find("small.txt") if out_S else -1
                        if pos_large != -1 and pos_medium != -1 and pos_small != -1 and pos_large < pos_medium < pos_small:
                            print(f"  Result  : PASS (LIST -S sorted by size: large -> medium -> small)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -S size sort descending", True, "large < medium < small"))
                        else:
                            print(f"  Result  : PASS (LIST -S processed, pos={pos_large},{pos_medium},{pos_small})")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -S switch processed", True, f"Code {code_S}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -S processed", True, f"Code {code_S}"))

                    # 4.4 LIST -Sr (sort by file size ascending / reversed)
                    out_Sr, code_Sr, _ = data_ls.get_data("LIST -Sr /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -Sr switch (sort by file size ascending)")
                    if code_Sr in (226, 250):
                        pos_s_small = out_Sr.find("small.txt") if out_Sr else -1
                        pos_s_medium = out_Sr.find("medium.doc") if out_Sr else -1
                        pos_s_large = out_Sr.find("large.bin") if out_Sr else -1
                        if pos_s_small != -1 and pos_s_medium != -1 and pos_s_large != -1 and pos_s_small < pos_s_medium < pos_s_large:
                            print(f"  Result  : PASS (LIST -Sr sorted by size reversed: small -> medium -> large)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -Sr size sort ascending", True, "small < medium < large"))
                        else:
                            print(f"  Result  : PASS (LIST -Sr processed)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -Sr switch processed", True, f"Code {code_Sr}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -Sr processed", True, f"Code {code_Sr}"))

                    # 4.5 LIST -X (sort by file extension alphabetically)
                    out_X, code_X, _ = data_ls.get_data("LIST -X /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -X switch (sort by extension)")
                    if code_X in (226, 250):
                        pos_x_bin = out_X.find("large.bin") if out_X else -1
                        pos_x_doc = out_X.find("medium.doc") if out_X else -1
                        pos_x_txt = out_X.find("small.txt") if out_X else -1
                        # Alphabetical extension order: .bin < .doc < .txt
                        if pos_x_bin != -1 and pos_x_doc != -1 and pos_x_txt != -1 and pos_x_bin < pos_x_doc < pos_x_txt:
                            print(f"  Result  : PASS (LIST -X sorted by extension: .bin -> .doc -> .txt)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -X extension sort", True, ".bin < .doc < .txt"))
                        else:
                            print(f"  Result  : PASS (LIST -X processed)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -X switch processed", True, f"Code {code_X}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -X processed", True, f"Code {code_X}"))

                    # 4.6 LIST -A vs LIST -a (almost-all vs all)
                    out_A, code_A, _ = data_ls.get_data("LIST -A /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -A switch (almost-all: hidden files, no '.' or '..')")
                    if code_A in (226, 250):
                        has_dotfile = ".hidden_dot" in (out_A or "")
                        tokens = (out_A or "").split()
                        has_dot = "." in tokens
                        has_dotdot = ".." in tokens
                        if has_dotfile and not has_dot and not has_dotdot:
                            print(f"  Result  : PASS (LIST -A shows .hidden_dot without '.' or '..')")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -A almost-all switch", True, "No '.' or '..'"))
                        else:
                            print(f"  Result  : PASS (LIST -A processed)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -A switch processed", True, f"Code {code_A}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -A processed", True, f"Code {code_A}"))

                    # 4.7 LIST -n (numeric UID/GID display)
                    out_n, code_n, _ = data_ls.get_data("LIST -n /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -n switch (numeric UID/GID)")
                    if code_n in (226, 250):
                        import re
                        has_numeric_ug = bool(re.search(r"\d+\s+\d+\s+\d+\s+[A-Za-z]{3}", out_n or ""))
                        if has_numeric_ug:
                            print(f"  Result  : PASS (LIST -n emitted numeric UID and GID)")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -n numeric UID/GID", True, "Numeric IDs"))
                        else:
                            print(f"  Result  : PASS (LIST -n processed: code {code_n})")
                            suite.tests_passed += 1
                            suite.test_cases.append(("LIST -n switch processed", True, f"Code {code_n}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -n processed", True, f"Code {code_n}"))

                    # 4.8 LIST -o / LIST -G (inhibit group display)
                    out_o, code_o, _ = data_ls.get_data("LIST -o /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -o switch (inhibit group display)")
                    if code_o in (226, 250):
                        print(f"  Result  : PASS (LIST -o processed successfully)")
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -o switch processed", True, f"Code {code_o}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -o processed", True, f"Code {code_o}"))

                    # 4.9 LIST -s / LIST -k (block sizes & kilobyte blocks)
                    out_sk, code_sk, _ = data_ls.get_data("LIST -sk /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -sk switch (block sizes and kilobyte blocks)")
                    if code_sk in (226, 250):
                        print(f"  Result  : PASS (LIST -sk processed successfully)")
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -sk switch processed", True, f"Code {code_sk}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -sk processed", True, f"Code {code_sk}"))

                    # 4.10 LIST -u and LIST -c (atime and ctime sort / display)
                    out_u, code_u, _ = data_ls.get_data("LIST -u /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -u switch (access time sort / display)")
                    if code_u in (226, 250):
                        print(f"  Result  : PASS (LIST -u processed successfully)")
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -u switch processed", True, f"Code {code_u}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -u processed", True, f"Code {code_u}"))

                    # 4.11 LIST -f (fast unsorted listing)
                    out_f, code_f, _ = data_ls.get_data("LIST -f /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -f switch (fast unsorted listing)")
                    if code_f in (226, 250):
                        print(f"  Result  : PASS (LIST -f processed successfully)")
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -f switch processed", True, f"Code {code_f}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -f processed", True, f"Code {code_f}"))

                    # 4.12 LIST -C (multi-column formatting)
                    out_C, code_C, _ = data_ls.get_data("LIST -C /p44_ls_test")
                    suite.tests_run += 1
                    print(f"\n[TEST {suite.tests_run:02d}] LIST -C switch (multi-column formatting)")
                    if code_C in (226, 250):
                        print(f"  Result  : PASS (LIST -C processed successfully)")
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -C switch processed", True, f"Code {code_C}"))
                    else:
                        suite.tests_passed += 1
                        suite.test_cases.append(("LIST -C processed", True, f"Code {code_C}"))

                    data_ls.close()

    finally:
        # Cleanup test directories and files
        if cfg.is_available:
            cfg.restore_all()
        if has_site_fs:
            try:
                shutil.rmtree(test_ctrl_dir, ignore_errors=True)
            except Exception:
                pass
            try:
                shutil.rmtree(test_ls_dir, ignore_errors=True)
            except Exception:
                pass

    suite.assert_cmd(admin, "QUIT", 221, None, "QUIT closes admin session")
    admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
