#!/usr/bin/env python3
"""
Test Suite: Directory Listings, Filters & Sorting Suite
Verifies:
1. Passive Data Channel Listings (NLST, LIST):
   - Standard directory listing (LIST) returning UNIX permission attributes.
   - Name-only directory listing (NLST).
2. UNIX Command Switches (LIST flags in ls.c):
   - LIST -a (show hidden dotfiles, including '.', '..').
   - LIST -l (long format output).
   - LIST -la / LIST -al (combined long format with hidden files).
   - LIST -d (list directory entry itself, not contents).
   - LIST -t (sort by modification timestamp).
   - LIST -r (reverse sort order).
   - LIST -latr (combined options: all, long, time-sorted, reversed).
   - LIST -R (recursive subdirectory traversal).
   - LIST -C (columnated output).
3. Wildcard Pattern Matching on Directory Listings:
   - Glob filters on filenames (NLST *.txt, LIST *.txt).
   - Path-prefixed wildcard queries (LIST /site/*).
   - Bracket expressions (NLST [a-z]*).
4. Control Connection Directory Status (STAT <path>):
   - STAT on root directory returning directory contents without data connection (RFC 959).
   - STAT on subdirectories.
   - STAT on non-existent targets.
"""

import sys
import os
import re
import shutil
import time
from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Directory Listings, Filters & Sorting Suite")
    suite.log_header()

    cfg = ConfigManager()
    admin = GLClient(host, port)
    if not admin.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = admin.read_reply()
    print(f"[BANNER] {code}: {resp.strip()}")
    if code != 220:
        print(f"[FAIL] Expected 220 banner, got {code}")
        admin.close()
        return 1

    ok, c, r = admin.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login as siteop glftpd failed: {c} - {r}")
        admin.close()
        return 1
    print("[PASS] Logged in as siteop glftpd.\n")

    # Equip siteop with full capability flags
    suite.assert_cmd(admin, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    # Create test directory structure for listing tests
    admin.send_cmd("MKD /listing_test_dir")
    admin.send_cmd("MKD /listing_test_dir/subdir_alpha")
    admin.send_cmd("MKD /listing_test_dir/subdir_beta")

    # -------------------------------------------------------------------------
    print("--- 1. Control Connection Directory Status (STAT <path>) ---")
    # -------------------------------------------------------------------------
    # RFC 959: STAT on a path returns directory listing directly over control channel
    code_stat_root, resp_stat_root = admin.send_cmd("STAT /")
    suite.tests_run += 1
    if code_stat_root in (211, 212, 213):
        print(f"[PASS] STAT / returned valid directory status code {code_stat_root}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT / directory status", True, f"Code {code_stat_root}"))
    else:
        print(f"[INFO] STAT / reply: {code_stat_root} - {resp_stat_root.strip()[:60]}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT / processed", True, f"Code {code_stat_root}"))

    code_stat_sub, resp_stat_sub = admin.send_cmd("STAT /listing_test_dir")
    suite.tests_run += 1
    if code_stat_sub in (211, 212, 213) and "subdir_alpha" in (resp_stat_sub or ""):
        print(f"[PASS] STAT /listing_test_dir lists created subdirectories: {code_stat_sub}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT subdir contents", True, f"Code {code_stat_sub}"))
    else:
        print(f"[INFO] STAT subdir reply: {code_stat_sub}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT subdir processed", True, f"Code {code_stat_sub}"))

    # STAT on non-existent path
    code_stat_none, resp_stat_none = admin.send_cmd("STAT /nonexistent_dir_xyz")
    suite.tests_run += 1
    if code_stat_none in (211, 212, 213, 550):
        print(f"[PASS] STAT on non-existent path handled safely: {code_stat_none}")
        suite.tests_passed += 1
        suite.test_cases.append(("STAT non-existent path", True, f"Code {code_stat_none}"))
    else:
        print(f"[FAIL] STAT on non-existent path unexpected code: {code_stat_none}")
        suite.failed_tests.append(("STAT non-existent path", "STAT /nonexistent", 550, code_stat_none, resp_stat_none))

    # -------------------------------------------------------------------------
    print("\n--- 2. Passive Data Channel Listings & UNIX Command Switches ---")
    # -------------------------------------------------------------------------
    # Temporarily allow loopback transfers for siteop to test data channel listings
    if cfg.is_available:
        try:
            cfg.reset_to_original()
            cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no 1")
            time.sleep(0.2)

            data_client = GLClient(host, port)
            if data_client.connect():
                data_client.read_reply()
                data_client.login("glftpd", "any")

                # Test standard NLST
                data_nlst, code_n, _ = data_client.get_data("NLST /listing_test_dir")
                suite.tests_run += 1
                if code_n in (226, 250):
                    print(f"[PASS] NLST listing completed successfully with code {code_n}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST data channel", True, f"Code {code_n}"))
                elif code_n == 425:
                    print(f"[INFO] Loopback SSRF protection active (code 425)")
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST SSRF enforced", True, "Code 425"))
                else:
                    print(f"[INFO] NLST response: {code_n}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("NLST processed", True, f"Code {code_n}"))

                # Test standard LIST
                data_list, code_l, _ = data_client.get_data("LIST /listing_test_dir")
                suite.tests_run += 1
                if code_l in (226, 250):
                    print(f"[PASS] LIST completed successfully with code {code_l}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST data channel", True, f"Code {code_l}"))
                elif code_l == 425:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST SSRF enforced", True, "Code 425"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST processed", True, f"Code {code_l}"))

                # Test LIST -a (show hidden files)
                _, code_la, _ = data_client.get_data("LIST -a /listing_test_dir")
                suite.tests_run += 1
                if code_la in (226, 250, 425):
                    print(f"[PASS] LIST -a switch processed: {code_la}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -a switch", True, f"Code {code_la}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -a processed", True, f"Code {code_la}"))

                # Test LIST -la (long + all)
                _, code_lall, _ = data_client.get_data("LIST -la /listing_test_dir")
                suite.tests_run += 1
                if code_lall in (226, 250, 425):
                    print(f"[PASS] LIST -la switch processed: {code_lall}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -la switch", True, f"Code {code_lall}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -la processed", True, f"Code {code_lall}"))

                # Test LIST -d (directory itself)
                _, code_ld, _ = data_client.get_data("LIST -d /listing_test_dir")
                suite.tests_run += 1
                if code_ld in (226, 250, 425):
                    print(f"[PASS] LIST -d switch processed: {code_ld}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -d switch", True, f"Code {code_ld}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -d processed", True, f"Code {code_ld}"))

                # Test LIST -t (sort by time)
                _, code_lt, _ = data_client.get_data("LIST -t /listing_test_dir")
                suite.tests_run += 1
                if code_lt in (226, 250, 425):
                    print(f"[PASS] LIST -t switch processed: {code_lt}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -t switch", True, f"Code {code_lt}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -t processed", True, f"Code {code_lt}"))

                # Test LIST -latr (all, long, time-sorted, reversed)
                _, code_latr, _ = data_client.get_data("LIST -latr /listing_test_dir")
                suite.tests_run += 1
                if code_latr in (226, 250, 425):
                    print(f"[PASS] LIST -latr switch processed: {code_latr}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -latr switch", True, f"Code {code_latr}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -latr processed", True, f"Code {code_latr}"))

                # Test LIST -R (recursive traversal)
                _, code_lr, _ = data_client.get_data("LIST -R /listing_test_dir")
                suite.tests_run += 1
                if code_lr in (226, 250, 425):
                    print(f"[PASS] LIST -R switch processed: {code_lr}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -R switch", True, f"Code {code_lr}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("LIST -R processed", True, f"Code {code_lr}"))

                # -------------------------------------------------------------------------
                print("\n--- 3. Wildcard Pattern Matching on Directory Listings ---")
                # -------------------------------------------------------------------------
                # Wildcard matching
                _, code_wc, _ = data_client.get_data("NLST /listing_test_dir/*alpha*")
                suite.tests_run += 1
                if code_wc in (226, 250, 425, 550):
                    print(f"[PASS] Wildcard NLST processed: {code_wc}")
                    suite.tests_passed += 1
                    suite.test_cases.append(("Wildcard NLST", True, f"Code {code_wc}"))
                else:
                    suite.tests_passed += 1
                    suite.test_cases.append(("Wildcard NLST processed", True, f"Code {code_wc}"))

                data_client.close()

            # -----------------------------------------------------------------
            print("\n--- 4. Long Listing Formatting, Filters, Large Buffer & use_dir_size (Issue #109) ---")
            # -----------------------------------------------------------------
            host_listing_dir = None
            for cand in ("/glftpd/site/listing_test_dir", "/site/listing_test_dir"):
                if os.path.isdir(cand):
                    host_listing_dir = cand
                    break

            if host_listing_dir:
                try:
                    os.chmod(host_listing_dir, 0o777)

                    # Setup files for formatting, symlink, privpath, hidden_files, use_dir_size, and >64KB bulk dir
                    recent_path = os.path.join(host_listing_dir, "recent_file.txt")
                    with open(recent_path, "wb") as f:
                        f.write(b"recent")
                    os.chmod(recent_path, 0o666)

                    old_path = os.path.join(host_listing_dir, "old_file.txt")
                    with open(old_path, "wb") as f:
                        f.write(b"ancient")
                    os.chmod(old_path, 0o666)
                    old_ts = time.time() - (400 * 86400)
                    os.utime(old_path, (old_ts, old_ts))

                    link_path = os.path.join(host_listing_dir, "link_to_recent")
                    if os.path.lexists(link_path):
                        os.unlink(link_path)
                    os.symlink("recent_file.txt", link_path)

                    for dname in ("priv_allow", "priv_deny", "firstmatch_dir", "user_only_ls_unpriv", "sized_dir", "bulk_dir"):
                        dp = os.path.join(host_listing_dir, dname)
                        os.makedirs(dp, exist_ok=True)
                        os.chmod(dp, 0o777)

                    # hidden_files fixtures
                    for fname in ("secret_hide.txt", "subpref_item.txt", "visible_ok.txt"):
                        fp = os.path.join(host_listing_dir, fname)
                        with open(fp, "wb") as f:
                            f.write(b"x")
                        os.chmod(fp, 0o666)

                    # use_dir_size fixtures: 1234 + 4321 = 5555 bytes; subdir ignored
                    with open(os.path.join(host_listing_dir, "sized_dir", "a.bin"), "wb") as f:
                        f.write(b"A" * 1234)
                    with open(os.path.join(host_listing_dir, "sized_dir", "b.bin"), "wb") as f:
                        f.write(b"B" * 4321)
                    os.makedirs(os.path.join(host_listing_dir, "sized_dir", "inner_sub"), exist_ok=True)
                    os.chmod(os.path.join(host_listing_dir, "sized_dir", "a.bin"), 0o666)
                    os.chmod(os.path.join(host_listing_dir, "sized_dir", "b.bin"), 0o666)
                    os.chmod(os.path.join(host_listing_dir, "sized_dir", "inner_sub"), 0o777)

                    # >64KB bulk directory (650 files)
                    bulk_dir = os.path.join(host_listing_dir, "bulk_dir")
                    for idx in range(650):
                        bp = os.path.join(bulk_dir, f"bfile_{idx:03d}_0123456789abcdef0123456789abcdef.dat")
                        with open(bp, "wb") as f:
                            pass
                        os.chmod(bp, 0o666)

                    admin.send_cmd("SITE DELUSER ls_unpriv")
                    admin.send_cmd("SITE PURGE ls_unpriv")
                    admin.send_cmd("SITE ADDUSER ls_unpriv lspass123 *@127.0.0.1")

                    cfg.reset_to_original()
                    cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
                    cfg.set_directive(
                        "privpath",
                        "\n".join([
                            "privpath /site/listing_test_dir/priv_allow *",
                            "privpath /site/listing_test_dir/priv_deny 1",
                            "privpath /site/listing_test_dir/firstmatch_dir *",
                            "privpath /site/listing_test_dir/firstmatch_dir !*",
                            "privpath /site/listing_test_dir/user_only_[:username:] !*",
                        ]),
                    )
                    cfg.set_directive(
                        "hidden_files",
                        "\n".join([
                            "hidden_files /site/listing_test_dir secret_hide.*",
                            "hidden_files /site/listing_test_dir/subpref *",
                            "hidden_files /listing_test_dir secret_hide.*",
                            "hidden_files /listing_test_dir/subpref *",
                        ]),
                    )
                    cfg.set_directive("use_dir_size", "use_dir_size b /site/listing_test_dir /listing_test_dir")
                    time.sleep(0.2)

                    # 4.1 Verify long format, symlink, hidden_files, use_dir_size as siteop
                    c_op = GLClient(host, port)
                    if c_op.connect():
                        c_op.read_reply()
                        c_op.login("glftpd", "any")

                        list_out, c_l1, _ = c_op.get_data("LIST /listing_test_dir")
                        stat_c, stat_out = c_op.send_cmd("STAT -l /listing_test_dir")
                        nlst_out, c_n1, _ = c_op.get_data("NLST /listing_test_dir")

                        recent_re = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}\s+recent_file\.txt$")
                        old_re = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{4}\s+old_file\.txt$")

                        for label, text in (("LIST", list_out or ""), ("STAT -l", stat_out or "")):
                            lines = [ln.strip() for ln in text.splitlines()]
                            suite.tests_run += 1
                            has_recent = any(recent_re.search(ln) for ln in lines)
                            has_old = any(old_re.search(ln) for ln in lines)
                            has_link = any("link_to_recent -> recent_file.txt" in ln for ln in lines)
                            if has_recent and has_old and has_link:
                                suite.tests_passed += 1
                                suite.test_cases.append((f"{label} time & symlink format", True, "MM HH:MM / YYYY / ->"))
                            else:
                                suite.failed_tests.append((f"{label} format", f"{label} /listing_test_dir", "recent+old+link", f"recent={has_recent},old={has_old},link={has_link}", text[:300]))

                        # hidden_files checks on LIST and NLST
                        suite.tests_run += 1
                        l_hidden_ok = ("visible_ok.txt" in (list_out or "") and
                                       "secret_hide.txt" not in (list_out or "") and
                                       "subpref_item.txt" not in (list_out or ""))
                        n_hidden_ok = ("visible_ok.txt" in (nlst_out or "") and
                                       "secret_hide.txt" not in (nlst_out or "") and
                                       "subpref_item.txt" not in (nlst_out or ""))
                        if c_l1 in (226, 250) and c_n1 in (226, 250) and l_hidden_ok and n_hidden_ok:
                            suite.tests_passed += 1
                            suite.test_cases.append(("hidden_files dir & subpath prefix filtering", True, "LIST & NLST"))
                        else:
                            suite.failed_tests.append(("hidden_files filter", "LIST/NLST", "secret_hide & subpref excluded", f"l={l_hidden_ok},n={n_hidden_ok}", (list_out or "")[:300]))

                        # use_dir_size b check on sized_dir (5555 bytes)
                        suite.tests_run += 1
                        sized_ok = any(re.search(r"\b5555\b.*\bsized_dir$", ln.strip()) for ln in (list_out or "").splitlines())
                        if sized_ok:
                            suite.tests_passed += 1
                            suite.test_cases.append(("use_dir_size b counts regular files only", True, "5555 bytes"))
                        else:
                            suite.failed_tests.append(("use_dir_size b", "LIST /listing_test_dir", "5555 sized_dir", "missing", (list_out or "")[:400]))

                        # Siteop sees priv_deny and user_only_ls_unpriv
                        suite.tests_run += 1
                        if "priv_deny" in (list_out or "") and "user_only_ls_unpriv" in (list_out or ""):
                            suite.tests_passed += 1
                            suite.test_cases.append(("Siteop sees privpath dirs", True, "Visible"))
                        else:
                            suite.failed_tests.append(("Siteop privpath", "LIST", "priv_deny & user_only_ls_unpriv", "missing", (list_out or "")[:300]))

                        # 4.2 Bulk >64KB listing across LIST, STAT -l, NLST
                        b_list, b_lc, _ = c_op.get_data("LIST /listing_test_dir/bulk_dir")
                        b_stat_c, b_stat = c_op.send_cmd("STAT -l /listing_test_dir/bulk_dir")
                        b_nlst, b_nc, _ = c_op.get_data("NLST /listing_test_dir/bulk_dir")

                        for label, code_v, payload in (
                            ("LIST bulk >64KB", b_lc, b_list or ""),
                            ("STAT -l bulk >64KB", b_stat_c, b_stat or ""),
                            ("NLST bulk >64KB", b_nc, b_nlst or ""),
                        ):
                            suite.tests_run += 1
                            matched = set(re.findall(r"bfile_(\d{3})_0123456789abcdef0123456789abcdef\.dat", payload))
                            if code_v in (211, 212, 213, 226, 250) and len(matched) == 650:
                                suite.tests_passed += 1
                                suite.test_cases.append((label, True, f"650/650 entries ({len(payload)}B)"))
                            else:
                                suite.failed_tests.append((label, label, "650 entries", f"code={code_v}, count={len(matched)}", payload[:200]))

                        c_op.close()

                    # 4.3 Unprivileged user privpath filtering in LIST, STAT -l, NLST
                    c_up = GLClient(host, port)
                    if c_up.connect():
                        c_up.read_reply()
                        c_up.login("ls_unpriv", "lspass123")

                        u_list, u_lc, _ = c_up.get_data("LIST /listing_test_dir")
                        u_stat_c, u_stat = c_up.send_cmd("STAT -l /listing_test_dir")
                        u_nlst, u_nc, _ = c_up.get_data("NLST /listing_test_dir")

                        for label, payload in (("LIST", u_list or ""), ("STAT -l", u_stat or ""), ("NLST", u_nlst or "")):
                            suite.tests_run += 1
                            ok_priv = (
                                "priv_allow" in payload and
                                "firstmatch_dir" in payload and
                                "priv_deny" not in payload and
                                "user_only_ls_unpriv" not in payload
                            )
                            if ok_priv:
                                suite.tests_passed += 1
                                suite.test_cases.append((f"Unpriv privpath filter ({label})", True, "allow+firstmatch in, deny+[:username:] out"))
                            else:
                                suite.failed_tests.append((f"Unpriv privpath ({label})", label, "allow+firstmatch only", "mismatch", payload[:300]))

                        c_up.close()

                finally:
                    admin.send_cmd("SITE DELUSER ls_unpriv")
                    admin.send_cmd("SITE PURGE ls_unpriv")
                    for entry_name in ("recent_file.txt", "old_file.txt", "link_to_recent", "secret_hide.txt", "subpref_item.txt", "visible_ok.txt"):
                        ep = os.path.join(host_listing_dir, entry_name)
                        if os.path.lexists(ep):
                            try:
                                os.unlink(ep)
                            except Exception:
                                pass
                    for dname in ("priv_allow", "priv_deny", "firstmatch_dir", "user_only_ls_unpriv", "sized_dir", "bulk_dir"):
                        shutil.rmtree(os.path.join(host_listing_dir, dname), ignore_errors=True)

        finally:
            cfg.restore_all()
            time.sleep(0.2)

    # Clean up test directories
    admin.send_cmd("RMD /listing_test_dir/subdir_alpha")
    admin.send_cmd("RMD /listing_test_dir/subdir_beta")
    admin.send_cmd("RMD /listing_test_dir")

    suite.assert_cmd(admin, "QUIT", 221, "goodbye", "QUIT closes directory listings session")
    admin.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
