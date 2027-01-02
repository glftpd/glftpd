#!/usr/bin/env python3
"""
Test Suite: SITE Statistics, Rankings & Audit Logs Suite
Covers:
- All rankings & statistics commands:
  SITE STATS, STAT, TRAFFIC, NUKETOP, WKUP, WKDN, ALUP, ALDN,
  DAYUP, DAYDN, MONTHUP, MONTHDN, GPAL, GPWK, GPWD, GPAD,
  GPDAYUP, GPDAYDN, GPMONTHUP, GPMONTHDN.
- Audit & Activity Logs:
  SITE LOGINS, REQLOG, SYSLOG, ERRLOG.
- Online tracking & Session status:
  SITE WHO, SWHO, SEEN, LASTON, UPDATE, WELCOME.
"""

import sys
import os
import json
import struct
import shutil
import tempfile
import subprocess
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("SITE Statistics, Rankings & Audit Logs Suite")
    suite.log_header()

    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to {host}:{port}")
        return 1

    code, resp = client.read_reply()
    print(f"[BANNER] {code}: {resp.strip()}")

    ok, code, resp = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login failed: {code} - {resp}")
        client.close()
        return 1
    print(f"[PASS] Logged in as siteop glftpd.")

    print("\n--- 1. Top Uploaders & Downloaders Rankings ---")
    suite.assert_cmd(client, "SITE WKUP", 200, "Command Successful", "SITE WKUP week top uploaders")
    suite.assert_cmd(client, "SITE WKUP 5", 200, "Command Successful", "SITE WKUP with numeric limit")
    suite.assert_cmd(client, "SITE WKDN", 200, "Command Successful", "SITE WKDN week top downloaders")
    suite.assert_cmd(client, "SITE WKDN 5", 200, "Command Successful", "SITE WKDN with numeric limit")

    suite.assert_cmd(client, "SITE ALUP", 200, "Command Successful", "SITE ALUP all-time top uploaders")
    suite.assert_cmd(client, "SITE ALUP 5", 200, "Command Successful", "SITE ALUP with numeric limit")
    suite.assert_cmd(client, "SITE ALDN", 200, "Command Successful", "SITE ALDN all-time top downloaders")
    suite.assert_cmd(client, "SITE ALDN 5", 200, "Command Successful", "SITE ALDN with numeric limit")

    suite.assert_cmd(client, "SITE DAYUP", 200, "Command Successful", "SITE DAYUP day top uploaders")
    suite.assert_cmd(client, "SITE DAYDN", 200, "Command Successful", "SITE DAYDN day top downloaders")
    suite.assert_cmd(client, "SITE MONTHUP", 200, "Command Successful", "SITE MONTHUP month top uploaders")
    suite.assert_cmd(client, "SITE MONTHDN", 200, "Command Successful", "SITE MONTHDN month top downloaders")

    print("\n--- 2. Group Top Rankings ---")
    suite.assert_cmd(client, "SITE GPAL", 200, "Command Successful", "SITE GPAL all-time top groups")
    suite.assert_cmd(client, "SITE GPWK", 200, "Command Successful", "SITE GPWK week top groups")
    suite.assert_cmd(client, "SITE GPWD", 200, "Command Successful", "SITE GPWD group week downloaders")
    suite.assert_cmd(client, "SITE GPAD", 200, "Command Successful", "SITE GPAD group all-time downloaders")
    suite.assert_cmd(client, "SITE GPDAYUP", 200, "Command Successful", "SITE GPDAYUP today top uploader groups")
    suite.assert_cmd(client, "SITE GPDAYDN", 200, "Command Successful", "SITE GPDAYDN today top downloader groups")
    suite.assert_cmd(client, "SITE GPMONTHUP", 200, "Command Successful", "SITE GPMONTHUP month top uploader groups")
    suite.assert_cmd(client, "SITE GPMONTHDN", 200, "Command Successful", "SITE GPMONTHDN month top downloader groups")

    print("\n--- 3. Site Stats, Traffic & Nukes Overview ---")
    suite.assert_cmd(client, "SITE STAT", 226, None, "SITE STAT site traffic statistics")
    suite.assert_cmd(client, "SITE STATS", 200, None, "SITE STATS traffic stats overview")
    suite.assert_cmd(client, "SITE STATS glftpd", 200, None, "SITE STATS for specific user")
    suite.assert_cmd(client, "SITE TRAFFIC", 200, "Command Successful", "SITE TRAFFIC site bandwidth summary")
    suite.assert_cmd(client, "SITE NUKETOP", 200, "Command Successful", "SITE NUKETOP top nukes summary")

    print("\n--- 4. Online Users & User Activity ---")
    suite.assert_cmd(client, "SITE WHO", 200, None, "SITE WHO online users list")
    suite.assert_cmd(client, "SITE SWHO", 200, None, "SITE SWHO short online users overview")
    suite.assert_cmd(client, "SITE SEEN glftpd", 200, None, "SITE SEEN checks last login time of user")
    suite.assert_cmd(client, "SITE SEEN nonexistentuser", 200, None, "SITE SEEN handles nonexistent user safely")
    suite.assert_cmd(client, "SITE LASTON", 200, None, "SITE LASTON displays last online history")
    suite.assert_cmd(client, "SITE UPDATE", 200, None, "SITE UPDATE updates dirlog database")
    suite.assert_cmd(client, "SITE WELCOME", 200, None, "SITE WELCOME displays welcome banner")

    print("\n--- 5. Audit & Activity Logs ---")
    suite.assert_cmd(client, "SITE LOGINS", 200, None, "SITE LOGINS displays login audit log")
    suite.assert_cmd(client, "SITE LOGINS 1", 200, None, "SITE LOGINS filtered by day count")
    suite.assert_cmd(client, "SITE REQLOG", 200, None, "SITE REQLOG displays requests log")
    suite.assert_cmd(client, "SITE SYSLOG", 200, None, "SITE SYSLOG displays sysop action log")
    suite.assert_cmd(client, "SITE SYSLOG 1", 200, None, "SITE SYSLOG filtered by day count")
    suite.assert_cmd(client, "SITE ERRLOG", 200, None, "SITE ERRLOG displays server error log")
    suite.assert_cmd(client, "SITE ERRLOG 1", 200, None, "SITE ERRLOG filtered by day count")

    print("\n--- 6. External Utilities JSON Output (gl_spy & stats) ---")
    gl_spy_bin = "/glftpd/bin/gl_spy"
    stats_bin = "/glftpd/bin/stats"
    gl_conf = "/glftpd/etc/glftpd.conf"

    def check_cond(cond, desc, detail=""):
        suite.tests_run += 1
        if cond:
            suite.tests_passed += 1
            print(f"  [PASS] {desc}")
        else:
            suite.tests_failed += 1
            print(f"  [FAIL] {desc}" + (f" ({detail})" if detail else ""))

    if os.path.isfile(gl_spy_bin) and os.path.isfile(gl_conf):
        # Live session snapshot while `client` is logged in as glftpd
        p = subprocess.run([gl_spy_bin, "-r", gl_conf, "-j"], capture_output=True, text=True, timeout=10)
        spy_data = None
        try:
            spy_data = json.loads(p.stdout)
        except Exception as e:
            spy_data = None
        check_cond(
            p.returncode == 0 and isinstance(spy_data, dict),
            "gl_spy -j returns valid JSON while session is active",
            f"rc={p.returncode} err={p.stderr.strip()!r}"
        )
        if isinstance(spy_data, dict):
            users = spy_data.get("users", [])
            totals = spy_data.get("totals", {})
            usernames = [u.get("username") for u in users if isinstance(u, dict)]
            check_cond(
                spy_data.get("online", 0) >= 1 and "glftpd" in usernames and spy_data.get("max_users", 0) >= 1,
                "gl_spy -j reports active glftpd session in users[]",
                f"online={spy_data.get('online')} usernames={usernames}"
            )
            check_cond(
                all(k in totals for k in ("uploads", "downloads", "active_transfers",
                                          "upload_speed_mib_s", "download_speed_mib_s", "total_speed_mib_s")),
                "gl_spy -j includes complete totals object",
                f"totals={totals}"
            )
            gl_entry = next((u for u in users if u.get("username") == "glftpd"), {})
            check_cond(
                gl_entry.get("pid", 0) > 0 and gl_entry.get("state") in ("active", "idle", "upload", "download")
                and gl_entry.get("ssl") in ("none", "control", "both", "unknown"),
                "gl_spy -j user entry has valid pid, state, and ssl fields",
                f"entry={gl_entry}"
            )

        # --json long flag + sort modes + -e empty slots
        p2 = subprocess.run([gl_spy_bin, "-r", gl_conf, "--json", "-s", "a", "-e"],
                            capture_output=True, text=True, timeout=10)
        spy_all = None
        try:
            spy_all = json.loads(p2.stdout)
        except Exception:
            spy_all = None
        check_cond(
            p2.returncode == 0 and isinstance(spy_all, dict)
            and len(spy_all.get("users", [])) >= spy_all.get("online", 0),
            "gl_spy --json -s a -e returns valid JSON including empty slots",
            f"rc={p2.returncode} err={p2.stderr.strip()!r}"
        )

        # Missing SHM segment (unused ipc_key) must succeed with empty snapshot and not create SHM
        tmp_spy_dir = tempfile.mkdtemp(prefix="gl_spy_json_")
        try:
            unused_conf = os.path.join(tmp_spy_dir, "glftpd.conf")
            with open(unused_conf, "w", encoding="utf-8") as f:
                f.write(f"rootpath {tmp_spy_dir}\n")
                f.write("datapath /ftp-data\n")
                f.write("ipc_key 0x0000BEEF\n")
                f.write("max_users 15 5\n")
            p3 = subprocess.run([gl_spy_bin, "-r", unused_conf, "--json"],
                                capture_output=True, text=True, timeout=10)
            empty_data = None
            try:
                empty_data = json.loads(p3.stdout)
            except Exception:
                empty_data = None
            check_cond(
                p3.returncode == 0 and isinstance(empty_data, dict)
                and empty_data.get("online") == 0 and empty_data.get("users") == []
                and empty_data.get("max_users") == 20,
                "gl_spy --json handles missing SHM cleanly with empty users array",
                f"rc={p3.returncode} out={p3.stdout!r} err={p3.stderr!r}"
            )
        finally:
            shutil.rmtree(tmp_spy_dir, ignore_errors=True)

    if os.path.isfile(stats_bin) and os.path.isfile(gl_conf):
        # All report types against live test config
        p = subprocess.run(
            [stats_bin, "-r", gl_conf, "-u", "-t", "-w", "-m", "-a", "-T", "-W", "-M", "-A", "-n", "-j"],
            capture_output=True, text=True, timeout=10
        )
        st_data = None
        try:
            st_data = json.loads(p.stdout)
        except Exception:
            st_data = None
        expected_reports = {"day", "week", "month", "all",
                            "group_day", "group_week", "group_month", "group_all", "nukes"}
        check_cond(
            p.returncode == 0 and isinstance(st_data, dict)
            and st_data.get("section") == 0 and st_data.get("direction") == "up"
            and st_data.get("limit") == 10 and st_data.get("omit_zero") is False
            and expected_reports.issubset(set(st_data.get("reports", {}).keys())),
            "stats -j emits valid JSON with all requested report sections",
            f"rc={p.returncode} err={p.stderr.strip()!r}"
        )

        # Regression test: zero matching users/groups must not segfault (both JSON and text modes)
        p_empty_json = subprocess.run(
            [stats_bin, "-r", gl_conf, "-o", "__NO_SUCH_GROUP__", "-t", "-T", "-n", "--json"],
            capture_output=True, text=True, timeout=10
        )
        empty_st = None
        try:
            empty_st = json.loads(p_empty_json.stdout)
        except Exception:
            empty_st = None
        check_cond(
            p_empty_json.returncode == 0 and isinstance(empty_st, dict)
            and empty_st.get("reports", {}).get("day") == []
            and empty_st.get("reports", {}).get("group_day") == []
            and empty_st.get("reports", {}).get("nukes") == [],
            "stats --json handles zero-match filters cleanly without crashing",
            f"rc={p_empty_json.returncode} err={p_empty_json.stderr.strip()!r}"
        )

        p_empty_txt = subprocess.run(
            [stats_bin, "-r", gl_conf, "-o", "__NO_SUCH_GROUP__", "-t", "-T", "-n"],
            capture_output=True, text=True, timeout=10
        )
        check_cond(
            p_empty_txt.returncode == 0,
            "stats text mode handles zero-match filters cleanly without crashing",
            f"rc={p_empty_txt.returncode} err={p_empty_txt.stderr.strip()!r}"
        )

        # Fixture test: verify exact numeric values and JSON string escaping (quotes, backslashes, non-UTF8)
        tmp_st_dir = tempfile.mkdtemp(prefix="gl_stats_json_")
        try:
            os.makedirs(os.path.join(tmp_st_dir, "ftp-data", "users"), exist_ok=True)
            os.makedirs(os.path.join(tmp_st_dir, "ftp-data", "groups"), exist_ok=True)
            st_conf = os.path.join(tmp_st_dir, "glftpd.conf")
            with open(st_conf, "w", encoding="utf-8") as f:
                f.write(f"rootpath {tmp_st_dir}\n")
                f.write("datapath /ftp-data\n")
                f.write("stat_section DEFAULT * yes\n")
            with open(os.path.join(tmp_st_dir, "ftp-data", "groups", "STAFF"), "w", encoding="utf-8") as f:
                f.write('GROUPNFO Site "Ops" \\ Team\n')
            with open(os.path.join(tmp_st_dir, "ftp-data", "users", "alice"), "wb") as f:
                f.write(b'USER alice\n')
                f.write(b'TAGLINE Quote "hi" \\ slash \xe9\n')
                f.write(b'GROUP STAFF 0\n')
                f.write(b'DAYUP 4 2048 10\n')
                f.write(b'DAYDN 2 512 4\n')
                f.write(b'ALLUP 10 10240 20\n')
                f.write(b'NUKE 1700000000 3 25\n')
            p_fix = subprocess.run(
                [stats_bin, "-r", st_conf, "-u", "-t", "-T", "-n", "-j"],
                capture_output=True, text=True, timeout=10
            )
            fix_data = None
            try:
                fix_data = json.loads(p_fix.stdout)
            except Exception:
                fix_data = None
            check_cond(
                p_fix.returncode == 0 and isinstance(fix_data, dict),
                "stats -j escapes quotes, backslashes, and non-UTF-8 bytes into valid JSON",
                f"rc={p_fix.returncode} out={p_fix.stdout!r} err={p_fix.stderr!r}"
            )
            if isinstance(fix_data, dict):
                day_rows = fix_data.get("reports", {}).get("day", [])
                grp_rows = fix_data.get("reports", {}).get("group_day", [])
                nuke_rows = fix_data.get("reports", {}).get("nukes", [])
                u_ok = (len(day_rows) == 1 and day_rows[0]["username"] == "alice"
                        and day_rows[0]["tagline"] == 'Quote "hi" \\ slash \u00e9'
                        and day_rows[0]["files"] == 4 and day_rows[0]["kib"] == 2048
                        and day_rows[0]["seconds"] == 10 and abs(day_rows[0]["speed_kib_s"] - 204.8) < 0.05)
                g_ok = (len(grp_rows) == 1 and grp_rows[0]["group"] == "STAFF"
                        and grp_rows[0]["description"] == 'Site "Ops" \\ Team'
                        and grp_rows[0]["members"] == 1 and grp_rows[0]["kib"] == 2048)
                n_ok = (len(nuke_rows) == 1 and nuke_rows[0]["nukes"] == 3
                        and nuke_rows[0]["mib_nuked"] == 25 and nuke_rows[0]["kib_nuked"] == 25600)
                check_cond(u_ok and g_ok and n_ok,
                           "stats -j fixture matches exact user, group, and nuke counters",
                           f"day={day_rows} grp={grp_rows} nukes={nuke_rows}")
        finally:
            shutil.rmtree(tmp_st_dir, ignore_errors=True)

    print("\n--- 7. olddirclean2 Dirlog Cleanup & Sorting ---")
    cc = shutil.which("gcc") or shutil.which("cc")
    odc_src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                           "glftpd-LNX_current", "bin", "sources", "olddirclean2.c")
    if cc and os.path.isfile(odc_src):
        tmp_odc_dir = tempfile.mkdtemp(prefix="gl_olddirclean_")
        try:
            odc_bin = os.path.join(tmp_odc_dir, "olddirclean2")
            p_cc = subprocess.run([cc, "-O2", "-o", odc_bin, odc_src],
                                  capture_output=True, text=True, timeout=60)
            check_cond(p_cc.returncode == 0, "olddirclean2 compiles", p_cc.stderr.strip())

            # struct dirlog from glconf.h (#pragma pack(4))
            rec = struct.Struct("=H2xiHHH2xQ255s8sx")
            logs = os.path.join(tmp_odc_dir, "ftp-data", "logs")
            os.makedirs(logs)
            os.makedirs(os.path.join(tmp_odc_dir, "site", "kept"))
            dirlog = os.path.join(logs, "dirlog")
            odc_conf = os.path.join(tmp_odc_dir, "glftpd.conf")
            with open(odc_conf, "w", encoding="utf-8") as f:
                f.write(f"rootpath {tmp_odc_dir}\ndatapath /ftp-data\n")

            def run_odc(rows):
                with open(dirlog, "wb") as f:
                    for uptime, name in rows:
                        f.write(rec.pack(0, uptime, 1, 2, 3, uptime * 7, name, b""))
                r = subprocess.run([odc_bin, "-r", odc_conf, "-P"],
                                   capture_output=True, text=True, timeout=60)
                with open(dirlog, "rb") as f:
                    return r, f.read()

            # Newest first, with every 5th directory missing on disk
            total = 25000
            rows = [(total - i, b"/site/gone" if i % 5 == 0 else b"/site/kept") for i in range(total)]
            want = b"".join(rec.pack(0, u, 1, 2, 3, u * 7, n, b"")
                            for u, n in sorted(rows) if n == b"/site/kept")
            r, got = run_odc(rows)
            check_cond(r.returncode == 0 and got == want,
                       "olddirclean2 cleans and sorts a dirlog with more than 10000 entries",
                       f"rc={r.returncode} size={len(got)} expected={len(want)} err={r.stderr.strip()!r}")

            r, got = run_odc([])
            check_cond(r.returncode == 0 and got == b"", "olddirclean2 handles an empty dirlog",
                       f"rc={r.returncode} size={len(got)}")
        finally:
            shutil.rmtree(tmp_odc_dir, ignore_errors=True)

    client.send_cmd("QUIT")
    client.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
