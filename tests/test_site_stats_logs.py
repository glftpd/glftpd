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
    suite.assert_cmd(client, "SITE STAT", 200, None, "SITE STAT site traffic statistics")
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

    client.send_cmd("QUIT")
    client.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
