#!/usr/bin/env python3
"""
Test Suite: SITE Advanced Administration, Dupe & File Management Suite
Covers:
- Dupe database operations:
  SITE DUPE, UNDUPE, PREDUPE, FDUPE.
- File system and maintenance commands:
  SITE CHMOD, WIPE, NUKE, UNNUKE, SEARCH.
- Advanced Group Administration:
  SITE GRP, GINFO, GRPADD, GRPNFO, GRPCHANGE, GRPREN, GRPDEL, CHGRP.
- Advanced User Administration:
  SITE GADDUSER, FLAGS, CHANGE, GIVE, TAKE, SHOW, MSG, RENUSER, DELUSER, READD, PURGE.
- Session, Utilities & Preferences:
  SITE KICK, KILL, EMULATE, COLOR, CDPATH, NEW, NUKES, UNNUKES, REQFILLED, USERS.
"""

import sys
import os
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("SITE Advanced Administration, Dupe & File Operations Suite")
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

    print("\n--- 1. Privilege Setup (Full Capability Flags) ---")
    # Equip siteop with full capability flags:
    # A=nuke, B=unnuke, C=dupe/undupe, D=kick, E=kill/swho, F=take, G=give, H=users/ginfo
    suite.assert_cmd(client, "SITE CHANGE glftpd flags +ABCDEFGH", 200, None, "Equipped siteop with administrative capability flags")

    print("\n--- 2. Dupe Database Operations (DUPE, PREDUPE, FDUPE, UNDUPE, XDUPE) ---")
    suite.assert_cmd(client, "SITE DUPE", 200, None, "SITE DUPE without args returns help")
    suite.assert_cmd(client, "SITE PREDUPE sample_archive.zip", 200, None, "SITE PREDUPE adds entry to dupe database")
    suite.assert_cmd(client, "SITE DUPE sample_archive", 200, None, "SITE DUPE finds added entry")
    suite.assert_cmd(client, "SITE FDUPE sample_archive", 200, None, "SITE FDUPE searches file dupe database")
    suite.assert_cmd(client, "SITE UNDUPE sample_archive.zip", 200, None, "SITE UNDUPE removes entry from dupe database")
    suite.assert_cmd(client, "SITE XDUPE", 200, None, "SITE XDUPE queries extended dupe mode")
    suite.assert_cmd(client, "SITE XDUPE 1", 200, None, "SITE XDUPE 1 enables extended dupe info")
    suite.assert_cmd(client, "SITE XDUPE 0", 200, None, "SITE XDUPE 0 disables extended dupe info")

    print("\n--- 3. File Actions, Directory Nuking & Search ---")
    suite.assert_cmd(client, "SITE SEARCH site", 200, None, "SITE SEARCH queries directory locate index")
    suite.assert_cmd(client, "SITE CHMOD 755 /", 200, None, "SITE CHMOD modifies directory permission")
    suite.assert_cmd(client, "SITE NUKE /incoming 1 test nuke reason", 200, None, "SITE NUKE executes directory nuke")
    suite.assert_cmd(client, "SITE UNNUKE /incoming test unnuke reason", 200, None, "SITE UNNUKE executes directory unnuke")
    suite.assert_cmd(client, "SITE WIPE /nonexistent_test.tmp", 200, None, "SITE WIPE handles non-existent file cleanly")

    print("\n--- 4. Advanced Group Administration ---")
    suite.assert_cmd(client, "SITE GRPADD advtestgrp Test Group Info", 200, None, "SITE GRPADD creates new group")
    suite.assert_cmd(client, "SITE GRP advtestgrp", 200, None, "SITE GRP displays advtestgrp details")
    suite.assert_cmd(client, "SITE GINFO advtestgrp", 200, None, "SITE GINFO displays group info summary")
    suite.assert_cmd(client, "SITE GROUP", 200, None, "SITE GROUP lists current user groups")
    suite.assert_cmd(client, "SITE CHGADMIN", 200, None, "SITE CHGADMIN without args displays help")
    suite.assert_cmd(client, "SITE CHPGRP", 200, None, "SITE CHPGRP without args displays help")
    suite.assert_cmd(client, "SITE GRPNFO advtestgrp Updated Description", 200, None, "SITE GRPNFO updates group nfo")
    suite.assert_cmd(client, "SITE GRPCHANGE advtestgrp comment New Group Description", 200, None, "SITE GRPCHANGE updates comment field")
    suite.assert_cmd(client, "SITE GRPREN advtestgrp advtestgrp2", 200, None, "SITE GRPREN renames group")
    suite.assert_cmd(client, "SITE GRPDEL advtestgrp2", 200, None, "SITE GRPDEL deletes group")

    print("\n--- 5. Advanced User Lifecycle & Admin Commands ---")
    suite.assert_cmd(client, "SITE GRPADD advusergrp Test User Group", 200, None, "SITE GRPADD creates group for user test")
    suite.assert_cmd(client, "SITE GADDUSER advusergrp advuser pass123 *@127.0.0.1", 200, None, "SITE GADDUSER creates user under group")
    suite.assert_cmd(client, "SITE FLAGS advuser", 200, None, "SITE FLAGS displays user flags")
    suite.assert_cmd(client, "SITE CHANGE advuser homedir /site", 200, None, "SITE CHANGE modifies user homedir")
    suite.assert_cmd(client, "SITE CHANGE advuser ratio 3", 200, None, "SITE CHANGE modifies user ratio")
    suite.assert_cmd(client, "SITE GIVE advuser 1024 Bonus", 200, None, "SITE GIVE grants credits")
    suite.assert_cmd(client, "SITE TAKE advuser 512 Penalty", 200, None, "SITE TAKE docks credits")
    suite.assert_cmd(client, "SITE SHOW advuser", 200, None, "SITE SHOW displays raw userfile")
    suite.assert_cmd(client, "SITE MSG advuser Test message from siteop", 200, None, "SITE MSG sends user message")
    suite.assert_cmd(client, "SITE MSG read", 200, None, "SITE MSG read checks inbox")
    suite.assert_cmd(client, "SITE CHGRP advuser advusergrp", 200, None, "SITE CHGRP updates primary/secondary group")
    suite.assert_cmd(client, "SITE RENUSER advuser advuserrenamed", 200, None, "SITE RENUSER renames user")
    suite.assert_cmd(client, "SITE DELUSER advuserrenamed", 200, None, "SITE DELUSER marks user deleted")
    suite.assert_cmd(client, "SITE READD advuserrenamed", 200, None, "SITE READD restores deleted user")
    suite.assert_cmd(client, "SITE DELUSER advuserrenamed", 200, None, "SITE DELUSER re-deletes user")
    suite.assert_cmd(client, "SITE PURGE advuserrenamed", 200, None, "SITE PURGE permanently purges user")
    suite.assert_cmd(client, "SITE GRPDEL advusergrp", 200, None, "SITE GRPDEL deletes user group")

    print("\n--- 6. Session Controls, Utilities & Preferences ---")
    suite.assert_cmd(client, "SITE COLOR on", 200, None, "SITE COLOR on enables ANSI color")
    suite.assert_cmd(client, "SITE COLOR off", 200, None, "SITE COLOR off disables ANSI color")
    suite.assert_cmd(client, "SITE CDPATH", 214, None, "SITE CDPATH queries cd search path (214)")
    suite.assert_cmd(client, "SITE ALIAS", 214, None, "SITE ALIAS lists defined aliases")
    suite.assert_cmd(client, "SITE IDLE", 200, None, "SITE IDLE queries idle timeout limit")
    suite.assert_cmd(client, "SITE IDLE 1200", 200, None, "SITE IDLE sets idle timeout")
    suite.assert_cmd(client, "SITE NEW", 200, None, "SITE NEW displays latest uploads header")
    suite.assert_cmd(client, "SITE NUKES", 200, None, "SITE NUKES displays nukes log header")
    suite.assert_cmd(client, "SITE UNNUKES", 200, None, "SITE UNNUKES displays unnukes log header")
    suite.assert_cmd(client, "SITE REQFILLED 999", 200, None, "SITE REQFILLED handles request filled")
    suite.assert_cmd(client, "SITE USERS all", 200, None, "SITE USERS all displays member listing")
    suite.assert_cmd(client, "SITE USERS siteop", 200, None, "SITE USERS siteop filters site operators")
    suite.assert_cmd(client, "SITE USERS deleted", 200, None, "SITE USERS deleted filters deleted users")
    suite.assert_cmd(client, "SITE USERS glock", 200, None, "SITE USERS glock filters locked users")
    suite.assert_cmd(client, "SITE USERS exempt", 200, None, "SITE USERS exempt filters exempt users")
    suite.assert_cmd(client, "SITE USERS bogus_filter_xyz", 200, "incorrect keyword", "SITE USERS invalid keyword guidance")
    suite.assert_cmd(client, "SITE KICK nonexistent_user", 200, None, "SITE KICK handles non-existent user cleanly")
    suite.assert_cmd(client, "SITE KILL 99999", 200, None, "SITE KILL handles non-existent PID cleanly")
    suite.assert_cmd(client, "SITE EMULATE glftpd", 200, None, "SITE EMULATE verifies emulation capability")

    client.send_cmd("QUIT")
    client.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
