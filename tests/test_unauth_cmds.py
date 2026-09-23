#!/usr/bin/env python3
"""
Test Suite: Unauthenticated Commands & Protocol Sequence Suite
Verifies that:
- Every protected file, transfer, info, and SITE command strictly requires login (returns 530).
- Standard session negotiation commands allowed pre-login (NOOP, FEAT, TYPE, MODE, STRU, ABOR, REST).
- SITE commands (WHO, USERS, GROUP, ADDUSER, DELUSER, CHPASS, NUKE, STATS, etc.) strictly reject unauthenticated access.
- Authentication sequences (PASS before USER, USER when already logged in, bad passwords).
"""

import sys
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Unauthenticated Commands & Protocol Sequence Suite")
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

    print("\n--- 1. Pre-Login Allowed RFC 959 Commands ---")
    suite.assert_cmd(client, "NOOP", 200, "noop", "NOOP before login accepted")
    suite.assert_cmd(client, "FEAT", 211, None, "FEAT before login accepted")
    suite.assert_cmd(client, "TYPE I", 200, "type", "TYPE before login accepted")
    suite.assert_cmd(client, "MODE S", 200, "mode", "MODE before login accepted")
    suite.assert_cmd(client, "STRU F", 200, "stru", "STRU before login accepted")
    suite.assert_cmd(client, "ABOR", 225, "abor", "ABOR before login accepted")
    suite.assert_cmd(client, "REST 100", 350, "restarting", "REST before login returns 350")

    print("\n--- 2. File & Directory Commands Rejected When Unauthenticated ---")
    suite.assert_cmd(client, "PWD", 530, "log in", "PWD unauthenticated returns 530")
    suite.assert_cmd(client, "CWD /site", 530, "log in", "CWD unauthenticated returns 530")
    suite.assert_cmd(client, "CDUP", 530, "log in", "CDUP unauthenticated returns 530")
    suite.assert_cmd(client, "MKD /site/testdir", 530, "log in", "MKD unauthenticated returns 530")
    suite.assert_cmd(client, "RMD /site/testdir", 530, "log in", "RMD unauthenticated returns 530")
    suite.assert_cmd(client, "DELE /site/testfile", 530, "log in", "DELE unauthenticated returns 530")
    suite.assert_cmd(client, "RNFR /site/testfile", 530, "log in", "RNFR unauthenticated returns 530")
    suite.assert_cmd(client, "RNTO /site/newfile", 530, "log in", "RNTO unauthenticated returns 530")

    print("\n--- 3. Transfer Commands Rejected When Unauthenticated ---")
    suite.assert_cmd(client, "PASV", 530, "log in", "PASV unauthenticated returns 530")
    suite.assert_cmd(client, "EPSV", 530, "log in", "EPSV unauthenticated returns 530")
    suite.assert_cmd(client, "PORT 8,8,8,8,15,160", 530, "log in", "PORT unauthenticated returns 530")
    suite.assert_cmd(client, "EPRT |1|8.8.8.8|4000|", 530, "log in", "EPRT unauthenticated returns 530")
    suite.assert_cmd(client, "RETR testfile", 530, "log in", "RETR unauthenticated returns 530")
    suite.assert_cmd(client, "STOR testfile", 530, "log in", "STOR unauthenticated returns 530")
    suite.assert_cmd(client, "STOU testfile", 530, "log in", "STOU unauthenticated returns 530")

    print("\n--- 4. Info & Status Commands Rejected When Unauthenticated ---")
    suite.assert_cmd(client, "LIST", 530, "log in", "LIST unauthenticated returns 530")
    suite.assert_cmd(client, "NLST", 530, "log in", "NLST unauthenticated returns 530")
    suite.assert_cmd(client, "STAT", 530, "log in", "STAT unauthenticated returns 530")
    suite.assert_cmd(client, "SIZE testfile", 530, "log in", "SIZE unauthenticated returns 530")
    suite.assert_cmd(client, "MDTM testfile", 530, "log in", "MDTM unauthenticated returns 530")

    print("\n--- 5. SITE Commands Rejected When Unauthenticated ---")
    suite.assert_cmd(client, "SITE WHO", 530, "log in", "SITE WHO unauthenticated returns 530")
    suite.assert_cmd(client, "SITE SWHO", 530, "log in", "SITE SWHO unauthenticated returns 530")
    suite.assert_cmd(client, "SITE USERS", 530, "log in", "SITE USERS unauthenticated returns 530")
    suite.assert_cmd(client, "SITE USER glftpd", 530, "log in", "SITE USER unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GROUPS", 530, "log in", "SITE GROUPS unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GROUP SiteOps", 530, "log in", "SITE GROUP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE ADDUSER test user pass", 530, "log in", "SITE ADDUSER unauthenticated returns 530")
    suite.assert_cmd(client, "SITE DELUSER test", 530, "log in", "SITE DELUSER unauthenticated returns 530")
    suite.assert_cmd(client, "SITE CHPASS test pass", 530, "log in", "SITE CHPASS unauthenticated returns 530")
    suite.assert_cmd(client, "SITE CHANGE test", 530, "log in", "SITE CHANGE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE NUKE test", 530, "log in", "SITE NUKE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE UNNUKE test", 530, "log in", "SITE UNNUKE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE WIPE test", 530, "log in", "SITE WIPE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE STAT", 530, "log in", "SITE STAT unauthenticated returns 530")
    suite.assert_cmd(client, "SITE STATS", 530, "log in", "SITE STATS unauthenticated returns 530")
    suite.assert_cmd(client, "SITE STATS glftpd", 530, "log in", "SITE STATS user unauthenticated returns 530")
    suite.assert_cmd(client, "SITE TRAFFIC", 530, "log in", "SITE TRAFFIC unauthenticated returns 530")
    suite.assert_cmd(client, "SITE ONEL", 530, "log in", "SITE ONEL unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GINFO SiteOps", 530, "log in", "SITE GINFO unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GRPNFO SiteOps", 530, "log in", "SITE GRPNFO unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GRPREN SiteOps NewOps", 530, "log in", "SITE GRPREN unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GRPDEL SiteOps", 530, "log in", "SITE GRPDEL unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GADDUSER SiteOps test pass", 530, "log in", "SITE GADDUSER unauthenticated returns 530")
    suite.assert_cmd(client, "SITE RENUSER test newtest", 530, "log in", "SITE RENUSER unauthenticated returns 530")
    suite.assert_cmd(client, "SITE READD test", 530, "log in", "SITE READD unauthenticated returns 530")
    suite.assert_cmd(client, "SITE PURGE test", 530, "log in", "SITE PURGE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE CHGRP test SiteOps", 530, "log in", "SITE CHGRP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE CHPGRP test SiteOps", 530, "log in", "SITE CHPGRP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE CHGADMIN test SiteOps", 530, "log in", "SITE CHGADMIN unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GRPCHANGE SiteOps comment test", 530, "log in", "SITE GRPCHANGE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE FLAGS glftpd", 530, "log in", "SITE FLAGS unauthenticated returns 530")
    suite.assert_cmd(client, "SITE SHOW glftpd", 530, "log in", "SITE SHOW unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GIVE glftpd 100", 530, "log in", "SITE GIVE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE TAKE glftpd 100", 530, "log in", "SITE TAKE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE DUPE test", 530, "log in", "SITE DUPE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE UNDUPE test.zip", 530, "log in", "SITE UNDUPE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE PREDUPE test.zip", 530, "log in", "SITE PREDUPE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE FDUPE test", 530, "log in", "SITE FDUPE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE SEARCH test", 530, "log in", "SITE SEARCH unauthenticated returns 530")
    suite.assert_cmd(client, "SITE MSG read", 530, "log in", "SITE MSG unauthenticated returns 530")
    suite.assert_cmd(client, "SITE REQFILLED 1", 530, "log in", "SITE REQFILLED unauthenticated returns 530")
    suite.assert_cmd(client, "SITE REQUEST", 530, "log in", "SITE REQUEST unauthenticated returns 530")
    suite.assert_cmd(client, "SITE LOGINS", 530, "log in", "SITE LOGINS unauthenticated returns 530")
    suite.assert_cmd(client, "SITE SYSLOG", 530, "log in", "SITE SYSLOG unauthenticated returns 530")
    suite.assert_cmd(client, "SITE ERRLOG", 530, "log in", "SITE ERRLOG unauthenticated returns 530")
    suite.assert_cmd(client, "SITE REQLOG", 530, "log in", "SITE REQLOG unauthenticated returns 530")
    suite.assert_cmd(client, "SITE NUKETOP", 530, "log in", "SITE NUKETOP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE WKUP", 530, "log in", "SITE WKUP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE WKDN", 530, "log in", "SITE WKDN unauthenticated returns 530")
    suite.assert_cmd(client, "SITE ALUP", 530, "log in", "SITE ALUP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE ALDN", 530, "log in", "SITE ALDN unauthenticated returns 530")
    suite.assert_cmd(client, "SITE DAYUP", 530, "log in", "SITE DAYUP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE DAYDN", 530, "log in", "SITE DAYDN unauthenticated returns 530")
    suite.assert_cmd(client, "SITE MONTHUP", 530, "log in", "SITE MONTHUP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE MONTHDN", 530, "log in", "SITE MONTHDN unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GPAL", 530, "log in", "SITE GPAL unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GPWK", 530, "log in", "SITE GPWK unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GPWD", 530, "log in", "SITE GPWD unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GPAD", 530, "log in", "SITE GPAD unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GPDAYUP", 530, "log in", "SITE GPDAYUP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GPDAYDN", 530, "log in", "SITE GPDAYDN unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GPMONTHUP", 530, "log in", "SITE GPMONTHUP unauthenticated returns 530")
    suite.assert_cmd(client, "SITE GPMONTHDN", 530, "log in", "SITE GPMONTHDN unauthenticated returns 530")
    suite.assert_cmd(client, "SITE KICK test", 530, "log in", "SITE KICK unauthenticated returns 530")
    suite.assert_cmd(client, "SITE KILL 999", 530, "log in", "SITE KILL unauthenticated returns 530")
    suite.assert_cmd(client, "SITE EMULATE test", 530, "log in", "SITE EMULATE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE TAGLINE test", 530, "log in", "SITE TAGLINE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE COLOR", 530, "log in", "SITE COLOR unauthenticated returns 530")
    suite.assert_cmd(client, "SITE UPDATE", 530, "log in", "SITE UPDATE unauthenticated returns 530")
    suite.assert_cmd(client, "SITE XDUPE", 530, "log in", "SITE XDUPE unauthenticated returns 530")

    client.close()

    print("\n--- 6. Authentication Protocol State Violations ---")
    import time
    time.sleep(0.3)
    auth_client = GLClient(host, port)
    if not auth_client.connect():
        print(f"[FAIL] Could not reconnect for auth sequence tests at {host}:{port}")
        return 1
    code, resp = auth_client.read_reply()
    if code != 220:
        print(f"[FAIL] Expected 220 banner on reconnect, got {code}")
        auth_client.close()
        return 1

    suite.assert_cmd(auth_client, "PASS password", 503, "user first", "PASS without USER returns 503")

    # Non-existent user login
    suite.assert_cmd(auth_client, "USER nonexistent_user_xyz", 331, "password", "USER nonexistent accepted for pass check")
    suite.assert_cmd(auth_client, "PASS wrong_password", 530, None, "PASS nonexistent rejected with 530")

    # Proper login
    suite.assert_cmd(auth_client, "USER glftpd", 331, "password", "USER glftpd accepted")
    suite.assert_cmd(auth_client, "PASS glftpd", 230, "logged in", "PASS glftpd completes login")

    # Re-login sequence violations while authenticated
    suite.assert_cmd(auth_client, "USER glftpd", 530, "already logged in", "USER while already logged in rejected")
    suite.assert_cmd(auth_client, "PASS glftpd", 503, "user first", "PASS while already logged in rejected")

    # Clean QUIT
    suite.assert_cmd(auth_client, "QUIT", 221, "goodbye", "QUIT command cleanly closes session")
    auth_client.close()

    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
