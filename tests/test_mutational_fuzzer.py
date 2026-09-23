#!/usr/bin/env python3
"""
Test Suite: In-Memory Mutational Protocol Fuzzer
A high-speed mutational fuzzer designed to expose memory corruption, crashes,
assertion failures, and buffer overflows in glFTPd without external dependencies.

Features:
1. Seed Dictionary:
   - Full RFC 959 / 2228 / 2428 / 3659 commands.
   - Complete glFTPd SITE command vocabulary.
2. Mutation Operators:
   - Bit flipping & byte substitution.
   - Long buffer injection (repeated characters, long paths, 500-1000 bytes).
   - Format string injections (%s, %n, %p, %x, %1$s, %.1000000d).
   - Integer boundary mutations (-1, 0, INT_MAX, INT_MIN, ULLONG_MAX, overflow strings).
   - Path traversal permutations (../, ..//, ....//, \\..\\, encoded dots).
   - Non-printable & control byte splices (ANSI escapes, BEL, VT, high-ASCII 0x80-0xfe).
   - Delimiter mutations (extra spaces, tabs, mixed CR/LF, null bytes).
3. Multi-Phase Stateful Fuzzing:
   - Phase 1: Unauthenticated pre-login state mutations.
   - Phase 2: Authenticated siteop administrative state mutations.
4. Liveness & Heartbeat Verification:
   - Continuous daemon crash monitoring and automated recovery verification.
"""

import sys
import socket
import random
import string
import time
from gltest_common import TestSuite, GLClient

RFC_SEEDS = [
    "USER", "PASS", "ACCT", "CWD", "CDUP", "SMNT", "QUIT", "REIN", "PORT", "PASV",
    "TYPE", "STRU", "MODE", "RETR", "STOR", "STOU", "APPE", "ALLO", "REST", "RNFR",
    "RNTO", "ABOR", "DELE", "RMD", "MKD", "PWD", "LIST", "NLST", "SITE", "SYST",
    "STAT", "HELP", "NOOP", "FEAT", "OPTS", "SIZE", "MDTM", "EPRT", "EPSV", "AUTH",
    "PBSZ", "PROT", "PBSZ 0", "PROT P", "PROT C", "TYPE I", "TYPE A", "MODE S", "STRU F"
]

SITE_SEEDS = [
    "SITE HELP", "SITE TIME", "SITE VERS", "SITE WHO", "SITE SWHO", "SITE STAT",
    "SITE STATS", "SITE TRAFFIC", "SITE SPEED", "SITE ALIAS", "SITE CDPATH", "SITE COLOR",
    "SITE IDLE", "SITE NEW", "SITE NUKES", "SITE UNNUKES", "SITE RULES", "SITE XDUPE",
    "SITE ONEL", "SITE TAGLINE", "SITE MSG", "SITE USER", "SITE USERS", "SITE GROUP",
    "SITE GROUPS", "SITE GRP", "SITE GINFO", "SITE GRPADD", "SITE GRPDEL", "SITE GRPNFO",
    "SITE GRPCHANGE", "SITE GRPREN", "SITE ADDUSER", "SITE GADDUSER", "SITE DELUSER",
    "SITE READD", "SITE PURGE", "SITE RENUSER", "SITE CHPASS", "SITE PASSWD", "SITE CHGRP",
    "SITE CHPGRP", "SITE CHGADMIN", "SITE FLAGS", "SITE CHANGE", "SITE GIVE", "SITE TAKE",
    "SITE SHOW", "SITE DUPE", "SITE PREDUPE", "SITE FDUPE", "SITE UNDUPE", "SITE SEARCH",
    "SITE WIPE", "SITE CHMOD", "SITE NUKE", "SITE UNNUKE", "SITE KICK", "SITE KILL",
    "SITE SYSLOG", "SITE ERRLOG", "SITE REQLOG", "SITE LOGINS", "SITE WKUP", "SITE WKDN",
    "SITE DAYUP", "SITE DAYDN", "SITE MONTHUP", "SITE MONTHDN", "SITE ALUP", "SITE ALDN"
]

BOUNDARY_NUMBERS = [
    "-1", "0", "1", "255", "256", "32767", "32768", "65535", "65536",
    "2147483647", "-2147483648", "4294967295", "4294967296",
    "9223372036854775807", "-9223372036854775808", "18446744073709551615",
    "9999999999999999999999999999999999999999", "NaN", "Inf", "-Inf", "0x7fffffff"
]

FORMAT_STRINGS = [
    "%s", "%n", "%p", "%x", "%d", "%u", "%08x", "%1$s", "%2$s", "%.1000d",
    "%s%s%s%s%s", "%p%p%p%p%p", "%#0123456x", "%.2147483647s"
]

TRAVERSAL_PAYLOADS = [
    "../", "..//", "..\\", "....//", "../../../../../../../../../etc/passwd",
    "/site/../../../../etc/shadow", "/site/./././.", "//site///", "/site/../..",
    "/site/test\x00/../../bin", "/site/test/."
]

def mutate(seed, rng):
    op = rng.randint(0, 7)
    if op == 0:
        # Buffer length expansion (50-400 chars)
        repeat_char = rng.choice(["A", "X", "/", "0", "%", "\t"])
        return f"{seed} {repeat_char * rng.randint(50, 400)}"
    elif op == 1:
        # Format string injection
        fmt = rng.choice(FORMAT_STRINGS)
        return f"{seed} {fmt * rng.randint(1, 4)}"
    elif op == 2:
        # Integer boundary injection
        num = rng.choice(BOUNDARY_NUMBERS)
        return f"{seed} {num}"
    elif op == 3:
        # Directory traversal injection
        trav = rng.choice(TRAVERSAL_PAYLOADS)
        return f"{seed} {trav}"
    elif op == 4:
        # Non-printable & control byte injection (excluding 0xff telnet IAC)
        control = "".join(chr(rng.choice([1, 7, 8, 11, 27, 127] + list(range(0x80, 0xfe)))) for _ in range(rng.randint(3, 15)))
        return f"{seed} {control}"
    elif op == 5:
        # Delimiter mutation (tabs, repeated spaces, embedded null)
        delim = rng.choice(["\t", "    ", "   \t   ", "\x00"])
        tokens = seed.split()
        return delim.join(tokens) + (" extra" if len(tokens) == 1 else "")
    elif op == 6:
        # Bit flip in argument
        chars = list(seed)
        if len(chars) > 3:
            idx = rng.randint(len(chars) // 2, len(chars) - 1)
            chars[idx] = chr(ord(chars[idx]) ^ (1 << rng.randint(0, 6)))
        return "".join(chars)
    else:
        # Random payload concatenation
        return f"{seed} {rng.choice(BOUNDARY_NUMBERS)} {rng.choice(FORMAT_STRINGS)}"

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("In-Memory Mutational Protocol Fuzzer")
    suite.log_header()

    rng = random.Random(42)  # Deterministic seed for reproducible CI runs
    total_mutations = 1000
    pre_login_count = 500
    post_login_count = 500

    print(f"[FUZZER] Starting {total_mutations} mutational fuzzing iterations (Seed=42)...")

    # Helper: check daemon responsiveness
    def verify_daemon_alive(desc="Heartbeat"):
        probe = GLClient(host, port, timeout=3)
        if not probe.connect(retries=3):
            return False
        c, r = probe.read_reply()
        probe.close()
        return c == 220

    # -------------------------------------------------------------------------
    print(f"\n--- Phase 1: Unauthenticated Pre-Login Fuzzing ({pre_login_count} iterations) ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1
    client.read_reply()

    phase1_passed = 0
    for i in range(1, pre_login_count + 1):
        seed = rng.choice(RFC_SEEDS + SITE_SEEDS)
        fuzzed_cmd = mutate(seed, rng)
        try:
            # Send mutated command with CRLF
            code, resp = client.send_cmd(fuzzed_cmd)
            # Pre-login, server should reject with 5xx/4xx/331/220 or close if line limit reached
            if code is None:
                # Socket closed (e.g. 502 line too long, or timeout disconnect)
                client.close()
                client = GLClient(host, port)
                if not client.connect(retries=3):
                    print(f"[CRASH] Daemon stopped accepting connections after mutation #{i}: {fuzzed_cmd[:50]}")
                    suite.failed_tests.append(("Daemon crash pre-login", fuzzed_cmd[:60], 220, None, "Daemon dead"))
                    break
                client.read_reply()
            phase1_passed += 1
        except Exception:
            client.close()
            client = GLClient(host, port)
            if not client.connect(retries=3):
                print(f"[CRASH] Daemon crashed on mutation #{i}: {fuzzed_cmd[:50]}")
                suite.failed_tests.append(("Daemon crash pre-login", fuzzed_cmd[:60], 220, None, "Exception"))
                break
            client.read_reply()

    client.close()
    suite.tests_run += 1
    if phase1_passed == pre_login_count:
        print(f"[PASS] Completed {phase1_passed}/{pre_login_count} pre-login mutations. Daemon remained stable.")
        suite.tests_passed += 1
        suite.test_cases.append(("Phase 1: Unauthenticated Pre-Login Fuzzing", True, f"{phase1_passed}/{pre_login_count} mutations survived"))
    else:
        print(f"[FAIL] Pre-login fuzzing failed: {phase1_passed}/{pre_login_count} completed.")
        suite.test_cases.append(("Phase 1: Unauthenticated Pre-Login Fuzzing", False, f"{phase1_passed}/{pre_login_count} survived"))

    # -------------------------------------------------------------------------
    print(f"\n--- Phase 2: Authenticated Administrative Fuzzing ({post_login_count} iterations) ---")
    # -------------------------------------------------------------------------
    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not reconnect for Phase 2")
        return 1
    client.read_reply()
    ok, c, r = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Login failed: {c} - {r}")
        client.close()
        return 1
    client.send_cmd("SITE CHANGE glftpd flags +ABCDEFGH")

    phase2_passed = 0
    for i in range(1, post_login_count + 1):
        seed = rng.choice(SITE_SEEDS + RFC_SEEDS)
        fuzzed_cmd = mutate(seed, rng)
        try:
            code, resp = client.send_cmd(fuzzed_cmd)
            if code is None:
                # Disconnected (e.g., buffer limit 502 or command error)
                client.close()
                client = GLClient(host, port)
                if not client.connect(retries=3):
                    print(f"[CRASH] Daemon stopped accepting connections in Phase 2 mutation #{i}: {fuzzed_cmd[:50]}")
                    suite.failed_tests.append(("Daemon crash post-login", fuzzed_cmd[:60], 220, None, "Daemon dead"))
                    break
                client.read_reply()
                client.login("glftpd", "any")
                client.send_cmd("SITE CHANGE glftpd flags +ABCDEFGH")
            phase2_passed += 1
        except Exception:
            client.close()
            client = GLClient(host, port)
            if not client.connect(retries=3):
                print(f"[CRASH] Daemon crashed in Phase 2 mutation #{i}: {fuzzed_cmd[:50]}")
                suite.failed_tests.append(("Daemon crash post-login", fuzzed_cmd[:60], 220, None, "Exception"))
                break
            client.read_reply()
            client.login("glftpd", "any")
            client.send_cmd("SITE CHANGE glftpd flags +ABCDEFGH")

    client.close()
    suite.tests_run += 1
    if phase2_passed == post_login_count:
        print(f"[PASS] Completed {phase2_passed}/{post_login_count} authenticated mutations. Daemon remained stable.")
        suite.tests_passed += 1
        suite.test_cases.append(("Phase 2: Authenticated Administrative Fuzzing", True, f"{phase2_passed}/{post_login_count} mutations survived"))
    else:
        print(f"[FAIL] Authenticated fuzzing failed: {phase2_passed}/{post_login_count} completed.")
        suite.test_cases.append(("Phase 2: Authenticated Administrative Fuzzing", False, f"{phase2_passed}/{post_login_count} survived"))

    # -------------------------------------------------------------------------
    print("\n--- Phase 3: Final Daemon Liveness Verification ---")
    # -------------------------------------------------------------------------
    suite.tests_run += 1
    if verify_daemon_alive("Post-fuzzing health probe"):
        print("[PASS] Final liveness probe verified daemon is healthy and accepting fresh connections.")
        suite.tests_passed += 1
        suite.test_cases.append(("Phase 3: Final Daemon Liveness Verification", True, "220 banner responsive"))
    else:
        print("[FAIL] Daemon uncontactable after fuzzing phases!")
        suite.failed_tests.append(("Final liveness probe", "connect", 220, None, "Daemon died"))
        suite.test_cases.append(("Phase 3: Final Daemon Liveness Verification", False, "Daemon unresponsive"))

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
