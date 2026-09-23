#!/usr/bin/env python3
"""
Master Test Runner for glFTPd Security & Functionality Suites.
Discovers and executes:
1. test_bounce: FTP Bounce & SSRF Security Suite
2. test_unauth_cmds: Unauthenticated Commands & Protocol Sequence Suite
3. test_user_mgmt: User & Group Management Functionality & Security Suite
4. test_buffer_overflows: Buffer Limits, Format Strings & Traversal Fuzzing Suite
"""

import sys
import os
import time

# Ensure tests/ directory is in sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_bounce
import test_unauth_cmds
import test_user_mgmt
import test_buffer_overflows
import test_file_ops
import test_site_cmds
import test_site_stats_logs
import test_site_advanced
import test_config_opts
import test_fuzzing
import test_injection_defense
import test_protocol_security
import test_curl_compat
import test_mutational_fuzzer

def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 2121

    print("=" * 80)
    print("        glFTPd Automated Security & Functionality Test Framework        ")
    print(f"        Target Server: {host}:{port}")
    print("=" * 80)

    suites = [
        ("FTP Bounce & SSRF Security", test_bounce.run_tests),
        ("Unauthenticated Commands & Sequences", test_unauth_cmds.run_tests),
        ("User & Group Management", test_user_mgmt.run_tests),
        ("Buffer Limits, Format Strings & Fuzzing", test_buffer_overflows.run_tests),
        ("File Operations & Data Channel", test_file_ops.run_tests),
        ("SITE Commands & RBAC Privilege Security", test_site_cmds.run_tests),
        ("SITE Statistics, Rankings & Audit Logs", test_site_stats_logs.run_tests),
        ("SITE Advanced Admin, Dupe & File Operations", test_site_advanced.run_tests),
        ("Configuration Options & Policies", test_config_opts.run_tests),
        ("Fuzzing, Boundary Conditions & Integer Overflows", test_fuzzing.run_tests),
        ("Command Injection & File Protection Defense", test_injection_defense.run_tests),
        ("Protocol Security, Telnet Negotiation & Parameter Boundaries", test_protocol_security.run_tests),
        ("Open-Source curl Client Compatibility", test_curl_compat.run_tests),
        ("In-Memory Mutational Protocol Fuzzer", test_mutational_fuzzer.run_tests),
    ]

    results = []
    start_time = time.time()

    for name, run_fn in suites:
        try:
            time.sleep(0.5)
            ret = run_fn(host, port)
            results.append((name, ret == 0))
        except Exception as e:
            print(f"\n[CRITICAL ERROR] Test suite '{name}' crashed with exception: {e}")
            results.append((name, False))

    elapsed = time.time() - start_time

    print("\n" + "=" * 80)
    print("                          FINAL TEST RESULTS SUMMARY                    ")
    print("=" * 80)
    all_passed = True
    for name, passed in results:
        status_str = "[PASS]" if passed else "[FAIL]"
        print(f"  {status_str} {name}")
        if not passed:
            all_passed = False

    print("-" * 80)
    print(f"Total Suites Run: {len(results)} | Execution Time: {elapsed:.2f}s")
    if all_passed:
        print("[SUCCESS] ALL SECURITY & FUNCTIONALITY TEST SUITES PASSED!")
        return 0
    else:
        print("[FAILURE] One or more test suites failed!")
        return 1

if __name__ == "__main__":
    sys.exit(main())
