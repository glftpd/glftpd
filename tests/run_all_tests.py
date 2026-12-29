#!/usr/bin/env python3
"""
Master Test Runner for glFTPd Security & Functionality Suites.
Organizes test suites into clean categories:
1. Client Interoperability & Integration (curl)
2. Protocol Fuzzing & Stress Testing (mutational fuzzer & boundary conditions)
3. Security, SSRF & Vulnerability Defenses (bounce, overflows, injections, telnet protocol)
4. Core FTP Protocol & Administrative Operations (user mgmt, file ops, site commands, logs)

Features:
- GitHub Actions collapsible log grouping (::group:: / ::endgroup::)
- Rich GitHub Actions Step Summary ($GITHUB_STEP_SUMMARY) and Markdown report (test_summary.md)
- Category filtering via --category flag
"""

import sys
import os
import time
import argparse
import platform

# Ensure tests/ directory is in sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from gltest_common import TestSuite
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
import test_messaging_system
import test_requests_system
import test_group_lifecycle
import test_quotas_limits
import test_dupe_search_engine
import test_tls_ssl
import test_tls_pqc
import test_security_defenses
import test_rfc_compliance
import test_acl_permissions
import test_ip_security
import test_remote_admin
import test_directory_listings
import test_custom_commands_privpath
import test_symlink_traversal_glob
import test_account_security_lifecycle
import test_virtual_paths_cookies_banners
import test_extended_operations_and_policies
import test_name_translation_and_system_metrics
import test_storage_traversal_and_retrieval_policies
import test_operational_services_and_messaging_lifecycle
import test_privacy_auth_policies_and_conditional_config
import test_network_interfaces_and_filesystem_rights
import test_transfer_fxp_quotas_and_scripting
import test_concurrency_locking_and_ident_sanitation
import test_credits_accounting_and_path_confinement_policies
import test_nukelog_requests_and_parser_resilience
import test_remoteadmin_multichange_and_group_bounds
import test_symlink_defense_and_nuke_confinement
import test_ip_masks_cidr_bounds_and_path_boundaries
import test_listing_sanitization_and_extended_ls
import test_mfmt
import test_command_param_fuzzing
import test_installation

CATEGORIES = [
    {
        "id": "security",
        "title": "Security, SSRF & Vulnerability Defenses",
        "icon": "🛡️",
        "description": "Protection against FTP bounce, SSRF, buffer overflows, command injections, and telnet protocol escapes.",
        "suites": [
            ("FTP Bounce & SSRF Security", test_bounce.run_tests),
            ("Buffer Limits, Format Strings & Fuzzing", test_buffer_overflows.run_tests),
            ("Command Injection & File Protection Defense", test_injection_defense.run_tests),
            ("Protocol Security, Telnet Negotiation & Parameter Boundaries", test_protocol_security.run_tests),
            ("TLS / SSL Encryption & RFC 4217 Security Negotiation", test_tls_ssl.run_tests),
            ("Opt-in Post-Quantum TLS (ML-KEM / ML-DSA / SLH-DSA)", test_tls_pqc.run_tests),
            ("Advanced Security Defenses & CVE Hardening", test_security_defenses.run_tests),
            ("IP Masking, CIDR & Secure IP Enforcement", test_ip_security.run_tests),
            ("Symlink Containment, Path Traversal Escapes & Globbing Defenses", test_symlink_traversal_glob.run_tests),
            ("Account Security Lifecycle, Lockouts & Auth Defenses", test_account_security_lifecycle.run_tests),
        ]
    },
    {
        "id": "core",
        "title": "Core FTP Protocol & Administrative Operations",
        "icon": "👥",
        "description": "RFC 959 compliance, user and group lifecycle, filesystem permissions, SITE commands, dupe engine and audit logs.",
        "suites": [
            ("Unauthenticated Commands & Sequences", test_unauth_cmds.run_tests),
            ("User & Group Management", test_user_mgmt.run_tests),
            ("File Operations & Data Channel", test_file_ops.run_tests),
            ("SITE Commands & RBAC Privilege Security", test_site_cmds.run_tests),
            ("SITE Statistics, Rankings & Audit Logs", test_site_stats_logs.run_tests),
            ("SITE Advanced Admin, Dupe & File Operations", test_site_advanced.run_tests),
            ("Configuration Options & Policies", test_config_opts.run_tests),
            ("User Mailbox, Oneliner & Broadcast Messaging", test_messaging_system.run_tests),
            ("Requests & Fulfilled Tracking System", test_requests_system.run_tests),
            ("Group Administration, Quotas, Renaming & Hierarchy", test_group_lifecycle.run_tests),
            ("User Quotas, Transfer Limits & Session Policies", test_quotas_limits.run_tests),
            ("Dupe Engine, Directory Catalog & File Management", test_dupe_search_engine.run_tests),
            ("RFC Protocol Standards Compliance", test_rfc_compliance.run_tests),
            ("Access Control Lists & Rights Policy", test_acl_permissions.run_tests),
            ("Remote Admin Field Boundaries & SiteOp Protection", test_remote_admin.run_tests),
            ("Directory Listings, Filters & Sorting", test_directory_listings.run_tests),
            ("Custom Commands, PrivPath & Banner Policies", test_custom_commands_privpath.run_tests),
            ("Virtual Paths, Directory Aliases, Cookies & Banner Policies", test_virtual_paths_cookies_banners.run_tests),
            ("Extended Operations, Filesystem Rights & Accounting Policies", test_extended_operations_and_policies.run_tests),
            ("Name Translation Policies, Dynamic System Metrics & Time Synchronization", test_name_translation_and_system_metrics.run_tests),
            ("Storage Policies, Path Traversal Controls & Retrieval Constraints", test_storage_traversal_and_retrieval_policies.run_tests),
            ("Operational Services, System Maintenance & Messaging Lifecycle", test_operational_services_and_messaging_lifecycle.run_tests),
            ("Privacy Controls, Password Complexity, User Shielding & Conditional Configuration", test_privacy_auth_policies_and_conditional_config.run_tests),
            ("Network Interfaces, Port Allocation & Filesystem Mutation Rights", test_network_interfaces_and_filesystem_rights.run_tests),
            ("Transfer Modes, FXP Policies, Quotas & Hook Execution Lifecycle", test_transfer_fxp_quotas_and_scripting.run_tests),
            ("Concurrency Synchronization, File Locking, Ident Sanitation & Administrative Confinement", test_concurrency_locking_and_ident_sanitation.run_tests),
            ("Credits Accounting, Multiplier Boundaries, Path Confinement & SiteOp Hierarchy", test_credits_accounting_and_path_confinement_policies.run_tests),
            ("Nukelog Sanitization, Request Truncation, Nuke Braces & Parser Resilience", test_nukelog_requests_and_parser_resilience.run_tests),
            ("Remote Admin Multi-Entity Updates & Group Numerical Range Bounds", test_remoteadmin_multichange_and_group_bounds.run_tests),
            ("Symlink Defense, Directory Management & Path Confinement Policies", test_symlink_defense_and_nuke_confinement.run_tests),
            ("IP Mask Normalization, CIDR Boundaries & Path Confinement Policies", test_ip_masks_cidr_bounds_and_path_boundaries.run_tests),
            ("Listing Sanitization, Issue #105 Mitigation & Extended LS Switches", test_listing_sanitization_and_extended_ls.run_tests),
            ("MFMT File Modification Time & filetime ACL Policy", test_mfmt.run_tests),
        ]
    },
    {
        "id": "install",
        "title": "Installation, Packaging & Platform Portability",
        "icon": "📦",
        "description": "Packaging layout integrity, POSIX shebang compliance, key/certificate generation, dated/locate helpers, and daemon installation.",
        "suites": [
            ("Installation Scripts, Key Generation & Platform Portability", test_installation.run_tests),
        ]
    },
    {
        "id": "curl",
        "title": "Client Interoperability & Integration",
        "icon": "🌐",
        "description": "Real-world client interoperability, authentication, quote pipelines, and SSRF enforcement via system 'curl' CLI.",
        "suites": [
            ("Open-Source curl Client Compatibility", test_curl_compat.run_tests),
        ]
    },
    {
        "id": "fuzzing",
        "title": "Protocol Fuzzing & Stress Testing",
        "icon": "⚡",
        "description": "Deterministic mutational fuzzing (1,000 iterations), format strings, integer boundaries, and buffer limits.",
        "suites": [
            ("Fuzzing, Boundary Conditions & Integer Overflows", test_fuzzing.run_tests),
            ("Command Parameter Validation, Wraparound & Stateful Fuzzing", test_command_param_fuzzing.run_tests),
            ("In-Memory Mutational Protocol Fuzzer", test_mutational_fuzzer.run_tests),
        ]
    }
]

def generate_markdown_summary(category_results, total_elapsed, host, port):
    total_suites = sum(len(cat["suites"]) for cat in category_results)
    passed_suites = sum(cat["suites_passed"] for cat in category_results)
    total_checks = sum(cat["tests_run"] for cat in category_results)
    passed_checks = sum(cat["tests_passed"] for cat in category_results)
    all_ok = (passed_suites == total_suites)

    status_badge = "✅ **ALL SUITES PASSED**" if all_ok else "❌ **ONE OR MORE SUITES FAILED**"

    os_label = f"{platform.system()} {platform.machine()}"
    lines = []
    lines.append(f"# 🧪 glFTPd Automated Security & Functionality Test Dashboard ({os_label})\n")
    lines.append(f"> **Status:** {status_badge} | **Platform:** `{os_label}` | **Target Server:** `{host}:{port}` | **Duration:** `{total_elapsed:.2f}s`\n")
    lines.append(f"> **Total Suites:** `{passed_suites}/{total_suites}` | **Total Checks:** `{passed_checks}/{total_checks}` passed\n")
    lines.append("\n---\n")
    lines.append("## 📊 Results by Test Category\n")
    lines.append("| Category | Suites Passed | Checks Passed | Status | Duration |")
    lines.append("|:---|:---:|:---:|:---:|:---:|")

    for cat in category_results:
        cat_ok = (cat["suites_passed"] == len(cat["suites"]))
        st_icon = "✅ PASS" if cat_ok else "❌ FAIL"
        lines.append(f"| {cat['icon']} **{cat['title']}** | {cat['suites_passed']} / {len(cat['suites'])} | {cat['tests_passed']} / {cat['tests_run']} | {st_icon} | {cat['elapsed']:.2f}s |")

    lines.append("\n---\n")

    # Detailed Category Breakdown
    for cat in category_results:
        lines.append(f"### {cat['icon']} {cat['title']}\n")
        lines.append(f"*{cat['description']}*\n")

        # For curl and fuzzing, default open details; for others, standard details
        details_open = " open" if cat["id"] in ("curl", "fuzzing", "install") else ""
        lines.append(f"<details{details_open}>")
        lines.append(f"<summary><b>View {cat['title']} Breakdown ({cat['tests_passed']}/{cat['tests_run']} checks passed in {cat['elapsed']:.2f}s)</b></summary>\n")

        for suite_info in cat["suite_details"]:
            s_name = suite_info["name"]
            s_passed = suite_info.get("tests_passed", 0)
            s_run = suite_info.get("tests_run", 0)
            s_ok = suite_info["ok"]
            s_time = suite_info["elapsed"]
            s_icon = "✅" if s_ok else "❌"

            lines.append(f"#### {s_icon} {s_name} (`{s_passed}/{s_run}` passed in `{s_time:.2f}s`)\n")

            if suite_info.get("test_cases"):
                lines.append("| Check # | Description | Result | Details |")
                lines.append("|:---:|:---|:---:|:---|")
                for idx, (desc, t_ok, det) in enumerate(suite_info["test_cases"], 1):
                    t_icon = "✅ PASS" if t_ok else "❌ FAIL"
                    det_clean = det.replace("|", "\\|")
                    lines.append(f"| {idx:02d} | {desc} | {t_icon} | `{det_clean}` |")
                lines.append("")

            if suite_info.get("failed_tests"):
                lines.append(f"**Failures in {s_name}:**")
                for d, cmd, exp, got, r in suite_info["failed_tests"]:
                    lines.append(f"- **{d}**: Expected `{exp}`, got `{got}` (`{r}`)")
                lines.append("")

        lines.append("</details>\n")
        lines.append("---\n")

    return "\n".join(lines)

def main():
    parser = argparse.ArgumentParser(description="glFTPd Master Security & Functionality Test Runner")
    parser.add_argument("host", nargs="?", default="127.0.0.1", help="Target server host (default: 127.0.0.1)")
    parser.add_argument("port", nargs="?", type=int, default=2121, help="Target server port (default: 2121)")
    parser.add_argument("--category", "-c", default="all", choices=["all", "curl", "fuzzing", "security", "core", "install"],
                        help="Filter execution to a specific test category (default: all)")
    parser.add_argument("--output-summary", "-o", default="test_summary.md", help="Markdown summary file path")
    parser.add_argument("--list", "-l", action="store_true", help="List all registered test suites and exit")

    args, unknown = parser.parse_known_args()
    host = args.host
    port = args.port
    filter_category = args.category

    if args.list:
        print("=" * 80)
        print("        glFTPd Automated Security & Functionality Test Framework        ")
        print(f"Total Registered Categories: {len(CATEGORIES)}")
        total_suites = sum(len(c['suites']) for c in CATEGORIES)
        print(f"Total Registered Suites: {total_suites}")
        print("=" * 80)
        for cat in CATEGORIES:
            print(f"\n{cat['icon']} {cat['title']} ({len(cat['suites'])} suites):")
            for name, _ in cat["suites"]:
                print(f"  - {name}")
        print("\n" + "=" * 80)
        return 0

    print("=" * 80)
    print("        glFTPd Automated Security & Functionality Test Framework        ")
    print(f"        Target Server: {host}:{port} | Filter: {filter_category}")
    print("=" * 80)

    selected_categories = []
    for cat in CATEGORIES:
        if filter_category == "all" or filter_category == cat["id"]:
            selected_categories.append(cat)

    category_results = []
    start_total_time = time.time()
    all_passed = True

    for cat_idx, cat in enumerate(selected_categories, 1):
        cat_start_time = time.time()
        cat_suites_passed = 0
        cat_suite_details = []
        cat_tests_run = 0
        cat_tests_passed = 0

        print("\n" + "=" * 80)
        print(f"  {cat['icon']} SECTION {cat_idx}: {cat['title'].upper()}")
        print(f"  {cat['description']}")
        print("=" * 80)

        for suite_name, run_fn in cat["suites"]:
            # Clear previous suite instances from registry
            TestSuite.all_suites.clear()

            # GitHub Actions Collapsible Log Group
            print(f"::group::{cat['icon']} [{cat['title']}] {suite_name}", flush=True)
            suite_start_time = time.time()
            ok = False

            try:
                time.sleep(0.3)
                ret = run_fn(host, port)
                ok = (ret == 0)
            except Exception as e:
                print(f"\n[CRITICAL ERROR] Test suite '{suite_name}' crashed with exception: {e}")
                ok = False

            suite_elapsed = time.time() - suite_start_time
            print("::endgroup::", flush=True)

            if ok:
                cat_suites_passed += 1
            else:
                all_passed = False

            # Harvest stats from TestSuite instance
            s_instance = TestSuite.all_suites[-1] if TestSuite.all_suites else None
            t_run = s_instance.tests_run if s_instance else (1 if ok else 1)
            t_pass = s_instance.tests_passed if s_instance else (1 if ok else 0)
            t_cases = s_instance.test_cases if s_instance else []
            t_fails = s_instance.failed_tests if s_instance else []

            cat_tests_run += t_run
            cat_tests_passed += t_pass

            cat_suite_details.append({
                "name": suite_name,
                "ok": ok,
                "elapsed": suite_elapsed,
                "tests_run": t_run,
                "tests_passed": t_pass,
                "test_cases": t_cases,
                "failed_tests": t_fails
            })

            status_str = "[PASS]" if ok else "[FAIL]"
            print(f"  {status_str} {suite_name:<60} ({t_pass}/{t_run} passed, {suite_elapsed:.2f}s)")

        cat_elapsed = time.time() - cat_start_time
        category_results.append({
            "id": cat["id"],
            "title": cat["title"],
            "icon": cat["icon"],
            "description": cat["description"],
            "suites": cat["suites"],
            "suites_passed": cat_suites_passed,
            "tests_run": cat_tests_run,
            "tests_passed": cat_tests_passed,
            "elapsed": cat_elapsed,
            "suite_details": cat_suite_details
        })

    total_elapsed = time.time() - start_total_time

    # Console Summary
    print("\n" + "=" * 80)
    print("                    FINAL TEST RESULTS BY CATEGORY                      ")
    print("=" * 80)
    for cat in category_results:
        cat_ok = (cat["suites_passed"] == len(cat["suites"]))
        status_label = "[PASS]" if cat_ok else "[FAIL]"
        print(f"  {status_label} {cat['icon']} {cat['title']}")
        print(f"         Suites: {cat['suites_passed']}/{len(cat['suites'])} | Checks: {cat['tests_passed']}/{cat['tests_run']} | Time: {cat['elapsed']:.2f}s")

    print("-" * 80)
    total_suites_count = sum(len(cat['suites']) for cat in category_results)
    total_suites_pass = sum(cat['suites_passed'] for cat in category_results)
    total_checks_count = sum(cat['tests_run'] for cat in category_results)
    total_checks_pass = sum(cat['tests_passed'] for cat in category_results)

    print(f"Total Suites: {total_suites_pass}/{total_suites_count} | Total Checks: {total_checks_pass}/{total_checks_count} | Total Time: {total_elapsed:.2f}s")
    if all_passed:
        print("[SUCCESS] ALL SECURITY & FUNCTIONALITY TEST SUITES PASSED!")
    else:
        print("[FAILURE] One or more test suites failed!")

    # Generate Markdown Summary
    md_summary = generate_markdown_summary(category_results, total_elapsed, host, port)

    # Save to local file
    try:
        with open(args.output_summary, "w", encoding="utf-8") as f:
            f.write(md_summary)
        print(f"\n[INFO] Generated detailed test summary report: {args.output_summary}")
    except Exception as e:
        print(f"[WARN] Could not write {args.output_summary}: {e}")

    # Write to GitHub Actions Step Summary if available
    gh_step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_step_summary:
        try:
            with open(gh_step_summary, "a", encoding="utf-8") as f:
                f.write("\n" + md_summary + "\n")
            print(f"[INFO] Exported report to GitHub Actions Step Summary: {gh_step_summary}")
        except Exception as e:
            print(f"[WARN] Could not append to GITHUB_STEP_SUMMARY: {e}")

    return 0 if all_passed else 1

if __name__ == "__main__":
    sys.exit(main())
