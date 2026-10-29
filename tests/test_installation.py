#!/usr/bin/env python3
"""
Test Suite: Installation Scripts, Key Generation & Platform Portability Suite
Tests and verifies:
- Distribution package structure and required files.
- Shell script shebangs and POSIX portability for Linux and FreeBSD (no unportable /bin/bash).
- Clean line endings (LF instead of CRLF) across all distribution shell scripts.
- Shell syntax validation via 'sh -n' on all installation and helper scripts.
- 'create.sh' wrapper functionality, argument forwarding, and usage reporting.
- ECDSA and RSA TLS certificate/key generation via create.sh / create_server_key.sh.
- 'dated.sh' execution, configurable GLDIR support, directory creation, and 'today' symlink management.
- 'locate.sh' PATH portability for host and chroot environments.
- 'libcopy.sh' argument parsing, pre-flight checks, and platform detection.
- Live daemon installation responsiveness.
"""

import sys
import os
import shutil
import tempfile
import subprocess
import time
from datetime import datetime
from gltest_common import GLClient, TestSuite


def find_dist_dir():
    """Locate the glftpd-LNX_current or distribution directory."""
    candidates = [
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "glftpd-LNX_current")),
        "/glftpd",
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
    ]
    for c in candidates:
        if os.path.exists(os.path.join(c, "installgl.sh")) or os.path.exists(os.path.join(c, "libcopy.sh")):
            return c
    return candidates[0]


def find_sh_binary():
    """Find a POSIX sh binary on the system (Linux, FreeBSD, or Windows cygwin/git)."""
    sh = shutil.which("sh")
    if sh:
        return sh
    win_paths = [
        r"C:\Program Files\Git\bin\sh.exe",
        r"C:\cygwin\bin\sh.exe",
        r"C:\cygwin64\bin\sh.exe",
        r"C:\msys64\usr\bin\sh.exe",
    ]
    for p in win_paths:
        if os.path.exists(p):
            return p
    return None


def find_openssl_binary():
    """Find an openssl binary on the system."""
    ossl = shutil.which("openssl")
    if ossl:
        return ossl
    paths = [
        "/usr/bin/openssl",
        "/usr/local/bin/openssl",
        "/opt/local/bin/openssl",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
    ]
    for p in paths:
        if os.path.exists(p):
            return p
    return None


def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Installation Scripts, Key Generation & Platform Portability Suite")
    suite.log_header()

    dist_dir = find_dist_dir()
    sh_bin = find_sh_binary()
    openssl_bin = find_openssl_binary()

    print(f"[*] Distribution directory: {dist_dir}")
    print(f"[*] Shell interpreter: {sh_bin or 'None found'}")
    print(f"[*] OpenSSL binary: {openssl_bin or 'None found'}")

    # =========================================================================
    # 1. Distribution Structure & File Verification
    # =========================================================================
    print("\n--- 1. Package Structure & File Verification ---")
    required_files = [
        "create.sh",
        "create_server_key.sh",
        "installgl.sh",
        "libcopy.sh",
        os.path.join("bin", "dated.sh"),
        os.path.join("bin", "locate.sh"),
        os.path.join("bin", "sources", "locate2.sh"),
        "changelog",
    ]

    for rf in required_files:
        full_path = os.path.join(dist_dir, rf)
        exists = os.path.isfile(full_path)
        suite.tests_run += 1
        desc = f"Required file exists: {rf}"
        if exists:
            suite.tests_passed += 1
            suite.test_cases.append((desc, True, f"Found at {full_path}"))
            print(f"  [PASS] {rf}")
        else:
            suite.test_cases.append((desc, False, f"Missing at {full_path}"))
            suite.failed_tests.append((desc, rf, "file exists", "missing", full_path))
            print(f"  [FAIL] Missing required distribution file: {rf}")

    # =========================================================================
    # 2. Portability & Shebang Checks (Linux & FreeBSD)
    # =========================================================================
    print("\n--- 2. Shell Script Shebangs & Line Endings (POSIX Portability) ---")
    scripts_to_check = [
        "create.sh",
        "create_server_key.sh",
        "installgl.sh",
        "libcopy.sh",
        os.path.join("bin", "dated.sh"),
        os.path.join("bin", "locate.sh"),
        os.path.join("bin", "sources", "locate2.sh"),
    ]

    for rel in scripts_to_check:
        full_path = os.path.join(dist_dir, rel)
        if not os.path.isfile(full_path):
            continue

        suite.tests_run += 1
        desc = f"Shebang POSIX portability: {rel}"
        with open(full_path, "rb") as f:
            first_line = f.readline().decode("utf-8", errors="replace").strip()

        # Shebang must not be hardcoded /bin/bash (breaks on FreeBSD where bash is /usr/local/bin/bash)
        is_portable = first_line.startswith("#!/bin/sh") or first_line.startswith("#!/usr/bin/env")
        if is_portable and "/bin/bash" not in first_line:
            suite.tests_passed += 1
            suite.test_cases.append((desc, True, f"Shebang: {first_line}"))
            print(f"  [PASS] {rel} uses portable shebang ({first_line})")
        else:
            suite.test_cases.append((desc, False, f"Non-portable shebang: {first_line}"))
            suite.failed_tests.append((desc, rel, "portable shebang (#!/bin/sh)", first_line, ""))
            print(f"  [FAIL] {rel} has non-portable shebang: {first_line}")

        # Check for CRLF carriage returns which break Unix shell interpreters
        suite.tests_run += 1
        crlf_desc = f"Clean LF line endings: {rel}"
        with open(full_path, "rb") as f:
            content = f.read()
        has_crlf = b"\r\n" in content
        if not has_crlf:
            suite.tests_passed += 1
            suite.test_cases.append((crlf_desc, True, "Only LF found"))
            print(f"  [PASS] {rel} contains clean LF line endings")
        else:
            suite.test_cases.append((crlf_desc, False, "CRLF found in script"))
            suite.failed_tests.append((crlf_desc, rel, "LF endings only", "CRLF detected", ""))
            print(f"  [FAIL] {rel} contains CRLF carriage returns")

    # =========================================================================
    # 3. Environment & Configuration Portability in Scripts
    # =========================================================================
    print("\n--- 3. Script Configuration & Path Portability ---")
    # Verify dated.sh supports GLDIR environment override
    dated_path = os.path.join(dist_dir, "bin", "dated.sh")
    if os.path.isfile(dated_path):
        suite.tests_run += 1
        with open(dated_path, "r", encoding="utf-8", errors="replace") as f:
            dated_code = f.read()
        has_gldir = "GLDIR=" in dated_code and "${GLDIR:-" in dated_code
        desc = "dated.sh supports configurable GLDIR override"
        if has_gldir:
            suite.tests_passed += 1
            suite.test_cases.append((desc, True, "GLDIR parameter expansion found"))
            print("  [PASS] dated.sh supports GLDIR override with fallback to /glftpd")
        else:
            suite.test_cases.append((desc, False, "GLDIR parameter expansion missing"))
            suite.failed_tests.append((desc, "bin/dated.sh", "GLDIR override", "missing", ""))
            print("  [FAIL] dated.sh lacks GLDIR parameter expansion")

    # Verify locate.sh PATH includes /usr/bin for FreeBSD find
    locate_path = os.path.join(dist_dir, "bin", "locate.sh")
    if os.path.isfile(locate_path):
        suite.tests_run += 1
        with open(locate_path, "r", encoding="utf-8", errors="replace") as f:
            locate_code = f.read()
        has_usrbin = "/usr/bin" in locate_code
        desc = "locate.sh PATH includes /usr/bin (FreeBSD compatibility)"
        if has_usrbin:
            suite.tests_passed += 1
            suite.test_cases.append((desc, True, "/usr/bin present in PATH"))
            print("  [PASS] locate.sh includes /usr/bin in PATH")
        else:
            suite.test_cases.append((desc, False, "/usr/bin missing from PATH"))
            suite.failed_tests.append((desc, "bin/locate.sh", "/usr/bin in PATH", "missing", ""))
            print("  [FAIL] locate.sh PATH does not include /usr/bin")

    # Verify create_server_key.sh checks arguments and usage before openssl search
    csk_path = os.path.join(dist_dir, "create_server_key.sh")
    if os.path.isfile(csk_path):
        suite.tests_run += 1
        with open(csk_path, "r", encoding="utf-8", errors="replace") as f:
            csk_code = f.read()
        usage_idx = csk_code.find("Usage:")
        ossl_err_idx = csk_code.find("Sorry openssl binary not found")
        desc = "create_server_key.sh prioritizes usage help before binary search"
        if usage_idx != -1 and (ossl_err_idx == -1 or usage_idx < ossl_err_idx):
            suite.tests_passed += 1
            suite.test_cases.append((desc, True, "Usage checked first"))
            print("  [PASS] create_server_key.sh displays usage before openssl validation")
        else:
            suite.test_cases.append((desc, False, "Usage check after openssl search"))
            suite.failed_tests.append((desc, "create_server_key.sh", "Usage before openssl check", "incorrect order", ""))
            print("  [FAIL] create_server_key.sh fails openssl check before showing usage")

    # =========================================================================
    # 4. Shell Syntax Verification ('sh -n')
    # =========================================================================
    print("\n--- 4. Shell Syntax Dry-Run Verification (sh -n) ---")
    if sh_bin:
        for rel in scripts_to_check:
            full_path = os.path.join(dist_dir, rel)
            if not os.path.isfile(full_path):
                continue
            suite.tests_run += 1
            desc = f"sh -n syntax check: {rel}"
            try:
                res = subprocess.run(
                    [sh_bin, "-n", full_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=10,
                    text=True
                )
                if res.returncode == 0:
                    suite.tests_passed += 1
                    suite.test_cases.append((desc, True, "Zero syntax errors"))
                    print(f"  [PASS] {rel} passed sh -n syntax validation")
                else:
                    err = res.stderr.strip()
                    suite.test_cases.append((desc, False, f"Syntax error: {err}"))
                    suite.failed_tests.append((desc, rel, "syntax ok (0)", res.returncode, err))
                    print(f"  [FAIL] {rel} syntax error: {err}")
            except Exception as e:
                suite.test_cases.append((desc, False, f"Execution exception: {e}"))
                suite.failed_tests.append((desc, rel, "syntax ok", "exception", str(e)))
                print(f"  [FAIL] Could not run sh -n on {rel}: {e}")
    else:
        print("  [SKIP] sh binary not found on this host; skipping sh -n syntax tests.")

    # =========================================================================
    # 5. 'create.sh' Wrapper Execution & Parameter Handling
    # =========================================================================
    print("\n--- 5. 'create.sh' Wrapper Execution & CLI Interface ---")
    create_wrapper = os.path.join(dist_dir, "create.sh")
    if sh_bin and os.path.isfile(create_wrapper):
        # Test 5a: Running create.sh with no args should print usage and exit code 1
        suite.tests_run += 1
        desc = "create.sh invocation with no arguments displays usage"
        try:
            res = subprocess.run(
                [sh_bin, create_wrapper],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                text=True
            )
            out = res.stdout + res.stderr
            if res.returncode == 1 and "Usage:" in out and "create_server_key.sh" in out:
                suite.tests_passed += 1
                suite.test_cases.append((desc, True, f"Code {res.returncode}, usage found"))
                print("  [PASS] create.sh prints usage information when called without args")
            else:
                suite.test_cases.append((desc, False, f"Code {res.returncode}, output: {out[:100]}"))
                suite.failed_tests.append((desc, "create.sh", "code 1 with Usage:", res.returncode, out))
                print(f"  [FAIL] Unexpected create.sh behavior: code {res.returncode}")
        except Exception as e:
            suite.test_cases.append((desc, False, str(e)))
            suite.failed_tests.append((desc, "create.sh", "run without args", "exception", str(e)))
            print(f"  [FAIL] Execution exception in create.sh: {e}")

        # Test 5b: Running create.sh with --help flag
        suite.tests_run += 1
        desc = "create.sh invocation with --help displays usage"
        try:
            res = subprocess.run(
                [sh_bin, create_wrapper, "--help"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                text=True
            )
            out = res.stdout + res.stderr
            if res.returncode == 1 and "Usage:" in out:
                suite.tests_passed += 1
                suite.test_cases.append((desc, True, "Usage banner displayed"))
                print("  [PASS] create.sh --help displays usage banner")
            else:
                suite.test_cases.append((desc, False, f"Code {res.returncode}"))
                suite.failed_tests.append((desc, "create.sh --help", "code 1 with Usage", res.returncode, out))
                print(f"  [FAIL] create.sh --help failed: {res.returncode}")
        except Exception as e:
            suite.test_cases.append((desc, False, str(e)))
            suite.failed_tests.append((desc, "create.sh --help", "run with --help", "exception", str(e)))
            print(f"  [FAIL] Execution exception in create.sh --help: {e}")

        # Test 5c: Real Certificate Generation if openssl is available
        if openssl_bin:
            ssl_env = os.environ.copy()
            ssl_env["OPENSSLBIN"] = openssl_bin.replace("\\", "/")
            ssl_env["OPENSSLDIR"] = os.path.dirname(openssl_bin).replace("\\", "/")
            ssl_env["PATH"] = f"{os.path.dirname(openssl_bin)}{os.pathsep}{ssl_env.get('PATH', '')}"

            with tempfile.TemporaryDirectory() as tmpdir:
                # Test ECDSA generation (default)
                suite.tests_run += 1
                desc = "create.sh generates ECDSA certificate/key pair (ftpd-ecdsa.pem)"
                try:
                    res = subprocess.run(
                        [sh_bin, create_wrapper, "ecdsa", "TestECServer"],
                        cwd=tmpdir,
                        env=ssl_env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=20,
                        text=True
                    )
                    pem_file = os.path.join(tmpdir, "ftpd-ecdsa.pem")
                    pem_valid = False
                    if os.path.isfile(pem_file):
                        with open(pem_file, "r", encoding="utf-8", errors="replace") as f:
                            pem_content = f.read()
                        pem_valid = ("PRIVATE KEY" in pem_content) and ("CERTIFICATE" in pem_content)

                    if res.returncode == 0 and pem_valid:
                        suite.tests_passed += 1
                        suite.test_cases.append((desc, True, "ftpd-ecdsa.pem created with key and cert"))
                        print("  [PASS] create.sh successfully generated ftpd-ecdsa.pem")
                    else:
                        suite.test_cases.append((desc, False, f"Code {res.returncode}, pem_valid={pem_valid}"))
                        suite.failed_tests.append((desc, "create.sh ecdsa TestECServer", "valid ftpd-ecdsa.pem", res.returncode, res.stdout + res.stderr))
                        print(f"  [FAIL] create.sh ecdsa failed: code {res.returncode}")
                except Exception as e:
                    suite.test_cases.append((desc, False, str(e)))
                    suite.failed_tests.append((desc, "create.sh ecdsa", "pem generation", "exception", str(e)))
                    print(f"  [FAIL] Execution exception generating ECDSA cert: {e}")

                # Test RSA generation
                suite.tests_run += 1
                desc = "create.sh generates RSA certificate/key pair (ftpd-rsa.pem)"
                try:
                    res = subprocess.run(
                        [sh_bin, create_wrapper, "rsa", "TestRSAServer"],
                        cwd=tmpdir,
                        env=ssl_env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=30,
                        text=True
                    )
                    pem_file = os.path.join(tmpdir, "ftpd-rsa.pem")
                    pem_valid = False
                    if os.path.isfile(pem_file):
                        with open(pem_file, "r", encoding="utf-8", errors="replace") as f:
                            pem_content = f.read()
                        pem_valid = ("PRIVATE KEY" in pem_content) and ("CERTIFICATE" in pem_content)

                    if res.returncode == 0 and pem_valid:
                        suite.tests_passed += 1
                        suite.test_cases.append((desc, True, "ftpd-rsa.pem created with key and cert"))
                        print("  [PASS] create.sh successfully generated ftpd-rsa.pem")
                    else:
                        suite.test_cases.append((desc, False, f"Code {res.returncode}, pem_valid={pem_valid}"))
                        suite.failed_tests.append((desc, "create.sh rsa TestRSAServer", "valid ftpd-rsa.pem", res.returncode, res.stdout + res.stderr))
                        print(f"  [FAIL] create.sh rsa failed: code {res.returncode}")
                except Exception as e:
                    suite.test_cases.append((desc, False, str(e)))
                    suite.failed_tests.append((desc, "create.sh rsa", "pem generation", "exception", str(e)))
                    print(f"  [FAIL] Execution exception generating RSA cert: {e}")
        else:
            print("  [SKIP] openssl binary not found; skipping live certificate creation test.")
    else:
        print("  [SKIP] sh binary not found; skipping create.sh execution tests.")

    # =========================================================================
    # 6. 'dated.sh' Execution & Directory/Symlink Lifecycle
    # =========================================================================
    print("\n--- 6. 'dated.sh' Directory Creation & Symlink Lifecycle ---")
    if sh_bin and os.path.isfile(dated_path):
        with tempfile.TemporaryDirectory() as tmp_gl:
            site_dir = os.path.join(tmp_gl, "site")
            incoming_dir = os.path.join(site_dir, "incoming")
            os.makedirs(incoming_dir, exist_ok=True)

            suite.tests_run += 1
            desc = "dated.sh executes cleanly with GLDIR override"
            env = os.environ.copy()
            # Convert Windows backslashes to forward slashes for POSIX sh if needed
            env["GLDIR"] = tmp_gl.replace("\\", "/")

            try:
                res = subprocess.run(
                    [sh_bin, dated_path],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=10,
                    text=True
                )
                today_tag = datetime.now().strftime("%m%d")
                expected_dated_dir = os.path.join(incoming_dir, today_tag)
                today_link = os.path.join(site_dir, "today")

                dir_created = os.path.isdir(expected_dated_dir)
                link_created = os.path.islink(today_link) or os.path.lexists(today_link) or os.path.exists(today_link)

                if res.returncode == 0 and dir_created and link_created:
                    suite.tests_passed += 1
                    suite.test_cases.append((desc, True, f"Created {today_tag} and today symlink"))
                    print(f"  [PASS] dated.sh created {expected_dated_dir} and today symlink")
                else:
                    suite.test_cases.append((desc, False, f"Code {res.returncode}, dir={dir_created}, link={link_created}"))
                    suite.failed_tests.append((desc, "bin/dated.sh", f"dir {today_tag} & symlink", res.returncode, res.stderr))
                    print(f"  [FAIL] dated.sh run failed: code {res.returncode}")
            except Exception as e:
                suite.test_cases.append((desc, False, str(e)))
                suite.failed_tests.append((desc, "bin/dated.sh", "execution", "exception", str(e)))
                print(f"  [FAIL] Execution exception in dated.sh: {e}")

            # Test idempotency: running a second time should succeed and update cleanly
            suite.tests_run += 1
            desc = "dated.sh idempotency (second run cleans existing symlink without error)"
            try:
                res2 = subprocess.run(
                    [sh_bin, dated_path],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=10,
                    text=True
                )
                if res2.returncode == 0:
                    suite.tests_passed += 1
                    suite.test_cases.append((desc, True, "Idempotent re-run successful"))
                    print("  [PASS] dated.sh successfully executed a second time (idempotency verified)")
                else:
                    suite.test_cases.append((desc, False, f"Code {res2.returncode}"))
                    suite.failed_tests.append((desc, "bin/dated.sh second run", "code 0", res2.returncode, res2.stderr))
                    print(f"  [FAIL] dated.sh idempotency failed: {res2.returncode}")
            except Exception as e:
                suite.test_cases.append((desc, False, str(e)))
                suite.failed_tests.append((desc, "bin/dated.sh idempotency", "re-run", "exception", str(e)))
                print(f"  [FAIL] dated.sh idempotency exception: {e}")
    else:
        print("  [SKIP] sh binary not found; skipping dated.sh execution tests.")

    # =========================================================================
    # 7. 'libcopy.sh' Pre-flight & Argument Handling
    # =========================================================================
    print("\n--- 7. 'libcopy.sh' Pre-flight Checks & CLI Handling ---")
    libcopy_path = os.path.join(dist_dir, "libcopy.sh")
    if sh_bin and os.path.isfile(libcopy_path):
        suite.tests_run += 1
        desc = "libcopy.sh with non-existent path handles failure gracefully"
        try:
            res = subprocess.run(
                [sh_bin, libcopy_path, "/nonexistent/test/path/for/glroot"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                text=True
            )
            out = res.stdout + res.stderr
            # If supported OS, it exits 0 with "Oops! I think you wrote wrong path."
            # If unsupported OS (e.g. CYGWIN on Windows), it exits 1 with platform message.
            # In either case, it must not fail with shell syntax errors.
            has_no_syntax_error = "syntax error" not in out.lower() and "unexpected token" not in out.lower()
            if has_no_syntax_error:
                suite.tests_passed += 1
                suite.test_cases.append((desc, True, f"Code {res.returncode}, clean output"))
                print("  [PASS] libcopy.sh pre-flight argument validation executed without syntax errors")
            else:
                suite.test_cases.append((desc, False, f"Syntax errors detected: {out[:100]}"))
                suite.failed_tests.append((desc, "libcopy.sh invalid_path", "no syntax error", res.returncode, out))
                print(f"  [FAIL] libcopy.sh threw syntax error: {out}")
        except Exception as e:
            suite.test_cases.append((desc, False, str(e)))
            suite.failed_tests.append((desc, "libcopy.sh", "argument handling", "exception", str(e)))
            print(f"  [FAIL] libcopy.sh execution exception: {e}")
    else:
        print("  [SKIP] sh binary not found; skipping libcopy.sh tests.")

    # =========================================================================
    # 8. Daemon Installation & Port Responsiveness
    # =========================================================================
    print("\n--- 8. Daemon Installation Responsiveness ---")
    c = GLClient(host, port)
    if c.connect(retries=1):
        c.read_reply()
        suite.assert_cmd(c, "NOOP", 200, "noop", "Daemon is running and responds to NOOP")
        c.close()
    else:
        print(f"  [*] Notice: Daemon not running on {host}:{port}; skipping live daemon assertion.")

    return 0 if suite.summary() else 1


if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
