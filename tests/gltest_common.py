#!/usr/bin/env python3
"""
Common testing utilities for the glFTPd test suite.
Provides socket connection, FTP protocol parsing, assertion helpers, and login handling.
"""

import sys
import socket
import time

class GLClient:
    def __init__(self, host="127.0.0.1", port=2121, timeout=5):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None

    def connect(self, retries=15):
        for attempt in range(retries):
            try:
                self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
                return True
            except Exception:
                time.sleep(1)
        return False

    def read_reply(self):
        if not self.sock:
            return None, "Not connected"
        lines = []
        code = None
        try:
            while True:
                line = b""
                while not line.endswith(b"\n"):
                    chunk = self.sock.recv(1)
                    if not chunk:
                        break
                    line += chunk
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                lines.append(text)
                if len(text) >= 3 and text[:3].isdigit():
                    code = int(text[:3])
                    # RFC 959: final line is "XYZ " or "XYZ"
                    if len(text) == 3 or text[3] == " ":
                        break
        except Exception as e:
            return code, f"Socket error: {e}"
        return code, "\n".join(lines)

    def send_cmd(self, cmd):
        if not self.sock:
            return None, "Not connected"
        try:
            self.sock.sendall((cmd + "\r\n").encode("utf-8"))
            return self.read_reply()
        except Exception as e:
            return None, f"Send error: {e}"

    def send_raw(self, raw_bytes):
        if not self.sock:
            return None, "Not connected"
        try:
            self.sock.sendall(raw_bytes)
            return self.read_reply()
        except Exception as e:
            return None, f"Send error: {e}"

    def login(self, username="glftpd", password="any"):
        self.username = username
        c, r = self.send_cmd(f"USER {username}")
        if c != 331:
            return False, c, r
        c, r = self.send_cmd(f"PASS {password}")
        if c != 230:
            return False, c, r
        return True, c, r

    def open_pasv_data(self):
        c, r = self.send_cmd("PASV")
        if c != 227:
            return None, c, r
        import re
        m = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", r)
        if not m:
            return None, c, f"Could not parse PASV response: {r}"
        p = int(m.group(5)) * 256 + int(m.group(6))
        try:
            data_sock = socket.create_connection((self.host, p), timeout=self.timeout)
            return data_sock, c, r
        except Exception as e:
            return None, c, f"Connect error: {e}"

    def open_epsv_data(self):
        c, r = self.send_cmd("EPSV")
        if c != 229:
            return None, c, r
        import re
        m = re.search(r"\(\|\|\|(\d+)\|\)", r)
        if not m:
            return None, c, f"Could not parse EPSV response: {r}"
        p = int(m.group(1))
        try:
            data_sock = socket.create_connection((self.host, p), timeout=self.timeout)
            return data_sock, c, r
        except Exception as e:
            return None, c, f"Connect error: {e}"

    def get_data(self, cmd, use_epsv=False):
        data_sock, c, r = self.open_epsv_data() if use_epsv else self.open_pasv_data()
        if not data_sock:
            return None, c, r
        c1, r1 = self.send_cmd(cmd)
        if c1 not in (125, 150):
            data_sock.close()
            return None, c1, r1
        chunks = []
        try:
            while True:
                buf = data_sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
        finally:
            data_sock.close()
        c2, r2 = self.read_reply()
        data_str = b"".join(chunks).decode("utf-8", errors="replace")
        return data_str, c2, r2

    def start_tls(self):
        import ssl
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(self.sock)
            return True
        except Exception as e:
            return False

    def close(self):
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

class TestSuite:
    all_suites = []

    def __init__(self, name):
        self.name = name
        self.tests_run = 0
        self.tests_passed = 0
        self.failed_tests = []
        self.test_cases = []
        self.start_time = time.time()
        self.elapsed = 0.0
        TestSuite.all_suites.append(self)

    def log_header(self):
        print("\n" + "=" * 75)
        print(f"  {self.name}")
        print("=" * 75)

    def assert_cmd(self, client, cmd, expected_code, expected_substr=None, desc=None):
        self.tests_run += 1
        d = desc or cmd
        print(f"\n[TEST {self.tests_run:02d}] {d}")
        print(f"  Command : {cmd[:80] + ('...' if len(cmd) > 80 else '')}")
        c, r = client.send_cmd(cmd)
        first_line = r.split("\n")[0] if r else ""
        print(f"  Response: {c} - {first_line[:80]}")

        match = (c in expected_code) if isinstance(expected_code, (list, tuple, set)) else (c == expected_code)
        if expected_substr:
            match = match and (expected_substr.lower() in (r or "").lower())

        detail_str = f"{cmd[:50]} -> {c}" if c is not None else f"{cmd[:50]} -> No response"
        self.test_cases.append((d, match, detail_str))

        if match:
            print(f"  Result  : PASS")
            self.tests_passed += 1
            return True
        else:
            exp_str = f"code {expected_code}" + (f" containing '{expected_substr}'" if expected_substr else "")
            print(f"  Result  : FAIL (Expected {exp_str})")
            self.failed_tests.append((d, cmd, expected_code, c, r))
            return False

    def assert_raw(self, client, raw_bytes, expected_code, expected_substr=None, desc=None):
        self.tests_run += 1
        d = desc or str(raw_bytes[:40])
        print(f"\n[TEST {self.tests_run:02d}] {d}")
        c, r = client.send_raw(raw_bytes)
        first_line = r.split("\n")[0] if r else ""
        print(f"  Response: {c} - {first_line[:80]}")

        match = (c in expected_code) if isinstance(expected_code, (list, tuple, set)) else (c == expected_code)
        if expected_substr:
            match = match and (expected_substr.lower() in (r or "").lower())

        detail_str = f"Raw: {str(raw_bytes[:30])} -> {c}"
        self.test_cases.append((d, match, detail_str))

        if match:
            print(f"  Result  : PASS")
            self.tests_passed += 1
            return True
        else:
            exp_str = f"code {expected_code}" + (f" containing '{expected_substr}'" if expected_substr else "")
            print(f"  Result  : FAIL (Expected {exp_str})")
            self.failed_tests.append((d, str(raw_bytes[:40]), expected_code, c, r))
            return False

    def summary(self):
        self.elapsed = time.time() - self.start_time
        print("\n" + "-" * 75)
        print(f"Suite Summary: {self.name} -> {self.tests_passed}/{self.tests_run} tests passed ({self.elapsed:.2f}s).")
        if self.failed_tests:
            print(f"[FAIL] {len(self.failed_tests)} test(s) failed:")
            for d, cmd, exp, got, r in self.failed_tests:
                print(f"  - {d}: Expected {exp}, got {got} (response: {r})")
        else:
            print(f"[SUCCESS] All {self.tests_passed} tests passed!")
        print("-" * 75)
        return (self.tests_passed == self.tests_run)
