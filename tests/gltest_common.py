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
        c, r = self.send_cmd(f"USER {username}")
        if c != 331:
            return False, c, r
        c, r = self.send_cmd(f"PASS {password}")
        if c != 230:
            return False, c, r
        return True, c, r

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
    def __init__(self, name):
        self.name = name
        self.tests_run = 0
        self.tests_passed = 0
        self.failed_tests = []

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

        match = (c == expected_code)
        if expected_substr:
            match = match and (expected_substr.lower() in (r or "").lower())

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

        match = (c == expected_code)
        if expected_substr:
            match = match and (expected_substr.lower() in (r or "").lower())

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
        print("\n" + "-" * 75)
        print(f"Suite Summary: {self.name} -> {self.tests_passed}/{self.tests_run} tests passed.")
        if self.failed_tests:
            print(f"[FAIL] {len(self.failed_tests)} test(s) failed:")
            for d, cmd, exp, got, r in self.failed_tests:
                print(f"  - {d}: Expected {exp}, got {got} (response: {r})")
        else:
            print(f"[SUCCESS] All {self.tests_passed} tests passed!")
        print("-" * 75)
        return (self.tests_passed == self.tests_run)
