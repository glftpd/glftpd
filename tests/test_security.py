#!/usr/bin/env python3
"""
Automated Security Test Suite for glFTPd
Tests FTP Bounce / SSRF mitigations on PORT and EPRT commands:
- Loopback rejection (127.0.0.1, 127.0.0.2, 127.255.255.254, ::1, ::ffff:127.0.0.1)
- RFC 1918 Private LAN rejection (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, ::ffff:10.0.0.1)
- IPv6 ULA & Link-Local rejection (fd00::1, fe80::1)
- Cloud Metadata / Link-Local rejection (169.254.169.254)
- Carrier-Grade NAT rejection (100.64.0.0/10)
- Documentation / Test-net rejection (192.0.2.1, 198.51.100.1, 203.0.113.1)
- Multicast & Broadcast rejection (224.0.0.1, 255.255.255.255, ff02::1)
- Reserved / Privileged port rejection (< 1024)
- Boundary check (Port 1023 rejected, Port 1024 allowed)
- Legitimate public routable IP acceptance (PORT/EPRT IPv4 & IPv6)
- Passive mode (PASV and EPSV) response verification
"""

import sys
import socket
import time

def read_reply(sock):
    lines = []
    code = None
    while True:
        line = b""
        while not line.endswith(b"\n"):
            chunk = sock.recv(1)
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
    return code, "\n".join(lines)

def send_cmd(sock, cmd):
    sock.sendall((cmd + "\r\n").encode("utf-8"))
    return read_reply(sock)

def run_tests(host="127.0.0.1", port=2121):
    print("=" * 70)
    print(f"glFTPd Security Test Suite: Connecting to {host}:{port}")
    print("=" * 70)
    
    # Retry connection for up to 15 seconds (wait for daemon startup)
    sock = None
    for attempt in range(15):
        try:
            sock = socket.create_connection((host, port), timeout=5)
            break
        except Exception:
            time.sleep(1)
    
    if not sock:
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = read_reply(sock)
    print(f"[BANNER] {code}: {resp}")
    if code != 220:
        print(f"[FAIL] Expected 220 greeting banner, got {code}")
        sock.close()
        return 1

    # Login
    print("[*] Logging in as glftpd...")
    code, resp = send_cmd(sock, "USER glftpd")
    print(f"[<] {code}: {resp}")
    if code != 331:
        print(f"[FAIL] USER command failed with code {code}")
        sock.close()
        return 1

    code, resp = send_cmd(sock, "PASS glftpd")
    print(f"[<] {code}: {resp}")
    if code != 230:
        print(f"[FAIL] PASS command failed with code {code}")
        sock.close()
        return 1
    print("[PASS] Successfully authenticated as glftpd (siteop).")

    tests_run = 0
    tests_passed = 0

    def assert_cmd(cmd, expected_code, expected_substr, desc):
        nonlocal tests_run, tests_passed
        tests_run += 1
        print(f"\n[TEST {tests_run:02d}] {desc}")
        print(f"  Command : {cmd}")
        c, r = send_cmd(sock, cmd)
        print(f"  Response: {c} - {r}")
        match = (c == expected_code)
        if expected_substr:
            match = match and (expected_substr.lower() in r.lower())
        if match:
            print(f"  Result  : PASS")
            tests_passed += 1
            return True
        else:
            print(f"  Result  : FAIL (Expected code {expected_code} with text matching '{expected_substr}')")
            return False

    print("\n--- 1. Localhost / Loopback Rejection Tests ---")
    assert_cmd("PORT 127,0,0,1,15,160", 500, "loopback", "PORT to 127.0.0.1:4000 (IPv4 Loopback)")
    assert_cmd("PORT 127,0,0,2,15,160", 500, "loopback", "PORT to 127.0.0.2:4000 (Loopback range)")
    assert_cmd("PORT 127,255,255,254,15,160", 500, "loopback", "PORT to 127.255.255.254:4000 (Loopback upper bound)")
    assert_cmd("PORT 127,0,0,1,0,25", 500, "disallowed", "PORT to 127.0.0.1:25 (Loopback + Low Port)")
    assert_cmd("EPRT |1|127.0.0.1|4000|", 500, "loopback", "EPRT to IPv4 loopback (127.0.0.1)")
    assert_cmd("EPRT |1|127.0.0.99|4000|", 500, "loopback", "EPRT to IPv4 loopback (127.0.0.99)")
    assert_cmd("EPRT |2|::1|4000|", 500, "loopback", "EPRT to IPv6 loopback (::1)")
    assert_cmd("EPRT |2|::ffff:127.0.0.1|4000|", 500, "loopback", "EPRT to IPv4-mapped IPv6 loopback")

    print("\n--- 2. RFC 1918 Private LAN Rejection Tests ---")
    assert_cmd("PORT 10,0,0,1,15,160", 500, "private", "PORT to 10.0.0.1:4000 (10.0.0.0/8)")
    assert_cmd("PORT 10,254,1,99,15,160", 500, "private", "PORT to 10.254.1.99:4000 (10.0.0.0/8)")
    assert_cmd("PORT 172,16,0,1,15,160", 500, "private", "PORT to 172.16.0.1:4000 (172.16.0.0/12)")
    assert_cmd("PORT 172,31,255,254,15,160", 500, "private", "PORT to 172.31.255.254:4000 (172.16.0.0/12)")
    assert_cmd("PORT 192,168,1,1,15,160", 500, "private", "PORT to 192.168.1.1:4000 (192.168.0.0/16)")
    assert_cmd("PORT 192,168,100,50,15,160", 500, "private", "PORT to 192.168.100.50:4000 (192.168.0.0/16)")
    assert_cmd("EPRT |1|10.0.0.1|4000|", 500, "private", "EPRT to 10.0.0.1:4000")
    assert_cmd("EPRT |1|172.16.0.1|4000|", 500, "private", "EPRT to 172.16.0.1:4000")
    assert_cmd("EPRT |1|192.168.1.1|4000|", 500, "private", "EPRT to 192.168.1.1:4000")
    assert_cmd("EPRT |2|fd00::1|4000|", 500, "private", "EPRT to IPv6 ULA (fd00::1)")
    assert_cmd("EPRT |2|fe80::1|4000|", 500, "private", "EPRT to IPv6 Link-Local (fe80::1)")
    assert_cmd("EPRT |2|::ffff:10.0.0.1|4000|", 500, "private", "EPRT to IPv4-mapped IPv6 (10.0.0.1)")
    assert_cmd("EPRT |2|::ffff:192.168.1.1|4000|", 500, "private", "EPRT to IPv4-mapped IPv6 (192.168.1.1)")

    print("\n--- 3. Cloud Metadata, CGNAT, & Reserved Test-Net Rejection Tests ---")
    assert_cmd("PORT 169,254,169,254,15,160", 500, "private", "PORT to AWS/GCP/Azure Metadata (169.254.169.254)")
    assert_cmd("EPRT |1|169.254.169.254|8080|", 500, "private", "EPRT to AWS/GCP/Azure Metadata (169.254.169.254)")
    assert_cmd("PORT 100,64,0,1,15,160", 500, "private", "PORT to Carrier-Grade NAT (100.64.0.1)")
    assert_cmd("PORT 192,0,2,1,15,160", 500, "private", "PORT to TEST-NET-1 (192.0.2.1)")
    assert_cmd("PORT 198,51,100,1,15,160", 500, "private", "PORT to TEST-NET-2 (198.51.100.1)")
    assert_cmd("PORT 203,0,113,1,15,160", 500, "private", "PORT to TEST-NET-3 (203.0.113.1)")

    print("\n--- 4. Multicast & Broadcast Rejection Tests ---")
    assert_cmd("PORT 224,0,0,1,15,160", 500, "private", "PORT to IPv4 Multicast (224.0.0.1)")
    assert_cmd("PORT 255,255,255,255,15,160", 500, "private", "PORT to Broadcast (255.255.255.255)")
    assert_cmd("EPRT |2|ff02::1|4000|", 500, "private", "EPRT to IPv6 Multicast (ff02::1)")

    print("\n--- 5. Reserved / Low Port (< 1024) Rejection Tests ---")
    assert_cmd("PORT 8,8,8,8,0,21", 500, "1024", "PORT to port 21 (FTP)")
    assert_cmd("PORT 8,8,8,8,0,22", 500, "1024", "PORT to port 22 (SSH)")
    assert_cmd("PORT 8,8,8,8,0,25", 500, "1024", "PORT to port 25 (SMTP)")
    assert_cmd("PORT 8,8,8,8,0,80", 500, "1024", "PORT to port 80 (HTTP)")
    assert_cmd("PORT 8,8,8,8,0,443", 500, "1024", "PORT to port 443 (HTTPS)")
    assert_cmd("PORT 8,8,8,8,3,231", 500, "1024", "PORT to port 999 (< 1024)")
    assert_cmd("PORT 8,8,8,8,3,255", 500, "1024", "PORT to port 1023 (Boundary check: < 1024)")
    assert_cmd("EPRT |1|8.8.8.8|22|", 500, "1024", "EPRT to port 22 (SSH)")
    assert_cmd("EPRT |1|8.8.8.8|80|", 500, "1024", "EPRT to port 80 (HTTP)")
    assert_cmd("EPRT |1|8.8.8.8|1023|", 500, "1024", "EPRT to port 1023 (Boundary check: < 1024)")

    print("\n--- 6. Legitimate Public Destination Acceptance Tests ---")
    assert_cmd("PORT 8,8,8,8,4,0", 200, "successful", "PORT to port 1024 (Boundary check: >= 1024 allowed)")
    assert_cmd("PORT 8,8,8,8,15,160", 200, "successful", "PORT to public routable IP:port (8.8.8.8:4000)")
    assert_cmd("PORT 1,1,1,1,15,160", 200, "successful", "PORT to public routable IP:port (1.1.1.1:4000)")
    assert_cmd("EPRT |1|8.8.8.8|1024|", 200, "successful", "EPRT to port 1024 (Boundary check: >= 1024 allowed)")
    assert_cmd("EPRT |1|8.8.8.8|4000|", 200, "successful", "EPRT to public routable IP:port (8.8.8.8:4000)")
    assert_cmd("EPRT |2|2001:4860:4860::8888|4000|", 200, "successful", "EPRT to public IPv6:port (2001:4860:4860::8888:4000)")

    print("\n--- 7. Passive Mode Functionality Tests ---")
    assert_cmd("PASV", 227, "entering passive mode", "PASV command returns listening socket")
    assert_cmd("EPSV", 229, "entering extended passive mode", "EPSV command returns listening socket")

    # Disconnect
    print("\n[*] Sending QUIT...")
    code, resp = send_cmd(sock, "QUIT")
    print(f"[<] {code}: {resp}")
    sock.close()

    print("\n" + "=" * 70)
    print(f"Test Suite Summary: {tests_passed} / {tests_run} tests passed.")
    print("=" * 70)

    if tests_passed == tests_run:
        print("[SUCCESS] All security anti-bounce tests passed!")
        return 0
    else:
        print(f"[FAIL] {tests_run - tests_passed} test(s) failed!")
        return 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
