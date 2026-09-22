#!/usr/bin/env python3
"""
Test Suite: FTP Bounce & SSRF Security Mitigations
Tests PORT and EPRT rejection of:
- Loopback addresses (IPv4 & IPv6)
- RFC 1918 private subnets
- Cloud metadata endpoints (169.254.169.254)
- Reserved / privileged ports (< 1024)
- Boundary checks and legitimate public IP acceptance
- Passive mode operations (PASV and EPSV)
"""

import sys
from gltest_common import GLClient, TestSuite

def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("FTP Bounce & SSRF Security Suite")
    suite.log_header()

    client = GLClient(host, port)
    if not client.connect():
        print(f"[FAIL] Could not connect to glFTPd at {host}:{port}")
        return 1

    code, resp = client.read_reply()
    print(f"[BANNER] {code}: {resp}")
    if code != 220:
        print(f"[FAIL] Expected 220 greeting banner, got {code}")
        client.close()
        return 1

    ok, c, r = client.login("glftpd", "any")
    if not ok:
        print(f"[FAIL] Authentication as glftpd failed: {c} - {r}")
        client.close()
        return 1
    print("[PASS] Successfully authenticated as glftpd (siteop).")

    print("\n--- 1. Localhost / Loopback Rejection Tests ---")
    suite.assert_cmd(client, "PORT 127,0,0,1,15,160", 500, "loopback", "PORT to 127.0.0.1:4000 (IPv4 Loopback)")
    suite.assert_cmd(client, "PORT 127,0,0,2,15,160", 500, "loopback", "PORT to 127.0.0.2:4000 (Loopback range)")
    suite.assert_cmd(client, "PORT 127,255,255,254,15,160", 500, "loopback", "PORT to 127.255.255.254:4000 (Loopback upper bound)")
    suite.assert_cmd(client, "PORT 127,0,0,1,0,25", 500, "disallowed", "PORT to 127.0.0.1:25 (Loopback + Low Port)")
    suite.assert_cmd(client, "EPRT |1|127.0.0.1|4000|", 500, "loopback", "EPRT to IPv4 loopback (127.0.0.1)")
    suite.assert_cmd(client, "EPRT |1|127.0.0.99|4000|", 500, "loopback", "EPRT to IPv4 loopback (127.0.0.99)")
    suite.assert_cmd(client, "EPRT |2|::1|4000|", 500, "loopback", "EPRT to IPv6 loopback (::1)")
    suite.assert_cmd(client, "EPRT |2|::ffff:127.0.0.1|4000|", 500, "loopback", "EPRT to IPv4-mapped IPv6 loopback")

    print("\n--- 2. RFC 1918 Private LAN Rejection Tests ---")
    suite.assert_cmd(client, "PORT 10,0,0,1,15,160", 500, "private", "PORT to 10.0.0.1:4000 (10.0.0.0/8)")
    suite.assert_cmd(client, "PORT 10,254,1,99,15,160", 500, "private", "PORT to 10.254.1.99:4000 (10.0.0.0/8)")
    suite.assert_cmd(client, "PORT 172,16,0,1,15,160", 500, "private", "PORT to 172.16.0.1:4000 (172.16.0.0/12)")
    suite.assert_cmd(client, "PORT 172,31,255,254,15,160", 500, "private", "PORT to 172.31.255.254:4000 (172.16.0.0/12)")
    suite.assert_cmd(client, "PORT 192,168,1,1,15,160", 500, "private", "PORT to 192.168.1.1:4000 (192.168.0.0/16)")
    suite.assert_cmd(client, "PORT 192,168,100,50,15,160", 500, "private", "PORT to 192.168.100.50:4000 (192.168.0.0/16)")
    suite.assert_cmd(client, "EPRT |1|10.0.0.1|4000|", 500, "private", "EPRT to 10.0.0.1:4000")
    suite.assert_cmd(client, "EPRT |1|172.16.0.1|4000|", 500, "private", "EPRT to 172.16.0.1:4000")
    suite.assert_cmd(client, "EPRT |1|192.168.1.1|4000|", 500, "private", "EPRT to 192.168.1.1:4000")
    suite.assert_cmd(client, "EPRT |2|fd00::1|4000|", 500, "private", "EPRT to IPv6 ULA (fd00::1)")
    suite.assert_cmd(client, "EPRT |2|fe80::1|4000|", 500, "private", "EPRT to IPv6 Link-Local (fe80::1)")
    suite.assert_cmd(client, "EPRT |2|::ffff:10.0.0.1|4000|", 500, "private", "EPRT to IPv4-mapped IPv6 (10.0.0.1)")
    suite.assert_cmd(client, "EPRT |2|::ffff:192.168.1.1|4000|", 500, "private", "EPRT to IPv4-mapped IPv6 (192.168.1.1)")

    print("\n--- 3. Cloud Metadata, CGNAT, & Reserved Test-Net Rejection Tests ---")
    suite.assert_cmd(client, "PORT 169,254,169,254,15,160", 500, "private", "PORT to AWS/GCP/Azure Metadata (169.254.169.254)")
    suite.assert_cmd(client, "EPRT |1|169.254.169.254|8080|", 500, "private", "EPRT to AWS/GCP/Azure Metadata (169.254.169.254)")
    suite.assert_cmd(client, "PORT 100,64,0,1,15,160", 500, "private", "PORT to Carrier-Grade NAT (100.64.0.1)")
    suite.assert_cmd(client, "PORT 192,0,2,1,15,160", 500, "private", "PORT to TEST-NET-1 (192.0.2.1)")
    suite.assert_cmd(client, "PORT 198,51,100,1,15,160", 500, "private", "PORT to TEST-NET-2 (198.51.100.1)")
    suite.assert_cmd(client, "PORT 203,0,113,1,15,160", 500, "private", "PORT to TEST-NET-3 (203.0.113.1)")

    print("\n--- 4. Multicast & Broadcast Rejection Tests ---")
    suite.assert_cmd(client, "PORT 224,0,0,1,15,160", 500, "private", "PORT to IPv4 Multicast (224.0.0.1)")
    suite.assert_cmd(client, "PORT 255,255,255,255,15,160", 500, "private", "PORT to Broadcast (255.255.255.255)")
    suite.assert_cmd(client, "EPRT |2|ff02::1|4000|", 500, "private", "EPRT to IPv6 Multicast (ff02::1)")

    print("\n--- 5. Reserved / Low Port (< 1024) Rejection Tests ---")
    suite.assert_cmd(client, "PORT 8,8,8,8,0,21", 500, "1024", "PORT to port 21 (FTP)")
    suite.assert_cmd(client, "PORT 8,8,8,8,0,22", 500, "1024", "PORT to port 22 (SSH)")
    suite.assert_cmd(client, "PORT 8,8,8,8,0,25", 500, "1024", "PORT to port 25 (SMTP)")
    suite.assert_cmd(client, "PORT 8,8,8,8,0,80", 500, "1024", "PORT to port 80 (HTTP)")
    suite.assert_cmd(client, "PORT 8,8,8,8,0,443", 500, "1024", "PORT to port 443 (HTTPS)")
    suite.assert_cmd(client, "PORT 8,8,8,8,3,231", 500, "1024", "PORT to port 999 (< 1024)")
    suite.assert_cmd(client, "PORT 8,8,8,8,3,255", 500, "1024", "PORT to port 1023 (Boundary check: < 1024)")
    suite.assert_cmd(client, "EPRT |1|8.8.8.8|22|", 500, "1024", "EPRT to port 22 (SSH)")
    suite.assert_cmd(client, "EPRT |1|8.8.8.8|80|", 500, "1024", "EPRT to port 80 (HTTP)")
    suite.assert_cmd(client, "EPRT |1|8.8.8.8|1023|", 500, "1024", "EPRT to port 1023 (Boundary check: < 1024)")

    print("\n--- 6. Legitimate Public Destination Acceptance Tests ---")
    suite.assert_cmd(client, "PORT 8,8,8,8,4,0", 200, "successful", "PORT to port 1024 (Boundary check: >= 1024 allowed)")
    suite.assert_cmd(client, "PORT 8,8,8,8,15,160", 200, "successful", "PORT to public routable IP:port (8.8.8.8:4000)")
    suite.assert_cmd(client, "PORT 1,1,1,1,15,160", 200, "successful", "PORT to public routable IP:port (1.1.1.1:4000)")
    suite.assert_cmd(client, "EPRT |1|8.8.8.8|1024|", 200, "successful", "EPRT to port 1024 (Boundary check: >= 1024 allowed)")
    suite.assert_cmd(client, "EPRT |1|8.8.8.8|4000|", 200, "successful", "EPRT to public routable IP:port (8.8.8.8:4000)")
    suite.assert_cmd(client, "EPRT |2|2001:4860:4860::8888|4000|", 200, "successful", "EPRT to public IPv6:port (2001:4860:4860::8888:4000)")

    print("\n--- 7. Passive Mode Functionality Tests ---")
    suite.assert_cmd(client, "PASV", 227, "entering passive mode", "PASV command returns listening socket")
    suite.assert_cmd(client, "EPSV", 229, "entering extended passive mode", "EPSV command returns listening socket")

    client.close()
    return 0 if suite.summary() else 1

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
