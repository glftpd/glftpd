#!/usr/bin/env python3
"""
Standalone Boofuzz Protocol Fuzzing Script for glFTPd
Integrates the Boofuzz generation-based protocol fuzzing framework with glFTPd.

Prerequisites:
    pip install boofuzz

Usage:
    python tests/fuzz_boofuzz.py [host] [port]
"""

import sys

try:
    from boofuzz import (
        Session, Target, SocketConnection,
        s_initialize, s_static, s_string, s_delim, s_block_start, s_block_end
    )
except ImportError:
    print("[INFO] 'boofuzz' package is not installed.")
    print("[INFO] To run this standalone fuzzer, install boofuzz with: pip install boofuzz")
    print("[INFO] Then run: python tests/fuzz_boofuzz.py 127.0.0.1 2121")
    sys.exit(0)

def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 2121

    print(f"[*] Initializing Boofuzz session targeting glFTPd at {host}:{port}...")

    session = Session(
        target=Target(connection=SocketConnection(host, port, proto="tcp")),
        sleep_time=0.01,
        receive_data_after_each_request=True
    )

    # 1. USER command definition
    s_initialize("user")
    s_static("USER ")
    s_string("glftpd", max_len=1024)
    s_static("\r\n")

    # 2. PASS command definition
    s_initialize("pass")
    s_static("PASS ")
    s_string("any", max_len=1024)
    s_static("\r\n")

    # 3. PWD command definition
    s_initialize("pwd")
    s_static("PWD\r\n")

    # 4. CWD command definition
    s_initialize("cwd")
    s_static("CWD ")
    s_string("/site", max_len=1024)
    s_static("\r\n")

    # 5. SITE commands definitions
    s_initialize("site_who")
    s_static("SITE WHO\r\n")

    s_initialize("site_change")
    s_static("SITE CHANGE ")
    s_string("glftpd", max_len=64)
    s_delim(" ")
    s_string("ratio", max_len=64)
    s_delim(" ")
    s_string("3", max_len=256)
    s_static("\r\n")

    s_initialize("site_msg")
    s_static("SITE MSG ")
    s_string("glftpd", max_len=64)
    s_delim(" ")
    s_string("Hello fuzzing world", max_len=512)
    s_static("\r\n")

    # Connect graph: USER -> PASS -> {PWD, CWD, SITE WHO, SITE CHANGE, SITE MSG}
    session.connect(s_get("user"))
    session.connect(s_get("user"), s_get("pass"))
    session.connect(s_get("pass"), s_get("pwd"))
    session.connect(s_get("pass"), s_get("cwd"))
    session.connect(s_get("pass"), s_get("site_who"))
    session.connect(s_get("pass"), s_get("site_change"))
    session.connect(s_get("pass"), s_get("site_msg"))

    print("[*] Starting Boofuzz protocol fuzzing run...")
    session.fuzz()

if __name__ == "__main__":
    main()
