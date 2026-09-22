#!/usr/bin/env python3
"""
Lightweight inetd-style super-server for launching glFTPd during automated test suites.
Accepts TCP connections, duplicates the client socket to stdin (0), stdout (1), stderr (2),
and executes /glftpd/bin/glftpd.
"""

import os
import sys
import socket
import signal
import time

GLFTPD_BIN = "/glftpd/bin/glftpd"
CONFIG_FILE = "/glftpd/etc/glftpd.conf"
STRINGS_FILE = "/glftpd/bin/glstrings.bin"

def run_server(host="127.0.0.1", port=2121):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((host, port))
    except Exception as e:
        print(f"[glftpd_server] Failed to bind {host}:{port}: {e}", file=sys.stderr)
        sys.exit(1)

    srv.listen(16)
    print(f"[glftpd_server] Listening on {host}:{port} for glftpd connections...")
    sys.stdout.flush()

    while True:
        try:
            client_sock, client_addr = srv.accept()
        except KeyboardInterrupt:
            print("[glftpd_server] Shutting down.")
            break
        except Exception as e:
            print(f"[glftpd_server] Accept error: {e}", file=sys.stderr)
            time.sleep(0.1)
            continue

        print(f"[glftpd_server] Connection accepted from {client_addr}")
        sys.stdout.flush()

        pid = os.fork()
        if pid == 0:
            # Child process: wire client_sock to stdin, stdout, stderr
            try:
                srv.close()
                fd = client_sock.fileno()
                os.dup2(fd, 0)
                os.dup2(fd, 1)
                os.dup2(fd, 2)
                os.closerange(3, 1024)

                args = [
                    GLFTPD_BIN,
                    "-r", CONFIG_FILE,
                    "-s", STRINGS_FILE,
                    "-l", "-o", "-i", "-n0", "-I0"
                ]
                os.execv(GLFTPD_BIN, args)
            except Exception as e:
                sys.stderr.write(f"execv failed: {e}\n")
                sys.exit(1)
        else:
            client_sock.close()
            # Non-blocking wait for any completed children to avoid zombies
            try:
                while True:
                    wpid, wstatus = os.waitpid(-1, os.WNOHANG)
                    if wpid <= 0:
                        break
                    print(f"[glftpd_server] Child {wpid} exited with status {wstatus}")
                    sys.stdout.flush()
            except ChildProcessError:
                pass

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    run_server(h, p)
