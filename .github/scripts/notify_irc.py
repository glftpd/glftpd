#!/usr/bin/env python3
"""
IRC Notification Script for glFTPd CI/CD on EFnet (#gldev).
Connects to an EFnet server, joins the channel, posts commit and build status messages, and cleanly disconnects.
"""

import os
import random
import socket
import ssl
import sys
import time

# List of known active EFnet servers to try sequentially
EFNET_SERVERS = [
    ("irc.underworld.no", 6667, False),
    ("irc.efnet.nl", 6667, False),
    ("irc.deft.com", 6667, False),
    ("irc.colosolutions.net", 6667, False),
    ("irc.homelien.no", 6667, False),
    ("irc.swepipe.se", 6667, False),
    ("irc.prison.net", 6667, False),
    ("irc.choopa.net", 6667, False),
    ("irc.efnet.org", 6667, False),
    ("irc.underworld.no", 6697, True),
    ("irc.efnet.nl", 6697, True),
    ("irc.deft.com", 6697, True),
]

def format_status(status: str) -> str:
    status_lower = status.lower()
    if status_lower == "success":
        return "\x0303SUCCESS\x03"       # Green
    elif status_lower in ("failure", "failed"):
        return "\x0304FAILED\x03"        # Red
    elif status_lower in ("cancelled", "canceled"):
        return "\x0304CANCELLED\x03"     # Red
    elif status_lower == "skipped":
        return "\x0307SKIPPED\x03"       # Orange
    return f"\x0314{status.upper()}\x03" # Grey

def build_messages() -> list:
    channel = os.environ.get("IRC_CHANNEL", "#gldev")
    author = os.environ.get("COMMIT_AUTHOR", "")
    branch = os.environ.get("COMMIT_BRANCH", "")
    sha = os.environ.get("COMMIT_SHA", "")[:7]
    commit_msg = os.environ.get("COMMIT_MSG", "").strip().split("\n")[0]
    commit_url = os.environ.get("COMMIT_URL", "")

    # Fallbacks via git if env vars are empty (e.g. on workflow_dispatch)
    import subprocess
    if not author:
        try:
            author = subprocess.check_output(["git", "log", "-1", "--format=%an"], text=True).strip()
        except Exception:
            author = "Unknown"

    if not branch:
        try:
            branch = subprocess.check_output(["git", "rev-parse", "--abbrev-ref", "HEAD"], text=True).strip()
        except Exception:
            branch = "master"

    if not sha:
        try:
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()[:7]
        except Exception:
            sha = ""

    if not commit_msg:
        try:
            commit_msg = subprocess.check_output(["git", "log", "-1", "--format=%s"], text=True).strip()
        except Exception:
            commit_msg = "Build update"

    if not commit_url and sha:
        repo = os.environ.get("GITHUB_REPOSITORY", "glftpd/sam-x")
        commit_url = f"https://github.com/{repo}/commit/{sha}"

    linux_status = os.environ.get("LINUX_STATUS", "unknown")
    fbsd_status = os.environ.get("FREEBSD_STATUS", "unknown")
    release_status = os.environ.get("RELEASE_STATUS", "unknown")
    release_url = os.environ.get("RELEASE_URL", "")
    run_url = os.environ.get("RUN_URL", "")

    # Target URL: Release link if published, otherwise Actions run log link
    target_url = release_url if (release_status.lower() == "success" and release_url) else run_url

    # Message 1: Commit info
    msg1 = (
        f"\x02[glFTPd]\x0f Commit by \x02{author}\x0f on \x02{branch}\x0f: "
        f"{commit_msg} (\x0312{sha}\x03) - {commit_url}"
    )

    # Message 2: Build results
    msg2 = (
        f"\x02[glFTPd]\x0f Build: "
        f"Linux: {format_status(linux_status)} | "
        f"FreeBSD: {format_status(fbsd_status)} | "
        f"Release: {format_status(release_status)}"
    )
    if target_url:
        msg2 += f" - {target_url}"

    return [msg1, msg2]

def send_irc_notification(host: str, port: int, use_ssl: bool, channel: str, key: str, messages: list) -> bool:
    print(f"Connecting to {host}:{port} (SSL={use_ssl})...")
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.settimeout(12.0)

    try:
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        sock.connect((host, port))
    except Exception as e:
        print(f"Failed to connect to {host}:{port}: {e}")
        try:
            raw_sock.close()
        except Exception:
            pass
        return False

    nick = f"glbot_{random.randint(1000, 9999)}"
    try:
        sock.sendall(f"NICK {nick}\r\n".encode("utf-8"))
        sock.sendall(f"USER {nick} 0 * :glFTPd CI Bot\r\n".encode("utf-8"))

        registered = False
        joined = False
        sent = False
        buffer = ""
        start_time = time.time()

        while time.time() - start_time < 20.0:
            try:
                data = sock.recv(4096)
                if not data:
                    print("Connection closed by server.")
                    break
                buffer += data.decode("utf-8", errors="replace")
            except socket.timeout:
                if registered and not sent:
                    # Timeout while waiting after register/join: attempt sending anyway
                    break
                continue

            lines = buffer.split("\r\n")
            buffer = lines.pop()

            for line in lines:
                line = line.strip()
                if not line:
                    continue
                # print(f">> {line}")

                if line.startswith("PING"):
                    pong_arg = line.split("PING ", 1)[1]
                    sock.sendall(f"PONG {pong_arg}\r\n".encode("utf-8"))

                parts = line.split()
                if len(parts) >= 2:
                    cmd = parts[1]

                    # 001 = RPL_WELCOME
                    if cmd == "001":
                        registered = True
                        print(f"Registered on {host}. Joining {channel}...")
                        join_cmd = f"JOIN {channel} {key}\r\n" if key else f"JOIN {channel}\r\n"
                        sock.sendall(join_cmd.encode("utf-8"))

                    # 433 = ERR_NICKNAMEINUSE, 432 = ERR_ERRONEUSNICKNAME
                    elif cmd in ("433", "432"):
                        nick = f"gl_{random.randint(10000, 99999)}"
                        sock.sendall(f"NICK {nick}\r\n".encode("utf-8"))

                    # 366 = RPL_ENDOFNAMES (successfully joined channel)
                    elif cmd == "366" or (registered and f"JOIN :{channel}" in line):
                        joined = True

                # If server closing link / k-line
                if "ERROR :Closing Link" in line:
                    print(f"Server closed link: {line}")
                    break

            if registered and not sent:
                # If joined or 3 seconds passed after welcome, send messages
                time.sleep(1.0)
                for msg in messages:
                    print(f"Sending to {channel}: {msg}")
                    sock.sendall(f"PRIVMSG {channel} :{msg}\r\n".encode("utf-8"))
                    time.sleep(0.5)

                sock.sendall(b"QUIT :Done\r\n")
                sent = True
                time.sleep(0.5)
                break

        sock.close()
        return sent
    except Exception as e:
        print(f"Error during IRC session with {host}: {e}")
        try:
            sock.close()
        except Exception:
            pass
        return False

def main():
    channel = os.environ.get("IRC_CHANNEL", "#gldev")
    channel_key = os.environ.get("IRC_CHANNEL_KEY", "")
    messages = build_messages()

    print(f"Target Channel: {channel}")
    print("Messages to send:")
    for m in messages:
        print(f"  {m}")

    success = False
    # Shuffle servers slightly to distribute load across mirrors
    servers = list(EFNET_SERVERS)
    random.shuffle(servers)

    for host, port, use_ssl in servers:
        try:
            if send_irc_notification(host, port, use_ssl, channel, channel_key, messages):
                print(f"Successfully posted notification to {channel} via {host}!")
                success = True
                break
        except Exception as e:
            print(f"Unexpected error with {host}: {e}")

    if not success:
        print("Warning: Could not deliver IRC notification to any EFnet server.")
        # Do not exit with failure code so main CI status is preserved
        sys.exit(0)

if __name__ == "__main__":
    main()
