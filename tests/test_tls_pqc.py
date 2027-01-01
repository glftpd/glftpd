#!/usr/bin/env python3
"""
Test Suite: Post-Quantum TLS (ML-KEM, ML-DSA, SLH-DSA)

Covers:
- OpenSSL 4.1.1 default group negotiation (PQ hybrid when supported, classical fallback).
- Explicit TLS_GROUPS ML-KEM / hybrid group override (TLS 1.3).
- Classical group fallback when listed in TLS_GROUPS.
- Pure ML-KEM group rejection of TLS 1.2-only clients.
- Dual-certificate selection (classical fallback + ML-DSA-87 + SLH-DSA-SHA2-256s).
- TLS 1.2-only peer fallback to the classical CERT_FILE with PQ certs configured.
- PQC certificate loading for control/data contexts (AUTH TLS handshake).
- PQC key/certificate generation through create_server_key.sh.
- Invalid group / certificate configuration cleanup behavior.
- kTLS config interaction with PQC handshake.
"""

import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time

from gltest_common import GLClient, TestSuite
from test_config_opts import ConfigManager


def find_pqc_openssl():
    """Prefer the packaged OpenSSL 4.1.1 binary shipped with glFTPd."""
    candidates = []
    env_bin = os.environ.get("OPENSSLBIN")
    if env_bin:
        candidates.append(env_bin)
    candidates.extend([
        "/glftpd/bin/openssl",
        "/usr/local/bin/openssl",
        "/usr/bin/openssl",
    ])
    which = shutil.which("openssl")
    if which:
        candidates.append(which)

    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        if not os.path.isfile(cand) and not shutil.which(cand):
            continue
        try:
            sigs = subprocess.run(
                [cand, "list", "-signature-algorithms"],
                capture_output=True, text=True, timeout=5
            )
            groups = subprocess.run(
                [cand, "list", "-tls-groups", "-tls1_3"],
                capture_output=True, text=True, timeout=5
            )
            if "ML-DSA-87" in sigs.stdout and "SecP384r1MLKEM1024" in groups.stdout:
                return cand
        except Exception:
            continue
    return None


def run_openssl(args, timeout=20, cwd=None, env=None):
    try:
        proc = subprocess.run(
            args,
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            env=env,
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = ""
        if getattr(exc, "stdout", None):
            out += exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else exc.stdout
        if getattr(exc, "stderr", None):
            out += exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else exc.stderr
        return 124, out + "\n[TIMEOUT]"


def sclient(openssl_bin, host, port, groups=None, sigalgs=None, tls13=False, tls12=False, timeout=20):
    cmd = [
        openssl_bin, "s_client",
        "-connect", f"{host}:{port}",
        "-starttls", "ftp",
        "-brief",
    ]
    if tls13:
        cmd.append("-tls1_3")
    if tls12:
        cmd.append("-tls1_2")
    if groups:
        cmd.extend(["-groups", groups])
    if sigalgs:
        cmd.extend(["-sigalgs", sigalgs])
    try:
        proc = subprocess.run(
            cmd,
            input="QUIT\r\n",
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = ""
        if getattr(exc, "stdout", None):
            out += exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else exc.stdout
        if getattr(exc, "stderr", None):
            out += exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else exc.stderr
        return 124, out + "\n[TIMEOUT]"


def check(suite, name, condition, detail):
    suite.tests_run += 1
    suite.test_cases.append((name, bool(condition), detail[:240]))
    if condition:
        print(f"[PASS] {name}: {detail}")
        suite.tests_passed += 1
    else:
        print(f"[FAIL] {name}: {detail}")
        suite.failed_tests.append((name, "", "success", "failure", detail[:500]))
    return bool(condition)


def create_pqc_certs(openssl_bin):
    """Generate test certificates using the project script. Returns temp dir."""
    tmp = tempfile.mkdtemp(prefix="glftpd-pqc-")
    script_candidates = [
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "glftpd-LNX_current", "create_server_key.sh")),
        "/glftpd/create_server_key.sh",
    ]
    script = next((s for s in script_candidates if os.path.isfile(s)), None)
    if not script:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError("create_server_key.sh not found")

    env = os.environ.copy()
    env["OPENSSLBIN"] = openssl_bin
    results = {}
    for kind, label, info in (
        ("ml-dsa-87", "mldsa87-test", "mldsa87-test"),
        ("slh-dsa-sha2-256s", "slhdsa256-test", "slhdsa256-test"),
    ):
        proc = subprocess.run(
            ["sh", script, kind, info],
            cwd=tmp,
            env=env,
            input="",
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError(f"keygen {kind} failed: {proc.stdout}\n{proc.stderr}")
        pem = os.path.join(tmp, f"ftpd-{kind}.pem")
        if not os.path.isfile(pem):
            shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError(f"keygen {kind} did not create {pem}")
        results[label] = pem
    return tmp, results


def run_tests(host="127.0.0.1", port=2121):
    suite = TestSuite("Post-Quantum TLS (ML-KEM / ML-DSA / SLH-DSA)")
    suite.log_header()

    openssl_bin = find_pqc_openssl()
    if not openssl_bin:
        print("[SKIP] No OpenSSL binary with ML-DSA/SLH-DSA/ML-KEM support found.")
        return 0
    print(f"[*] OpenSSL binary: {openssl_bin}")

    cfg = ConfigManager()
    if not cfg.is_available:
        print("[SKIP] glftpd.conf is not directly writable in this environment.")
        return 0

    tmpdir = None
    try:
        tmpdir, certs = create_pqc_certs(openssl_bin)
        print(f"[*] Generated PQC test certificates in {tmpdir}")

        # ---------------------------------------------------------------
        # 1. OpenSSL default group behavior (no TLS_GROUPS / CURVES_LIST active)
        # ---------------------------------------------------------------
        print("\n--- 1. Default OpenSSL Group Negotiation ---")
        cfg.reset_to_original()
        active_pqc_group_cfg = False
        for p, content in cfg.originals.items():
            for line in content.splitlines():
                s = line.strip()
                if s and not s.startswith("#") and (
                    s.split()[0].upper() in ("TLS_GROUPS", "CURVES_LIST", "MLDSA_CERT_FILE", "SLHDSA_CERT_FILE")
                ):
                    active_pqc_group_cfg = True
        if active_pqc_group_cfg:
            print("[SKIP] Existing test config already has PQC/TLS group directives active.")
        else:
            time.sleep(0.2)
            rc, out = sclient(openssl_bin, host, port, tls13=True, timeout=10)
            check(suite, "Default config negotiates ML-KEM hybrid for PQ TLS 1.3 client",
                  "CONNECTION ESTABLISHED" in out and (
                      "Negotiated TLS1.3 group: SecP384r1MLKEM1024" in out or
                      "Negotiated TLS1.3 group: X25519MLKEM768" in out
                  ),
                  "default TLS_GROUPS negotiates PQ ML-KEM hybrid group")
            rc, out = sclient(openssl_bin, host, port, groups="X25519:secp384r1", tls13=True, timeout=10)
            p384_line = next(
                (l.strip() for l in out.splitlines()
                 if "temp key:" in l.lower() or "negotiated tls1.3 group:" in l.lower()),
                " | ".join(l.strip() for l in out.splitlines() if l.strip())[:240]
            )
            check(suite, "Default config prefers P-384 over X25519 for classical TLS 1.3 client",
                  "CONNECTION ESTABLISHED" in out and (
                      "P-384" in p384_line or "secp384r1" in p384_line
                  ),
                  f"default TLS_GROUPS upgrades classical client from X25519 to P-384 ({p384_line})")
            rc, out = sclient(openssl_bin, host, port, groups="X25519MLKEM768", tls13=True, timeout=10)
            check(suite, "Default config negotiates hybrid X25519MLKEM768 group",
                  "CONNECTION ESTABLISHED" in out and "Negotiated TLS1.3 group: X25519MLKEM768" in out,
                  "default TLS_GROUPS negotiates X25519MLKEM768 with compatible PQ client")
            rc, out = sclient(openssl_bin, host, port, groups="X25519", tls13=True, timeout=10)
            check(suite, "Default config accepts classical X25519 client",
                  "CONNECTION ESTABLISHED" in out and "Peer certificate: CN=glftpd-test" in out,
                  "classical TLS 1.3 handshake")
            rc, out = sclient(openssl_bin, host, port, tls12=True, timeout=10)
            check(suite, "Default config accepts TLS 1.2-only client",
                  "CONNECTION ESTABLISHED" in out and "Protocol version: TLSv1.2" in out and "Peer certificate: CN=glftpd-test" in out,
                  "TLS 1.2 client uses classical fallback")

        # ---------------------------------------------------------------
        # 2. Explicit ML-KEM / hybrid group negotiation
        # ---------------------------------------------------------------
        print("\n--- 2. ML-KEM TLS 1.3 Group Negotiation ---")
        cfg.reset_to_original()
        cfg.set_directive("TLS_GROUPS", "TLS_GROUPS SecP384r1MLKEM1024:secp384r1:X25519")
        time.sleep(0.2)
        rc, out = sclient(openssl_bin, host, port, groups="SecP384r1MLKEM1024", tls13=True, timeout=15)
        check(suite, "SecP384r1MLKEM1024 negotiated",
              "CONNECTION ESTABLISHED" in out and "Negotiated TLS1.3 group: SecP384r1MLKEM1024" in out,
              "hybrid P-384 + ML-KEM-1024 group negotiated")
        rc, out = sclient(openssl_bin, host, port, groups="X25519", tls13=True, timeout=15)
        check(suite, "Classical fallback group still works",
              "CONNECTION ESTABLISHED" in out and "Peer certificate: CN=glftpd-test" in out,
              "X25519 classical fallback negotiated")

        cfg.reset_to_original()
        cfg.set_directive("TLS_GROUPS", "TLS_GROUPS SecP384r1MLKEM1024:MLKEM1024:secp384r1:secp521r1:X25519:secp256r1")
        time.sleep(0.2)
        rc, out = sclient(openssl_bin, host, port, groups="SecP384r1MLKEM1024", tls13=True, timeout=15)
        check(suite, "Full PQ+classical TLS_GROUPS negotiates hybrid ML-KEM",
              "CONNECTION ESTABLISHED" in out and "Negotiated TLS1.3 group: SecP384r1MLKEM1024" in out,
              "full TLS_GROUPS example negotiates PQ hybrid group")
        rc, out = sclient(openssl_bin, host, port, tls12=True, timeout=15)
        check(suite, "Full PQ+classical TLS_GROUPS keeps TLS 1.2 fallback",
              "CONNECTION ESTABLISHED" in out and "Protocol version: TLSv1.2" in out and
              "Peer certificate: CN=glftpd-test" in out,
              "TLS 1.2 client negotiates classical group from full TLS_GROUPS list")

        cfg.reset_to_original()
        cfg.set_directive("TLS_GROUPS", "TLS_GROUPS MLKEM1024")
        cfg.set_directive("TLS_MIN_PROTOCOL", "TLS_MIN_PROTOCOL TLSv1.3")
        time.sleep(0.2)
        rc, out = sclient(openssl_bin, host, port, groups="MLKEM1024", tls13=True, timeout=15)
        check(suite, "Pure MLKEM1024 negotiated over TLS 1.3",
              "CONNECTION ESTABLISHED" in out and "Negotiated TLS1.3 group: MLKEM1024" in out,
              "pure ML-KEM-1024 group negotiated")
        rc, out = sclient(openssl_bin, host, port, groups="MLKEM1024", tls12=True, timeout=10)
        check(suite, "Pure ML-KEM group rejects TLS 1.2-only client",
              "CONNECTION ESTABLISHED" not in out,
              "TLS 1.2 client cannot negotiate ML-KEM-only server")

        # ---------------------------------------------------------------
        # 3. Dual-certificate selection via OpenSSL multi-cert store
        # ---------------------------------------------------------------
        print("\n--- 3. Dual-Certificate Selection (Classical + ML-DSA + SLH-DSA) ---")
        cfg.reset_to_original()
        # Keep classical CERT_FILE as fallback and add PQC certs (combined PEM).
        cfg.set_directive("MLDSA_CERT_FILE", f"MLDSA_CERT_FILE {certs['mldsa87-test']}")
        cfg.set_directive("SLHDSA_CERT_FILE", f"SLHDSA_CERT_FILE {certs['slhdsa256-test']}")
        time.sleep(0.2)

        rc, out = sclient(openssl_bin, host, port, tls13=True, timeout=20)
        check(suite, "Default PQ-capable client selects a PQ certificate",
              "CONNECTION ESTABLISHED" in out and
              ("Peer certificate: CN=mldsa87-test" in out or "Peer certificate: CN=slhdsa256-test" in out),
              "OpenSSL selected configured PQ certificate over classical fallback")

        rc, out = sclient(openssl_bin, host, port, sigalgs="ecdsa_secp384r1_sha384", tls13=True, timeout=15)
        check(suite, "Classical-only client gets classical fallback cert",
              "CONNECTION ESTABLISHED" in out and "Peer certificate: CN=glftpd-test" in out,
              "classical ECDSA cert selected")

        rc, out = sclient(openssl_bin, host, port, sigalgs="mldsa87", tls13=True, timeout=20)
        check(suite, "ML-DSA-87 client selects ML-DSA-87 cert",
              "CONNECTION ESTABLISHED" in out and "Peer certificate: CN=mldsa87-test" in out and "Signature type: mldsa87" in out,
              "ML-DSA-87 cert selected and used for CertificateVerify")

        rc, out = sclient(openssl_bin, host, port, sigalgs="slhdsa_sha2_256s", tls13=True, timeout=30)
        check(suite, "SLH-DSA-SHA2-256s client selects SLH-DSA cert",
              "CONNECTION ESTABLISHED" in out and "Peer certificate: CN=slhdsa256-test" in out and "Signature type: slhdsa_sha2_256s" in out,
              "SLH-DSA-SHA2-256s cert selected and used for CertificateVerify")

        # TLS 1.2-only peers (including remote FXP servers) must fall back to
        # the classical CERT_FILE even when PQ certs are configured and the
        # protocol range is restricted to TLSv1.2 on the glftpd side.
        cfg.set_directive("TLS_MIN_PROTOCOL", "TLS_MIN_PROTOCOL TLSv1.2")
        cfg.set_directive("TLS_MAX_PROTOCOL", "TLS_MAX_PROTOCOL TLSv1.2")
        time.sleep(0.2)
        rc, out = sclient(openssl_bin, host, port, tls12=True, timeout=15)
        check(suite, "TLS 1.2-only client gets classical fallback with PQ certs configured",
              "CONNECTION ESTABLISHED" in out and "Protocol version: TLSv1.2" in out and
              "Peer certificate: CN=glftpd-test" in out,
              "TLS 1.2 handshake fell back to CERT_FILE")
        cfg.reset_to_original()
        cfg.set_directive("MLDSA_CERT_FILE", f"MLDSA_CERT_FILE {certs['mldsa87-test']}")
        cfg.set_directive("SLHDSA_CERT_FILE", f"SLHDSA_CERT_FILE {certs['slhdsa256-test']}")
        cfg.set_directive("deny_fxp_loopback", "deny_fxp_loopback no *")
        time.sleep(0.2)

        # Exercise PQC-configured control + PROT P data channels and CPSV using
        # the Python ssl client (OpenSSL 3.5+ supports PQC certificate selection).
        test_name = f"pqc_xfer_{os.getpid()}.bin"
        payload = b"glftpd PQC data channel test payload\n" * 64
        c = GLClient(host, port, timeout=15)
        if c.connect():
            c.read_reply()
            code_auth, _ = c.send_cmd("AUTH TLS")
            if code_auth == 234 and c.start_tls():
                ok_login, _, _ = c.login("glftpd", "any")
                c.send_cmd("PBSZ 0")
                c.send_cmd("PROT P")
                c.send_cmd("TYPE I")
                dsock, _, _ = c.open_pasv_data()
                ok_store = False
                if ok_login and dsock:
                    c1, _ = c.send_cmd(f"STOR /{test_name}")
                    if c1 in (125, 150):
                        ctx = ssl.create_default_context()
                        ctx.check_hostname = False
                        ctx.verify_mode = ssl.CERT_NONE
                        try:
                            tls_data = ctx.wrap_socket(dsock)
                            tls_data.sendall(payload)
                            tls_data.unwrap().close()
                        except Exception:
                            try:
                                dsock.close()
                            except Exception:
                                pass
                        c2, _ = c.read_reply()
                        ok_store = (c2 == 226)
                    else:
                        dsock.close()
                check(suite, "PQC-configured PROT P STOR succeeds",
                      ok_store, f"login={ok_login}, store={ok_store}")

                dsock, _, _ = c.open_pasv_data()
                ok_retr = False
                got = b""
                if ok_store and dsock:
                    c1, _ = c.send_cmd(f"RETR /{test_name}")
                    if c1 in (125, 150):
                        ctx = ssl.create_default_context()
                        ctx.check_hostname = False
                        ctx.verify_mode = ssl.CERT_NONE
                        try:
                            tls_data = ctx.wrap_socket(dsock)
                            while True:
                                buf = tls_data.recv(4096)
                                if not buf:
                                    break
                                got += buf
                            tls_data.close()
                        except Exception:
                            try:
                                dsock.close()
                            except Exception:
                                pass
                        c2, _ = c.read_reply()
                        ok_retr = (c2 in (226, 250) and got == payload)
                    else:
                        dsock.close()
                check(suite, "PQC-configured PROT P RETR succeeds",
                      ok_retr, f"expected={len(payload)}, got={len(got)}")
                c.send_cmd(f"DELE /{test_name}")

                c_cpsv, _ = c.send_cmd("CPSV")
                check(suite, "CPSV works under PQC-configured TLS contexts",
                      c_cpsv == 227, f"CPSV reply code={c_cpsv}")
            c.close()

        # ---------------------------------------------------------------
        # 4. kTLS option interaction
        # ---------------------------------------------------------------
        print("\n--- 4. kTLS + PQC Interaction ---")
        cfg.reset_to_original()
        cfg.set_directive("TLS_GROUPS", "TLS_GROUPS SecP384r1MLKEM1024:X25519")
        cfg.set_directive("TLS_KTLS", "TLS_KTLS 1")
        time.sleep(0.2)
        rc, out = sclient(openssl_bin, host, port, groups="SecP384r1MLKEM1024", tls13=True, timeout=15)
        check(suite, "PQC handshake succeeds with TLS_KTLS 1 enabled",
              "CONNECTION ESTABLISHED" in out and "SecP384r1MLKEM1024" in out,
              "kTLS option does not block PQC handshake")

        # ---------------------------------------------------------------
        # 5. Invalid group / certificate configuration fails cleanly
        # ---------------------------------------------------------------
        print("\n--- 5. Invalid Configuration Fails Cleanly ---")
        cfg.reset_to_original()
        cfg.set_directive("TLS_GROUPS", "TLS_GROUPS THIS_GROUP_DOES_NOT_EXIST")
        time.sleep(0.2)
        c = GLClient(host, port, timeout=5)
        if c.connect():
            code, resp = c.read_reply()
            c.close()
            check(suite, "Invalid TLS_GROUPS rejects connection with clean error",
                  "220" not in (resp or "") or code != 220,
                  f"banner code={code}")
        else:
            check(suite, "Invalid TLS_GROUPS fails startup without crash",
                  True, "connection closed / refused")

        cfg.reset_to_original()
        cfg.set_directive("MLDSA_CERT_FILE", "MLDSA_CERT_FILE /nonexistent/glftpd-pqc-missing.pem")
        time.sleep(0.2)
        c = GLClient(host, port, timeout=5)
        if c.connect():
            code, resp = c.read_reply()
            c.close()
            check(suite, "Missing PQC certificate file fails cleanly",
                  code != 220, f"banner code={code}")
        else:
            check(suite, "Missing PQC certificate file fails cleanly",
                  True, "connection closed / refused")
        cfg.reset_to_original()

        # ---------------------------------------------------------------
        # 6. create_server_key.sh PQC and ML-KEM rejection
        # ---------------------------------------------------------------
        print("\n--- 6. Key Generation Script Coverage ---")
        script = next((s for s in [
            os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "glftpd-LNX_current", "create_server_key.sh")),
            "/glftpd/create_server_key.sh"
        ] if os.path.isfile(s)), None)
        if script:
            env = os.environ.copy()
            env["OPENSSLBIN"] = openssl_bin
            proc = subprocess.run(["sh", script, "ml-kem-768", "info"], cwd=tmpdir, env=env,
                                  capture_output=True, text=True, timeout=10)
            check(suite, "create_server_key.sh rejects ML-KEM as certificate type",
                  proc.returncode != 0 and "key-exchange" in (proc.stdout + proc.stderr).lower(),
                  "ML-KEM rejected with explanation")
            miss_dir = tempfile.mkdtemp(dir=tmpdir)
            for missing_type in ("ml-dsa-87", "slh-dsa-sha2-256s", "rsa", "all"):
                proc_miss = subprocess.run(["sh", script, missing_type], cwd=miss_dir, env=env,
                                           capture_output=True, text=True, timeout=10)
                out_miss = proc_miss.stdout + proc_miss.stderr
                check(suite, f"create_server_key.sh rejects '{missing_type}' without <info>",
                      proc_miss.returncode != 0 and "missing <info>" in out_miss.lower()
                      and not os.path.exists(os.path.join(miss_dir, "ftpd-ecdsa.pem")),
                      "Rejected without falling back to ftpd-ecdsa.pem")
            proc_kem1 = subprocess.run(["sh", script, "ml-kem-768"], cwd=miss_dir, env=env,
                                       capture_output=True, text=True, timeout=10)
            check(suite, "create_server_key.sh rejects single-arg ML-KEM without creating ECDSA",
                  proc_kem1.returncode != 0 and "key-exchange" in (proc_kem1.stdout + proc_kem1.stderr).lower()
                  and not os.path.exists(os.path.join(miss_dir, "ftpd-ecdsa.pem")),
                  "Single-arg ML-KEM rejected cleanly")
            for fn, label in ((certs["mldsa87-test"], "ML-DSA-87"), (certs["slhdsa256-test"], "SLH-DSA-SHA2-256s")):
                rc, out = run_openssl([openssl_bin, "x509", "-in", fn, "-noout", "-text"], timeout=10)
                check(suite, f"Generated certificate is {label}",
                      rc == 0 and label in out,
                      f"{os.path.basename(fn)} contains {label}")
            proc_rsa = subprocess.run(["sh", script, "rsa", "rsa4096-test"], cwd=tmpdir, env=env,
                                      input="", capture_output=True, text=True, timeout=60)
            rsa_pem = os.path.join(tmpdir, "ftpd-rsa.pem")
            rsa_ok = False
            if proc_rsa.returncode == 0 and os.path.isfile(rsa_pem):
                rc_rsa, out_rsa = run_openssl([openssl_bin, "x509", "-in", rsa_pem, "-noout", "-text"], timeout=10)
                rsa_ok = (rc_rsa == 0 and "4096 bit" in out_rsa)
            check(suite, "create_server_key.sh rsa generates 4096-bit RSA key",
                  rsa_ok, "ftpd-rsa.pem uses 4096-bit RSA key")

        print("\n--- PQC suite summary ---")
    except Exception as exc:
        print(f"[ERROR] PQC test suite exception: {exc}")
        suite.tests_run += 1
        suite.failed_tests.append(("PQC suite exception", "", "no exception", "exception", str(exc)))
    finally:
        cfg.restore_all()
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)

    return 0 if suite.summary() else 1


if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 2121
    sys.exit(run_tests(h, p))
