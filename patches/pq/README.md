# Post-quantum TLS patches for glFTPd

These are optional patches against glFTPd `master` commit
`ae52f4fade7bd544362004bda4c69e60fe532efa` (2026-12-29).

They add post-quantum certificate configuration and loading on top of the
OpenSSL 4.1.1 already bundled by glFTPd.

## Patches

Apply in order:

1. `0001-tlsutil-load-pq-certificates.patch`
   - Load `MLDSA_CERT_FILE`/`MLDSA_KEY_FILE` and
     `SLHDSA_CERT_FILE`/`SLHDSA_KEY_FILE` alongside the classical
     `CERT_FILE`/`KEY_FILE` in all server SSL contexts.
   - Key files default to the matching certificate file for combined
     key+cert PEM files written by `create_server_key.sh`.
   - Configured but missing/invalid/mismatched PQ certificates fail startup
     with a clear error instead of being silently ignored.
   - Keep OpenSSL's default TLS group list unless `TLS_GROUPS` (or the legacy
     `CURVES_LIST` alias) is explicitly configured; setting both is an error.
   - Log the server certificate signature used on TLS connections.

2. `0002-create_server_key-pq-profiles.patch`
   - Add `ml-dsa-87` and `slh-dsa-sha2-256s` certificate profiles to
     `create_server_key.sh`.
   - Running with only `<info>` (or type `all`) creates all missing supported
     certificate types and prompts before overwriting existing files.

3. `0003-glftpd.conf-pq-options.patch`
   - Document the optional PQ certificate directives and `TLS_GROUPS`
     override in `glftpd.conf`, keeping `CERT_FILE` as the classical fallback.

4. `0004-installgl-pq-cert-setup.patch`
   - Prefer the bundled OpenSSL binary, generate missing PQ certificates via
     `create_server_key.sh`, and add the PQ certificate paths to the
     generated `glftpd.conf`. No `TLS_GROUPS` line is forced; OpenSSL's
     default group selection is left in place.

5. `0005-docs-changelog-pq.patch`
   - Update `README.md`, `glftpd-LNX_current/docs/glftpd.docs`, `UPGRADING`,
     and `changelog` with the PQ certificate/group behavior and TLS 1.2/FXP
     fallback notes.

6. `0006-tests-pq.patch`
   - Add `tests/test_tls_pqc.py` and wire it into the test runner, plus
     installer/configuration checks in `tests/test_installation.py`.

## Behavior

- OpenSSL 4.1.1 already negotiates ML-KEM hybrid key exchange by default
  (for example `X25519MLKEM768`) when the client supports it, and falls back
  to classical groups otherwise.
- When PQ certificates are configured and present, OpenSSL selects the
  matching ML-DSA or SLH-DSA certificate for clients that advertise a
  compatible signature algorithm.
- Clients that only support classical algorithms, including TLS 1.2-only
  peers and remote TLS 1.2-only FXP servers, fall back to `CERT_FILE`
  (for example `/glftpd/etc/ftpd-ecdsa.pem`) and classical key exchange.
- ML-KEM groups and PQ certificates require TLS 1.3. If you override
  `TLS_GROUPS`, keep a classical group in the list when TLS 1.2 peers or FXP
  servers are still in use, and do not pin `TLS_MIN_PROTOCOL` to TLSv1.3 if
  you need TLS 1.2 interoperability. A full hybrid/pure ML-KEM override with
  P-384/P-521 preferred and X25519/P-256 only as a legacy last-resort
  fallback is:
  `TLS_GROUPS SecP384r1MLKEM1024:MLKEM1024:secp384r1:secp521r1:X25519:secp256r1`
  Remove `X25519:secp256r1` from production configs once TLS 1.2-only
  peers/FXP servers are migrated; current guidance deprecates 256-bit
  curves such as P-256 and X25519.

## Applying

Use the bundled helper script:

```sh
patches/pq/pq-apply.sh              # apply all patches to this repository
patches/pq/pq-apply.sh --check      # dry-run check only
patches/pq/pq-apply.sh --core       # apply only core patches 0001-0003
patches/pq/pq-apply.sh /path/to/worktree  # apply to another git checkout
```

From the repository root, manually:

```sh
git apply --3way patches/pq/0001-tlsutil-load-pq-certificates.patch
git apply --3way patches/pq/0002-create_server_key-pq-profiles.patch
git apply --3way patches/pq/0003-glftpd.conf-pq-options.patch
git apply --3way patches/pq/0004-installgl-pq-cert-setup.patch
git apply --3way patches/pq/0005-docs-changelog-pq.patch
git apply --3way patches/pq/0006-tests-pq.patch
```

Or apply all at once:

```sh
git apply --3way patches/pq/000*.patch
```

Each file is a plain unified diff and can also be applied with
`patch -p1 < patches/pq/0001-tlsutil-load-pq-certificates.patch`.

The core changes are in patches 0001-0003; 0004-0006 are optional
installer, documentation, and test updates. Patches are based on the commit
above; use `--3way` if `master` has moved and resolve conflicts in the usual
way.
