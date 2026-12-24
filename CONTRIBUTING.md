# Contributing to glFTPd

Contributions, bug reports, security fixes, and documentation improvements are welcome.

## Reporting Bugs & Requesting Features

- For bugs and feature requests, please use the [GitHub issue templates](https://github.com/glftpd/glftpd/issues/new/choose).
- For **security vulnerabilities**, please follow [SECURITY.md](SECURITY.md) and submit a private advisory instead of opening a public issue.

## Building Locally

See [README.md](README.md) for OS prerequisites. Quick start from the repository root:

```bash
# 1. Build pinned OpenSSL and zlib-ng dependencies (once)
./deps/build-deps.sh

# 2. Configure and build (release, debug, or debug-asan)
cmake --preset release
cmake --build --preset release --parallel
```

To build with AddressSanitizer and UndefinedBehaviorSanitizer:

```bash
cmake --preset debug-asan
cmake --build --preset debug-asan --parallel
```

To produce a staged release layout and `.tgz` archive:

```bash
./rls.sh lnx glftpd_build
```

## Running the Test Suite

glFTPd includes an automated Python protocol and security test suite in `tests/`:

```bash
python3 tests/run_all_tests.py
```

When fixing a bug or adding a feature, please add or update tests in `tests/` where practical.

## Pull Request Guidelines

- Target the `master` branch with focused, well-described commits.
- Ensure both Linux and FreeBSD CI builds and test suites pass.
- If your change adds or modifies user-visible behavior, SITE commands, or `glftpd.conf` options, update:
  - [`glftpd-LNX_current/changelog`](glftpd-LNX_current/changelog)
  - [`glftpd-LNX_current/UPGRADING`](glftpd-LNX_current/UPGRADING) (when upgrade steps or config changes are needed)
  - [`glftpd-LNX_current/docs/glftpd.docs`](glftpd-LNX_current/docs/glftpd.docs)
- Do not include unrelated local editor files, compiled binaries, or build directories.

## License

By contributing to glFTPd, you agree that your contributions will be licensed under the [GNU General Public License v3.0 or later (GPL-3.0-or-later)](LICENSE).
