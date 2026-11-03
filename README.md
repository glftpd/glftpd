# glFTPd

**glFTPd** is a high-performance, feature-rich, and secure FTP daemon designed for Linux, FreeBSD, and POSIX-compatible Unix systems. It offers an advanced permission system, virtual filesystem abstraction, integrated dupe checking, bandwidth quotas, scripting triggers, site commands, and real-time shared-memory tracking.

---

## Table of Contents

- [System Requirements & Prerequisites](#system-requirements--prerequisites)
- [Building glFTPd](#building-glftpd)
  - [Method 1: Automated Release Build (`rls.sh`)](#method-1-automated-release-build-rlssh)
  - [Method 2: Manual Step-by-Step Build](#method-2-manual-step-by-step-build)
- [glFTPd Configure Script Reference](#glftpd-configure-script-reference)
  - [Target Operating Systems](#target-operating-systems)
  - [Configuration Flags & Defaults](#configuration-flags--defaults)
  - [Environment Variables](#environment-variables)
  - [Example Configurations](#example-configurations)
- [External Utilities](#external-utilities)
- [Running Automated Tests](#running-automated-tests)
- [Repository Structure](#repository-structure)
- [Documentation & Help](#documentation--help)

---

## System Requirements & Prerequisites

To compile glFTPd and its bundled dependencies, you will need standard build tools, a C compiler (GCC or Clang), GNU Make, Perl, and ncurses development headers.

### Debian / Ubuntu
```bash
sudo apt-get update
sudo apt-get install -y build-essential gcc g++ make perl curl tar libncurses-dev libgpm-dev python3
```

### RHEL / CentOS / Rocky Linux / Fedora
```bash
sudo dnf install -y gcc gcc-c++ make perl curl tar ncurses-devel gpm-devel python3
```

### FreeBSD 13 / 14 / 15
```bash
sudo pkg install -y gcc gmake perl5 curl ncurses python3
```

---

## Building glFTPd

You can build glFTPd either through the automated release script (`rls.sh`) or manually step-by-step.

### Method 1: Automated Release Build (`rls.sh`)

`rls.sh` is the recommended way to build a complete, self-contained glFTPd package. It sequentially builds OpenSSL, zlib-ng, the core glFTPd daemon, and all external binaries, packaging everything into an installable directory and `.tgz` archive.

#### Syntax
```bash
./rls.sh [cc] <os> <output_dir> [configure_flags...]
```

- `os`: Target platform identifier (e.g. `lnx` for Linux, `fbsd` for FreeBSD).
- `output_dir`: Name of the directory to generate (must not already exist).
- `cc` (optional): Enable cross-compilation mode (prefixed before `<os>`).
- `configure_flags` (optional): Additional options forwarded to `glftpd-src/configure`.

#### Quick Linux Build Example
```bash
./rls.sh lnx glftpd_build
```

Upon successful completion, you will find:
- Directory: `glftpd_build/` (contains binaries, configuration templates, docs, and site directories).
- Archive: `glftpd_build.tgz` (ready for deployment or distribution).

#### Quick FreeBSD Build Example
```bash
./rls.sh fbsd glftpd_fbsd_build
```

---

### Method 2: Manual Step-by-Step Build

If you want finer control over each component or are actively developing, you can build each component individually in the following order:

#### Step 1: Build zlib-ng
glFTPd uses high-performance [zlib-ng](https://github.com/zlib-ng/zlib-ng) for gzip/deflate compression (MODE Z).
```bash
cd zlib-ng
./build_zlib-ng.sh
cd ..
```
*Outputs static libraries and headers in `zlib-ng/zlib-ng-bins/`.*

#### Step 2: Build OpenSSL
glFTPd compiles with modern OpenSSL (with Kernel TLS / kTLS support enabled).
```bash
cd openssl
./build_openssl.sh
cd ..
```
*Downloads, compiles, and installs static and shared builds into `openssl/openssl_bins/` and `openssl/openssl_bins-static/`.*

#### Step 3: Configure and Build glFTPd Daemon
The `configure` script automatically detects your operating system, enables TLS, and enables Large File Support (LFS) by default:
```bash
cd glftpd-src
./configure
make
cd ..
```
*Builds the `glftpd`, `glftpd-full-dynamic`, and `glftpd-full-static` server binaries in `glftpd-src/src/`.*

#### Step 4: Build External Administration Utilities
External tools include `gl_spy`, `useredit`, `stats`, `reset`, `nuker`, `glcompile`, and `gldump`.
```bash
cd glexternal-v1.0
make
cd ..
```
*Generates binaries inside `glexternal-v1.0/bin/`.*

---

## glFTPd Configure Script Reference

The `glftpd-src/configure` script generates the platform-specific Makefile configuration (`Makefile.include` and `include/config.h`).

### Syntax
```bash
./configure [os] [options...]
```

### Target Operating Systems
`configure` **automatically detects your host operating system** using `uname -s`, so passing an OS argument is optional. Running `./configure` with no arguments works out-of-the-box on supported platforms.

You may also specify the platform explicitly:

| Parameter | Platform | Description |
|-----------|----------|-------------|
| *(none)*  | **Auto-detected (Default)** | Automatically detects host OS using `uname -s` |
| `lnx`     | Linux    | Standard Linux kernel (x86_64, i686, ARM64, etc.) |
| `fbsd`    | FreeBSD  | FreeBSD 12 / 13 / 14 / 15 |
| `obsd`    | OpenBSD  | OpenBSD |
| `nbsd`    | NetBSD   | NetBSD |
| `osx`     | macOS    | macOS / Darwin |
| `sol`     | Solaris  | SunOS / Solaris |

### Configuration Flags & Defaults

The table below outlines all available configuration options, with **default behaviors highlighted in bold**:

| Option | Default Status | Description |
|--------|----------------|-------------|
| *(none)* | **TLS Enabled, LFS Enabled, Paths Auto-detected** | Standard production configuration. Running `./configure` is sufficient for most setups. |
| `--without-tls` | **Disabled** (TLS is **ON** by default) | Disables TLS/SSL support completely. Omits OpenSSL libraries, object files, and the `-DTLS` compilation flag. |
| `--without-lfs` | **Disabled** (LFS is **ON** by default) | Disables 64-bit Large File Support (`-D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE`). Recommended only for legacy 32-bit systems with small files. |
| `--with-tls-path <path>` | **Auto-detected** (`../openssl/openssl_bins` or system) | Specifies a custom root directory for OpenSSL headers (`include/openssl/bio.h`) and libraries (`lib/` or `lib64/`). |
| `--with-zlibng-path <path>` | **Auto-detected** (`../../zlib-ng/zlib-ng-bins`) | Specifies a custom root directory for zlib-ng binaries and headers. |
| `--with-debug` | **Disabled** by default | Compiles with debugging symbols (`-g -rdynamic -DDEBUG`) and disables binary stripping (`STRIP=echo`). Automatically enables GCC/Clang AddressSanitizer (`-fsanitize=address`) and UndefinedBehaviorSanitizer (`-fsanitize=undefined`) if supported. |
| `--with-stack-prot` | **Auto-enabled** if supported | Enforces GCC/Clang stack protection (`-fstack-protector-all -DSSP`) to prevent stack smashing. Auto-detected during configure. |
| `--with-march686` | **Disabled** by default | Adds `-march=i686` optimizations when building 32-bit x86 binaries. |
| `--with-crosscomp` | **Disabled** by default | Enables cross-compilation mode. Bypasses native curses library tests and glstrings pre-generation requirements. |

### Environment Variables
You can override toolchain defaults by passing standard environment variables:

- `CC`: C compiler (e.g. `CC=clang ./configure`).
- `MAKE`: Make executable (e.g. `MAKE=gmake ./configure`).
- `STRIP`: Binary stripping tool (e.g. `STRIP=llvm-strip ./configure`).

### Example Configurations
```bash
# Standard build (OS autodetected, TLS enabled, LFS enabled)
./configure

# Explicitly specifying OS (optional)
./configure lnx

# Debug build with AddressSanitizer and full stack protection
./configure --with-debug --with-stack-prot

# Non-TLS lightweight build
./configure --without-tls

# Custom OpenSSL path
./configure --with-tls-path /opt/openssl-4.1.0
```

---

## External Utilities

glFTPd includes a suite of external administration and monitoring utilities in `glexternal-v1.0/`:

- **`gl_spy`**: Real-time curses user and bandwidth monitoring tool.
  - Automatically filters empty slots for a compact, clean display.
  - Supports multi-criteria sorting (`Username`, `Group`, `PID`, `Activity`, `Speed`, `Idle`, and `Slot`).
  - Page Up / Page Down navigation, detailed user inspection, and root user kicking.
  - Detailed manual: [`docs/README.gl_spy`](file:///glftpd-LNX_current/docs/README.gl_spy).
- **`useredit`**: Interactive ncurses utility for creating, editing, and managing userfiles and group memberships directly on the host console.
- **`stats`**: Command-line statistics generator for users, groups, and all-time traffic rankings.
- **`reset`**: Command-line tool to reset daily, weekly, or monthly user and group statistics.
- **`nuker`**: Standalone tool for nuking or unnuking directories outside of FTP sessions.
- **`glcompile` / `gldump`**: Compiles `glstrings.txt` into the binary string file `glstrings.bin` and vice-versa.

---

## Running Automated Tests

glFTPd features a comprehensive Python test suite covering RFC compliance, SSRF/bounce defenses, directory traversal sanitization, concurrency locks, and administrative operations.

To run the full suite:
```bash
python3 tests/run_all_tests.py
```

To run a specific test suite:
```bash
python3 tests/test_remoteadmin_multichange_and_group_bounds.py
python3 tests/test_bounce.py
python3 tests/test_injection_defense.py
```

---

## Repository Structure

```
.
├── glftpd-src/            # Core FTP daemon source code, parser, and configure script
├── glexternal-v1.0/       # Standalone administration utilities (gl_spy, useredit, stats, etc.)
├── openssl/               # Automated build script for static/shared OpenSSL with kTLS
├── zlib-ng/               # Automated build script for zlib-ng
├── glftpd-LNX_current/    # Default site layout, config examples, text banners, and docs
│   └── docs/              # Comprehensive manuals, FAQ, and technical specifications
├── tests/                 # Automated Python security, integration, and protocol test suites
└── rls.sh                 # Master automated release packaging script
```

---

## Documentation & Help

For additional documentation, please consult:
- [`glftpd.docs`](file:///glftpd-LNX_current/docs/glftpd.docs) — Complete reference manual and configuration guide.
- [`glftpd.faq`](file:///glftpd-LNX_current/docs/glftpd.faq) — Frequently Asked Questions.
- [`README.gl_spy`](file:///glftpd-LNX_current/docs/README.gl_spy) — `gl_spy` user manual and keybindings.
- IRC: `#glftpd` on EFnet.
