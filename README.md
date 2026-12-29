# glFTPd

**glFTPd** is a high-performance, feature-rich, and secure FTP daemon designed for Linux, FreeBSD, and POSIX-compatible Unix systems. It offers an advanced permission system, virtual filesystem abstraction, integrated dupe checking, bandwidth quotas, scripting triggers, site commands, and real-time shared-memory tracking.

The full glFTPd source code is now publicly available on GitHub at **https://github.com/glftpd/glftpd** under the [GNU GPL v3.0](LICENSE) license.

TLS/SSL support (powered by OpenSSL with Kernel TLS / kTLS, plus optional post-quantum ML-DSA/SLH-DSA certificates and ML-KEM key exchange) and `zlib-ng` compression (`MODE Z` / CRC32) are always enabled.

### Quick Links
- **[Releases & Prebuilt Binaries](https://github.com/glftpd/glftpd/releases)** — Automated Linux x64 and FreeBSD x64 builds
- **[Changelog](glftpd-LNX_current/changelog)** — Detailed version history and changes
- **[Upgrading Guide](glftpd-LNX_current/UPGRADING)** — Version-by-version upgrade instructions
- **[Full Documentation](glftpd-LNX_current/docs/glftpd.docs)** — Complete reference manual and configuration guide
- **[FAQ](glftpd-LNX_current/docs/glftpd.faq)** — Frequently Asked Questions
- **IRC:** `#glftpd` on EFnet

---

## Table of Contents

- [System Requirements & Prerequisites](#system-requirements--prerequisites)
- [Building glFTPd](#building-glftpd)
  - [Method 1: Automated Release Build (`rls.sh`)](#method-1-automated-release-build-rlssh)
  - [Method 2: Manual CMake Build](#method-2-manual-cmake-build)
- [CMake Presets & Build Options Reference](#cmake-presets--build-options-reference)
  - [CMake Presets](#cmake-presets)
  - [Build Options & Cache Variables](#build-options--cache-variables)
  - [Environment Variables](#environment-variables)
  - [Example Configurations](#example-configurations)
- [Reproducible Builds](#reproducible-builds)
- [External Utilities](#external-utilities)
- [Running Automated Tests](#running-automated-tests)
- [Repository Structure](#repository-structure)
- [Documentation & Help](#documentation--help)

---

## System Requirements & Prerequisites

To compile glFTPd and its pinned dependencies (`OpenSSL 4.1.1` and `zlib-ng 2.3.3`), you will need a C11 compiler (GCC or Clang), CMake (3.20+), Make (or optional Ninja for faster builds), Bison (or yacc/byacc), Perl, cURL, ncurses development headers, and Python 3 (for the automated test suite).

### Debian / Ubuntu
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build bison flex perl curl tar libncurses-dev python3
```

### RHEL / CentOS / Rocky Linux / Fedora
```bash
sudo dnf install -y gcc gcc-c++ cmake ninja-build make bison flex perl curl tar ncurses-devel python3
```

### FreeBSD 13 / 14 / 15
FreeBSD builds with the base Clang toolchain by default (`gmake` is used when building OpenSSL):
```bash
sudo pkg install -y cmake ninja gmake bison perl5 curl ncurses python3
```

---

## Building glFTPd

You can build glFTPd either through the automated release packaging script (`rls.sh`) or manually with CMake.

### Method 1: Automated Release Build (`rls.sh`)

`rls.sh` builds pinned dependencies (`deps/build-deps.sh`), configures and compiles glFTPd plus all external utilities with CMake, stages the complete installation layout, and creates a deterministic `.tgz` release archive.

#### Syntax
```bash
./rls.sh [cc] <os> <output_dir> [cmake_args...]
```

- `os`: Target platform identifier used in the build directory name (e.g. `lnx` for Linux, `fbsd` for FreeBSD).
- `output_dir`: Name of the staging directory to generate (must not already exist).
- `cc` (optional): Enable cross-compilation mode (skips host `deps/build-deps.sh` and host OpenSSL CLI checks; pass `-DGL_COMPILE_HOST_BIN=...`, `-DGL_OPENSSL_ROOT=...`, `-DGL_ZLIBNG_ROOT=...` in `[cmake_args...]`).
- `cmake_args` (optional): Additional `-D...` arguments forwarded directly to `cmake`.

#### Quick Linux Build Example
```bash
./rls.sh lnx glftpd_build
```

#### Quick FreeBSD Build Example
```bash
./rls.sh fbsd glftpd_fbsd_build
```

If `deps/install/` has already been built and you want to skip re-checking dependencies:
```bash
SKIP_DEPS=1 ./rls.sh lnx glftpd_build
```

Upon successful completion, you will find:
- Directory: `glftpd_build/` (contains `bin/glftpd`, `bin/glftpd-full-dynamic`, `bin/glftpd-full-static`, `bin/openssl`, administration utilities, `bin/glstrings.bin`, configuration templates, docs, and site directories).
- Archive: `glftpd_build.tgz` (packed deterministically for deployment or distribution).

---

### Method 2: Manual CMake Build

For active development or custom builds, build the bundled dependencies once and then configure/build with CMake.

#### Step 1: Build Pinned Dependencies (`deps/build-deps.sh`)
`deps/build-deps.sh` downloads, verifies SHA-256 digests against [`deps/versions.env`](deps/versions.env), and builds:
- **OpenSSL `4.1.1`** (with `enable-ktls` and a statically linked `openssl` CLI binary), and
- **zlib-ng `2.3.3`** (both static PIC and shared libraries),

installing everything into `deps/install/` by default:
```bash
./deps/build-deps.sh
```

Useful options for `deps/build-deps.sh`:
- `--force`: Rebuild even if stamp files already exist in the prefix.
- `--only=openssl` / `--only=zlib-ng`: Build only one dependency.
- `--prefix=<dir>`: Install into a custom directory instead of `deps/install/`.

#### Step 2: Configure, Build, and Install with CMake
Using CMake presets (recommended):
```bash
cmake --preset release
cmake --build --preset release --parallel
```

Or invoking CMake directly and staging into a prefix directory:
```bash
cmake -S . -B build/release
cmake --build build/release --parallel
cmake --install build/release --prefix ./glftpd_stage
```

The build produces:
- Daemon binaries in `build/release/glftpd-src/`: `glftpd`, `glftpd-full-dynamic`, and `glftpd-full-static`.
- External administration tools and compiled strings in `build/release/glexternal-v1.0/`: `reset`, `stats`, `nuker`, `gl_spy`, `useredit`, `glcompile`, `gldump`, and `glstrings.bin`.

---

## CMake Presets & Build Options Reference

### CMake Presets

Presets are defined in [`CMakePresets.json`](CMakePresets.json). They work out-of-the-box with Make (`Unix Makefiles`); pass `--parallel` when building, set `export CMAKE_BUILD_PARALLEL_LEVEL=$(nproc)` in your shell environment, or pass `-G Ninja` / `CMAKE_GENERATOR=Ninja` if you have Ninja installed:

| Preset | Binary Directory | Configuration |
|--------|------------------|---------------|
| `release` | `build/release` | Standard `Release` out-of-source build (`-O2`, `_FORTIFY_SOURCE=2`, LTO, stripped binaries) |
| `debug` | `build/debug` | `Debug` build (`-g -DDEBUG`, `GL_ENABLE_LTO=OFF`, unstripped binaries) |
| `debug-asan` | `build/debug-asan` | `Debug` build with `GL_ENABLE_ASAN=ON`, `GL_ENABLE_UBSAN=ON`, `GL_ENABLE_LTO=OFF`, `GL_BUILD_FULL_STATIC=OFF` |
| `linux-release` | `build/linux-release` | Inherits `release` (Linux hosts) |
| `freebsd-release` | `build/freebsd-release` | Inherits `release` (FreeBSD hosts) |

### Build Options & Cache Variables

All glFTPd builds require OpenSSL and zlib-ng; TLS is mandatory and there is no non-TLS build toggle.

| Variable | Default | Description |
|----------|---------|-------------|
| `CMAKE_BUILD_TYPE` | `Release` | Build type (`Release`, `Debug`, `RelWithDebInfo`, `MinSizeRel`). |
| `GL_ENABLE_LFS` | `ON` | Enables 64-bit Large File Support (`_FILE_OFFSET_BITS=64`, `_LARGEFILE_SOURCE`). |
| `GL_ENABLE_SSP` | `ON` | Enables stack protector (`-fstack-protector-all`, `SSP`) when supported by the compiler. |
| `GL_ENABLE_LTO` | `ON` | Enables link-time optimization in non-Debug builds when sanitizers are off. |
| `GL_ENABLE_ASAN` | `OFF` | Enables AddressSanitizer (`-fsanitize=address -fno-omit-frame-pointer`). |
| `GL_ENABLE_UBSAN` | `OFF` | Enables UndefinedBehaviorSanitizer (`-fsanitize=undefined`). |
| `GL_REPRODUCIBLE_BUILD` | `ON` | Enables deterministic build flags and `SOURCE_DATE_EPOCH` injection (see [Reproducible Builds](#reproducible-builds)). |
| `GL_BUILD_FULL_DYNAMIC` | `ON` | Builds `glftpd-full-dynamic` linked against shared OpenSSL and zlib-ng libraries. |
| `GL_BUILD_FULL_STATIC` | `ON` | Builds `glftpd-full-static` (`-static-pie` on Linux when supported, `-static` on FreeBSD; auto-skipped with sanitizers or macOS). |
| `GL_BUILD_EXTERNAL` | `ON` | Builds `glexternal-v1.0` utilities and `glstrings.bin`. |
| `GL_STRIP_BINARIES` | `AUTO` | `AUTO`, `ON`, or `OFF`. In `AUTO`, strips binaries (`strip -s -R .note -R .comment`) except in `Debug` or sanitizer builds. |
| `GL_DEPS_PREFIX` | `${CMAKE_SOURCE_DIR}/deps/install` | Root prefix containing prebuilt OpenSSL and zlib-ng headers and libraries. |
| `GL_OPENSSL_ROOT` | `""` | Override prefix specifically for OpenSSL headers, static/shared libs, and CLI binary. |
| `GL_ZLIBNG_ROOT` | `""` | Override prefix specifically for zlib-ng headers and static/shared libs. |
| `GL_COMPILE_HOST_BIN` | `""` | Path to a native host `glcompile` binary when cross-compiling `glstrings.bin`. |
| `GL_YACC_EXECUTABLE` | `""` | Override parser generator executable (e.g. `/usr/bin/yacc` or `byacc`); auto-detects `bison`, then `yacc`/`byacc` by default. |
| `GL_GIT_BRANCH` | `""` | Override the git branch name embedded in the version banner (auto-detected via `git` otherwise). |
| `GL_GIT_COMMIT` | `""` | Override the short commit hash embedded in the version banner (auto-detected via `git` otherwise). |

### Environment Variables

- `CC`: Select C compiler (e.g. `CC=clang cmake --preset debug`).
- `CMAKE_BUILD_PARALLEL_LEVEL`: Default concurrency level for `cmake --build` (e.g. `export CMAKE_BUILD_PARALLEL_LEVEL=$(nproc)` so you can omit `--parallel`).
- `CMAKE_GENERATOR`: Override CMake's default generator (e.g. `export CMAKE_GENERATOR=Ninja`).
- `SOURCE_DATE_EPOCH`: Unix timestamp used for `__DATE__`, `__TIME__`, and `rls.sh` archive timestamps when `GL_REPRODUCIBLE_BUILD=ON`.
- `SKIP_DEPS`: Set to `1` when invoking `rls.sh` to skip running `./deps/build-deps.sh` if `deps/install/` is already populated.
- `DEPS_PREFIX`: Override installation destination for `./deps/build-deps.sh` (defaults to `deps/install`).

### Example Configurations

```bash
# Standard release build via presets
cmake --preset release && cmake --build --preset release --parallel

# Debug build with ASan + UBSan
cmake --preset debug-asan && cmake --build --preset debug-asan --parallel

# Custom dependency locations (e.g. system or /opt OpenSSL and zlib-ng)
cmake -S . -B build/custom \
  -DGL_OPENSSL_ROOT=/opt/openssl-4.1.1 \
  -DGL_ZLIBNG_ROOT=/opt/zlib-ng-2.3.3
cmake --build build/custom --parallel

# Fast incremental build without LTO or static binary
./rls.sh lnx glftpd_dev -DGL_ENABLE_LTO=OFF -DGL_BUILD_FULL_STATIC=OFF
```

---

## Reproducible Builds

When `GL_REPRODUCIBLE_BUILD=ON` (the default), CMake and `rls.sh` configure builds so unchanged inputs produce bit-for-bit identical binaries across separate build directories and runs:

- **Timestamp pinning**: `GL_SOURCE_DATE_EPOCH` is resolved from `$ENV{SOURCE_DATE_EPOCH}`, falling back to the HEAD commit timestamp (`git log -1 --format=%ct`) or `0` outside git checkouts, and passed to all compile and link steps via CMake `RULE_LAUNCH_COMPILE` and `RULE_LAUNCH_LINK` so `__DATE__` and `__TIME__` are fixed.
- **Path normalization**: `-ffile-prefix-map` maps `CMAKE_SOURCE_DIR`, `CMAKE_BINARY_DIR`, and `GL_DEPS_PREFIX` to canonical paths (ordered for GCC's last-match-wins and Clang's first-match-wins semantics).
- **Deterministic linking & LTO**: Passes `-Wl,--build-id=sha1` (`GL_HAS_BUILD_ID_SHA1`), uses `-flto=1 -flto-partition=one` on GCC (`-flto` on Clang), and strips ELF `.note` and `.comment` sections in release builds.
- **Deterministic archives**: `rls.sh` creates `.tgz` archives with `tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner` (GNU `tar`) and `gzip -n` (or `--uid 0 --gid 0 | gzip -n` on BSD `tar`).

---

## External Utilities

glFTPd includes a suite of external administration and monitoring utilities in `glexternal-v1.0/`:

- **`gl_spy`**: Real-time curses user and bandwidth monitoring tool.
  - Automatically filters empty slots for a compact, clean display.
  - Supports multi-criteria sorting (`Username`, `Group`, `PID`, `Activity`, `Speed`, `Idle`, and `Slot`).
  - Page Up / Page Down navigation, detailed user inspection, and root user kicking.
  - Detailed manual: [`glftpd-LNX_current/docs/README.gl_spy`](glftpd-LNX_current/docs/README.gl_spy).
- **`useredit`**: Interactive ncurses utility for creating, editing, and managing userfiles and group memberships directly on the host console.
- **`stats`**: Command-line statistics generator for users, groups, and all-time traffic rankings.
- **`reset`**: Command-line tool to reset daily, weekly, or monthly user and group statistics.
- **`nuker`**: Standalone tool for nuking or unnuking directories outside of FTP sessions.
- **`glcompile` / `gldump`**: Compiles `glstrings.txt` into the binary string file `glstrings.bin` and vice-versa.

---

## Running Automated Tests

glFTPd features a comprehensive Python test suite covering RFC compliance, SSRF/bounce defenses, directory traversal sanitization, concurrency locks, parameter validation/fuzzing, and administrative operations.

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
├── CMakeLists.txt         # Top-level CMake build configuration, hardening, LTO, and reproducibility
├── CMakePresets.json      # Standard release, debug, and sanitizer CMake presets
├── deps/                  # Unified dependency builder (versions.env + build-deps.sh for OpenSSL & zlib-ng)
├── glftpd-src/            # Core FTP daemon source code, Bison parser, and CMake target definitions
├── glexternal-v1.0/       # Standalone administration utilities (gl_spy, useredit, stats, nuker, etc.)
├── glftpd-LNX_current/    # Default site layout, config examples, text banners, and docs
│   └── docs/              # Comprehensive manuals, FAQ, and technical specifications
├── tests/                 # Automated Python security, integration, and protocol test suites
└── rls.sh                 # Master automated CMake release build & packaging script
```

---

## Documentation & Help

For additional documentation, please consult:
- [`changelog`](glftpd-LNX_current/changelog) — Release history and recent changes.
- [`UPGRADING`](glftpd-LNX_current/UPGRADING) — Upgrade instructions across versions.
- [`glftpd.docs`](glftpd-LNX_current/docs/glftpd.docs) — Complete reference manual and configuration guide.
- [`glftpd.faq`](glftpd-LNX_current/docs/glftpd.faq) — Frequently Asked Questions.
- [`README.gl_spy`](glftpd-LNX_current/docs/README.gl_spy) — `gl_spy` user manual and keybindings.
- IRC: `#glftpd` on EFnet.

---

## License

glFTPd is licensed under the [GNU General Public License v3.0 or later (GPL-3.0-or-later)](LICENSE). Third-party and historical upstream components retain their original copyright notices and licenses; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
