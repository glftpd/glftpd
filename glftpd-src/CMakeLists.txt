include(CheckIncludeFile)
include(CheckSymbolExists)

set(LINUX OFF)
set(FREEBSD OFF)
set(BSD OFF)
set(OSX OFF)
set(SVR4 OFF)
set(_WANT_SEMUN OFF)
set(HAVE_PWD OFF)
set(NEED_SIGFIX OFF)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(LINUX ON)
    set(SVR4 ON)
    set(HAVE_PWD ON)
    set(NEED_SIGFIX ON)
    check_include_file("sys/vfs.h" HAVE_VFS)
    check_include_file("sys/sysmacros.h" HAVE_SYSMACROS)
    check_symbol_exists(sendfile "sys/sendfile.h" HAVE_SENDFILE)
elseif(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    set(FREEBSD ON)
    set(BSD ON)
    set(_WANT_SEMUN ON)
    check_symbol_exists(sendfile "sys/types.h;sys/socket.h;sys/uio.h" HAVE_SENDFILE)
elseif(APPLE)
    set(OSX ON)
    set(SVR4 ON)
    set(HAVE_PWD ON)
    set(NEED_SIGFIX ON)
    # Darwin sendfile() signature differs from Linux/FreeBSD
    set(HAVE_SENDFILE OFF)
else()
    message(WARNING "Untested OS '${CMAKE_SYSTEM_NAME}'; falling back to generic POSIX feature checks")
    check_include_file("sys/vfs.h" HAVE_VFS)
    check_include_file("sys/sysmacros.h" HAVE_SYSMACROS)
    check_symbol_exists(sendfile "sys/sendfile.h" HAVE_SENDFILE)
endif()

check_symbol_exists(flock "sys/file.h" HAVE_FLOCK)
check_symbol_exists(getdtablesize "unistd.h" HAVE_GETDTABLESIZE)
check_symbol_exists(sysconf "unistd.h" HAVE_SYSCONF)
check_symbol_exists(realpath "stdlib.h" HAVE_REALPATH)
check_symbol_exists(lstat "sys/stat.h" HAVE_LSTAT)
check_symbol_exists(setproctitle "unistd.h;stdlib.h" HAVE_SETPROCTITLE)

message(STATUS "  Feature probes:     VFS=${HAVE_VFS} SYSMACROS=${HAVE_SYSMACROS} SENDFILE=${HAVE_SENDFILE} SETPROCTITLE=${HAVE_SETPROCTITLE}")

file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/include")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/include/config.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/include/config.h"
    @ONLY)

# Resolve git branch and short commit for version banner
set(_GL_GIT_BRANCH "${GL_GIT_BRANCH}")
if(NOT _GL_GIT_BRANCH AND DEFINED ENV{GIT_BRANCH})
    set(_GL_GIT_BRANCH "$ENV{GIT_BRANCH}")
endif()
set(_GL_GIT_COMMIT "${GL_GIT_COMMIT}")
if(NOT _GL_GIT_COMMIT AND DEFINED ENV{GIT_COMMIT})
    set(_GL_GIT_COMMIT "$ENV{GIT_COMMIT}")
endif()

if(NOT _GL_GIT_BRANCH OR NOT _GL_GIT_COMMIT)
    find_package(Git QUIET)
    if(Git_FOUND)
        if(NOT _GL_GIT_BRANCH)
            execute_process(
                COMMAND "${GIT_EXECUTABLE}" -c "safe.directory=${CMAKE_SOURCE_DIR}" rev-parse --abbrev-ref HEAD
                WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
                OUTPUT_VARIABLE _GIT_BR_OUT
                OUTPUT_STRIP_TRAILING_WHITESPACE
                ERROR_QUIET)
            string(REPLACE "/" "-" _GIT_BR_OUT "${_GIT_BR_OUT}")
            string(REPLACE " " "_" _GIT_BR_OUT "${_GIT_BR_OUT}")
            set(_GL_GIT_BRANCH "${_GIT_BR_OUT}")
        endif()
        if(NOT _GL_GIT_COMMIT)
            execute_process(
                COMMAND "${GIT_EXECUTABLE}" -c "safe.directory=${CMAKE_SOURCE_DIR}" rev-parse --short HEAD
                WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
                OUTPUT_VARIABLE _GL_GIT_COMMIT
                OUTPUT_STRIP_TRAILING_WHITESPACE
                ERROR_QUIET)
        endif()
    endif()
endif()

if(_GL_GIT_BRANCH)
    set(GIT_BRANCH ON)
else()
    set(GIT_BRANCH OFF)
endif()
if(_GL_GIT_COMMIT)
    set(GIT_COMMIT ON)
else()
    set(GIT_COMMIT OFF)
endif()

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/include/git_version.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/include/git_version.h"
    @ONLY)

set(GL_FTPCMD_C "${CMAKE_CURRENT_BINARY_DIR}/ftpcmd.c")
if(GL_YACC_EXECUTABLE)
    set(_GL_YACC_BIN "${GL_YACC_EXECUTABLE}")
else()
    find_package(BISON QUIET)
    if(NOT BISON_FOUND)
        find_program(_GL_YACC_BIN NAMES yacc byacc)
    endif()
endif()

if(BISON_FOUND AND NOT _GL_YACC_BIN)
    message(STATUS "  Parser generator:   bison (${BISON_EXECUTABLE})")
    bison_target(ftpcmd_parser
        "${CMAKE_CURRENT_SOURCE_DIR}/src/ftpcmd.y"
        "${GL_FTPCMD_C}"
        COMPILE_FLAGS "-y")
    set(GL_FTPCMD_C "${BISON_ftpcmd_parser_OUTPUTS}")
else()
    if(NOT _GL_YACC_BIN)
        message(FATAL_ERROR "No yacc-compatible parser generator found. Install bison, byacc, or yacc (or pass -DGL_YACC_EXECUTABLE=/path/to/yacc).")
    endif()
    message(STATUS "  Parser generator:   yacc (${_GL_YACC_BIN})")
    add_custom_command(
        OUTPUT "${GL_FTPCMD_C}"
        COMMAND "${_GL_YACC_BIN}" "${CMAKE_CURRENT_SOURCE_DIR}/src/ftpcmd.y"
        COMMAND "${CMAKE_COMMAND}" -E rename "${CMAKE_CURRENT_BINARY_DIR}/y.tab.c" "${GL_FTPCMD_C}"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/ftpcmd.y"
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
        COMMENT "Generating ftpcmd.c with ${_GL_YACC_BIN}"
        VERBATIM)
endif()

# Locate zlib-ng (header + static + optional shared library)
set(_ZLIBNG_HINTS "")
if(GL_ZLIBNG_ROOT)
    list(APPEND _ZLIBNG_HINTS "${GL_ZLIBNG_ROOT}")
endif()
if(GL_DEPS_PREFIX)
    list(APPEND _ZLIBNG_HINTS "${GL_DEPS_PREFIX}")
endif()

find_path(GL_ZLIBNG_INCLUDE_DIR
    NAMES zlib-ng.h
    HINTS ${_ZLIBNG_HINTS}
    PATH_SUFFIXES include)
find_library(GL_ZLIBNG_STATIC
    NAMES libz-ng.a
    HINTS ${_ZLIBNG_HINTS}
    PATH_SUFFIXES lib lib64)
find_library(GL_ZLIBNG_SHARED
    NAMES libz-ng.so libz-ng.dylib
    HINTS ${_ZLIBNG_HINTS}
    PATH_SUFFIXES lib lib64)

if(NOT GL_ZLIBNG_INCLUDE_DIR OR NOT GL_ZLIBNG_STATIC)
    message(FATAL_ERROR "zlib-ng not found (include=${GL_ZLIBNG_INCLUDE_DIR}, static=${GL_ZLIBNG_STATIC}). Run ./deps/build-deps.sh or set -DGL_ZLIBNG_ROOT / -DGL_DEPS_PREFIX.")
endif()
message(STATUS "  zlib-ng include:    ${GL_ZLIBNG_INCLUDE_DIR}")
message(STATUS "  zlib-ng static:     ${GL_ZLIBNG_STATIC}")

set(_OPENSSL_HINTS "")
if(GL_OPENSSL_ROOT)
    list(APPEND _OPENSSL_HINTS "${GL_OPENSSL_ROOT}")
endif()
if(GL_DEPS_PREFIX)
    list(APPEND _OPENSSL_HINTS "${GL_DEPS_PREFIX}")
endif()

find_path(GL_OPENSSL_INCLUDE_DIR
    NAMES openssl/ssl.h
    HINTS ${_OPENSSL_HINTS}
    PATH_SUFFIXES include)
find_library(GL_OPENSSL_SSL_STATIC
    NAMES libssl.a
    HINTS ${_OPENSSL_HINTS}
    PATH_SUFFIXES lib lib64)
find_library(GL_OPENSSL_CRYPTO_STATIC
    NAMES libcrypto.a
    HINTS ${_OPENSSL_HINTS}
    PATH_SUFFIXES lib lib64)
find_library(GL_OPENSSL_SSL_SHARED
    NAMES libssl.so libssl.dylib
    HINTS ${_OPENSSL_HINTS}
    PATH_SUFFIXES lib lib64)
find_library(GL_OPENSSL_CRYPTO_SHARED
    NAMES libcrypto.so libcrypto.dylib
    HINTS ${_OPENSSL_HINTS}
    PATH_SUFFIXES lib lib64)
find_program(GL_OPENSSL_CLI_BIN
    NAMES openssl
    HINTS ${_OPENSSL_HINTS}
    PATH_SUFFIXES bin
    NO_DEFAULT_PATH)

if(NOT GL_OPENSSL_INCLUDE_DIR OR NOT GL_OPENSSL_SSL_STATIC OR NOT GL_OPENSSL_CRYPTO_STATIC)
    message(FATAL_ERROR "OpenSSL static libs/headers not found (include=${GL_OPENSSL_INCLUDE_DIR}, ssl=${GL_OPENSSL_SSL_STATIC}, crypto=${GL_OPENSSL_CRYPTO_STATIC}). Run ./deps/build-deps.sh or set -DGL_OPENSSL_ROOT / -DGL_DEPS_PREFIX.")
endif()
message(STATUS "  OpenSSL include:    ${GL_OPENSSL_INCLUDE_DIR}")
message(STATUS "  OpenSSL static:     ${GL_OPENSSL_SSL_STATIC}; ${GL_OPENSSL_CRYPTO_STATIC}")
if(GL_OPENSSL_CLI_BIN)
    message(STATUS "  OpenSSL CLI bin:    ${GL_OPENSSL_CLI_BIN}")
    install(PROGRAMS "${GL_OPENSSL_CLI_BIN}" DESTINATION bin)
endif()

set(GLFTPD_SRCS
    src/ftpd.c
    src/realpath.c
    src/dirlog.c
    src/nukelog.c
    src/strings.c
    src/dupelog.c
    src/rfc931.c
    src/color.c
    src/sigfix.c
    src/dupe.c
    "${GL_FTPCMD_C}"
    src/glob.c
    src/group.c
    src/ip.c
    src/ls.c
    src/newfive.c
    src/nuke.c
    src/oneliners.c
    src/pids.c
    src/popen.c
    src/readme.c
    src/sitecmd.c
    src/acl.c
    src/cookie.c
    src/remoteadmin.c
    src/list.c
    src/userfile.c
    src/logs.c
    src/zipcheck.c
    src/stats.c
    src/update.c
    src/vers.c
    src/chpasswd.c
    src/pwio.c
    src/pwent.c
    src/encrypt.c
    src/grent.c
    src/groupio.c
    src/groupadd.c
    src/purge.c
    src/request.c
    src/lastonline.c
    src/flags.c
    src/filemode.c
    src/groupfile.c
    src/copy.c
    src/gl_file.c
    src/alarm.c
    src/tlsutil.c
    src/x509_to_user.c
)

add_library(glftpd_obj OBJECT ${GLFTPD_SRCS})
target_link_libraries(glftpd_obj PRIVATE glftpd_common_flags)
target_compile_options(glftpd_obj PRIVATE -fPIE -W -Wno-format-y2k -fno-omit-frame-pointer)
target_include_directories(glftpd_obj PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${GL_ZLIBNG_INCLUDE_DIR}"
    "${GL_OPENSSL_INCLUDE_DIR}")

# Shared helper lists for static and shared OpenSSL + zlib-ng linkage
set(_GL_STATIC_LIBS
    "${GL_OPENSSL_SSL_STATIC}"
    "${GL_OPENSSL_CRYPTO_STATIC}"
    "${GL_ZLIBNG_STATIC}")

set(_GL_SHARED_LIBS "")
if(GL_OPENSSL_SSL_SHARED AND GL_OPENSSL_CRYPTO_SHARED AND GL_ZLIBNG_SHARED)
    set(_GL_SHARED_LIBS
        "${GL_OPENSSL_SSL_SHARED}"
        "${GL_OPENSSL_CRYPTO_SHARED}"
        "${GL_ZLIBNG_SHARED}")
    set(_GL_CAN_DYNAMIC ON)
else()
    set(_GL_CAN_DYNAMIC OFF)
endif()

if(APPLE)
    set(_GL_PIE_LINK_FLAG "-Wl,-pie")
else()
    set(_GL_PIE_LINK_FLAG "-pie")
endif()

# 1. Primary glftpd binary (semi-static PIE on Linux/macOS; static on FreeBSD without sanitizers)
add_executable(glftpd $<TARGET_OBJECTS:glftpd_obj>)
target_link_libraries(glftpd PRIVATE glftpd_common_flags ${_GL_STATIC_LIBS})
if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD" AND GL_STATIC_EXE_FLAG)
    target_link_options(glftpd PRIVATE ${GL_STATIC_EXE_FLAG} ${GL_HARDENING_LINK_FLAGS})
else()
    target_link_options(glftpd PRIVATE ${_GL_PIE_LINK_FLAG} ${GL_HARDENING_LINK_FLAGS})
    if(CMAKE_DL_LIBS)
        target_link_libraries(glftpd PRIVATE ${CMAKE_DL_LIBS})
    endif()
endif()
gl_maybe_strip(glftpd)
install(TARGETS glftpd RUNTIME DESTINATION bin)

# 2. glftpd-full-dynamic
if(GL_BUILD_FULL_DYNAMIC)
    if(NOT _GL_CAN_DYNAMIC)
        message(WARNING "GL_BUILD_FULL_DYNAMIC requested, but shared OpenSSL or zlib-ng libraries were not found; skipping glftpd-full-dynamic")
    else()
        add_executable(glftpd-full-dynamic $<TARGET_OBJECTS:glftpd_obj>)
        target_link_libraries(glftpd-full-dynamic PRIVATE glftpd_common_flags ${_GL_SHARED_LIBS})
        target_link_options(glftpd-full-dynamic PRIVATE ${_GL_PIE_LINK_FLAG} ${GL_HARDENING_LINK_FLAGS})
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR APPLE)
            target_link_options(glftpd-full-dynamic PRIVATE -rdynamic)
        endif()
        if(CMAKE_DL_LIBS)
            target_link_libraries(glftpd-full-dynamic PRIVATE ${CMAKE_DL_LIBS})
        endif()
        gl_maybe_strip(glftpd-full-dynamic)
        install(TARGETS glftpd-full-dynamic RUNTIME DESTINATION bin)
    endif()
endif()

# 3. glftpd-full-static
if(GL_BUILD_FULL_STATIC AND GL_STATIC_EXE_FLAG)
    add_executable(glftpd-full-static $<TARGET_OBJECTS:glftpd_obj>)
    target_link_libraries(glftpd-full-static PRIVATE glftpd_common_flags ${_GL_STATIC_LIBS})
    target_link_options(glftpd-full-static PRIVATE ${GL_STATIC_EXE_FLAG} ${GL_HARDENING_LINK_FLAGS})
    if(CMAKE_DL_LIBS)
        target_link_libraries(glftpd-full-static PRIVATE ${CMAKE_DL_LIBS})
    endif()
    gl_maybe_strip(glftpd-full-static)
    install(TARGETS glftpd-full-static RUNTIME DESTINATION bin)
endif()
