#include <config.h>
#include "headers.h"

#ifdef TLS
#include <openssl/opensslv.h>
#endif

#ifdef DEBUG
#define IS_DEBUG "_DEBUG"
#else
#define IS_DEBUG ""
#endif

#ifdef __LP64__
#define IS_64BIT "64BiT"
#else
#define IS_64BIT "32BiT"
#endif

#define GLVER "glFTPd 2.03 BETA1"

#ifdef LINUX
#define OS "Linux"
#endif
#ifdef SOLARIS
#define OS "Solaris"
#endif
#ifdef FREEBSD
#define OS "FreeBSD"
#endif
#ifdef OPENBSD
#define OS "OpenBSD"
#endif
#ifdef NETBSD
#define OS "NetBSD"
#endif
#ifdef AIX
#define OS "AIX"
#endif
#ifdef OSX
#define OS "OSX"
#endif

#ifdef TLS
#define TLS_VER "+TLS(" OPENSSL_VERSION_TEXT ")"
#else
#define TLS_VER
#endif

#ifdef SSP
#define SSP_VER "+SSP"
#else
#define SSP_VER
#endif

char version[] = GLVER IS_DEBUG " " IS_64BIT " " OS TLS_VER SSP_VER;
