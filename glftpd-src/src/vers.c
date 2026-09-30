#include <config.h>
#include "headers.h"
#include "zlib-ng.h"

#ifdef TLS
#include <openssl/crypto.h>
#endif

#ifdef DEBUG
#define IS_DEBUG " DEBUG"
#else
#define IS_DEBUG ""
#endif

#ifdef __LP64__
#define IS_64BIT "64BiT"
#else
#define IS_64BIT "32BiT"
#endif

#define GLVER "glFTPd 2.17 dev"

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

#ifdef SSP
#define SSP_VER " +SSP"
#else
#define SSP_VER
#endif

#if __has_include("git_version.h")
#include "git_version.h"
#endif

#if defined(GIT_BRANCH) && defined(GIT_COMMIT)
#define GIT_BUILD_INFO " [" GIT_BRANCH "] (" GIT_COMMIT ")"
#elif defined(GIT_COMMIT)
#define GIT_BUILD_INFO " (" GIT_COMMIT ")"
#elif defined(GIT_BRANCH)
#define GIT_BUILD_INFO " [" GIT_BRANCH "]"
#else
#define GIT_BUILD_INFO ""
#endif

// hide it from outside use
#define VERSION_FORMAT GLVER GIT_BUILD_INFO IS_DEBUG " ("__DATE__") " IS_64BIT " " OS " +TLS(%s)" SSP_VER " +zlib-ng(" ZLIBNG_VERSION ")"
char *GetGlVersion(void)
{
    static char builtVersion[MAXPATHLEN];
    static int isBuiltVersion = 0;
    if (isBuiltVersion) {
        return builtVersion;
    }
    isBuiltVersion = 1;
    const char *sslVersionCaption = OpenSSL_version(OPENSSL_VERSION);
    snprintf(builtVersion, MAXPATHLEN, VERSION_FORMAT, sslVersionCaption);
    return builtVersion;
}
