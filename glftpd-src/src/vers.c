#include <config.h>
#include <crc32_hw.h>
#include "headers.h"

#ifdef TLS
#include <openssl/crypto.h>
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

#define GLVER "glFTPd 2.05 FiNAL-Test1"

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
#define SSP_VER "+SSP"
#else
#define SSP_VER
#endif

// hide it from outside use
#define VERSION_FORMAT GLVER IS_DEBUG " ("__DATE__") " IS_64BIT " " OS "+TLS(%s - %s)" SSP_VER
char *GetGlVersion(void)
{
    static char builtVersion[MAXPATHLEN];
    static int isBuiltVersion = 0;
    if (isBuiltVersion) {
	return builtVersion;
    }
    isBuiltVersion = 1;
    const char *sslVersionCaption = SSLeay_version(SSLEAY_VERSION);
    const char *sslVersionDate = SSLeay_version(SSLEAY_BUILT_ON);
    snprintf(builtVersion, MAXPATHLEN, VERSION_FORMAT, sslVersionCaption, sslVersionDate);
#ifdef CRC32HW
    if (my_crc32c_sse42_supported()) {
	strncat(builtVersion, "+(SSE4.2_CRC32)", MAXPATHLEN);
    }
#endif
    return builtVersion;
}
