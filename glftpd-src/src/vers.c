#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glFTPd 2.00_ALPHA8 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glFTPd 2.00_ALPHA8 Solarisx86+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_ALPHA8 FBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_ALPHA8 AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_ALPHA8 OSX+TLS";
#endif

#else
#ifdef LINUX
	char version[] = "glFTPd 2.00_ALPHA8 Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 2.00_ALPHA8 Solarisx86";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_ALPHA8 FBSD";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_ALPHA8 AIX";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_ALPHA8 OSX";
#endif
#endif
