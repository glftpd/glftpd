#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glFTPd 2.00_BETA4 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glFTPd 2.00_BETA4 Solaris+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_BETA4 FreeBSD+TLS";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_BETA4 OpenBSD+TLS";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_BETA4 NetBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_BETA4 AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_BETA4 OSX+TLS";
#endif
#else
#ifdef LINUX
	char version[] = "glFTPd 2.00_BETA4 Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 2.00_BETA4 Solaris";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_BETA4 FreeBSD";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_BETA4 OpenBSD";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_BETA4 NetBSD";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_BETA4 AIX";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_BETA4 OSX";
#endif
#endif
