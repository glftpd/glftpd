#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glFTPd 2.00_BETA3 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glFTPd 2.00_BETA3 Solaris+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_BETA3 FreeBSD+TLS";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_BETA3 OpenBSD+TLS";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_BETA3 NetBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_BETA3 AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_BETA3 OSX+TLS";
#endif
#else
#ifdef LINUX
	char version[] = "glFTPd 2.00_BETA3 Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 2.00_BETA3 Solaris";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_BETA3 FreeBSD";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_BETA3 OpenBSD";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_BETA3 NetBSD";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_BETA3 AIX";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_BETA3 OSX";
#endif
#endif
