#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glFTPd 2.00_BETA5 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glFTPd 2.00_BETA5 Solaris+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_BETA5 FreeBSD+TLS";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_BETA5 OpenBSD+TLS";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_BETA5 NetBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_BETA5 AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_BETA5 OSX+TLS";
#endif
#else
#ifdef LINUX
	char version[] = "glFTPd 2.00_BETA5 Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 2.00_BETA5 Solaris";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_BETA5 FreeBSD";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_BETA5 OpenBSD";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_BETA5 NetBSD";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_BETA5 AIX";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_BETA5 OSX";
#endif
#endif
