#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glFTPd 2.00_ALPHA8 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glFTPd 2.00_ALPHA8 Solaris+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_ALPHA8 FreeBSD+TLS";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_ALPHA8 OpenBSD+TLS";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_ALPHA8 NetBSD+TLS";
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
	char version[] = "glFtpd 2.00_ALPHA8 Solaris";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_ALPHA8 FreeBSD";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_ALPHA8 OpenBSD";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_ALPHA8 NetBSD";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_ALPHA8 AIX";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_ALPHA8 OSX";
#endif
#endif
