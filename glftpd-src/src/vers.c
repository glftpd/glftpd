#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glFTPd 2.00_RC2 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glFTPd 2.00_RC2 Solaris+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_RC2 FreeBSD+TLS";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_RC2 OpenBSD+TLS";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_RC2 NetBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_RC2 AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_RC2 OSX+TLS";
#endif
#else
#ifdef LINUX
	char version[] = "glFTPd 2.00_RC2 Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 2.00_RC2 Solaris";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_RC2 FreeBSD";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_RC2 OpenBSD";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_RC2 NetBSD";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_RC2 AIX";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_RC2 OSX";
#endif
#endif
