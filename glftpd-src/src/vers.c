#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glFTPd 2.00_RC1 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glFTPd 2.00_RC1 Solaris+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_RC1 FreeBSD+TLS";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_RC1 OpenBSD+TLS";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_RC1 NetBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_RC1 AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_RC1 OSX+TLS";
#endif
#else
#ifdef LINUX
	char version[] = "glFTPd 2.00_RC1 Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 2.00_RC1 Solaris";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_RC1 FreeBSD";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_RC1 OpenBSD";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_RC1 NetBSD";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_RC1 AIX";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_RC1 OSX";
#endif
#endif
