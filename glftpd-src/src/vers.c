#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glFTPd 2.00_RC4 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glFTPd 2.00_RC4 Solaris+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_RC4 FreeBSD+TLS";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_RC4 OpenBSD+TLS";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_RC4 NetBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_RC4 AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_RC4 OSX+TLS";
#endif
#else
#ifdef LINUX
	char version[] = "glFTPd 2.00_RC4 Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 2.00_RC4 Solaris";
#endif
#ifdef FREEBSD
	char version[] = "glFTPd 2.00_RC4 FreeBSD";
#endif
#ifdef OPENBSD
	char version[] = "glFTPd 2.00_RC4 OpenBSD";
#endif
#ifdef NETBSD
	char version[] = "glFTPd 2.00_RC4 NetBSD";
#endif
#ifdef AIX
	char version[] = "glFTPd 2.00_RC4 AIX";
#endif
#ifdef OSX
        char version[] = "glFTPd 2.00_RC4 OSX";
#endif
#endif
