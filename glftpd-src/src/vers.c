#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glftpd 2.00_ALPHA1 Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glftpd 2.00_ALPHA1 Solarisx86+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 2.00_ALPHA1 FBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glftpd 2.00_ALPHA1 AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glftpd 2.00_ALPHA1 OSX+TLS";
#endif

#else
#ifdef LINUX
	char version[] = "glftpd 2.00_ALPHA1 Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 2.00_ALPHA1 Solarisx86";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 2.00_ALPHA1 FBSD";
#endif
#ifdef AIX
	char version[] = "glftpd 2.00_ALPHA1 AIX";
#endif
#ifdef OSX
        char version[] = "glftpd 2.00_ALPHA1 OSX";
#endif
#endif
