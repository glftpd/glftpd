#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glftpd 1.30_Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glftpd 1.30_Solarisx86+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 1.30_FBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glftpd 1.30_AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glftpd 1.30_OSX+TLS";
#endif

#else
#ifdef LINUX
	char version[] = "glftpd 1.30_Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 1.30_Solarisx86";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 1.30_FBSD";
#endif
#ifdef AIX
	char version[] = "glftpd 1.30_AIX";
#endif
#ifdef OSX
        char version[] = "glftpd 1.30_OSX";
#endif
#endif
