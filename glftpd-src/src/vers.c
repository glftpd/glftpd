#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glftpd 1.31_Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glftpd 1.31_Solarisx86+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 1.31_FBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glftpd 1.31_AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glftpd 1.31_OSX+TLS";
#endif
#ifdef CYGWIN
        char version[] = "glftpd 1.31_CYGWIN+TLS";
#endif

#else
#ifdef LINUX
	char version[] = "glftpd 1.31_Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 1.31_Solarisx86";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 1.31_FBSD";
#endif
#ifdef AIX
	char version[] = "glftpd 1.31_AIX";
#endif
#ifdef OSX
        char version[] = "glftpd 1.31_OSX";
#endif
#ifdef CYGWIN
        char version[] = "glftpd 1.31_CYGWIN";
#endif

#endif
