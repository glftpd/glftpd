#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glftpd 1.32_Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glftpd 1.32_Solarisx86+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 1.32_FBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glftpd 1.32_AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glftpd 1.32_OSX+TLS";
#endif
#ifdef CYGWIN
        char version[] = "glftpd 1.32_CYGWIN+TLS";
#endif

#else
#ifdef LINUX
	char version[] = "glftpd 1.32_Linux";
#endif
#ifdef SOLARIS
	char version[] = "glFtpd 1.32_Solarisx86";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 1.32_FBSD";
#endif
#ifdef AIX
	char version[] = "glftpd 1.32_AIX";
#endif
#ifdef OSX
        char version[] = "glftpd 1.32_OSX";
#endif
#ifdef CYGWIN
        char version[] = "glftpd 1.32_CYGWIN";
#endif

#endif
