#include <config.h>

#ifdef TLS
#ifdef LINUX
	char version[] = "glftpd 1.32BETA_Linux+TLS";
#endif
#ifdef SOLARIS
	char version[] = "glftpd 1.32BETA_Solarisx86+TLS";
#endif
#ifdef FREEBSD
	char version[] = "glftpd 1.32BETA_FBSD+TLS";
#endif
#ifdef AIX
	char version[] = "glftpd 1.32BETA_AIX+TLS";
#endif
#ifdef OSX
        char version[] = "glftpd 1.32BETA_OSX+TLS";
#endif
#ifdef CYGWIN
        char version[] = "glftpd 1.32BETA_CYGWIN+TLS";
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
