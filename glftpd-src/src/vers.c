#include <config.h>
#include "headers.h"

#ifdef DEBUG
#define IS_DEBUG "_DEBUG"
#else
#define IS_DEBUG ""
#endif

#ifdef __LP64__
#define IS_64BIT " 64BiT"
#else
#define IS_64BIT " 32BiT"
#endif

#define GLVER "glFTPd 2.02beta2" IS_DEBUG IS_64BIT

#ifdef TLS
#ifdef LINUX
char version[] = GLVER " Linux+TLS";
#endif
#ifdef SOLARIS
char version[] = GLVER " Solaris+TLS";
#endif
#ifdef FREEBSD
char version[] = GLVER " FreeBSD+TLS";
#endif
#ifdef OPENBSD
char version[] = GLVER " OpenBSD+TLS";
#endif
#ifdef NETBSD
char version[] = GLVER " NetBSD+TLS";
#endif
#ifdef AIX
char version[] = GLVER " AIX+TLS";
#endif
#ifdef OSX
char version[] = GLVER " OSX+TLS";
#endif
#else
#ifdef LINUX
char version[] = GLVER " Linux";
#endif
#ifdef SOLARIS
char version[] = GLVER " Solaris";
#endif
#ifdef FREEBSD
char version[] = GLVER " FreeBSD";
#endif
#ifdef OPENBSD
char version[] = GLVER " OpenBSD";
#endif
#ifdef NETBSD
char version[] = GLVER " NetBSD";
#endif
#ifdef AIX
char version[] = GLVER " AIX";
#endif
#ifdef OSX
char version[] = GLVER " OSX";
#endif
#endif
