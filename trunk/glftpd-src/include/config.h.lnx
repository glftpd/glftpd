#undef  BSD
#define LINUX
/*#ifndef NBBY
 #define NBBY 8   
#endif */
#define HAVE_VFS
#define HAVE_FLOCK
#define HAVE_GETDTABLESIZE
#define HAVE_SYSMACROS
#define HAVE_SYSCONF
#define HAVE_REALPATH
#define HAVE_LSTAT
#define HAVE_SENDFILE
#define SVR4
#define HAVE_PWD
#undef VIRTUAL

#define NEED_SIGFIX

#ifndef NCARGS
#ifdef _POSIX_ARG_MAX
#define NCARGS _POSIX_ARG_MAX
#endif
#endif

#include <limits.h>
#include <stdlib.h>	
#include <unistd.h>

typedef void SIGNAL_TYPE;
