#undef  BSD
/*#define NBBY 8 */
#define HAVE_SYS_VFS
#define HAVE_FLOCK
#undef VIRTUAL

#ifndef NCARGS
#ifdef _POSIX_ARG_MAX
#define NCARGS _POSIX_ARG_MAX
#endif
#endif
#define NEED_SIGFIX
#include <limits.h>
#include <stdlib.h>	
#include <unistd.h>

typedef void SIGNAL_TYPE;
#include "gl_globals.h"
