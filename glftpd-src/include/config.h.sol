#ifndef _CONFIG_H
#define _CONFIG_H

#define SOLARIS

#undef  BSD
#define NBBY 8
#define ARG_MAX	4096
#define HAVE_PWD
#undef VIRTUAL

#define HAVE_SYSMACROS
#define HAVE_VFS
#define HAVE_STATVFS
#define HAVE_PUTENV
#define HAVE_REALPATH
#define HAVE_LSTAT
#define HAVE_SENDFILE
#define HAVE_RE_EXEC
#define HAVE_SETPROCTITLE
#ifndef NCARGS
#ifdef _POSIX_ARG_MAX
#define NCARGS _POSIX_ARG_MAX
#endif
#endif

#define NEED_SIGFIX

#define L_INCR	SEEK_CUR
#define PATH_MAX	255

#include "glsecurity.h" //must be included first

#include <limits.h>
#include <stdlib.h>	
#include <unistd.h>

typedef void SIGNAL_TYPE;

#endif
