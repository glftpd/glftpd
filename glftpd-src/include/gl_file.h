#ifndef GL_FILE_H
#define GL_FILE_H

#ifdef HAVE_FLOCK
# include <sys/file.h>
#endif
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>

int open_and_lock(char *filepath, int flags, mode_t mode);
int unlock_and_close(int fdes);

#endif
