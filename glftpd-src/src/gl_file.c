#include "gl_file.h"

/*
 * Opens the file given as arg write-only and locks it.
 * Returns either an error or the filedescriptor of the opened file if success.
 */
int open_and_lock(char *filepath, int flags, mode_t mode)
{
    int fdes = -1;
#ifndef HAVE_FLOCK
    struct flock arg;
#endif

    /* Open */
    if ((fdes = open(filepath, flags, mode)) >= 0) {

        /* Lock if opened */
#ifdef HAVE_FLOCK
        while (flock(fdes, LOCK_EX) && errno == EWOULDBLOCK)
#else
        arg.l_type = F_WRLCK;
        arg.l_whence = arg.l_start = arg.l_len = 0;
        while (fcntl(fdes, F_SETLK, &arg) == -1)
#endif
            sleep(1);
    }

    return fdes;
}

/*
 * Unlocks the file given and closes it.
 * Returns either an error or 0 if success.
 */
int unlock_and_close(int fdes)
{
#ifndef HAVE_FLOCK
    struct flock arg;
#endif

    /* Unlock */
#ifdef HAVE_FLOCK
    flock(fdes, LOCK_UN);
#else
    arg.l_type = F_UNLCK;
    arg.l_whence = arg.l_start = arg.l_len = 0;
    fcntl(fdes, F_SETLK, &arg);
#endif

    /* Close */
    return close(fdes);
}
