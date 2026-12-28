#include <config.h>
#include "headers.h"
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef HAVE_SENDFILE
#if defined(BSD)
#include <sys/socket.h>
#include <sys/uio.h>
#elif defined(LINUX) || defined(SOLARIS)
#include <sys/sendfile.h>
#endif
#endif                          /* HAVE_SENDFILE */
#include "extensions.h"
#include <sys/param.h>
#include <string.h>
#include <dirent.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>


int filecopy(char *source, char *dest, struct stat *st);
int glcopy(char *source, char *dest);
int glrename(char *source, char *dest);
ssize_t glsendfile(int out_fd, int in_fd, off_t * offset, size_t count);
#define COPY_BUFSIZE 128*1024
static char copy_buf[COPY_BUFSIZE];

static int filecopy_fd(int in_fd, const char *dest, const struct stat *st)
{
    int retval = 0;
    int out_fd;
    uid_t oldid = geteuid();

    out_fd = open(dest, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, st->st_mode);
    if (out_fd < 0) {
        perror_reply(550, "filecopy, write failed");
        return 0;
    }
#if defined(HAVE_SENDFILE) && !defined(BSD)
    ssize_t res;
    res = glsendfile(out_fd, in_fd, (off_t *) 0, (size_t) st->st_size);
    if ((res >= 0) && (res != st->st_size)) {
        stringreply(550, 606, 0, (long long) res, (long long) st->st_size);
        /*reply(550, "filecopy with sendfile failed, written %lld, size should be %lld", res, st->st_size); */
        goto end;
    }
    if (res < 0) {
        lseek(in_fd, 0, SEEK_SET);
        lseek(out_fd, 0, SEEK_SET);
#else
    {
#endif
        {
            int bytes;

            while ((bytes = read(in_fd, copy_buf, COPY_BUFSIZE)) > 0) {
                if (write(out_fd, copy_buf, bytes) != bytes) {
                    perror_reply(550, "filecopy, short write");
                    //errorlog("short write copying %s: %s", source, strerror(errno));
                    goto end;
                }
            }
            if (bytes < 0) {
                perror_reply(550, "filecopy, error reading");
                goto end;
            }
        }
    }
    if (fchmod(out_fd, st->st_mode) != 0) {
        perror_reply(550, "CHMOD failed!!");
        goto end;
    }
    delay_signaling();
    seteuid(0);
    if (fchown(out_fd, st->st_uid, st->st_gid) != 0) {
        seteuid(oldid);
        enable_signaling();
        perror_reply(550, "CHOWN failed!!");
        goto end;
    }
    seteuid(oldid);
    enable_signaling();
    retval = 1;
  end:
    (void) close(out_fd);
    if (!retval)
        (void) unlink(dest);

    return retval;
}

int filecopy(char *source, char *dest, struct stat *st)
{
    int in_fd, retval;

    in_fd = open(source, O_RDONLY | O_NOFOLLOW);
    if (in_fd < 0) {
        perror_reply(550, "filecopy, read failed");
        return 0;
    }
    retval = filecopy_fd(in_fd, dest, st);
    (void) close(in_fd);
    return retval;
}

/* glcopy() will copy the file or dir with files and subdirs 
 * to the new location. */
int glcopy(char *source, char *dest)
{
    DIR *dp;
    struct dirent *dir;
    struct stat st, dest_st;
    char filebuf[MAXPATHLEN];
    char destbuf[MAXPATHLEN];
    int src_fd;

    src_fd = open(source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (src_fd < 0) {
        errorlog("glcopy() open(%s): %s", source, strerror(errno));
        return 0;
    }
    if (fstat(src_fd, &st) != 0) {
        errorlog("glcopy() fstat(%s): %s", source, strerror(errno));
        (void) close(src_fd);
        return 0;
    }

    /* Test if the destination is a dir, if so .. make it if it does not exist */

    if (S_ISDIR(st.st_mode)) {
        /* The source is a dir */
        if (mkdir(dest, st.st_mode) == 0) {
            int dfd = open(dest, O_DIRECTORY | O_NOFOLLOW);
            if (dfd >= 0) {
                if (fchown(dfd, st.st_uid, st.st_gid) != 0)
                    errorlog("fchown(%s): %s", dest, strerror(errno));
                (void) close(dfd);
            }
        } else if (errno == EEXIST) {
            if (lstat(dest, &dest_st) < 0 || !S_ISDIR(dest_st.st_mode)) {
                (void) close(src_fd);
                errorlog("%s already exists but isn't a directory", dest);
                return 0;
            }
        } else {
            (void) close(src_fd);
            errorlog("mkdir(%s): %s", dest, strerror(errno));
            return 0;
        }

        if ((dp = fdopendir(src_fd)) == NULL) {
            (void) close(src_fd);
            return 0;
        }
        while ((dir = readdir(dp))) {
            int flen, dlen, child_fd;

            //strncmp was here, this caused skipping .files
            if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0)
                continue;
            flen = snprintf(filebuf, sizeof(filebuf), "%s/%s", source, dir->d_name);
            dlen = snprintf(destbuf, sizeof(destbuf), "%s/%s", dest, dir->d_name);
            if (flen < 0 || (size_t) flen >= sizeof(filebuf) || dlen < 0 || (size_t) dlen >= sizeof(destbuf)) {
                closedir(dp);
                return 0;
            }
            child_fd = open(filebuf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
            if (child_fd < 0 || fstat(child_fd, &st) != 0) {
                if (child_fd >= 0)
                    (void) close(child_fd);
                closedir(dp);
                return 0;
            }
            if (S_ISDIR(st.st_mode)) {  /* We have a subdir, run glcopy() for the subdir now */
                (void) close(child_fd);
                if (glcopy(filebuf, destbuf) == 0) {
                    closedir(dp);
                    return 0;
                }
            } else if (S_ISREG(st.st_mode)) {
                // 1-level recursion less
                int ok = filecopy_fd(child_fd, destbuf, &st);
                (void) close(child_fd);
                if (ok == 0) {
                    closedir(dp);
                    return 0;
                }
            } else {
                (void) close(child_fd);
                closedir(dp);
                return 0;
            }
        }
        closedir(dp);
    } else if (S_ISREG(st.st_mode)) {
        /* The source is a file, do a single copy */
        int ok = filecopy_fd(src_fd, dest, &st);
        (void) close(src_fd);
        if (ok == 0)
            return 0;
    } else {
        (void) close(src_fd);
        return 0;
    }

    return 1;
}

static int linkcopy_and_unlink(const char *source, const char *dest, const struct stat *st)
{
    char linkbuf[MAXPATHLEN];
    ssize_t llen;
    uid_t oldid = geteuid();

    llen = readlink(source, linkbuf, sizeof(linkbuf) - 1);
    if (llen < 0 || (size_t) llen >= sizeof(linkbuf) - 1) {
        stringreply(550, 609, 0, "readlink", source, (llen < 0) ? strerror(errno) : "Path too long");
        return 0;
    }
    linkbuf[llen] = '\0';

    if (symlink(linkbuf, dest) != 0) {
        stringreply(550, 609, 0, "symlink", dest, strerror(errno));
        return 0;
    }

    delay_signaling();
    seteuid(0);
    (void) lchown(dest, st->st_uid, st->st_gid);
    seteuid(oldid);
    enable_signaling();

    if (unlink(source) < 0) {
        (void) unlink(dest);
        stringreply(550, 609, 0, "unlink", source, strerror(errno));
        return 0;
    }

    return 1;
}

/* glrename() will copy the file or dir with files and subdirs 
 * to the new location and delete the source dir in the process.
 * Preserves symlink semantics (never follows source or destination symlinks). */
int glrename(char *source, char *dest)
{
    DIR *dp;
    struct dirent *dir;
    struct stat st, dest_st;
    char filebuf[MAXPATHLEN];
    char destbuf[MAXPATHLEN];
    uid_t oldid = geteuid();
    int src_fd;

    /* Open source with O_NOFOLLOW first and inspect via fstat() so there is no
     * lstat->open TOCTOU window. O_NONBLOCK prevents blocking on a FIFO before
     * fstat() rejects unsupported file types. */
    src_fd = open(source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (src_fd < 0) {
        if (errno == ELOOP || errno == EMLINK) {
            if (lstat(source, &st) != 0) {
                perror_reply(550, "glrename, stat failed");
                return 0;
            }
            return linkcopy_and_unlink(source, dest, &st);
        }
        perror_reply(550, "glrename, stat failed");
        return 0;
    }

    if (fstat(src_fd, &st) != 0) {
        (void) close(src_fd);
        perror_reply(550, "glrename, stat failed");
        return 0;
    }

    /* Test if the destination is a dir, if so .. make it if it does not exist */

    if (S_ISDIR(st.st_mode)) {
        /* The source is a dir */
        if (mkdir(dest, st.st_mode) == 0) {
            delay_signaling();
            seteuid(0);
            {
                /* chown only the object we just created: a symlink swap in
                 * this root-euid window makes the O_NOFOLLOW open fail (ELOOP)
                 * instead of redirecting chown() to another file. */
                int dfd = open(dest, O_DIRECTORY | O_NOFOLLOW);
                if (dfd < 0 || fchown(dfd, st.st_uid, st.st_gid) != 0)
                    stringreply(550, 607, 1, strerror(errno));
                if (dfd >= 0)
                    close(dfd);
            }
            /*lreply(550, "CHOWN on dest dir failed!! (%s)", strerror(errno)); */
            seteuid(oldid);
            enable_signaling();
        } else if (errno == EEXIST) {
            if (lstat(dest, &dest_st) < 0 || !S_ISDIR(dest_st.st_mode)) {
                (void) close(src_fd);
                stringreply(550, 608, 0, dest);
                /*reply(550, "The destination %s already exists but isn't a directory.", destbuf); */
                return 0;
            }
        } else {
            (void) close(src_fd);
            perror_reply(550, "glrename, failed creating the new dir");
            return 0;
        }

        if ((dp = fdopendir(src_fd)) == NULL) {
            int saved_errno = errno;
            (void) close(src_fd);
            stringreply(550, 609, 0, "opendir", source, strerror(saved_errno));
            /*reply(550, "Error with %s(%s) : %s", "opendir", source, strerror(errno)); */
            errorlog("opendir(%s): %s", source, strerror(saved_errno));
            return 0;
        }
        while ((dir = readdir(dp))) {
            int flen, dlen;

            if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0)
                continue;
            flen = snprintf(filebuf, sizeof(filebuf), "%s/%s", source, dir->d_name);
            dlen = snprintf(destbuf, sizeof(destbuf), "%s/%s", dest, dir->d_name);
            if (flen < 0 || (size_t) flen >= sizeof(filebuf) || dlen < 0 || (size_t) dlen >= sizeof(destbuf)) {
                closedir(dp);
                stringreply(550, 609, 0, "glrename", source, "Path too long");
                return 0;
            }
            if (lstat(filebuf, &st) != 0) {
                stringreply(550, 609, 0, "stat", filebuf, strerror(errno));
                /*reply(550, "Error with %s(%s) : %s", "stat", filebuf, strerror(errno)); */
                errorlog("stat(%s): %s", filebuf, strerror(errno));
                closedir(dp);
                return 0;
            }
            if (S_ISLNK(st.st_mode)) {
                if (linkcopy_and_unlink(filebuf, destbuf, &st) == 0) {
                    closedir(dp);
                    return 0;
                }
            } else if (S_ISDIR(st.st_mode)) {
                if (glrename(filebuf, destbuf) == 0) {
                    closedir(dp);
                    return 0;
                }
            } else if (S_ISREG(st.st_mode)) {
                if (filecopy(filebuf, destbuf, &st) == 0) {
                    closedir(dp);
                    return 0;
                }
                if (unlink(filebuf) < 0) {
                    stringreply(550, 609, 0, "unlink", filebuf, strerror(errno));
                    /*reply(550, "Error with %s(%s) : %s", "unlink", filebuf, strerror(errno)); */
                    errorlog("unlink(%s): %s", filebuf, strerror(errno));
                    closedir(dp);
                    return 0;
                }
            } else {
                closedir(dp);
                reply(550, "glrename: unsupported file type.");
                return 0;
            }
        }
        closedir(dp);
        delay_signaling();
        seteuid(0);
        if (rmdir(source) < 0) {
            stringreply(550, 609, 0, "unlink", source, strerror(errno));
            /*reply(550, "Error with %s(%s) : %s", "unlink", source, strerror(errno)); */
            errorlog("unlink(%s): %s", source, strerror(errno));
            seteuid(oldid);
            enable_signaling();
            return 0;
        }
        seteuid(oldid);
        enable_signaling();
    } else if (S_ISREG(st.st_mode)) {
        /* The source is a regular file, do a single copy using the already-open fd */
        int ok = filecopy_fd(src_fd, dest, &st);
        (void) close(src_fd);
        if (ok == 0)
            return 0;
        if (unlink(source) < 0) {
            stringreply(550, 609, 0, "unlink", source, strerror(errno));
            /*reply(550, "Error with %s(%s) : %s", "unlink", source, strerror(errno)); */
            return 0;
        }
    } else {
        (void) close(src_fd);
        reply(550, "glrename: unsupported file type.");
        return 0;
    }

    return 1;
}

#ifdef HAVE_SENDFILE
ssize_t glsendfile(int out_fd, int in_fd, off_t *offset, size_t count)
{
    ssize_t retval;

#if defined(LINUX)
    do {
        retval = sendfile(out_fd, in_fd, offset, count);
    } while (retval < 0 && errno == EINTR);
#elif defined(BSD)
    off_t written = 0;
    do {
        written = 0;
        retval = sendfile(in_fd, out_fd, *offset, count, NULL, &written, 0);
    } while (retval < 0 && written == 0 && errno == EINTR);
    /* Translate to Linux-like retval */
    if (written > 0) {
        retval = (ssize_t) written;
        *offset += retval;
    }
#elif defined(SOLARIS)
    size_t written = 0;
    struct sendfilevec the_vec;
    memset(&the_vec, '\0', sizeof(the_vec));
    the_vec.sfv_fd = in_fd;
    the_vec.sfv_off = offset;
    the_vec.sfv_len = count;
    retval = sendfilev(out_fd, &the_vec, 1, &written);
    /* Translate to Linux-like retval */
    if (written > 0)
        retval = (ssize_t) written;
#elif defined(AIX)
    struct sf_parms sf_iobuf;
    memset(&sf_iobuf, '\0', sizeof(sf_iobuf));
    sf_iobuf.header_data = NULL;
    sf_iobuf.header_length = 0;
    sf_iobuf.trailer_data = NULL;
    sf_iobuf.trailer_length = 0;
    sf_iobuf.file_descriptor = in_fd;
    sf_iobuf.file_offset = offset;
    sf_iobuf.file_bytes = count;
    retval = send_file((int *) &out_fd, &sf_iobuf, 0);
    /* Translate to Linux-like retval */
    if (retval >= 0)
        retval = sf_iobuf.bytes_sent;
#endif
    return retval;
}
#endif
