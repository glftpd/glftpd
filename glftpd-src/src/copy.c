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

int filecopy(char *source, char *dest, struct stat *st)
{
    int retval = 0;
    int in_fd, out_fd;
    uid_t oldid = geteuid();

    in_fd = open(source, O_RDONLY);
    if (in_fd < 0) {
        perror_reply(550, "filecopy, read failed");
        return 0;
    }

    out_fd = open(dest, O_CREAT | O_WRONLY | O_APPEND | O_NOFOLLOW, st->st_mode);
    if (out_fd < 0) {
        perror_reply(550, "filecopy, write failed");
        close(in_fd);
        return 0;
    }
#if defined(HAVE_SENDFILE) && !defined(BSD)
    int res;
    res = glsendfile(out_fd, in_fd, (off_t *) 0, (size_t) st->st_size);
    if ((res >= 0) && (res != st->st_size)) {
        stringreply(550, 606, 0, res, st->st_size);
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
    if (fchmod(out_fd, st->st_mode) != 0)
        perror_reply(550, "CHMOD failed!!");
    delay_signaling();
    seteuid(0);
    if (fchown(out_fd, st->st_uid, st->st_gid) != 0)
        perror_reply(550, "CHOWN failed!!");
    seteuid(oldid);
    enable_signaling();
    retval = 1;
  end:
    (void) close(out_fd);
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

    if (stat(source, &st) != 0) {
        /* Stat failed, exit with error */
        errorlog("glcopy() stat(%s): %s", source, strerror(errno));
        return 0;
    }

    /* Test if the destination is a dir, if so .. make it if it does not exist */

    if (S_ISDIR(st.st_mode)) {
        /* The source is a dir */
        if (stat(dest, &dest_st) < 0) {
            if (mkdir(dest, st.st_mode) < 0) {
                errorlog("mkdir(%s): %s", destbuf, strerror(errno));
                return 0;
            }
            chown(destbuf, st.st_uid, st.st_gid);
        } else if (!S_ISDIR(dest_st.st_mode)) {
            errorlog("%s already exists but isn't a directory", destbuf);
            return 0;
        }

        if ((dp = opendir(source)) == NULL)
            return 0;
        while ((dir = readdir(dp))) {
            //strncmp was here, this caused skipping .files
            if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0)
                continue;
            snprintf(filebuf, MAXPATHLEN, "%s/%s", source, dir->d_name);
            if (stat(filebuf, &st) != 0)        /* this should not happen, but quit with error if it does */
                return 0;
            if (S_ISDIR(st.st_mode)) {  /* We have a subdir, run glcopy() for the subdir now */
                snprintf(destbuf, MAXPATHLEN, "%s/%s", dest, dir->d_name);
                glcopy(filebuf, destbuf);
            } else {
                // 1-level recursion less
                snprintf(destbuf, MAXPATHLEN, "%s/%s", dest, dir->d_name);
                snprintf(filebuf, MAXPATHLEN, "%s/%s", source, dir->d_name);
                if (filecopy(filebuf, destbuf, &st) == 0)
                    return 0;
            }
        }
    } else {
        /* The source is a file, do a single copy */
        if (filecopy(source, dest, &st) == 0)
            return 0;
    }

    return 1;
}

/* glrename() will copy the file or dir with files and subdirs 
 * to the new location and delete the source dir in the process */
int glrename(char *source, char *dest)
{
    DIR *dp;
    struct dirent *dir;
    struct stat st, dest_st;
    char filebuf[MAXPATHLEN];
    char destbuf[MAXPATHLEN];
    uid_t oldid = geteuid();

    if (stat(source, &st) != 0) {
        /* Stat failed, exit with error */
        perror_reply(550, "glrename, stat failed");
        return 0;
    }

    /* Test if the destination is a dir, if so .. make it if it does not exist */

    if (S_ISDIR(st.st_mode)) {
        /* The source is a dir */
        if (stat(dest, &dest_st) < 0) {
            if (mkdir(dest, st.st_mode) < 0) {
                perror_reply(550, "glrename, failed creating the new dir");
                return 0;
            }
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
        } else {
            if (!S_ISDIR(dest_st.st_mode)) {
                stringreply(550, 608, 0, dest);
                /*reply(550, "The destination %s already exists but isn't a directory.", destbuf); */
                return 0;
            }
        }

        if ((dp = opendir(source)) == NULL) {
            stringreply(550, 609, 0, "opendir", source, strerror(errno));
            /*reply(550, "Error with %s(%s) : %s", "opendir", source, strerror(errno)); */
            errorlog("opendir(%s): %s", source, strerror(errno));
            return 0;
        }
        while ((dir = readdir(dp))) {
            if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0)
                continue;
            snprintf(filebuf, MAXPATHLEN, "%s/%s", source, dir->d_name);
            if (stat(filebuf, &st) != 0) {
                stringreply(550, 609, 0, "stat", filebuf, strerror(errno));
                /*reply(550, "Error with %s(%s) : %s", "stat", filebuf, strerror(errno)); */
                errorlog("stat(%s): %s", filebuf, strerror(errno));
                return 0;
            }
            if (S_ISDIR(st.st_mode)) {
                snprintf(destbuf, MAXPATHLEN, "%s/%s", dest, dir->d_name);
                if (glrename(filebuf, destbuf) == 0)
                    return 0;
                rmdir(filebuf);
            } else {
                /* 1-level recursion less */
                snprintf(destbuf, MAXPATHLEN, "%s/%s", dest, dir->d_name);
                snprintf(filebuf, MAXPATHLEN, "%s/%s", source, dir->d_name);
                if (filecopy(filebuf, destbuf, &st) == 0)
                    return 0;
                if (unlink(filebuf) < 0) {
                    stringreply(550, 609, 0, "unlink", filebuf, strerror(errno));
                    /*reply(550, "Error with %s(%s) : %s", "unlink", filebuf, strerror(errno)); */
                    errorlog("unlink(%s): %s", filebuf, strerror(errno));
                    return 0;
                }
            }
        }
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
    } else {
        /* The source is a file, do a single copy */
        if (filecopy(source, dest, &st) == 0)
            return 0;
        if (unlink(source) < 0) {
            stringreply(550, 609, 0, "unlink", source, strerror(errno));
            /*reply(550, "Error with %s(%s) : %s", "unlink", source, strerror(errno)); */
            return 0;
        }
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
