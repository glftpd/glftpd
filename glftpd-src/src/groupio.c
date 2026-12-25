#include <config.h>
#include "headers.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <signal.h>
#include <string.h>

static int islocked;
static int isopen;
static int open_modes;
static FILE *grfp;

struct gr_file_entry *__grf_head;
struct gr_file_entry *grf_tail;
struct gr_file_entry *grf_cursor;
int __gr_changed;
static int lock_pid;
static char num_string[10];

#define GR_GID_CACHE_SIZE 256
struct gr_gid_cache_entry {
    unsigned int gen;
    gid_t gid;
    struct gl_group *gr;
};
static struct gr_gid_cache_entry gr_gid_cache[GR_GID_CACHE_SIZE];
static unsigned int gr_cache_gen = 1;

static void gr_cache_invalidate(void)
{
    gr_cache_gen++;
    if (gr_cache_gen == 0) {
        memset(gr_gid_cache, 0, sizeof(gr_gid_cache));
        gr_cache_gen = 1;
    }
}

static struct gl_group *get_grp_gid(gid_t gid);

char *getgroup(gid_t gid)
{
    struct gl_group *grent;

    grent = (struct gl_group *) get_grp_gid(gid);
    if (grent == NULL) {
        snprintf(num_string, 10, "%-8u", (unsigned int) gid);
        return (num_string);
    } else
        return (grent->gr_name);
}

struct gl_group *get_grp_gid(gid_t gid)
{
    register struct gr_file_entry *grf;
    unsigned int idx;
    struct gr_gid_cache_entry *ce;

    if (!isopen)
        if (!gr_open(O_RDONLY))
            return NULL;

    idx = ((unsigned int) gid * 2654435761u) & (GR_GID_CACHE_SIZE - 1);
    ce = &gr_gid_cache[idx];
    if (ce->gen == gr_cache_gen && ce->gid == gid)
        return ce->gr;

    for (grf = __grf_head; grf != 0; grf = grf->grf_next) {
        if (grf->grf_entry == 0)
            continue;
        if (gid == (gid_t) grf->grf_entry->gr_gid) {
            ce->gen = gr_cache_gen;
            ce->gid = gid;
            ce->gr = grf->grf_entry;
            return (grf->grf_entry);
        }
    }
    ce->gen = gr_cache_gen;
    ce->gid = gid;
    ce->gr = NULL;
    return NULL;
}

static struct gl_group *gr_dup(struct gl_group *grent)
{
    struct gl_group *gr;

    if (!(gr = (struct gl_group *) malloc(sizeof *gr)))
        return 0;

    if ((gr->gr_name = strdup(grent->gr_name)) == 0 || (gr->gr_passwd = strdup(grent->gr_passwd)) == 0)
        return 0;

    gr->gr_slots = grent->gr_slots;
    gr->gr_gid = grent->gr_gid;

    return gr;
}


static void gr_free(struct gl_group *grent)
{
    free(grent->gr_name);
    free(grent->gr_passwd);
}

#define GRBUFSIZ 32
int gr_lock()
{
    int fd, lockfd;
    int pid;
    int len;
    char *file, *lock;
    char buf[GRBUFSIZ];
/*	mode_t	oldmask; */
    struct stat sb;

    if (islocked)
        return 1;

    len = strlen(grp_path);
    file = (char *) alloca(len + 32);
    sprintf(file, "%s.%d", grp_path, lock_pid = getpid());

    lock = (char *) alloca(len + 6);
    sprintf(lock, "%s.lock", grp_path);

/*	oldmask = umask(0000);  */
    if ((fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600)) == -1) {
/*		umask(oldmask); */
        return 0;
    }
    sprintf(buf, "%d", lock_pid);
    len = strlen(buf) + 1;
    if (write(fd, buf, len) != (ssize_t) len) {
        (void) close(fd);
        (void) unlink(file);
/*		umask(oldmask); */
        return 0;
    }
/*	umask(oldmask); */

    if (link(file, lock) == 0) {
        if (fstat(fd, &sb) != 0 || sb.st_nlink != 2) {
            (void) close(fd);
            (void) unlink(file);
            return 0;
        }

        (void) close(fd);
        (void) unlink(file);
        islocked = 1;
        return 1;
    }


    if ((lockfd = open(lock, O_RDONLY)) == -1) {
        (void) close(fd);
        (void) unlink(file);
        errno = EINVAL;
        return 0;
    }
    if ((len = read(lockfd, buf, GRBUFSIZ - 1)) <= 0) {
        (void) close(lockfd);
        (void) close(fd);
        (void) unlink(file);
        errno = EINVAL;
        return 0;
    }
    buf[len] = '\0';
    if ((pid = strtol(buf, NULL, 10)) <= 0) {
        (void) close(lockfd);
        (void) close(fd);
        (void) unlink(file);
        errno = EINVAL;
        return 0;
    }
    if (kill(pid, 0) == 0 || errno != ESRCH) {
        (void) close(lockfd);
        (void) close(fd);
        (void) unlink(file);
        errno = EEXIST;
        return 0;
    }
    (void) close(lockfd);
    if (unlink(lock)) {
        (void) close(fd);
        (void) unlink(file);
        return 0;
    }


    if (link(file, lock) == 0) {
        if (fstat(fd, &sb) != 0 || sb.st_nlink != 2) {
            (void) close(fd);
            (void) unlink(file);
            return 0;
        }

        (void) close(fd);
        (void) unlink(file);
        islocked = 1;
        return 1;
    }
    (void) close(fd);
    (void) unlink(file);
    return 0;
}

int gr_unlock()
{
    char *lock;

    if (isopen) {
        open_modes = O_RDONLY;
        if (!gr_close())
            return 0;
    }
    if (islocked) {
        islocked = 0;
        if (lock_pid != getpid())
            return 0;
        lock = (char *) alloca(strlen(grp_path) + 6);
        sprintf(lock, "%s.lock", grp_path);
        (void) unlink(lock);
        return 1;
    }
    return 0;
}

int gr_open(int mode)
{
    char *cp;
    char buf[8192];
    struct gr_file_entry *grf;
    struct gl_group *grent;
    uid_t oldid;

    if (isopen || (mode != O_RDONLY && mode != O_RDWR))
        return 0;

    if (mode != O_RDONLY && !islocked)
        return 0;

    oldid = geteuid();
    delay_signaling();
    seteuid(0);
    if ((grfp = fopen(grp_path, mode == O_RDONLY ? "r" : "r+")) == 0)
        goto fail;

    gr_cache_invalidate();
    __grf_head = grf_tail = grf_cursor = 0;
    __gr_changed = 0;

    while (fgetsx(buf, sizeof buf, grfp) != (char *) 0) {
        if ((cp = strrchr(buf, '\n')))
            *cp = '\0';

        if (!(grf = (struct gr_file_entry *) malloc(sizeof *grf)))
            goto fail;

        grf->grf_changed = 0;
        if (!(grf->grf_line = strdup(buf))) {
            free(grf);
            goto fail;
        }

        if (((grent = sgetgrent(buf)) == 0) || ((grent = gr_dup(grent)) == 0)) {
            free(grf->grf_line);
            free(grf);
            continue;
        }
        grf->grf_entry = grent;

        if (__grf_head == 0) {
            __grf_head = grf_tail = grf;
            grf->grf_next = 0;
        } else {
            grf_tail->grf_next = grf;
            grf->grf_next = 0;
            grf_tail = grf;
        }
    }
    isopen++;
    open_modes = mode;
    seteuid(oldid);
    enable_signaling();
    return 1;
  fail:
    seteuid(oldid);
    enable_signaling();
    return 0;
}

int gr_close()
{
    char *backup, *newfile;
    int mask;
    int c, len;
    int errors = 0;
    FILE *bkfp;
    struct gr_file_entry *grf;
    struct stat sb;

    if (!isopen) {
        errno = EINVAL;
        return 0;
    }
    if (islocked && lock_pid != getpid()) {
        gr_cache_invalidate();
        isopen = 0;
        islocked = 0;
        errno = EACCES;
        return 0;
    }
    len = strlen(grp_path) + 2;
    backup = (char *) alloca(len);
    memset(backup, 0, len);
    sprintf(backup, "%s-", grp_path);

    len = strlen(grp_path) + 2;
    newfile = (char *) alloca(len);
    memset(newfile, 0, len);
    sprintf(newfile, "%s+", grp_path);

    if (open_modes == O_RDWR && __gr_changed) {

        mask = umask(0777);
        (void) unlink(backup);
        if ((bkfp = fopen(backup, "w")) == 0) {
            umask(mask);
            return 0;
        }
        umask(mask);
        fstat(fileno(grfp), &sb);
        (void) fchmod(fileno(bkfp), sb.st_mode);
        (void) fchown(fileno(bkfp), sb.st_uid, sb.st_gid);

        rewind(grfp);
        while ((c = getc(grfp)) != EOF) {
            if (putc(c, bkfp) == EOF) {
                fclose(bkfp);
                return 0;
            }
        }
        if (fclose(bkfp))
            return 0;

        gr_cache_invalidate();
        isopen = 0;
        (void) fclose(grfp);

        mask = umask(0777);
        if (!(grfp = fopen(newfile, "w"))) {
            umask(mask);
            return 0;
        }
        umask(mask);
        if (fchown(fileno(grfp), (uid_t) 0, (gid_t) 0) ||
            /*chmod (newfile, 0444)) */
            fchmod(fileno(grfp), sb.st_mode))
            return 0;


        for (grf = __grf_head; !errors && grf; grf = grf->grf_next) {
            if (grf->grf_changed) {
                if (putgrent(grf->grf_entry, grfp))
                    errors++;
            } else {
                if (fputsx(grf->grf_line, grfp))
                    errors++;

                if (putc('\n', grfp) == EOF)
                    errors++;
            }
        }
        if (fflush(grfp))
            errors++;
        if (fclose(grfp))
            errors++;

        if (errors) {
            unlink(newfile);
            return 0;
        }

        if (rename(newfile, grp_path))
            return 0;
    } else
        fclose(grfp);

    grfp = 0;


    while (__grf_head != 0) {
        grf = __grf_head;
        __grf_head = grf->grf_next;

        if (grf->grf_entry) {
            gr_free(grf->grf_entry);
            free(grf->grf_entry);
        }
        if (grf->grf_line)
            free(grf->grf_line);

        free(grf);
    }
    grf_tail = 0;
    gr_cache_invalidate();
    isopen = 0;
    return 1;
}

int gr_update(struct gl_group *grent)
{
    struct gr_file_entry *grf;
    struct gl_group *ngr;

    if (!isopen || open_modes == O_RDONLY) {
        errno = EINVAL;
        return 0;
    }
    for (grf = __grf_head; grf != 0; grf = grf->grf_next) {
        if (grf->grf_entry == 0)
            continue;

        if (strcmp(grent->gr_name, grf->grf_entry->gr_name) != 0)
            continue;

        if (!(ngr = gr_dup(grent)))
            return 0;
        else {
            gr_free(grf->grf_entry);
            *(grf->grf_entry) = *ngr;
        }
        grf->grf_changed = 1;
        grf_cursor = grf;
        gr_cache_invalidate();
        return __gr_changed = 1;
    }
    if (!(grf = (struct gr_file_entry *) malloc(sizeof *grf)))
        return 0;
    if (!(grf->grf_entry = gr_dup(grent)))
        return 0;

    grf->grf_changed = 1;
    grf->grf_next = 0;
    grf->grf_line = 0;

    if (grf_tail)
        grf_tail->grf_next = grf;

    if (!__grf_head)
        __grf_head = grf;

    grf_tail = grf;

    gr_cache_invalidate();
    return __gr_changed = 1;
}

int gr_remove(char *name)
{
    struct gr_file_entry *grf;
    struct gr_file_entry *ogrf;

    if (!isopen || open_modes == O_RDONLY) {
        errno = EINVAL;
        return 0;
    }
    for (ogrf = 0, grf = __grf_head; grf != 0; ogrf = grf, grf = grf->grf_next) {
        if (!grf->grf_entry)
            continue;

        if (strcmp(name, grf->grf_entry->gr_name) != 0)
            continue;

        if (grf == grf_cursor)
            grf_cursor = ogrf;

        if (ogrf != 0)
            ogrf->grf_next = grf->grf_next;
        else
            __grf_head = grf->grf_next;

        if (grf == grf_tail)
            grf_tail = ogrf;

        gr_cache_invalidate();
        return __gr_changed = 1;
    }
    errno = ENOENT;
    return 0;
}

struct gl_group *gr_locate(char *name)
{
    struct gr_file_entry *grf;

    if (!isopen) {
        errno = EINVAL;
        return 0;
    }
    for (grf = __grf_head; grf != 0; grf = grf->grf_next) {
        if (grf->grf_entry == 0)
            continue;
        if (strcasecmp(name, grf->grf_entry->gr_name) == 0) {
            memcpy(name, grf->grf_entry->gr_name, strlen(name) + 1);
            grf_cursor = grf;
            return grf->grf_entry;
        }
    }
    errno = ENOENT;
    return 0;
}

int gr_rewind()
{
    if (!isopen) {
        errno = EINVAL;
        return 0;
    }
    grf_cursor = 0;
    return 1;
}

struct gl_group *gr_next()
{
    if (!isopen) {
        errno = EINVAL;
        return 0;
    }
    if (grf_cursor == 0)
        grf_cursor = __grf_head;
    else
        grf_cursor = grf_cursor->grf_next;

    while (grf_cursor) {
        if (grf_cursor->grf_entry)
            return grf_cursor->grf_entry;

        grf_cursor = grf_cursor->grf_next;
    }
    return 0;
}
