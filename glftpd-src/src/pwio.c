#include <config.h>
#include "headers.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <signal.h>
#include <string.h>

int pw_open(int mode);
int pw_close(void);


static int islocked;
static int isopen;
static int open_modes;
static FILE *pwfp;

struct pw_file_entry {
    char *pwf_line;
    int pwf_changed;
    struct passwd *pwf_entry;
    struct pw_file_entry *pwf_next;
};
struct pw_file_entry *__pwf_head;
static struct pw_file_entry *pwf_tail;
static struct pw_file_entry *pwf_cursor;
int __pw_changed;
static int lock_pid;
static char num_string[10];
static struct pw_file_entry *pw_last_name_node = NULL;

#define PW_UID_CACHE_SIZE 256
struct pw_uid_cache_entry {
    unsigned int gen;
    uid_t uid;
    struct passwd *pw;
};
static struct pw_uid_cache_entry pw_uid_cache[PW_UID_CACHE_SIZE];
static unsigned int pw_cache_gen = 1;

static void pw_cache_invalidate(void)
{
    pw_last_name_node = NULL;
    pw_cache_gen++;
    if (pw_cache_gen == 0) {
        memset(pw_uid_cache, 0, sizeof(pw_uid_cache));
        pw_cache_gen = 1;
    }
}

struct passwd *get_pw_uid(uid_t uid);

int total_users(void)
{
    register struct pw_file_entry *pwf;
    register int count = 0;

    if (!isopen)
        if (!pw_open(O_RDONLY))
            return (65535);     /* Default allow */
    for (pwf = __pwf_head; pwf != NULL; pwf = pwf->pwf_next) {
        count++;
    }
    return count;
}

char *getuser(uid_t uid)
{
    struct passwd *pwent;

    pwent = (struct passwd *) get_pw_uid(uid);
    if (pwent == NULL) {
        snprintf(num_string, 10, "%-8u", (unsigned) uid);
        return (num_string);
    } else
        return (pwent->pw_name);
}

struct passwd *get_pw_uid(uid_t uid)
{
    register struct pw_file_entry *pwf;
    unsigned int idx;
    struct pw_uid_cache_entry *ce;

    if (!isopen)
        if (!pw_open(O_RDONLY))
            return NULL;

    idx = ((unsigned int) uid * 2654435761u) & (PW_UID_CACHE_SIZE - 1);
    ce = &pw_uid_cache[idx];
    if (ce->gen == pw_cache_gen && ce->uid == uid)
        return ce->pw;

    for (pwf = __pwf_head; pwf != 0; pwf = pwf->pwf_next) {
        if (pwf->pwf_entry == 0)
            continue;
        if (uid == (uid_t) pwf->pwf_entry->pw_uid) {
            ce->gen = pw_cache_gen;
            ce->uid = uid;
            ce->pw = pwf->pwf_entry;
            return (pwf->pwf_entry);
        }
    }
    ce->gen = pw_cache_gen;
    ce->uid = uid;
    ce->pw = NULL;
    return NULL;
}


struct passwd *__pw_dup(struct passwd *pwent)
{
    struct passwd *pw;

    if (!(pw = (struct passwd *) malloc(sizeof *pw)))
        return 0;

    if ((pw->pw_name = strdup(pwent->pw_name)) == 0 ||
        (pw->pw_passwd = strdup(pwent->pw_passwd)) == 0 ||
        (pw->pw_gecos = strdup(pwent->pw_gecos)) == 0 || (pw->pw_dir = strdup(pwent->pw_dir)) == 0 || (pw->pw_shell = strdup(pwent->pw_shell)) == 0)
        return 0;

    pw->pw_uid = pwent->pw_uid;
    pw->pw_gid = pwent->pw_gid;

    return pw;
}


static void pw_free(struct passwd *pwent)
{
    free(pwent->pw_name);
    free(pwent->pw_passwd);
    free(pwent->pw_gecos);
    free(pwent->pw_dir);
    free(pwent->pw_shell);
}

void pw_free_all(void)
{
    struct pw_file_entry *pwf;

    while (__pwf_head != 0) {
        pwf = __pwf_head;
        __pwf_head = pwf->pwf_next;

        if (pwf->pwf_entry) {
            pw_free(pwf->pwf_entry);
            free(pwf->pwf_entry);
        }
        if (pwf->pwf_line)
            free(pwf->pwf_line);

        free(pwf);
    }
    pwf_tail = 0;
    isopen = 0;
    pw_cache_invalidate();
}

#define PWBUFSIZ 32
int pw_lock()
{
    int fd, lockfd;
    int pid;
    int len;
    char *file, *lock;
    char buf[PWBUFSIZ];
    struct stat sb;


    if (islocked && lock_pid == getpid())
        return 1;

    len = strlen(pwd_path) + 32;
    file = (char *) alloca(len);
    memset(file, 0, len);
    sprintf(file, "%s.%d", pwd_path, lock_pid = getpid());

    len = strlen(pwd_path) + 6;
    lock = (char *) alloca(len);
    memset(lock, 0, len);
    sprintf(lock, "%s.lock", pwd_path);

    /*
     * Create a lock file which can be switched into place
     */

    if ((fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0600)) == -1)
        return 0;

    sprintf(buf, "%d", lock_pid);
    len = strlen(buf) + 1;
    if (write(fd, buf, len) != (ssize_t) len) {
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

    if ((lockfd = open(lock, O_RDONLY)) == -1) {
        (void) close(fd);
        (void) unlink(file);
        errno = EINVAL;
        return 0;
    }
    if ((len = read(lockfd, buf, PWBUFSIZ - 1)) <= 0) {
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

int pw_unlock()
{
    char *lock;
    int len;

    if (isopen) {
        open_modes = O_RDONLY;
        if (!pw_close())
            return 0;
    }
    if (islocked) {
        islocked = 0;
        if (lock_pid != getpid())
            return 0;

        len = strlen(pwd_path) + 6;
        lock = (char *) alloca(len);
        memset(lock, 0, len);
        sprintf(lock, "%s.lock", pwd_path);
        (void) unlink(lock);
        return 1;
    }
    return 0;
}

int pw_open(int mode)
{
    char *cp;
    char buf[8192];
    struct pw_file_entry *pwf;
    struct passwd *pwent;
    uid_t oldid;

    pw_free_all();
    if (isopen || (mode != O_RDONLY && mode != O_RDWR))
        return 0;

    oldid = geteuid();
    delay_signaling();
    seteuid(0);                 /* Need access to read from root owned passwd file */
    if ((pwfp = fopen(pwd_path, mode == O_RDONLY ? "r" : "r+")) == 0)
        goto fail;

    __pwf_head = pwf_tail = pwf_cursor = 0;
    __pw_changed = 0;

    while (fgets(buf, sizeof(buf), pwfp) != (char *) 0) {
        if ((cp = (void *) strrchr(buf, '\n')))
            *cp = '\0';

        if (!(pwf = (struct pw_file_entry *) malloc(sizeof *pwf)))
            goto fail;

        pwf->pwf_changed = 0;
        if (!(pwf->pwf_line = strdup(buf))) {
            free(pwf);
            goto fail;
        }

        if (((pwent = sgetpwent(buf)) == NULL) || ((pwent = __pw_dup(pwent)) == NULL)) {
            free(pwf->pwf_line);
            free(pwf);
            continue;
        }

        pwf->pwf_entry = pwent;

        if (__pwf_head == 0) {
            __pwf_head = pwf_tail = pwf;
            pwf->pwf_next = 0;
        } else {
            pwf_tail->pwf_next = pwf;
            pwf->pwf_next = 0;
            pwf_tail = pwf;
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

int pw_close()
{
    char *backup, *newfile;
    int mask;
    int c;
    int len;
    int errors = 0;
    FILE *bkfp;
    struct pw_file_entry *pwf;
    struct stat sb;

    if (!isopen) {
        errno = EINVAL;
        return 0;
    }
    if (islocked && lock_pid != getpid()) {
        pw_cache_invalidate();
        isopen = 0;
        islocked = 0;
        errno = EACCES;
        return 0;
    }

    len = strlen(pwd_path) + 2;
    backup = (char *) alloca(len);
    memset(backup, 0, len);
    sprintf(backup, "%s-", pwd_path);

    len = strlen(pwd_path) + 2;
    newfile = (char *) alloca(len);
    memset(newfile, 0, len);
    sprintf(newfile, "%s+", pwd_path);

    if (open_modes == O_RDWR && __pw_changed) {

        mask = umask(0777);
        (void) unlink(backup);
        if ((bkfp = fopen(backup, "w")) == 0) {
            umask(mask);
            return 0;
        }
        umask(mask);
        fstat(fileno(pwfp), &sb);
        (void) fchmod(fileno(bkfp), sb.st_mode);
        (void) fchown(fileno(bkfp), sb.st_uid, sb.st_gid);

        rewind(pwfp);
        while ((c = getc(pwfp)) != EOF) {
            if (putc(c, bkfp) == EOF) {
                fclose(bkfp);
                return 0;
            }
        }
        if (fclose(bkfp))
            return 0;

        pw_cache_invalidate();
        isopen = 0;
        (void) fclose(pwfp);

        mask = umask(0777);
        if (!(pwfp = fopen(newfile, "w"))) {
            umask(mask);
            return 0;
        }
        umask(mask);
        if (fchown(fileno(pwfp), (uid_t) 0, (gid_t) 0) ||
            /*chmod (newfile, 0444)) */
            fchmod(fileno(pwfp), sb.st_mode))
            return 0;

        for (pwf = __pwf_head; errors == 0 && pwf; pwf = pwf->pwf_next) {
            if (pwf->pwf_changed) {
                if (putpwent(pwf->pwf_entry, pwfp))
                    errors++;
            } else {
                if (fputs(pwf->pwf_line, pwfp) == EOF)
                    errors++;
                if (putc('\n', pwfp) == EOF)
                    errors++;
            }
        }
        if (fflush(pwfp))
            errors++;
        if (fclose(pwfp))
            errors++;

        if (errors) {
            unlink(newfile);
            return 0;
        }

        if (rename(newfile, pwd_path))
            return 0;
    } else
        fclose(pwfp);

    pwfp = 0;
    pwf_tail = 0;
    pw_cache_invalidate();
    isopen = 0;
    return 1;
}

int pw_update(struct passwd *pwent)
{
    struct pw_file_entry *pwf;
    struct passwd *npw;

    if (!isopen || open_modes == O_RDONLY) {
        errno = EINVAL;
        return 0;
    }
    for (pwf = __pwf_head; pwf != 0; pwf = pwf->pwf_next) {
        if (pwf->pwf_entry == 0)
            continue;

        if (strcmp(pwent->pw_name, pwf->pwf_entry->pw_name) != 0)
            continue;

        if (!(npw = __pw_dup(pwent)))
            return 0;
        else {
            pw_free(pwf->pwf_entry);
            *(pwf->pwf_entry) = *npw;
        }
        pwf->pwf_changed = 1;
        pwf_cursor = pwf;
        pw_cache_invalidate();
        return __pw_changed = 1;
    }
    pwf = (struct pw_file_entry *) malloc(sizeof *pwf);
    if (!pwf)
        return 0;
    if (!(pwf->pwf_entry = __pw_dup(pwent)))
        return 0;

    pwf->pwf_changed = 1;
    pwf->pwf_next = 0;
    pwf->pwf_line = 0;

    if (pwf_tail)
        pwf_tail->pwf_next = pwf;

    if (!__pwf_head)
        __pwf_head = pwf;

    pwf_tail = pwf;

    pw_cache_invalidate();
    return __pw_changed = 1;
}

int pw_remove(char *name)
{
    struct pw_file_entry *pwf;
    struct pw_file_entry *opwf;

    if (!isopen || open_modes == O_RDONLY) {
        errno = EINVAL;
        return 0;
    }
    for (opwf = 0, pwf = __pwf_head; pwf != 0; opwf = pwf, pwf = pwf->pwf_next) {
        if (!pwf->pwf_entry)
            continue;

        if (strcmp(name, pwf->pwf_entry->pw_name) != 0)
            continue;

        if (pwf == pwf_cursor)
            pwf_cursor = opwf;

        if (opwf != 0)
            opwf->pwf_next = pwf->pwf_next;
        else
            __pwf_head = pwf->pwf_next;

        if (pwf == pwf_tail)
            pwf_tail = opwf;

        pw_cache_invalidate();
        return __pw_changed = 1;
    }
    errno = ENOENT;
    return 0;
}

struct passwd *pw_locate(char *name)
{
    struct pw_file_entry *pwf;

    if (!isopen) {
        if (!pw_open(O_RDONLY)) {
            errno = EINVAL;
            return 0;
        }
    }
    if (pw_last_name_node && pw_last_name_node->pwf_entry &&
        strcmp(name, pw_last_name_node->pwf_entry->pw_name) == 0) {
        pwf_cursor = pw_last_name_node;
        return pw_last_name_node->pwf_entry;
    }
    for (pwf = __pwf_head; pwf != 0; pwf = pwf->pwf_next) {
        if (pwf->pwf_entry == 0)
            continue;

        if (strcmp(name, pwf->pwf_entry->pw_name) == 0) {
            pwf_cursor = pwf;
            pw_last_name_node = pwf;
            return pwf->pwf_entry;
        }
    }
    errno = ENOENT;
    return 0;
}

int pw_rewind()
{
    if (!isopen) {
        errno = EINVAL;
        return 0;
    }
    pwf_cursor = 0;
    return 1;
}

struct passwd *pw_next()
{
    if (!isopen) {
        if (!pw_open(O_RDONLY)) {
            errno = EINVAL;
            return 0;
        }
    }
    if (pwf_cursor == 0)
        pwf_cursor = __pwf_head;
    else
        pwf_cursor = pwf_cursor->pwf_next;

    while (pwf_cursor) {
        if (pwf_cursor->pwf_entry)
            return pwf_cursor->pwf_entry;

        pwf_cursor = pwf_cursor->pwf_next;
    }
    return 0;
}
