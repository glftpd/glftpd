#include 	<config.h>
#include 	<dirlog.h>
#include "headers.h"
#include "online.h"
#include 	<sys/stat.h>
#include	<string.h>
#include 	<sys/file.h>
#include	<fcntl.h>
#include	<dirent.h>
#include 	<stdio.h>
#include	<errno.h>
#include 	<sys/param.h>

/*#define S_IRWXA		(S_IRWXU | S_IRWXG | S_IRWXO) */

static struct dirlog_list *start = NULL;
static struct dirlog_list *finish = NULL;

void dup_log(struct dirlog *to, struct dirlog *from);
void update(char *dir, char silent);
int write_dirlog(void);
int read_dirlog(void);
void storelog(struct dirlog *new_elem, struct dirlog_list **start, struct dirlog_list **finish);
void free_dirlog(void);
int update_log(struct dirlog *log);
void get_dir_size(char *dirname, int *files, long *bytes);
static void get_dir_size_depth(char *dirname, int *files, long *bytes, int depth);



void update(char *dir, char silent)
{
    DIR *dirf = NULL;
    struct dirent *dn;
    struct stat st;
    struct dirlog log;
    char temppath[MAXPATHLEN];
    char nambuf[MAXPATHLEN];
    long bytes;
    int files;
    int locked = 0;
    uid_t oldid = geteuid();

    delay_signaling();
    seteuid(0);
    glftpd_lock();
    locked = 1;
    if (read_dirlog())
        goto error;
    if (getcwd(nambuf, MAXPATHLEN) == NULL)
        goto error;
    if (nambuf[0] != '/')
        goto error;

    if ((dirf = opendir(nambuf)) == NULL)
        goto error;
    while ((dn = readdir(dirf))) {
        if (!strcmp(dn->d_name, ".") || !strcmp(dn->d_name, ".."))
            continue;
        if (!compare(dir, dn->d_name, 0)) {
            if (!silent) {
                stringreply(200, 313, 1, dn->d_name);
                /*lreply(200, "Skipping %s", dn->d_name); */
            }
            continue;
        }
        gl_auto_check_sprintf(temppath, sizeof(temppath), "%s/%s", nambuf, dn->d_name);
        if (lstat(temppath, &st) < 0)
            continue;
        if (!S_ISDIR(st.st_mode)) {
            if (!silent) {
                stringreply(200, 313, 1, dn->d_name);
                /*lreply(200, "Skipping %s", dn->d_name); */
            }
            continue;
        }
        if ((st.st_mode & S_IRWXU) == S_IRWXU) {
            memset(&log, 0, sizeof(log));
            log.status = 0;
            log.uptime = (time_t) st.st_mtime;
            log.uploader = (uid_t) st.st_uid;
            log.group = (gid_t) st.st_gid;
            gl_auto_check_strcpy(log.dirname, temppath, sizeof(log.dirname));
            bytes = 0L;
            files = 0;
            get_dir_size(temppath, &files, &bytes);
            log.files = files;
            log.bytes = bytes;
            if (update_log(&log))
                goto error;
            stringreply(200, 314, 1, dn->d_name);
            /*lreply(200, "!gUpdating!G: !g%s!0", dn->d_name); */
        } else
            stringreply(200, 315, 1, dn->d_name);
        /*lreply(200, "Skipping %s: mode is not 7xx", dn->d_name); */
    }
    closedir(dirf);
    dirf = NULL;
    if (write_dirlog())
        goto error;
    glftpd_unlock();
    locked = 0;
    free_dirlog();
    seteuid(oldid);
    enable_signaling();
    stringreply(200, 7, 0);
    /*reply(200, "!HCommand Successful.!0"); */
    return;
  error:
    if (dirf) {
        closedir(dirf);
        dirf = NULL;
    }
    if (locked)
        glftpd_unlock();
    free_dirlog();
    seteuid(oldid);
    enable_signaling();
    stringreply(200, 316, 0);
    /*reply(200, "!GError updating directory database.!0"); */
    return;
}

static void get_dir_size_depth(char *dirname, int *files, long *bytes, int depth)
{
    DIR *dirg;
    struct dirent *dp;
    struct stat st;
    char temppath[MAXPATHLEN];

    if (depth > 64)
        return;

    dirg = opendir(dirname);
    if (dirg) {
        while (1) {
            int n;
            dp = readdir(dirg);
            if (!dp)
                break;
            if (!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, "..") || !strcmp(dp->d_name, ".message"))
                continue;
            n = snprintf(temppath, sizeof(temppath), "%s/%s", dirname, dp->d_name);
            if (n < 0 || (size_t) n >= sizeof(temppath))
                continue;
            if (lstat(temppath, &st) != 0)
                continue;
            if (S_ISREG(st.st_mode)) {
                *(files) += 1;
                *(bytes) += st.st_size;
            } else if (S_ISDIR(st.st_mode))
                get_dir_size_depth(temppath, files, bytes, depth + 1);
        }
        closedir(dirg);
    }
}

void get_dir_size(char *dirname, int *files, long *bytes)
{
    get_dir_size_depth(dirname, files, bytes, 0);
}

int update_log(struct dirlog *log)
{
    struct dirlog_list *p_log;
    struct dirlog *n_log;
/*
	char *actname;

 	if ((actname = strrchr(log.dirname, '/')) == NULL)
		actname = log.dirname;
	else
		++actname;
*/
    for (p_log = start; p_log != NULL; p_log = p_log->nxt) {
        if (strcmp(p_log->data->dirname, log->dirname) == 0) {  /* Compare dirname with log path */
/*		if (strstr(p_log->dirname, actname)) {   Compare dirname with log path */
            dup_log(p_log->data, log);
            return 0;
        }
    }
    if ((n_log = (struct dirlog *) malloc(sizeof(struct dirlog))) == NULL)
        return 1;
    dup_log(n_log, log);
    storelog(n_log, &start, &finish);
    return 0;
}


int read_dirlog(void)
{
    char work_buf[MAXPATHLEN];
    FILE *file;
    struct dirlog *log;
    int error = 0;

    gl_auto_check_sprintf(work_buf, sizeof(work_buf), "%s/logs/dirlog", datapath);
    if ((file = fopen(work_buf, "rb")) == NULL) {
        if (errno == ENOENT)
            return 0;           /* no dirlog available. */
        return 1;
    }
    while (1) {
        if ((log = (struct dirlog *) malloc(sizeof(struct dirlog))) == NULL) {
            ++error;
            break;
        }
        fread(log, sizeof(struct dirlog), 1, file);
        if (ferror(file)) {
            free(log);
            ++error;
            break;
        }
        if (feof(file)) {
            free(log);
            break;
        } else
            storelog(log, &start, &finish);
    }
    fclose(file);
    return (error);
}

static int dirlog_comparer(const void *a, const void *b)
{
    return ((*(struct dirlog **) a)->uptime - (*(struct dirlog **) b)->uptime);
}

int write_dirlog(void)
{
    char work_buf[MAXPATHLEN];
    char lock_buf[MAXPATHLEN];
    FILE *file;
    struct stat st;
    struct dirlog_list *log;
    int error = 0;

    int count = 0;
    for (log = start; log != NULL; log = log->nxt) {
        count++;
    }

    gl_auto_check_sprintf(work_buf, sizeof(work_buf), "%s/logs/dirlog", datapath);
    gl_auto_check_sprintf(lock_buf, sizeof(lock_buf), "%s.lock", work_buf);
    if (stat(work_buf, &st) < 0)
        error++;
    {
        int lfd = open(lock_buf, O_CREAT | O_RDWR | O_TRUNC, 0644);
        file = (lfd >= 0) ? fdopen(lfd, "w+b") : NULL;
        if (lfd >= 0 && file == NULL)
            close(lfd);
    }
    if (file == NULL) {
        return 1;
    }

    if (count > 0) {
        struct dirlog **dirlog_array = malloc((size_t) count * sizeof(struct dirlog *));
        if (dirlog_array == NULL) {
            fclose(file);
            unlink(lock_buf);
            return 1;
        }

        log = start;
        for (int idx = 0; idx < count; idx++) {
            dirlog_array[idx] = log->data;
            log = log->nxt;
        }

        qsort(dirlog_array, (size_t) count, sizeof(struct dirlog *), dirlog_comparer);

        for (int idx = 0; idx < count; idx++) {
            if (fwrite(dirlog_array[idx], sizeof(struct dirlog), 1, file) < 1) {
                ++error;
                break;
            }
        }

        free(dirlog_array);
    }

    fflush(file);
    if (!error)
        fchmod(fileno(file), (mode_t) st.st_mode);
    fclose(file);
    if (error) {
        unlink(lock_buf);
        return 1;
    } else {
        rename(lock_buf, work_buf);
        clean_dirlog_cache();
    }
    return 0;
}

void storelog(struct dirlog *new_elem, struct dirlog_list **start, struct dirlog_list **finish)
{
    struct dirlog_list *element = NULL;

    if ((element = (struct dirlog_list *) malloc(sizeof(struct dirlog_list))) == NULL) {
        return;
    }
    //store in our list
    element->data = new_elem;

    if (*finish == NULL) {
        element->nxt = NULL;
        element->prv = NULL;
        *finish = element;
        *start = element;
        return;
    }

    element->prv = *finish;
    element->nxt = NULL;
    (*finish)->nxt = element;
    *finish = element;
    return;
}

void free_dirlog(void)
{
    struct dirlog_list *log, *ptr;

    if (start == NULL)
        return;
    log = start;
    while (log != NULL) {
        ptr = log->nxt;
        free(log->data);
        free(log);
        log = ptr;
    }
    start = finish = NULL;
}


void dup_log(struct dirlog *to, struct dirlog *from)
{
    memset(to, 0, sizeof(*to));
    to->status = from->status;
    to->uptime = from->uptime;
    to->uploader = from->uploader;
    to->group = from->group;
    to->files = from->files;
    to->bytes = from->bytes;
    gl_auto_check_strcpy(to->dirname, from->dirname, sizeof(to->dirname));
}
