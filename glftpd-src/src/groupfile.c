#include <config.h>
#include "headers.h"
#include <groupfile.h>
#include <extensions.h>

#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>


int load_groupfile(char *groupname);
int update_groupfile(struct GF group);
void unlock_groupfile(char *groupname);
int lock_groupfile(char *groupname);
int lockload_groupfile(char *groupname);




int isgroupfile(char *checkname)
{
    struct stat st;
    char grouppath[MAXPATHLEN];
    char *dot, *errdot;
    size_t len;

    len = strlen(checkname);
    if (len > 4 && strncasecmp(".lock", checkname + len - 5, 5) == 0)
        return 0;
    if (strncasecmp("default.", checkname, 8) == 0)
        return 0;
    /* check for a dot, convert the part after it to long
       and if there's no error, it's a valid long aka PID aka temp userfile */
    if ((dot = strrchr(checkname, '.')) && strtol(dot + 1, &errdot, 10) && !(*errdot))
        return 0;
    /* check for ../ breaks and shit */
    if (strchr(checkname, '/') != NULL)
        return 0;
    if (strchr(checkname, ':') != NULL)
        return 0;
    gl_auto_check_sprintf(grouppath, sizeof(grouppath), "%s/groups/%s", datapath, checkname);
    if (stat(grouppath, &st) == 0 && S_ISREG(st.st_mode))
        return 1;
    return 0;
}

int update_groupfile(struct GF group)
{
    register int len;
    struct stat st;
    int fdes = -1;              /* File descriptor */
    char groupfile[MAXPATHLEN], grouplock[MAXPATHLEN];
    char *file_buff, *p;
    char result = 0;
    uid_t oldid = geteuid(), owner = (uid_t) 0;
    gid_t groupid = (gid_t) 0;
    off_t fsize = (off_t) 4096;
    mode_t fmode;

    gl_auto_check_sprintf(groupfile, sizeof(groupfile), "%s/groups/%s", datapath, group.name);
    gl_auto_check_sprintf(grouplock, sizeof(grouplock), "%s.%u", groupfile, getpid());
    if (stat(groupfile, &st) < 0) {
        fmode = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    } else {
        if (!S_ISREG(st.st_mode)) {
            errorlog("Error: groupfile %s is not a regular file", groupfile);
            unlock_groupfile(group.name);
            return 1;
        }
        fsize = st.st_size * 2;
        if (fsize < 4096)
            fsize = 4096;
        owner = st.st_uid;
        groupid = st.st_gid;
        fmode = st.st_mode;
        if ((fmode & 0644) < 420) {
            errorlog("Permissions on groupfile %s were %o instead of 644 or better", groupfile, (fmode & 0777));
            fmode = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        }
    }

    file_buff = (char *) alloca(fsize);
    if (file_buff == NULL) {
        errorlog("Couldn't allocate %ld bytes while updating groupfile %s", fsize, group.name);
        unlock_groupfile(group.name);
        return 1;
    }
    memset(file_buff, '\0', fsize);
    p = file_buff;
    /*
     * General information fields:
     */

    {
        size_t rem = (size_t) fsize;
        len = snprintf(file_buff, rem, "GROUP %s\n", (group.custom[0] != '\0') ? group.custom : group.name);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "SLOTS %d %d %d %lu\n", group.slots, group.leech_slots, group.allot_slots, group.allot_amount);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "GROUPNFO %s\n", group.groupinfo);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "SIMULT %d\n", group.max_login);
        if (len > 0 && (size_t) len < rem) { file_buff += len; }
    }

    delay_signaling();
    seteuid(0);
    fdes = open(grouplock, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fdes < 0) {
        errorlog("Unable to create groupfile %s", grouplock);
        result++;
        goto end;
    }

    lseek(fdes, 0, L_SET);
    len = strlen(p);
    if (write(fdes, p, len) != (ssize_t) len) {
        (void) close(fdes);
        if (unlink(grouplock) != 0)
            errorlog("Unable to remove temp groupfile %s: %d", grouplock, errno);
        errorlog("Creation of groupfile for %s failed.", groupfile);
        result++;
    } else {
        /* Set owner/mode on the open fd before rename so the replacement is
         * atomic and avoids path-based TOCTOU on groupfile. */
        if (fchown(fdes, (uid_t) owner, (gid_t) groupid) != 0) {      /* Keep old owner and group info */
            errorlog("Chown on groupfile %s failed", groupfile);
            result++;
        }
        if (fchmod(fdes, (mode_t) (fmode & 07777)) != 0) {            /* Keep old permissions */
            errorlog("Chmod on groupfile %s failed", groupfile);
            result++;
        }
        if (close(fdes) != 0) {
            if (unlink(grouplock) != 0)
                errorlog("Unable to remove temp groupfile %s: %d", grouplock, errno);
            errorlog("Creation of groupfile for %s failed.", groupfile);
            result++;
        } else if (rename(grouplock, groupfile) != 0) {
            /* We use rename so the inode changes */
            errorlog("Couldn't update groupfile for %s, rename error is %d", groupfile, errno);
            (void) unlink(grouplock);
            result++;
        }
    }
  end:
    unlock_groupfile(group.name);
    seteuid(oldid);
    enable_signaling();

    return result;
}

static void clear_gf_struct(void)
{
    memset(gf.name, '\0', sizeof(gf.name));
    memset(gf.custom, '\0', sizeof(gf.custom));
    gf.slots = -1;
    gf.leech_slots = 0;
    gf.allot_slots = 0;
    gf.allot_amount = 0L;
    memset(gf.groupinfo, '\0', sizeof(gf.groupinfo));
    gf.max_login = 0;
}

void groupfile_parseval(struct GROUPRECORD lvalue)
{
    if (!lvalue.arg[0])
        return;

    if (strcmp(lvalue.keyword, "SLOTS") == 0) {
        if (lvalue.arg[0])
            gf.slots = atoi(lvalue.arg[0]);
        if (lvalue.arg[1])
            gf.leech_slots = atoi(lvalue.arg[1]);
        if (lvalue.arg[2])
            gf.allot_slots = atoi(lvalue.arg[2]);
        if (lvalue.arg[3])
            gf.allot_amount = atoi(lvalue.arg[3]);
        return;
    }
    if (strcmp(lvalue.keyword, "SIMULT") == 0) {
        gf.max_login = atoi(lvalue.arg[0]);
        return;
    }
}

static int valid_groupfile_name(const char *groupname)
{
    if (!groupname || groupname[0] == '\0' || groupname[0] == '.')
        return 0;
    if (strchr(groupname, '/') != NULL || strchr(groupname, ':') != NULL)
        return 0;
    return 1;
}

int load_groupfile(char *groupname)
{                               /* returns: 1 on failure, 0 on success */
    char *ptr, *aclptr;
    FILE *groupfile;
    int cnt;
    char *aclbuf, *line;
    struct stat finfo;
    char fname_buff[MAXPATHLEN + 1];
    struct GROUPRECORD record;

    if (!valid_groupfile_name(groupname))
        return 1;

    clear_gf_struct();
    gl_auto_check_strcpy(gf.name, groupname, sizeof(gf.name));

    gl_auto_check_sprintf(fname_buff, sizeof(fname_buff), "%s/groups/%s", datapath, gf.name);
    if ((groupfile = fopen(fname_buff, "r")) == NULL) {
        errorlog("Err: Groupfile for %s could not be opened.", gf.name);
        return 1;
    }
    if (fstat(fileno(groupfile), &finfo) != 0 || finfo.st_size < 0) {
        errorlog("Err: Groupfile for %s is bad.", gf.name);
        fclose(groupfile);
        return 1;
    }
    if (finfo.st_size == 0) {
        aclbuf = (char *) calloc(1, 1);
    } else {
        if (!(aclbuf = (char *) malloc((size_t) finfo.st_size + 1))) {
            (void) fclose(groupfile);
            return 1;
        }
        if (!fread(aclbuf, (size_t) finfo.st_size, 1, groupfile)) {
            (void) fclose(groupfile);
            free(aclbuf);
            return 1;
        }
        *(aclbuf + finfo.st_size) = '\0';
    }
    (void) fclose(groupfile);

    if (!aclbuf || !(*aclbuf)) {
        free(aclbuf);
        return 1;
    }
    aclptr = aclbuf;
    while (*aclptr != '\0') {
        line = aclptr;
        while (*aclptr && *aclptr != '\n')
            aclptr++;
        if (*aclptr != '\0')
            *aclptr++ = (char) 0;

        if ((ptr = strchr(line, '#')) != NULL)
            *ptr = '\0';

        ptr = strtok(line, " \t");
        if (ptr) {
            if (strcmp(ptr, "GROUP") == 0) {
                char *val = strtok(NULL, "");   /* GL-39: value after keyword, not a fixed offset past NUL */
                gl_auto_check_strcpy(gf.custom, val ? val : "", sizeof(gf.custom));
                trim(gf.custom);
                continue;
            }
            if (strcmp(ptr, "GROUPNFO") == 0) {
                char *val = strtok(NULL, "");   /* GL-39 */
                gl_auto_check_strcpy(gf.groupinfo, val ? val : "", sizeof(gf.groupinfo));
                trim(gf.groupinfo);
                continue;
            }
            gl_auto_check_strcpy(record.keyword, ptr, MAX_GKYLEN);
            cnt = 0;
            while ((ptr = strtok(NULL, " \t")) != NULL) {
                if (cnt >= MAX_GARGS) { /* GL-39: off-by-one; arg[MAX_GARGS] is OOB */
                    ASSERT(0);
                    break;
                }
                record.arg[cnt++] = ptr;
            }
            for (; cnt < MAX_GARGS; cnt++)
                record.arg[cnt] = NULL;
            groupfile_parseval(record);
        }
    }
    free(aclbuf);
    return 0;
}

/* groupfile lock stuff, see gl_lock_file() in userfile.c */

void unlock_groupfile(char *groupname)
{
    char lockfilename[MAXPATHLEN];

    if (!valid_groupfile_name(groupname))
        return;

    gl_auto_sprintf(lockfilename, "%s/groups/%s.lock", datapath, groupname);
    gl_unlock_file(lockfilename);
}

int lock_groupfile(char *groupname)
{
    char lockfilename[MAXPATHLEN];

    if (!valid_groupfile_name(groupname) || !isgroupfile(groupname))
        return 1;               /* failure */

    gl_auto_sprintf(lockfilename, "%s/groups/%s.lock", datapath, groupname);
    return gl_lock_file(lockfilename);
}

int lockload_groupfile(char *groupname)
{
    if (lock_groupfile(groupname))
        return 1;               /* couldn't lock */
    if (load_groupfile(groupname)) {
        unlock_groupfile(groupname);
        return 1;
    }
    return 0;
}
