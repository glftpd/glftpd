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
void wait_for_gunlock(char *groupname);
void unlock_groupfile(char *groupname);
int lock_groupfile(char *groupname);
int lockload_groupfile(char *groupname);




int isgroupfile(char *checkname)
{
    struct stat st;
    char grouppath[MAXPATHLEN];
    char *dot, *errdot;
    char len;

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

    len = sprintf(file_buff, "GROUP %s\n", (group.custom[0] != '\0') ? group.custom : group.name);
    file_buff += len;
    len = sprintf(file_buff, "SLOTS %d %d %d %lu\n", group.slots, group.leech_slots, group.allot_slots, group.allot_amount);
    file_buff += len;
    len = sprintf(file_buff, "GROUPNFO %s\n", group.groupinfo);
    file_buff += len;
    len = sprintf(file_buff, "SIMULT %d\n", group.max_login);
    file_buff += len;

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
    if (write(fdes, p, len) != (ssize_t) len || close(fdes) != 0) {
        if (unlink(grouplock) != 0)
            errorlog("Unable to remove temp groupfile %s: %d", grouplock, errno);
        errorlog("Creation of groupfile for %s failed.", groupfile);
    } else {
        /* We use rename so the inode changes */
        if (rename(grouplock, groupfile) != 0)
            errorlog("Couldn't update groupfile for %s, rename error is %d", groupfile, errno);
        if (chown(groupfile, (uid_t) owner, (gid_t) groupid) != 0)      /* Keep old owner and group info */
            errorlog("Chown on groupfile %s failed", groupfile);
        if (chmod(groupfile, (mode_t) fmode) != 0)      /* Keep old permissions */
            errorlog("Chmod on groupfile %s failed", groupfile);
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

int load_groupfile(char *groupname)
{                               /* returns: 1 on failure, 0 on success */
    char *ptr, *aclptr;
    FILE *groupfile;
    int cnt;
    char *aclbuf, *line;
    struct stat finfo;
    char fname_buff[MAXPATHLEN + 1];
    struct GROUPRECORD record;

    clear_gf_struct();
    gl_auto_check_strcpy(gf.name, groupname, sizeof(gf.name));

    gl_auto_check_sprintf(fname_buff, sizeof(fname_buff), "%s/groups/%s", datapath, gf.name);
    if ((groupfile = fopen(fname_buff, "r")) == NULL) {
        errorlog("Err: Groupfile for %s could not be opened.", gf.name);
        return 1;
    }
    if (fstat(fileno(groupfile), &finfo) != 0) {
        errorlog("Err: Groupfile for %s is bad.", gf.name);
        fclose(groupfile);
        return 1;
    }
    if (finfo.st_size == 0) {
        aclbuf = (char *) calloc(1, 1);
    } else {
        if (!(aclbuf = (char *) malloc((unsigned) finfo.st_size + 1))) {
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

/* groupfile lock stuff */

void wait_for_gunlock(char *groupname)
{
    char lockfilename[MAXPATHLEN];
    FILE *lockfile;
    int times_tried = 0;        /* timeout counter */
    int max_tries = 20;         /* timeout setting */
    int retry_delay = 200000;   /* in microseconds */
    char locktext[50];          /* lockfiles may contain status messages */

    gl_auto_sprintf(lockfilename, "%s/groups/%s.lock", datapath, groupname);

    while (times_tried < max_tries) {
        times_tried++;

        lockfile = fopen(lockfilename, "rt");

        if (lockfile == NULL)
            return;

        fgets(locktext, 50, lockfile);
        fclose(lockfile);

        if (getpid() == atoi(locktext))
            return;

        /* if we are here, the lockfile was created by another
           process, so we'll have to wait and try again... */

        usleep(retry_delay);    /* delay next try a bit */
    }                           /* timeout loop */

    /* if we are here, we got a timeout waiting for the lockfile
       to vanish. So we'll force an unlock and return... */

    unlock_groupfile(groupname);
    errorlog(" --> WARNING: Forcing unlock for group %s! <--- ", groupname);
    return;
}


void unlock_groupfile(char *groupname)
{
    char lockfilename[MAXPATHLEN];
    uid_t oldid = geteuid();

    gl_auto_sprintf(lockfilename, "%s/groups/%s.lock", datapath, groupname);

    delay_signaling();
    seteuid(0);

    remove(lockfilename);

    seteuid(oldid);
    enable_signaling();

    return;
}

int lock_groupfile(char *groupname)
{
    char lockfilename[MAXPATHLEN], i;
    FILE *lockfile;
    uid_t oldid = geteuid();

    if (!isgroupfile(groupname))
        return 1;               /* failure */

    gl_auto_sprintf(lockfilename, "%s/groups/%s.lock", datapath, groupname);

    wait_for_gunlock(groupname);
    delay_signaling();
    seteuid(0);

    /* now, let's lock it ourselves */
    for (i = 0; i < 5; i++) {   /* loop here, in case someone locked it again */
        lockfile = fopen(lockfilename, "wt");
        if (lockfile != NULL)
            break;
        usleep(100);
    }
    if (lockfile == NULL) {
        seteuid(oldid);
        enable_signaling();
        return 1;               /* failure */
    }
    fprintf(lockfile, "%d", getpid());  /* put our PID as status text in it */
    fclose(lockfile);

    seteuid(oldid);
    enable_signaling();

    return 0;                   /* success */
}

int lockload_groupfile(char *groupname)
{
    if (lock_groupfile(groupname))      /* calls wait_for_gunlock first itself */
        return 1;               /* couldn't lock */
    return load_groupfile(groupname);   /* wow, now that's a surprise =) */
}
