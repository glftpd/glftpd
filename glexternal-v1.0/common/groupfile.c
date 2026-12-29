#include <config.h>
#include <pwd.h>
#include <groupfile.h>
#include <extensions.h>

#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>

#include <util.h>
#include <groupfile.h>
#include <acl.h>

extern void report_error(const char *fmt, ...);

struct GF gf;

int isgroupfile(char *checkname)
{
    struct stat st;
    char grouppath[MAXPATHLEN];
    size_t len;

    len = strlen(checkname);
    if (len > 4 && strncasecmp(".lock", checkname + len - 5, 5) == 0)
	return 0;
    /* check for ../ breaks and shit */
    if (strchr(checkname, '/') != NULL)
	return 0;
    if (strchr(checkname, ':') != NULL)
	return 0;
    snprintf(grouppath, sizeof(grouppath), "%s%s/groups/%s", rootpath, datapath, checkname);
    if (stat(grouppath, &st) == 0 && S_ISREG(st.st_mode))
	return 1;
    return 0;
}

int update_groupfile(struct GF group)
{
    register int len;
    struct stat st;
    int fdes = -1;		/* File descriptor */
    char groupfile[MAXPATHLEN], grouplock[MAXPATHLEN + 16];
    char *file_buff, *p;
    char result = 0;
    uid_t oldid = geteuid(), owner = (uid_t) 0;
    gid_t groupid = (gid_t) 0;
    off_t fsize = (off_t) 4096;
    mode_t fmode;

    snprintf(groupfile, sizeof(groupfile), "%s%s/groups/%s", rootpath, datapath, group.name);
    snprintf(grouplock, sizeof(grouplock), "%s.%u", groupfile, (unsigned int)getpid());
    if (stat(groupfile, &st) < 0) {
	fmode = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    } else {
	if (!S_ISREG(st.st_mode)) {
	    report_error("Error: groupfile %s is not a regular file", groupfile);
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
	    report_error("Permissions on groupfile %s were %o instead of 644 or better", groupfile, (fmode & 0777));
	    fmode = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	}
    }

    file_buff = (char *) alloca(fsize);
    if (file_buff == NULL) {
	report_error("Couldn't allocate %ld bytes while updating groupfile %s", (long) fsize, group.name);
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

    seteuid(0);
    fdes = open(grouplock, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fdes < 0) {
	report_error("Unable to create groupfile %s", grouplock);
	result++;
	goto end;
    }

    lseek(fdes, 0, L_SET);
    len = strlen(p);
    if (write(fdes, p, len) != (ssize_t) len) {
	(void) close(fdes);
	if (unlink(grouplock) != 0)
	    report_error("Unable to remove temp groupfile %s: %d", grouplock, errno);
	report_error("Creation of groupfile for %s failed.", groupfile);
	result++;
    } else {
	if (fchown(fdes, (uid_t) owner, (gid_t) groupid) != 0) {	/* Keep old owner and group info */
	    report_error("Chown on groupfile %s failed", groupfile);
	    result++;
	}
	if (fchmod(fdes, (mode_t) (fmode & 07777)) != 0) {	/* Keep old permissions */
	    report_error("Chmod on groupfile %s failed", groupfile);
	    result++;
	}
	if (close(fdes) != 0) {
	    if (unlink(grouplock) != 0)
		report_error("Unable to remove temp groupfile %s: %d", grouplock, errno);
	    report_error("Creation of groupfile for %s failed.", groupfile);
	    result++;
	} else if (rename(grouplock, groupfile) != 0) {
	    /* We use rename so the inode changes */
	    report_error("Couldn't update groupfile for %s, rename error is %d", groupfile, errno);
	    (void) unlink(grouplock);
	    result++;
	}
    }
  end:
    unlock_groupfile(group.name);
    seteuid(oldid);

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
{				/* returns: 1 on failure, 0 on success */
    char *ptr, *aclptr;
    FILE *groupfile;
    int cnt;
    char *aclbuf, *line;
    struct stat finfo;
    char fname_buff[MAXPATHLEN + 1];
    struct GROUPRECORD record;

    clear_gf_struct();
    snprintf(gf.name, sizeof(gf.name), "%s", groupname);

    snprintf(fname_buff, sizeof(fname_buff), "%s%s/groups/%s", rootpath, datapath, gf.name);
    if ((groupfile = fopen(fname_buff, "r")) == NULL) {
	report_error("Err: Groupfile for %s could not be opened.", gf.name);
	return 1;
    }
    if (fstat(fileno(groupfile), &finfo) != 0 || finfo.st_size < 0) {
	report_error("Err: Groupfile for %s is bad.", gf.name);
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
	if (*aclptr == '\n' && aclptr > line && *(aclptr - 1) == '\r') {
	    *(aclptr - 1) = 0;
	}
	if (aclptr[0] != '\0')
	    *aclptr++ = (char) 0;

	if ((ptr = strchr(line, '#')) != NULL)
	    *ptr = '\0';

	ptr = strtok(line, " \t\r\n");
	if (ptr) {
	    if (strcmp(ptr, "GROUP") == 0) {
		char *val = strtok(NULL, "");
		snprintf(gf.custom, sizeof(gf.custom), "%s", val ? val : "");
		trim(gf.custom);
		continue;
	    }
	    if (strcmp(ptr, "GROUPNFO") == 0) {
		char *val = strtok(NULL, "");
		snprintf(gf.groupinfo, sizeof(gf.groupinfo), "%s", val ? val : "");
		trim(gf.groupinfo);
		continue;
	    }
	    snprintf(record.keyword, sizeof(record.keyword), "%s", ptr);
	    cnt = 0;
	    while ((ptr = strtok(NULL, " \t\r\n")) != NULL) {
		if (cnt >= MAX_GARGS)	/* MAX ARGS allowed in LINE */
		    break;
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
    int times_tried = 0;	/* timeout counter */
    int max_tries = 20;		/* timeout setting */
    int retry_delay = 200000;	/* in microseconds */
    char locktext[50];		/* lockfiles may contain status messages */

    sprintf(lockfilename, "%s%s/groups/%s.lock", rootpath, datapath, groupname);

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

	usleep(retry_delay);	/* delay next try a bit */
    }				/* timeout loop */

    /* if we are here, we got a timeout waiting for the lockfile
       to vanish. So we'll force an unlock and return... */

    unlock_groupfile(groupname);
    report_error(" --> WARNING: Forcing unlock for group %s! <--- ", groupname);
    return;
}


void unlock_groupfile(char *groupname)
{
    char lockfilename[MAXPATHLEN];
    uid_t oldid = geteuid();

    sprintf(lockfilename, "%s%s/groups/%s.lock", rootpath, datapath, groupname);

    seteuid(0);

    remove(lockfilename);

    seteuid(oldid);

    return;
}

int lock_groupfile(char *groupname)
{
    char lockfilename[MAXPATHLEN], i;
    FILE *lockfile;
    uid_t oldid = geteuid();

    //if (!isgroup(groupname, 0, 0))
    //  return 1; /* failure */

    sprintf(lockfilename, "%s%s/groups/%s.lock", rootpath, datapath, groupname);

    wait_for_gunlock(groupname);
    seteuid(0);

    /* now, let's lock it ourselves */
    for (i = 0; i < 5; i++) {	/* loop here, in case someone locked it again */
	int lfd = open(lockfilename, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	lockfile = (lfd >= 0) ? fdopen(lfd, "w") : NULL;
	if (lfd >= 0 && lockfile == NULL)
	    close(lfd);
	if (lockfile != NULL)
	    break;
	sleep(1);
    }
    if (lockfile == NULL) {
	seteuid(oldid);
	return 1;		/* failure */
    }
    fprintf(lockfile, "%d", getpid());	/* put our PID as status text in it */
    fclose(lockfile);

    seteuid(oldid);

    return 0;			/* success */
}

int lockload_groupfile(char *groupname)
{
    if (lock_groupfile(groupname))	/* calls wait_for_gunlock first itself */
	return 1;		/* couldn't lock */
    if (load_groupfile(groupname)) {
	unlock_groupfile(groupname);
	return 1;
    }
    return 0;
}
