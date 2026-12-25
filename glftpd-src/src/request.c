#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <extensions.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <fcntl.h>
#include <sys/stat.h>

#include <stdarg.h>

#define MAX_REQUESTS 500

/*
 * Serialize the whole read/open/unlink/rename cycle of the shared request
 * queue file. The lock is taken on a stable sidecar path (<requests>.lock),
 * NOT on ARG0 itself, because ARG0 is unlink()ed mid-cycle and a lock held on
 * the unlinked inode would not exclude a session that opens the freshly
 * renamed file. Caller must already hold seteuid(0). Returns fd (>=0) or -1.
 */
static int req_lock(const char *reqpath)
{
    char lockpath[MAXPATHLEN];
    int fd;
    snprintf(lockpath, sizeof(lockpath), "%s.lock", reqpath);
    fd = open(lockpath, O_RDWR | O_CREAT, 0644);
    if (fd >= 0) {
        struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0 };
        fcntl(fd, F_SETLKW, &fl);       /* blocks until exclusive */
    }
    return fd;
}

static void req_unlock(int fd)
{
    if (fd >= 0) {
        struct flock fu = { .l_type = F_UNLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0 };
        fcntl(fd, F_SETLK, &fu);
        close(fd);
    }
}




int show_requests(int msgcode)
{
    struct aclmember *entry = NULL;
    char linebuf[BUFSIZ];
    char sent_by[24];
    FILE *fp;
    int shown = 0;
    int curline = 1;

    if (!getaclentry("requests", &entry) || !ARG0 || !ARG1 || !atoi(ARG1)) {
        stringreply(msgcode, 149, 1);
        /*lreply(msgcode, "Requests are disabled."); */
        return 0;
    }

    fp = fopen(ARG0, "r");
    if (fp == NULL) {
        stringreply(msgcode, 151, 1);
        /*lreply(msgcode, "!H No requests!0"); */
        return 0;
    }

    memset(sent_by, '\0', sizeof(sent_by));
    while (1) {
        fgets(linebuf, BUFSIZ, fp);
        if (feof(fp))
            break;
        gl_trunc_strcpy(sent_by, linebuf, sizeof(sent_by));     // only take 24 chars (username) and ignore time
        fgets(linebuf, BUFSIZ, fp);
        trim(linebuf);

        stringreply(msgcode, 152, 1, curline, sent_by, linebuf);
        /*lreply(msgcode, "!e<!E%-2.2d!e> !H[!F%-9.9s!H] !C%-55.55s !e!0", curline, sent_by, linebuf); */
        curline++;
        shown++;
    }
    fclose(fp);
    return (shown);
}

int request_filled(char *arg)
{
    struct aclmember *entry = NULL;
    char *requester = "";
    char requester_line[50] = "";
    char req_line[80] = "";
    char tempfile[MAXPATHLEN];
    FILE *fpin, *fpout;
    char line1[BUFSIZ], line2[BUFSIZ];
    char msgbuf[1024];
    int reqfilled, found = 0, gotit = 0;
    int reqlockfd = -1;
    uid_t oldid = geteuid();

    reqfilled = atoi(arg);

    /*
     * (Attempt to) open the temp file
     */
    if (!getaclentry("requests", &entry) || !ARG0 || !ARG1 || atoi(ARG1) <= 0) {
        stringreply(200, 149, 0);
        /*reply(200, "Requests are disabled."); */
        return 1;
    }
    snprintf(tempfile, sizeof(tempfile), "%s.%u.temp", ARG0, getpid());
    delay_signaling();
    seteuid(0);
    reqlockfd = req_lock(ARG0);         /* serialize the whole queue-file cycle */
    {
        int tfd = open(tempfile, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        fpout = (tfd >= 0) ? fdopen(tfd, "w") : NULL;
        if (tfd >= 0 && fpout == NULL)
            close(tfd);
    }
    if (fpout == NULL) {
        stringreply(200, 153, 0, tempfile);
        /*reply(200, "!HSystem error - can't create %s! !0", tempfile); */
        req_unlock(reqlockfd);
        seteuid(oldid);
        enable_signaling();
        return 1;
    }

    /*
     * (Attempt to) open the request file
     */
    fpin = fopen(ARG0, "r");

    /* if (fpin == NULL && errno != ENOENT) */
    if (fpin == NULL) {
        fclose(fpout);
        unlink(tempfile);
        stringreply(200, 154, 0, ARG0);
        /*reply(200, "!HSystem error - can't open %s for reading! !0", ARG0); */
        req_unlock(reqlockfd);
        seteuid(oldid);
        enable_signaling();
        return 1;
    }
    /*
     * Stream existing requests directly to avoid fixed-size queue limits.
     */
    while (fgets(line1, sizeof(line1), fpin) != NULL) {
        char trunc1[50];
        char trunc2[80];

        if (fgets(line2, sizeof(line2), fpin) == NULL)
            break;

        gl_trunc_strcpy(trunc1, line1, sizeof(trunc1)); /* GL-56: truncate, do not assert on an oversized request line */
        gl_trunc_strcpy(trunc2, line2, sizeof(trunc2)); /* GL-56 */

        if (found != reqfilled - 1) {
            fputs(trunc1, fpout);
            fputs(trunc2, fpout);
        } else {
            gotit++;
            gl_trunc_strcpy(requester_line, trunc1, sizeof(requester_line));
            gl_trunc_strcpy(req_line, trunc2, sizeof(req_line));
            requester = strtok(requester_line, " ");
            if (requester == NULL)
                requester = "";
            stringreply(200, 155, 1, requester);
            /*lreply(200, "Request Found. Notifying %.23s!0", requester); */
            trim(req_line);
            stringreply(200, 156, 0);
            /*reply(200, "Thank You For Filling The Request.!0"); */
            if (logging)
                log_wtmp("REQFILLED: \"%s\" \"%.23s\" \"%s\" \"%s\" \"%.23s\"", req_line, uf.name, uf.group_user[0], uf.tagline, requester);
        }
        found++;
    }
    if (gotit == 1) {
        gotit = 0;              /* reuse for return code */
        if (requester[0] != '\0' && strcmp(requester, uf.name) != 0) {  /* don't bother if you fill your own */
            gl_auto_check_sprintf(msgbuf, sizeof(msgbuf), "%.23s Your request was filled by %.23s: ", requester, uf.name);
            send_msg(200, msgbuf, 2);
            gl_auto_check_sprintf(msgbuf, sizeof(msgbuf), "%.23s %s", requester, req_line);
            send_msg(200, msgbuf, 2);
            gl_auto_check_sprintf(msgbuf, sizeof(msgbuf), "%s Please download it asap.", requester);
            send_msg(200, msgbuf, 2);
        }
        requestlog("%s filled: %s, requested by %s", uf.name, req_line, requester);
    } else {
        gotit = 1;              /* reuse for return code */
        stringreply(200, 157, 0);
        /*reply(200, "Invalid Request!!"); */
    }
    fclose(fpin);
    fclose(fpout);
    unlink(ARG0);
    rename(tempfile, ARG0);
    req_unlock(reqlockfd);
    seteuid(oldid);
    enable_signaling();
    return gotit;
}

int add_request(char *requestmade)
{
    char work_buff[MAXPATHLEN];
    char tempfile[MAXPATHLEN];
    char numbuff[25];
    size_t total = 0;
    size_t keep = 0;
    size_t x;
    int max_requests;
    FILE *fpin;
    FILE *fpout;
    char line1[BUFSIZ];
    char line2[BUFSIZ];
    int reqlockfd = -1;
    uid_t oldid = geteuid();
    struct aclmember *entry = NULL;

    struct REQUEST {
        char line1[50];
        char line2[80];
    } *requests = NULL;


    if (strlen(requestmade) < 3) {
        stringreply(200, 148, 0);
        /*reply(200, "!RRequest not added, the request is too short.!0"); */
        return 1;
    }

    /*
     * (Attempt to) open the temp file
     */
    if (!getaclentry("requests", &entry) || !ARG0 || !ARG1 || (max_requests = atoi(ARG1)) <= 0) {
        stringreply(200, 149, 0);
        /*reply(200, "Requests are disabled."); */
        return 1;
    }
    if (max_requests > MAX_REQUESTS)
        max_requests = MAX_REQUESTS;
    keep = (size_t) (max_requests - 1);
    if (keep > 0) {
        requests = (struct REQUEST *) calloc(keep, sizeof(struct REQUEST));
        if (requests == NULL) {
            stringreply(200, 158, 0, ARG0);
            errorlog("Out of memory while adding a request.");
            return 1;
        }
    }

    delay_signaling();
    seteuid(0);
    reqlockfd = req_lock(ARG0);         /* serialize the whole queue-file cycle */
    snprintf(tempfile, sizeof(tempfile), "%s.%u.temp", ARG0, getpid());
    {
        int tfd = open(tempfile, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        fpout = (tfd >= 0) ? fdopen(tfd, "w") : NULL;
        if (tfd >= 0 && fpout == NULL)
            close(tfd);
    }
    if (fpout == NULL) {
        stringreply(200, 158, 0, tempfile);
        /*reply(200, "!RRequest not added -- can't create file %s.!0", tempfile); */
        errorlog("Can't create file %s while adding a request. Permission problem? Disk full?", tempfile);
        req_unlock(reqlockfd);
        seteuid(oldid);
        enable_signaling();
        free(requests);
        return 1;
    }

    /*
     * (Attempt to) open the request file
     */
    fpin = fopen(ARG0, "r");

/*  if (fpin == NULL && errno != ENOENT) */
    if (fpin == NULL) {
        fclose(fpout);
        unlink(tempfile);
        stringreply(200, 158, 0, ARG0);
        /*reply(200, "!RRequest not added -- can't create file %s.!0", ARG0); */
        errorlog("Can't create file %s while adding a request. Permission problem? Disk full?", ARG0);
        req_unlock(reqlockfd);
        seteuid(oldid);
        enable_signaling();
        free(requests);
        return 1;
    }

    /*
     * Read existing requests into a bounded ring buffer keeping the newest (max_requests - 1) entries.
     */
    while (fgets(line1, sizeof(line1), fpin) != NULL) {
        if (fgets(line2, sizeof(line2), fpin) == NULL)
            break;
        if (keep > 0) {
            size_t slot = total % keep;
            gl_trunc_strcpy(requests[slot].line1, line1, sizeof(requests[slot].line1)); /* GL-56: truncate, do not assert on an oversized request line */
            gl_trunc_strcpy(requests[slot].line2, line2, sizeof(requests[slot].line2)); /* GL-56 */
        }
        total++;
    }

    if (keep > 0 && total > 0) {
        size_t count = (total < keep) ? total : keep;
        size_t start = (total < keep) ? 0 : (total % keep);
        for (x = 0; x < count; x++) {
            size_t slot = (start + x) % keep;
            fputs(requests[slot].line1, fpout);
            fputs(requests[slot].line2, fpout);
        }
    }
    free(requests);

    gl_auto_sprintf(numbuff, "%ld", (long int) time(NULL));
    gl_auto_sprintf(work_buff, "%-24.24s%-24.24s\n", uf.name, numbuff);
    fputs(work_buff, fpout);

    gl_auto_sprintf(work_buff, "%-75.75s\n", requestmade);
    fputs(work_buff, fpout);
    fclose(fpin);
    fclose(fpout);

    unlink(ARG0);
    if (rename(tempfile, ARG0) != 0)
        errorlog("Unable to rename %s to %s: error %d", tempfile, ARG0, errno);
    req_unlock(reqlockfd);
    seteuid(oldid);
    enable_signaling();
    stringreply(200, 159, 0);
    /*reply (200, "!HYour request has been added.!0"); */
    if (logging)
        log_wtmp("REQUEST: \"%s\" \"%.23s\" \"%s\" \"%s\"", requestmade, uf.name, uf.group_user[0], uf.tagline);
    requestlog("%s requested %s", uf.name, requestmade);
    return 0;
}
