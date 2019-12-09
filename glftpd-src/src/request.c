#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <extensions.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h>*/
#include <sys/stat.h>

#include <stdarg.h>




int show_requests(int msgcode)
{
    struct aclmember *entry = NULL;
    char linebuf[BUFSIZ];
    char sent_by[24];
/*    char timebuff[24]; */
/*  	time_t sent_when; */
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
/*    memset(timebuff, '\0', sizeof(timebuff)); */
    while (1) {
        fgets(linebuf, BUFSIZ, fp);
        if (feof(fp))
            break;
        gl_trunc_strcpy(sent_by, linebuf, sizeof(sent_by));
/*      gl_auto_check_strcpy(timebuff, linebuf + 24, sizeof(timebuff));
        sent_when = (time_t) strtoul (timebuff, (char **) NULL, 0); */
        fgets(linebuf, BUFSIZ, fp);
        trim(linebuf);
        linebuf[strlen(linebuf)] = '\0';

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
    char *requester = "", *req = "";
    char tempfile[MAXPATHLEN];
    FILE *fpin, *fpout;
    char line1[BUFSIZ], line2[BUFSIZ];
    char msgbuf[1024];
    int reqfilled, found = 0, gotit = 0, x, i;
    uid_t oldid = geteuid();
    struct REQUEST {
        char line1[50];
        char line2[80];
    } requests[50];

    reqfilled = atoi(arg);

    /*
     * (Attempt to) open the temp file
     */
    if (!getaclentry("requests", &entry) || !ARG0 || !ARG1 || !atoi(ARG1)) {
        stringreply(200, 149, 0);
        /*reply(200, "Requests are disabled."); */
        return 1;
    }
    snprintf(tempfile, sizeof(tempfile), "%s.%u.temp", ARG0, getpid());
    delay_signaling();
    seteuid(0);
    fpout = fopen(tempfile, "w");
    if (fpout == NULL) {
        stringreply(200, 153, 0, tempfile);
        /*reply(200, "!HSystem error - can't create %s! !0", tempfile); */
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
        unlink(tempfile);
        stringreply(200, 154, 0, ARG0);
        /*reply(200, "!HSystem error - can't open %s for reading! !0", ARG0); */
        seteuid(oldid);
        enable_signaling();
        return 1;
    }
    /*
     * Read & write...
     */
    while (found < 50 && fpin) {
        bzero(line1, BUFSIZ);
        bzero(line2, BUFSIZ);

        fgets(line1, BUFSIZ, fpin);
        if (feof(fpin))
            break;
        fgets(line2, BUFSIZ, fpin);
        if (feof(fpin))
            break;

        gl_auto_check_strcpy(requests[found].line1, line1, sizeof(requests[found].line1));
        gl_auto_check_strcpy(requests[found].line2, line2, sizeof(requests[found].line2));

        found++;
    }

    reqfilled--;
    for (x = 0; x < found; x++) {
        if (x != reqfilled) {
            fputs(requests[x].line1, fpout);
            fputs(requests[x].line2, fpout);
        } else {
            gotit++;
            requester = strtok(requests[x].line1, " ");
            req = requests[x].line2;
            stringreply(200, 155, 1, requester);
            /*lreply(200, "Request Found. Notifying %.23s!0", requester); */
            i = strlen(req) - 1;
            req[i] = '\0';
            for (i--; i > 1; i--) {
                if (req[i] == ' ')
                    req[i] = '\0';
                else
                    break;
            }
            stringreply(200, 156, 0);
            /*reply(200, "Thank You For Filling The Request.!0"); */
            if (logging)
                log_wtmp("REQFILLED: \"%s\" \"%.23s\" \"%s\" \"%s\" \"%.23s\"", req, uf.name, uf.group_user[0], uf.tagline, requester);
        }
    }
    reqfilled++;
    if (gotit == 1) {
        gotit = 0;              /* reuse for return code */
        if (strcmp(requester, uf.name) != 0) {  /* don't bother if you fill your own */
            sprintf(msgbuf, "%.23s Your request was filled by %.23s: ", requester, uf.name);
            send_msg(200, msgbuf, 2);
            snprintf(msgbuf, sizeof(msgbuf), "%.23s %s", requester, req);
            send_msg(200, msgbuf, 2);
            sprintf(msgbuf, "%s Please download it asap.", requester);
            send_msg(200, msgbuf, 2);
        }
        requestlog("%s filled: %s, requested by %s", uf.name, req, requester);
    } else {
        gotit = 1;              /* reuse for return code */
        stringreply(200, 157, 0);
        /*reply(200, "Invalid Request!!"); */
    }
    fclose(fpin);
    fclose(fpout);
    unlink(ARG0);
    rename(tempfile, ARG0);
    seteuid(oldid);
    enable_signaling();
    return gotit;
}

int add_request(char *requestmade)
{
    char work_buff[MAXPATHLEN];
    char tempfile[MAXPATHLEN];
    char numbuff[25];
    int found = 0;
    FILE *fpin;
    FILE *fpout;
    char line1[BUFSIZ];
    char line2[BUFSIZ];
    int x;
    int startnum = 0;
    uid_t oldid = geteuid();
    struct aclmember *entry = NULL;

    struct REQUEST {
        char line1[50];
        char line2[80];
    } requests[50];


    if (strlen(requestmade) < 3) {
        stringreply(200, 148, 0);
        /*reply(200, "!RRequest not added, the request is too short.!0"); */
        return 1;
    }

    /*
     * (Attempt to) open the temp file
     */
    if (!getaclentry("requests", &entry) || !ARG0 || !ARG1 || !atoi(ARG1)) {
        stringreply(200, 149, 0);
        /*reply(200, "Requests are disabled."); */
        return 1;
    }
    delay_signaling();
    seteuid(0);
    snprintf(tempfile, sizeof(tempfile), "%s.%u.temp", ARG0, getpid());
    fpout = fopen(tempfile, "w");
    if (fpout == NULL) {
        stringreply(200, 158, 0, tempfile);
        /*reply(200, "!RRequest not added -- can't create file %s.!0", tempfile); */
        errorlog("Can't create file %s while adding a request. Permission problem? Disk full?", tempfile);
        seteuid(oldid);
        enable_signaling();
        return 1;
    }

    /*
     * (Attempt to) open the request file
     */
    fpin = fopen(ARG0, "r");

/*  if (fpin == NULL && errno != ENOENT) */
    if (fpin == NULL) {
        unlink(tempfile);
        stringreply(200, 158, 0, ARG0);
        /*reply(200, "!RRequest not added -- can't create file %s.!0", ARG0); */
        errorlog("Can't create file %s while adding a request. Permission problem? Disk full?", ARG0);
        seteuid(oldid);
        enable_signaling();
        return 1;
    }

    /*
     * Read & write... 
     */
    while (found <= atoi(ARG1) && fpin) {
        bzero(line1, BUFSIZ);
        bzero(line2, BUFSIZ);
        fgets(line1, BUFSIZ, fpin);
        if (feof(fpin))
            break;
        fgets(line2, BUFSIZ, fpin);
        if (feof(fpin))
            break;
        gl_auto_check_strcpy(requests[found].line1, line1, sizeof(requests[found].line1));
        gl_auto_check_strcpy(requests[found].line2, line2, sizeof(requests[found].line2));

        found++;
    }
    if (found == atoi(ARG1))
        startnum = 1;
    if (startnum < 0)
        startnum = 0;

    for (x = startnum; x < found; x++) {
        fputs(requests[x].line1, fpout);
        fputs(requests[x].line2, fpout);
    }

    sprintf(numbuff, "%ld", (long int) time(NULL));
    sprintf(work_buff, "%-24.24s%-24.24s\n", uf.name, numbuff);
    fputs(work_buff, fpout);

    sprintf(work_buff, "%-75.75s\n", requestmade);
    fputs(work_buff, fpout);
    fclose(fpin);
    fclose(fpout);

    unlink(ARG0);
    if (rename(tempfile, ARG0) != 0)
        errorlog("Unable to rename %s to %s: error %d", tempfile, ARG0, errno);
    seteuid(oldid);
    enable_signaling();
    stringreply(200, 159, 0);
    /*reply (200, "!HYour request has been added.!0"); */
    if (logging)
        log_wtmp("REQUEST: \"%s\" \"%.23s\" \"%s\" \"%s\"", requestmade, uf.name, uf.group_user[0], uf.tagline);
    requestlog("%s requested %s", uf.name, requestmade);
    return 0;
}
