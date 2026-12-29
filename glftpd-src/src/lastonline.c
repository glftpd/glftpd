#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <readme.h>

#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>



int connection_lost = 0;
int connection_timeout = 0;
int connection_adduser = 0;
int connection_nuked = 0;

static void lastonlog_sanitize(struct lastonlog *l)
{
    l->uname[sizeof(l->uname) - 1] = '\0';
    l->gname[sizeof(l->gname) - 1] = '\0';
    l->tagline[sizeof(l->tagline) - 1] = '\0';
    l->stats[sizeof(l->stats) - 1] = '\0';
}


void add_lastonline(void)
{
    FILE *file;
    struct aclmember *entry = NULL;
    struct lastonlog log;
    char lastonlogpath[MAXPATHLEN];
    char workbuff[7];
    uid_t oldid = geteuid();

    /* no lastonline entry in the conf */
    if (getaclentry("lastonline", &entry) == NULL || ARG0 == NULL)
        return;

    /* do not log timed out connections if argument 3 is 1 */
    /* and do not log idle connections if argument 3 is 2 */
    if (ARG0 && atoi(ARG0) > 0 && !ul_this_call && !dl_this_call && !connection_adduser && !connection_nuked) {
        if ((atoi(ARG0) == 2) || (atoi(ARG0) == 1 && connection_timeout))
            return;
    }

    gl_auto_check_sprintf(lastonlogpath, sizeof(lastonlogpath), "%s/logs/laston.log", datapath);

    /* make the string for the stats entry */
    bzero(workbuff, sizeof(workbuff));
    if (ul_this_call)
        strcat(workbuff, "U");  /* User uploaded */
    else
        strcat(workbuff, "-");
    if (dl_this_call)
        strcat(workbuff, "D");  /* User downloaded */
    else
        strcat(workbuff, "-");
    if (connection_lost)
        strcat(workbuff, "L");  /* User lost connection */
    else
        strcat(workbuff, "-");
    if (connection_timeout)
        strcat(workbuff, "T");  /* User timed out */
    else
        strcat(workbuff, "-");
    if (connection_adduser)
        strcat(workbuff, "A");  /* User added another user */
    else
        strcat(workbuff, "-");

    //interestingly enough, log.stats only has 6 bytes and nuke info doesnt actually fit in there and never did... oops
    /*if (connection_nuked)
       strcat(workbuff, "N");  // User nuked atleast one dir
       else
       strcat(workbuff, "-"); */

    /* fill the log struct */
    memset(&log, 0, sizeof(log));
    gl_auto_check_strcpy(log.uname, uf.name, sizeof(log.uname));
    gl_auto_check_strcpy(log.gname, uf.group_user[0], sizeof(log.gname));
    gl_auto_check_strcpy(log.tagline, uf.tagline, sizeof(log.tagline));
    log.logon = logintime;
    log.logoff = time(NULL);
    log.logoff += zonecorr;
    log.upload = ulbytes_this_call;
    log.download = dlbytes_this_call;
    gl_auto_check_strcpy(log.stats, workbuff, sizeof(log.stats));

    /* go to root, write the new info's to the file */
    delay_signaling();
    seteuid(0);
    {
        int lfd = open(lastonlogpath, O_CREAT | O_WRONLY | O_APPEND, 0644);
        file = (lfd >= 0) ? fdopen(lfd, "ab") : NULL;
        if (lfd >= 0 && file == NULL)
            close(lfd);
    }
    if (file == NULL)
        goto end;
    fwrite(&log, sizeof(struct lastonlog), 1, file);
    fflush(file);
    fclose(file);

  end:
    seteuid(oldid);
    enable_signaling();
    return;
}

int show_lastonline(int msgcode, char *args)
{
    FILE *file;
    struct aclmember *entry = NULL;
    struct aclcookie *cookie = NULL;
    struct lastonlog log;
    struct stat st;
    off_t rec_size = (off_t) sizeof(struct lastonlog);
    off_t pos;
    struct tm *ptr;
    char lastonlogpath[MAXPATHLEN];
    char timeon[20], timeoff[20];
    char tmpargs[MAXPATHLEN], *tmpptr = NULL, *gname = NULL, *uname = NULL, *type = NULL;
    int show_num = 0, shown = 1;

    if (!getaclentry("lastonline", &entry) || !ARG0) {
        stringreply(msgcode, 570, 1);
        /*lreply(msgcode, "!GLastOnline Not Available!0"); */
        return 0;
    }

    gl_trunc_strcpy(tmpargs, args ? args : "", sizeof(tmpargs));
    tmpptr = strtok(tmpargs, " ");
    while (tmpptr != NULL) {
        if (!show_num && is_numeric(tmpptr))
            show_num = atoi(tmpptr);
        else if (uname == NULL && *tmpptr == '-')
            uname = tmpptr + 1;
        else if (gname == NULL && *tmpptr == '=')
            gname = tmpptr + 1;
        else if (type == NULL)
            type = tmpptr + 1;
        tmpptr = strtok(NULL, " ");
    }

    if (!(getacookie("laston.body", &cookie) && COOKIE[0])) {
        readcookies("laston.body");
        if (!(getacookie("laston.body", &cookie) && COOKIE[0]))
            return 0;
    }

    if (show_num <= 0) {
        if (ARG1)
            show_num = atoi(ARG1);
        else
            show_num = 10;
    }
    gl_auto_check_sprintf(lastonlogpath, sizeof(lastonlogpath), "%s/logs/laston.log", datapath);

    if ((file = fopen(lastonlogpath, "rb")) == NULL) {
        stringreply(msgcode, 570, 1);
        /*lreply(msgcode, "!GLastOnline Not Available!0"); */
        return 0;
    }
    if (fstat(fileno(file), &st) != 0) {
        fclose(file);
        return 0;
    }
    pos = (st.st_size > 0) ? (st.st_size / rec_size) : 0;
    for (; pos > 0 && shown <= show_num; pos--) {
        char message[BUFSIZ];

        if (fseeko(file, (pos - 1) * rec_size, SEEK_SET) != 0)
            break;
        if (fread(&log, sizeof(struct lastonlog), 1, file) < 1)
            break;
        lastonlog_sanitize(&log);

        /* match diff options if needed */
        if (uname != NULL && strcmp(log.uname, uname))
            continue;
        if (gname != NULL && strcmp(log.gname, gname))
            continue;
        if (type != NULL && strchr(log.stats, *type) == NULL)
            continue;
        {
            time_t tmp = log.logon;
            struct tm tm_buf;
            ptr = localtime_r(&tmp, &tm_buf);
            if (ptr)
                strftime(timeon, 10, "%H:%M", ptr);
            else
                snprintf(timeon, sizeof(timeon), "--:--");
        }
        {
            time_t tmp = log.logoff;
            struct tm tm_buf;
            ptr = localtime_r(&tmp, &tm_buf);
            if (ptr)
                strftime(timeoff, 10, "%H:%M", ptr);
            else
                snprintf(timeoff, sizeof(timeoff), "--:--");
        }

        gl_auto_strcpy(cc.cookie_temp1, log.uname);
        gl_auto_strcpy(cc.cookie_temp2, log.gname);
        gl_auto_strcpy(cc.cookie_temp3, log.tagline);
        gl_auto_strcpy(cc.cookie_temp4, timeon);
        gl_auto_strcpy(cc.cookie_temp5, timeoff);
        gl_auto_sprintf(cc.cookie_temp6, "%u", log.upload);
        gl_auto_sprintf(cc.cookie_temp7, "%u", log.download);
        gl_auto_strcpy(cc.cookie_temp8, log.stats);

        cookiefmt(msgcode, COOKIE, message, sizeof(message), NULL);
        lreply(msgcode, "%s", message);
        shown++;
    }
    fclose(file);
    return (shown);
}
