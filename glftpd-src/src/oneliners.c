#include <config.h>
#include <userfile.h>
#include <extensions.h>
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#include "headers.h"

static void oneliner_sanitize(struct oneliner *o)
{
    o->uname[sizeof(o->uname) - 1] = '\0';
    o->gname[sizeof(o->gname) - 1] = '\0';
    o->tagline[sizeof(o->tagline) - 1] = '\0';
    o->message[sizeof(o->message) - 1] = '\0';
}

int show_oneliners(int msgcode)
{
    FILE *file;
    struct aclmember *entry = NULL;
    struct aclcookie *cookie = NULL;
    struct oneliner onel;
    struct stat st;
    struct tm *tmptr;
    char onelinerpath[MAXPATHLEN], tempbuf[BUFSIZ];
    off_t rec_size = (off_t) sizeof(struct oneliner);
    off_t total_recs, start_rec, i;
    int max_show;

    /* No oneliners entry in the conf */
    if (!getaclentry("oneliners", &entry) || !ARG0 || (max_show = atoi(ARG0)) <= 0) {
        stringreply(msgcode, 573, 1);
        /*reply(200, "Oneliners are turned off, sorry."); */
        return 0;
    }

    /* Check if we have the cookie in the mem, if not read it */
    if (!(getacookie("onel.body", &cookie) && COOKIE[0])) {
        readcookies("onel.body");
        if (!(getacookie("onel.body", &cookie) && COOKIE[0]))
            return 0;
    }

    gl_auto_check_sprintf(onelinerpath, sizeof(onelinerpath), "%s/logs/oneliners.log", datapath);

    if ((file = fopen(onelinerpath, "rb")) == NULL)
        return (0);

    if (fstat(fileno(file), &st) != 0) {
        fclose(file);
        return 0;
    }
    total_recs = (st.st_size > 0) ? (st.st_size / rec_size) : 0;
    start_rec = (total_recs > (off_t) max_show) ? (total_recs - (off_t) max_show) : 0;
    if (start_rec > 0 && fseeko(file, start_rec * rec_size, SEEK_SET) != 0) {
        fclose(file);
        return 0;
    }

    cc.cookie_count = 0;
    for (i = start_rec; i < total_recs; i++) {
        if (fread(&onel, sizeof(struct oneliner), 1, file) < 1) {
            break;
        }
        oneliner_sanitize(&onel);

        {
            time_t tmp = onel.timestamp;
            struct tm tm_buf;
            tmptr = localtime_r(&tmp, &tm_buf);
            if (!tmptr) {
                memset(&tm_buf, 0, sizeof(tm_buf));
                tmptr = &tm_buf;
            }
            cc.cookie_count++;

            /* Fill the cookie_temp's for the output */
            gl_auto_check_strcpy(cc.cookie_temp1, onel.uname, sizeof(cc.cookie_temp1));
            gl_auto_check_strcpy(cc.cookie_temp2, onel.gname, sizeof(cc.cookie_temp2));
            gl_auto_check_strcpy(cc.cookie_temp3, onel.tagline, sizeof(cc.cookie_temp3));
            gl_auto_check_sprintf(cc.cookie_temp4, sizeof(cc.cookie_temp4), "%02d", tmptr->tm_mday);
            gl_auto_check_sprintf(cc.cookie_temp5, sizeof(cc.cookie_temp5), "%02d", tmptr->tm_mon + 1);
            gl_auto_check_sprintf(cc.cookie_temp6, sizeof(cc.cookie_temp6), "%04d", tmptr->tm_year + 1900);
            gl_auto_check_strcpy(cc.cookie_temp7, onel.message, sizeof(cc.cookie_temp7));
        }

        /* Read/parse the cookie and output it */
        cookiefmt(msgcode, COOKIE, tempbuf, sizeof(tempbuf), NULL);
        lreply(msgcode, "%s", tempbuf);
    }
    fclose(file);
    return (cc.cookie_count);
}

int add_oneliner(char *oneliner)
{
    FILE *file;
    struct aclmember *entry = NULL;
    struct oneliner onel;
    char onelinerpath[MAXPATHLEN];
    uid_t oldid = geteuid();

    /* No oneliners entry in the conf */
    if (!getaclentry("oneliners", &entry) || !ARG0 || atoi(ARG0) <= 0) {
        stringreply(200, 573, 0);
        /*reply(200, "Oneliners are turned off, sorry."); */
        return 1;
    }

    gl_auto_check_sprintf(onelinerpath, sizeof(onelinerpath), "%s/logs/oneliners.log", datapath);

    /* fill the onel struct */
    memset(&onel, 0, sizeof(onel));
    gl_auto_check_strcpy(onel.uname, uf.name, sizeof(onel.uname));
    gl_auto_check_strcpy(onel.gname, uf.group_user[0], sizeof(onel.gname));
    gl_auto_check_strcpy(onel.tagline, uf.tagline, sizeof(onel.tagline));
    onel.timestamp = time(NULL);
    gl_trunc_strcpy(onel.message, oneliner, sizeof(onel.message));

    /* go to root, write the new info's to the file */
    delay_signaling();
    seteuid(0);
    {
        int ofd = open(onelinerpath, O_CREAT | O_WRONLY | O_APPEND, 0644);
        file = (ofd >= 0) ? fdopen(ofd, "ab") : NULL;
        if (ofd >= 0 && file == NULL)
            close(ofd);
    }
    if (file == NULL)
        goto end;
    fwrite(&onel, sizeof(struct oneliner), 1, file);
    fflush(file);
    fclose(file);

    if (strlen(oneliner) >= sizeof(onel.message)) {
        stringreply(200, 576, 0, (unsigned int) (sizeof(onel.message) - 1));
        /*reply(200, "!HYour oneliner was too long! Only the first %u characters were added.!0", siz); */
    } else {
        stringreply(200, 577, 0);
        /*reply(200, "!HYour oneliner has been added.!0"); */
    }

  end:
    seteuid(oldid);
    enable_signaling();
    return 0;
}
