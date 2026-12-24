#include <config.h>
#include <userfile.h>
#include <extensions.h>
#include <sys/param.h>
#include <errno.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/time.h>
#include <time.h>
/*#include <sys/fcntl.h>*/
#include <sys/stat.h>
#include <sys/types.h>

#include "headers.h"

/* GL-55: nukelog records are used as C strings; a corrupt or truncated log can
 * hold non-NUL-terminated fields that over-read when copied/compared. Force-
 * terminate each string field after every read (well-formed records already are). */
static void nukelog_sanitize(struct nukelog *n)
{
    n->nuker[sizeof(n->nuker) - 1] = '\0';
    n->unnuker[sizeof(n->unnuker) - 1] = '\0';
    n->nukee[sizeof(n->nukee) - 1] = '\0';
    n->reason[sizeof(n->reason) - 1] = '\0';
    n->dirname[sizeof(n->dirname) - 1] = '\0';
}


void nukelog_update(char *nuker, char *nukee, int mult, float bytes, char *nukedir, char *reason)
{
    struct nukelog nukelog;
    char dirlog[MAXPATHLEN];
    FILE *fpout;
    uid_t oldid = geteuid();

    /* Clear out structure */
    bzero(&nukelog, sizeof(struct nukelog));

    /* File structure */
    nukelog.nuketime = time(NULL) + zonecorr;
    gl_trunc_strcpy(nukelog.dirname, nukedir, sizeof(nukelog.dirname));
    gl_trunc_strcpy(nukelog.reason, reason, sizeof(nukelog.reason));
    gl_trunc_strcpy(nukelog.nuker, nuker, sizeof(nukelog.nuker));
    gl_trunc_strcpy(nukelog.nukee, nukee, sizeof(nukelog.nukee));
    nukelog.bytes = bytes;
    nukelog.mult = mult;


    gl_auto_check_sprintf(dirlog, sizeof(dirlog), "%s/logs/nukelog", datapath);
    delay_signaling();
    seteuid(0);
    {
        int nfd = open(dirlog, O_CREAT | O_WRONLY | O_APPEND, 0644);
        fpout = (nfd >= 0) ? fdopen(nfd, "ab") : NULL;
        if (nfd >= 0 && fpout == NULL)
            close(nfd);
    }
    if (fpout == NULL) {
        goto end;
    }
    fwrite(&nukelog, sizeof(struct nukelog), 1, fpout);
    fflush(fpout);
    fclose(fpout);
  end:
    seteuid(oldid);
    enable_signaling();
    return;
}


void nukelog_edit(char *dirpath_full, char *unnuker, char *reason)
{
    FILE *file;
    struct stat st;
    struct nukelog nukelog;
    long pos;
    char nukelogpath[MAXPATHLEN];
    uid_t oldid = geteuid();
    char dirpath[255];

    gl_trunc_strcpy(dirpath, dirpath_full, sizeof(dirpath));

    gl_auto_check_sprintf(nukelogpath, sizeof(nukelogpath), "%s/logs/nukelog", datapath);
    delay_signaling();
    seteuid(0);
    file = fopen(nukelogpath, "r+b");
    if (file == NULL)
        goto end;
    stat(nukelogpath, &st);
    pos = (st.st_size / sizeof(struct nukelog));
    fseek(file, 0L, SEEK_END);
    for (; pos; pos--) {
        fseek(file, -(sizeof(struct nukelog)), SEEK_CUR);
        if (fread(&nukelog, sizeof(struct nukelog), 1, file) < 1)
            break;
        nukelog_sanitize(&nukelog);      /* GL-55 */
        fseek(file, -(sizeof(struct nukelog)), SEEK_CUR);
        if (strcmp(nukelog.dirname, dirpath) != 0)
            continue;
        else {
            nukelog.status = 1;
            gl_trunc_strcpy(nukelog.unnuker, unnuker, sizeof(nukelog.unnuker));
            gl_trunc_strcpy(nukelog.reason, reason, sizeof(nukelog.reason));
            nukelog.nuketime = time(NULL) + zonecorr;
            fwrite(&nukelog, sizeof(struct nukelog), 1, file);
            fflush(file);
        }
    }
    fclose(file);
  end:
    seteuid(oldid);
    enable_signaling();
    return;
}

void list_nukes(int msgcode, char *numtimes)
{
    struct nukelog npath;
    struct aclcookie *cookie = NULL;
    char tempbuf2[255];
    char dirlog[MAXPATHLEN];
    int howmany;
    FILE *file;

    cc.cookie_count = 1;
    howmany = atoi(numtimes);
    if (howmany < 1)
        howmany = 10;

    gl_auto_check_sprintf(dirlog, sizeof(dirlog), "%s/logs/nukelog", datapath);
    if ((file = fopen(dirlog, "rb")) == NULL)
        return;
    fseek(file, 0L, SEEK_END);
    while (cc.cookie_count <= howmany) {
        if (fseek(file, -(sizeof(struct nukelog)), SEEK_CUR) != 0)
            break;
        if (fread(&npath, sizeof(struct nukelog), 1, file) < 1)
            break;
        else {
            nukelog_sanitize(&npath);    /* GL-55 */
            fseek(file, -(sizeof(struct nukelog)), SEEK_CUR);
        }
        if (npath.status != 0)
            continue;

        hms_format(npath.nuketime);
        gl_auto_check_strcpy(cc.cookie_temp6, dhmbuf, sizeof(cc.cookie_temp6));
        gl_auto_check_strcpy(cc.cookie_temp5, npath.reason, sizeof(cc.cookie_temp5));
        gl_auto_check_strcpy(cc.cookie_temp4, npath.nukee, sizeof(cc.cookie_temp4));
        gl_auto_check_strcpy(cc.cookie_temp7, npath.nuker, sizeof(cc.cookie_temp7));
        gl_auto_check_strcpy(cc.cookie_temp2, npath.dirname, sizeof(cc.cookie_temp2));
        if (strrchr(npath.dirname, '/') == NULL)
            gl_auto_check_strcpy(cc.cookie_temp1, npath.dirname, sizeof(cc.cookie_temp1));
        else
            gl_auto_check_strcpy(cc.cookie_temp1, strrchr(npath.dirname, '/') + sizeof(char), sizeof(cc.cookie_temp1));

        gl_auto_sprintf(cc.cookie_temp3, "%2dx%5.1fM", npath.mult, (float) npath.bytes);
        while (getacookie("nukes.body", &cookie) && COOKIE[0]) {
            cookiefmt(msgcode, COOKIE, tempbuf2, sizeof(tempbuf2), NULL);
            lreply(msgcode, "%s", tempbuf2);
        }
        cc.cookie_count++;
    }
    fclose(file);
    return;
}

void list_unnukes(int msgcode, char *numtimes)
{
    struct nukelog npath;
    struct aclcookie *cookie = NULL;
    char tempbuf2[255];
    int howmany;
    char dirlog[MAXPATHLEN];
    FILE *file;

    cc.cookie_count = 1;
    howmany = atoi(numtimes);
    if (howmany < 1)
        howmany = 10;

    gl_auto_check_sprintf(dirlog, sizeof(dirlog), "%s/logs/nukelog", datapath);
    if ((file = fopen(dirlog, "rb")) == NULL)
        return;
    fseek(file, 0L, SEEK_END);
    while (cc.cookie_count <= howmany) {
        if (fseek(file, -(sizeof(struct nukelog)), SEEK_CUR) != 0)
            break;
        if (fread(&npath, sizeof(struct nukelog), 1, file) < 1)
            break;
        else {
            nukelog_sanitize(&npath);    /* GL-55 */
            fseek(file, -(sizeof(struct nukelog)), SEEK_CUR);
        }
        if (npath.status != 1)
            continue;
        hms_format(npath.nuketime);
        gl_auto_check_strcpy(cc.cookie_temp6, dhmbuf, sizeof(cc.cookie_temp6));
        gl_auto_check_strcpy(cc.cookie_temp2, npath.dirname, sizeof(cc.cookie_temp2));
        gl_auto_check_strcpy(cc.cookie_temp7, npath.nuker, sizeof(cc.cookie_temp7));
        gl_auto_check_strcpy(cc.cookie_temp4, npath.nukee, sizeof(cc.cookie_temp4));
        gl_auto_check_strcpy(cc.cookie_temp5, npath.reason, sizeof(cc.cookie_temp5));
        if (strrchr(npath.dirname, '/') == NULL)
            gl_auto_check_strcpy(cc.cookie_temp1, npath.dirname, sizeof(cc.cookie_temp1));
        else
            gl_auto_check_strcpy(cc.cookie_temp1, strrchr(npath.dirname, '/') + sizeof(char), sizeof(cc.cookie_temp1));

        gl_auto_sprintf(cc.cookie_temp3, "%2dx%5.1fM", npath.mult, (float) npath.bytes);
        while (getacookie("unnukes.body", &cookie) && COOKIE[0]) {
            cookiefmt(msgcode, COOKIE, tempbuf2, sizeof(tempbuf2), NULL);
            lreply(msgcode, "%s", tempbuf2);
        }
        cc.cookie_count++;
    }
    fclose(file);
    return;
}
