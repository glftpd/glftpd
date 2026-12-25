#include <config.h>
#include <userfile.h>
#include <extensions.h>

#include <sys/param.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/file.h>
/*#include <sys/fcntl.h> */
#include <sys/stat.h>
/*#include <getopt.h>*/
#include <ctype.h>

#include "headers.h"

void dupelog(char *logdir)
{
    FILE *fdes;
    char frame_buf[64], dnbuff[MAXPATHLEN], dupelog[MAXPATHLEN];
    struct tm *ptr;
    time_t timenow = time(NULL);
    uid_t oldid = geteuid();

    timenow += zonecorr;
    {
        struct tm tm_buf;
        ptr = localtime_r(&timenow, &tm_buf);
        if (ptr)
            strftime(frame_buf, 64, "%m%d%y", ptr);
        else
            snprintf(frame_buf, sizeof(frame_buf), "000000");
    }

    if (strrchr(logdir, '/') != (char *) NULL)
        snprintf(dnbuff, sizeof(dnbuff), "%s %s\n", frame_buf, strrchr(logdir, '/') + 1);
    else
        snprintf(dnbuff, sizeof(dnbuff), "%s %s\n", frame_buf, logdir);

    gl_auto_check_sprintf(dupelog, sizeof(dupelog), "%s/logs/dupelog", datapath);
    delay_signaling();
    seteuid(0);
    {
        int dfd = open(dupelog, O_CREAT | O_WRONLY | O_APPEND, 0644);
        fdes = (dfd >= 0) ? fdopen(dfd, "a") : NULL;
        if (dfd >= 0 && fdes == NULL)
            close(dfd);
    }
/* added if (fdes) cuz it might crash..?? wout it ...
   it crashed for someone if dupelog didn't exist and i can't see
   any other problems in here */
    if (fdes) {
        fwrite(dnbuff, 1, strlen(dnbuff), fdes);
        fclose(fdes);
    }
    seteuid(oldid);
    enable_signaling();
}

void sitedupe(int msgcode, char *dupename)
{
    struct searches {
        char *word;
        struct searches *next;
    };
    struct searches *search_head, *search = NULL, *list_head, *list;
    FILE *fp;
    char searchstr[MAXPATHLEN], work_buff[MAXPATHLEN], *ptr;
    char dupebuff[MAXPATHLEN], dupefile[MAXPATHLEN];
    int totfound = 0, found = 0, listed = 0, max = 20;
    long from = 0, to = 0, current;
    int yy, mm, dd;
    int hasnum = 1;
    long total = 0L;

    gl_auto_check_strcpy(searchstr, dupename, sizeof(searchstr));
    for (int ct = 0; searchstr[ct]; ++ct)
        searchstr[ct] = tolower(searchstr[ct]);

    ptr = strtok(searchstr, " ");
    search_head = NULL;
    while (ptr != NULL) {
        if (strcmp(ptr, "-from") == 0) {
            ptr = strtok(NULL, " ");
            if (ptr == NULL) {
                stringreply(msgcode, 359, 1, "-from");
                /*lreply(msgcode, "%s parameter missing", "-from"); */
                return;
            }
            hasnum = 1;
            for (int i = 0; ptr[i]; ++i)
                if (!isdigit(ptr[i]))
                    hasnum = 0;

            if (strlen(ptr) != 6)
                hasnum = 0;

            if (hasnum != 0) {
                yy = atoi(ptr + 4);
                ptr[4] = '\0';
                dd = atoi(ptr + 2);
                ptr[2] = '\0';
                mm = atoi(ptr);
                if ((dd == 0) || (dd > 31) || (mm == 0) || (mm > 12)) {
                    hasnum = 0;
                }
            }

            if (hasnum == 0) {
                stringreply(msgcode, 360, 1, "-from");
                /*lreply(msgcode, "%s parameter must be mmddyy", "-from"); */
                return;
            }
            from = dd + mm * 100 + yy * 10000;
            if (yy > 50)
                from = from + 19 * 1000000;
            else
                from = from + 20 * 1000000;
            ptr = strtok(NULL, " ");
            continue;
        } else if (strcmp(ptr, "-to") == 0) {
            ptr = strtok(NULL, " ");
            if (ptr == NULL) {
                stringreply(msgcode, 359, 1, "-to");
                /*lreply(msgcode, "%s parameter missing", "-to"); */
                return;
            }
            hasnum = 1;
            for (int i = 0; ptr[i]; ++i)
                if (!isdigit(ptr[i]))
                    hasnum = 0;
            if (ptr[6])
                hasnum = 0;
            yy = atoi(ptr + 4);
            ptr[4] = '\0';
            dd = atoi(ptr + 2);
            ptr[2] = '\0';
            mm = atoi(ptr);
            if ((dd == 0) || (dd > 31) || (mm == 0) || (mm > 12)) {
                hasnum = 0;
            }
            if (hasnum == 0) {
                stringreply(msgcode, 360, 1, "-to");
                /*lreply(msgcode, "%s parameter must be mmddyy", "-to"); */
                return;
            }
            to = dd + mm * 100 + yy * 10000;
            if (yy > 50)
                to = to + 19 * 1000000;
            else
                to = to + 20 * 1000000;
            ptr = strtok(NULL, " ");
            continue;
        } else if (strcmp(ptr, "-max") == 0) {
            ptr = strtok(NULL, " ");
            if (ptr == NULL) {
                stringreply(msgcode, 359, 1, "-max");
                /*lreply(msgcode, "%s parameter missing", "-max"); */
                return;
            }
            hasnum = 1;
            for (int i = 0; ptr[i]; ++i)
                if (!isdigit(ptr[i]))
                    hasnum = 0;
            if (hasnum) {
                max = atoi(ptr);
            } else {
                stringreply(msgcode, 361, 1);
                /*lreply(msgcode, "Incorrect -max parameter"); */
                return;
            }
            if (max < 1) {
                stringreply(msgcode, 362, 1);
                /*lreply(msgcode, "-max parameter cannot be smaller than 1"); */
                return;
            }
            ptr = strtok(NULL, " ");
            continue;
        }

        if (search_head == NULL) {
            search_head = (struct searches *) malloc(sizeof(struct searches));
            search = search_head;
        } else {
            search->next = (struct searches *) malloc(sizeof(struct searches));
            search = search->next;
        }
        search->next = NULL;
        search->word = (char *) malloc((strlen(ptr) + 1) * sizeof(char));
        strcpy(search->word, ptr);

        ptr = strtok(NULL, " ");
    }

    if (search_head == NULL) {
        stringreply(msgcode, 363, 1);
        /*lreply(msgcode, "Nothing to search for."); */
        return;
    }

    gl_auto_check_sprintf(dupefile, sizeof(dupefile), "%s/logs/dupelog", datapath);
    if ((fp = fopen(dupefile, "r")) == NULL) {
        stringreply(msgcode, 364, 1);
        /*lreply(msgcode, "Dupelog file not found."); */
        return;
    }

    list_head = NULL;
    while (fgets(dupebuff, MAXPATHLEN, fp) != NULL) {
        size_t dlen = strlen(dupebuff);
        while (dlen > 0 && (dupebuff[dlen - 1] == '\n' || dupebuff[dlen - 1] == '\r'))
            dupebuff[--dlen] = '\0';
        if (dlen <= 6)
            continue;           /* short line in dupelog ? */

        {
            size_t ct;
            for (ct = 0; ct < dlen; ++ct)
                work_buff[ct] = tolower((unsigned char) dupebuff[ct]);
            work_buff[ct] = '\0';
        }

        ptr = work_buff;
        search = search_head;
        found = 1;
        while (search != NULL) {
            if (strstr(work_buff + 7, search->word) == NULL)
                found = 0;
            search = search->next;
        }
        if (((found == 1) && (from != 0)) || (to != 0)) {
            work_buff[6] = '\0';
            hasnum = 1;
            for (int i = 0; i < 6; i++)
                if (!isdigit(ptr[i]))
                    hasnum = 0;
            yy = atoi(ptr + 4);
            ptr[4] = '\0';
            dd = atoi(ptr + 2);
            ptr[2] = '\0';
            mm = atoi(ptr);
            if ((dd == 0) || (dd > 31) || (mm == 0) || (mm > 12)) {
                hasnum = 0;
            }
            if (hasnum == 0) {
                found = 0;
            } else {
                current = dd + mm * 100 + yy * 10000;
                if (yy > 50)
                    current = current + 19 * 1000000;
                else
                    current = current + 20 * 1000000;
                if (from != 0) {
                    if (current < from)
                        found = 0;
                }
                if (to != 0 && current > to)
                    found = 0;
            }
        }
        if (found == 1) {
            (void) trim(dupebuff);
            totfound++;

            list = list_head;
            if (list_head == NULL) {
                list_head = (struct searches *) malloc(sizeof(struct searches));
                list = list_head;
            } else {
                while (list->next != NULL)
                    list = list->next;
                list->next = (struct searches *) malloc(sizeof(struct searches));
                list = list->next;
            }
            list->next = NULL;
            {
                size_t dlen = strlen(dupebuff) + 1;
                list->word = (char *) malloc(dlen);
                if (list->word)
                    memcpy(list->word, dupebuff, dlen);
            }
            if (listed == max) {
                list = list_head;
                list_head = list->next;
                free(list->word);
                free(list);
            } else
                listed++;
        }
        total++;
    }
    fclose(fp);
    list = list_head;
    while (list_head != NULL) {
        list_head = list->next;
        lreply(msgcode, "%s", list->word);
        free(list->word);
        free(list);
        list = list_head;
    }
    stringreply(msgcode, 365, 1, listed, totfound, total);
    /*lreply(msgcode," \n!C%d !cof !C%d !cdupes listed. (!D%ld !ctotal)!0", listed, totfound, total); */

    search = search_head;
    while (search_head != NULL) {
        search_head = search->next;
        free(search->word);
        free(search);
        search = search_head;
    }

    return;
}
