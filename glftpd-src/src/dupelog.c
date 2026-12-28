#include <config.h>
#include <userfile.h>
#include <extensions.h>

#include <sys/param.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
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

struct dupelog_node {
    char *word;
    size_t len;
    struct dupelog_node *next;
};

static inline unsigned char dupelog_ascii_tolower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char) (c + ('a' - 'A')) : c;
}

/* Zero-copy ASCII case-insensitive substring check; needle_lower must be lowercased. */
static int dupelog_contains_ci(const char *haystack, const char *needle_lower, size_t needle_len)
{
    unsigned char first_lo, first_hi;
    const unsigned char *p;

    if (needle_len == 0)
        return 1;

    first_lo = (unsigned char) needle_lower[0];
    first_hi = (first_lo >= 'a' && first_lo <= 'z') ? (unsigned char) (first_lo - ('a' - 'A')) : first_lo;

    for (p = (const unsigned char *) haystack; *p != '\0'; p++) {
        if (*p == first_lo || *p == first_hi) {
            size_t i = 1;
            while (i < needle_len && p[i] != '\0' &&
                   dupelog_ascii_tolower(p[i]) == (unsigned char) needle_lower[i]) {
                i++;
            }
            if (i == needle_len)
                return 1;
            if (p[i] == '\0')
                return 0;
        }
    }
    return 0;
}

/* Parse a 6-digit MMDDYY date without mutating input. If require_exact != 0, s[6] must be '\0'. */
static int parse_mmddyy(const char *s, int require_exact, long *out)
{
    int i, mm, dd, yy;
    long val;

    for (i = 0; i < 6; i++) {
        unsigned char c = (unsigned char) s[i];
        if (c < '0' || c > '9')
            return 0;
    }
    if (require_exact && s[6] != '\0')
        return 0;

    mm = (s[0] - '0') * 10 + (s[1] - '0');
    dd = (s[2] - '0') * 10 + (s[3] - '0');
    yy = (s[4] - '0') * 10 + (s[5] - '0');
    if (dd == 0 || dd > 31 || mm == 0 || mm > 12)
        return 0;

    val = dd + mm * 100L + yy * 10000L;
    if (yy > 50)
        val += 19 * 1000000L;
    else
        val += 20 * 1000000L;

    *out = val;
    return 1;
}

static void free_dupelog_list(struct dupelog_node *head, int free_words)
{
    while (head != NULL) {
        struct dupelog_node *next = head->next;
        if (free_words)
            free(head->word);
        free(head);
        head = next;
    }
}

void sitedupe(int msgcode, char *dupename)
{
    struct dupelog_node *search_head = NULL, *search_tail = NULL, *search;
    struct dupelog_node *list_head = NULL, *list_tail = NULL, *list;
    FILE *fp = NULL;
    char searchstr[MAXPATHLEN], *ptr, *saveptr = NULL;
    char dupebuff[MAXPATHLEN], dupefile[MAXPATHLEN];
    char iobuf[16384];
    int totfound = 0, found = 0, listed = 0, max = 20;
    long from = 0, to = 0, current;
    long total = 0L;

    gl_auto_check_strcpy(searchstr, dupename, sizeof(searchstr));
    for (size_t ct = 0; searchstr[ct] != '\0'; ++ct)
        searchstr[ct] = (char) dupelog_ascii_tolower((unsigned char) searchstr[ct]);

    ptr = strtok_r(searchstr, " ", &saveptr);
    while (ptr != NULL) {
        if (strcmp(ptr, "-from") == 0) {
            ptr = strtok_r(NULL, " ", &saveptr);
            if (ptr == NULL) {
                stringreply(msgcode, 359, 1, "-from");
                /*lreply(msgcode, "%s parameter missing", "-from"); */
                goto cleanup;
            }
            if (!parse_mmddyy(ptr, 1, &from)) {
                stringreply(msgcode, 360, 1, "-from");
                /*lreply(msgcode, "%s parameter must be mmddyy", "-from"); */
                goto cleanup;
            }
            ptr = strtok_r(NULL, " ", &saveptr);
            continue;
        } else if (strcmp(ptr, "-to") == 0) {
            ptr = strtok_r(NULL, " ", &saveptr);
            if (ptr == NULL) {
                stringreply(msgcode, 359, 1, "-to");
                /*lreply(msgcode, "%s parameter missing", "-to"); */
                goto cleanup;
            }
            if (!parse_mmddyy(ptr, 1, &to)) {
                stringreply(msgcode, 360, 1, "-to");
                /*lreply(msgcode, "%s parameter must be mmddyy", "-to"); */
                goto cleanup;
            }
            ptr = strtok_r(NULL, " ", &saveptr);
            continue;
        } else if (strcmp(ptr, "-max") == 0) {
            long parsed;
            int all_digits;

            ptr = strtok_r(NULL, " ", &saveptr);
            if (ptr == NULL) {
                stringreply(msgcode, 359, 1, "-max");
                /*lreply(msgcode, "%s parameter missing", "-max"); */
                goto cleanup;
            }
            all_digits = (*ptr != '\0');
            for (size_t i = 0; ptr[i] != '\0'; ++i) {
                unsigned char c = (unsigned char) ptr[i];
                if (c < '0' || c > '9') {
                    all_digits = 0;
                    break;
                }
            }
            if (!all_digits) {
                stringreply(msgcode, 361, 1);
                /*lreply(msgcode, "Incorrect -max parameter"); */
                goto cleanup;
            }
            errno = 0;
            parsed = strtol(ptr, NULL, 10);
            if (errno == ERANGE || parsed > INT_MAX) {
                stringreply(msgcode, 361, 1);
                /*lreply(msgcode, "Incorrect -max parameter"); */
                goto cleanup;
            }
            if (parsed < 1) {
                stringreply(msgcode, 362, 1);
                /*lreply(msgcode, "-max parameter cannot be smaller than 1"); */
                goto cleanup;
            }
            max = (int) parsed;
            ptr = strtok_r(NULL, " ", &saveptr);
            continue;
        }

        search = (struct dupelog_node *) malloc(sizeof(*search));
        if (search == NULL)
            goto cleanup;
        /* searchstr stays valid for the lifetime of sitedupe(); point directly into it. */
        search->word = ptr;
        search->len = strlen(ptr);
        search->next = NULL;
        if (search_tail == NULL)
            search_head = search_tail = search;
        else {
            search_tail->next = search;
            search_tail = search;
        }

        ptr = strtok_r(NULL, " ", &saveptr);
    }

    if (search_head == NULL) {
        stringreply(msgcode, 363, 1);
        /*lreply(msgcode, "Nothing to search for."); */
        goto cleanup;
    }

    gl_auto_check_sprintf(dupefile, sizeof(dupefile), "%s/logs/dupelog", datapath);
    if ((fp = fopen(dupefile, "r")) == NULL) {
        stringreply(msgcode, 364, 1);
        /*lreply(msgcode, "Dupelog file not found."); */
        goto cleanup;
    }
    setvbuf(fp, iobuf, _IOFBF, sizeof(iobuf));

    while (fgets(dupebuff, MAXPATHLEN, fp) != NULL) {
        size_t dlen = strlen(dupebuff);
        while (dlen > 0 && (dupebuff[dlen - 1] == '\n' || dupebuff[dlen - 1] == '\r'))
            dupebuff[--dlen] = '\0';
        if (dlen <= 6)
            continue;           /* short line in dupelog ? */

        found = 1;
        for (search = search_head; search != NULL; search = search->next) {
            if (!dupelog_contains_ci(dupebuff + 7, search->word, search->len)) {
                found = 0;
                break;
            }
        }
        if (found == 1 && (from != 0 || to != 0)) {
            if (!parse_mmddyy(dupebuff, 0, &current)) {
                found = 0;
            } else {
                if (from != 0 && current < from)
                    found = 0;
                if (to != 0 && current > to)
                    found = 0;
            }
        }
        if (found == 1) {
            struct dupelog_node *node;
            size_t tlen;

            (void) trim(dupebuff);
            totfound++;

            tlen = strlen(dupebuff) + 1;
            node = (struct dupelog_node *) malloc(sizeof(*node));
            if (node != NULL) {
                node->word = (char *) malloc(tlen);
                if (node->word != NULL) {
                    memcpy(node->word, dupebuff, tlen);
                    node->len = tlen - 1;
                    node->next = NULL;
                    if (list_tail == NULL)
                        list_head = list_tail = node;
                    else {
                        list_tail->next = node;
                        list_tail = node;
                    }
                    if (listed == max) {
                        struct dupelog_node *old = list_head;
                        list_head = old->next;
                        if (list_head == NULL)
                            list_tail = NULL;
                        free(old->word);
                        free(old);
                    } else {
                        listed++;
                    }
                } else {
                    free(node);
                }
            }
        }
        total++;
    }
    fclose(fp);
    fp = NULL;

    for (list = list_head; list != NULL; list = list->next)
        lreply(msgcode, "%s", list->word);
    stringreply(msgcode, 365, 1, listed, totfound, total);
    /*lreply(msgcode," \n!C%d !cof !C%d !cdupes listed. (!D%ld !ctotal)!0", listed, totfound, total); */

  cleanup:
    if (fp != NULL)
        fclose(fp);
    free_dupelog_list(list_head, 1);
    free_dupelog_list(search_head, 0);
    return;
}
