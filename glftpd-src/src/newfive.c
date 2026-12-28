#include <config.h>
#include <userfile.h>
#include <extensions.h>
#include <dirlog.h>
#include <stdio.h>
#include <limits.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <ctype.h>

#include "headers.h"


char dhmbuf[20];

void slocate(int msgcode, char *string);

void hms_format(time_t dirtime)
{
    time_t timenow = time(NULL) + zonecorr;
    time_t difftime;
    int days = 0;
    int hours = 0;
    int minutes = 0;
    int seconds = 0;

    difftime = timenow - dirtime;

    if (difftime > 0) {
        time_t d = difftime / 86400;
        days = (d > INT_MAX) ? INT_MAX : (int) d;
        difftime %= 86400;
        hours = (int) (difftime / 3600);
        difftime %= 3600;
        minutes = (int) (difftime / 60);
        seconds = (int) (difftime % 60);
    } else if (difftime < INT_MIN) {
        seconds = INT_MIN;
    } else {
        seconds = (int) difftime;
    }

    if (days != 0)
        gl_auto_sprintf(dhmbuf, "%2dd %2dh", days, hours);
    else if (hours != 0)
        gl_auto_sprintf(dhmbuf, "%2dh %2dm", hours, minutes);
    else
        gl_auto_sprintf(dhmbuf, "%2dm %2ds", minutes, seconds);
}

int cwdx(char *UNUSED(reqdir), char *numtimes)
{
    struct dirlog npath;
    struct dirlog chunk_buf[DIRLOG_SCAN_CHUNK];
    struct dirlog_rev_scanner scan;
    int howmany;
    FILE *file;
    char dirlog[MAXPATHLEN];

    howmany = atoi(numtimes);
    gl_auto_check_sprintf(dirlog, sizeof(dirlog), "%s/logs/dirlog", datapath);
    if ((file = fopen(dirlog, "rb")) == NULL) {
        stringreply(550, 257, 0);
        /*reply(550, "!GError opening dirlog database. Contact SITEOP.!0"); */
        errorlog("Error opening dirlog database for user %s.", uf.name);
        return 1;
    }
    if (dirlog_rev_init(&scan, file, chunk_buf, DIRLOG_SCAN_CHUNK) != 0)
        goto bad;
    while (howmany) {
        if (dirlog_rev_next(&scan, &npath, NULL) != 1)
            goto bad;
        if (check_dirlog_struct(&npath) != 0)
            goto bad;
        if (npath.status == 3 || npath.status == 1)
            continue;
        if (!check_gpath(npath.dirname) || !check_home(npath.dirname))
            continue;
        howmany--;
    }
    fclose(file);
    return cwd(strip_homedir(npath.dirname));
  bad:
    fclose(file);
    stringreply(550, 258, 0);
    /*reply(550, "!GError obtaining directory match.!0"); */
    return 1;
}

#define SLOCATE_FAST_TERMS 64

static inline unsigned char slocate_ascii_tolower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char) (c + ('a' - 'A')) : c;
}

/* Zero-copy ASCII case-insensitive substring check; needle_lower must be lowercased. */
static int slocate_contains_ci(const char *haystack, const char *needle_lower, size_t needle_len)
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
                   slocate_ascii_tolower(p[i]) == (unsigned char) needle_lower[i]) {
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

void slocate(int msgcode, char *string)
{
    int shown = 0;
    char terms_buf[MAXPATHLEN + 2];
    const char *terms[SLOCATE_FAST_TERMS];
    size_t term_lens[SLOCATE_FAST_TERMS];
    size_t nterms = 0;
    const char *extra_terms = NULL;
    char tempbuf3[BUFSIZ];
    struct dirlog chunk_buf[DIRLOG_SCAN_CHUNK];
    char dirlog[MAXPATHLEN];
    FILE *file;
    size_t nread;

    gl_auto_check_sprintf(dirlog, sizeof(dirlog), "%s/logs/dirlog", datapath);
    if ((file = fopen(dirlog, "rb")) == NULL)
        return;

    stringreply(msgcode, 259, 1, string);
    /*lreply(msgcode, "!A(Values displayed after dir names are Files/Megs/Age)!0
       !HDoing case-insensitive search for '!C%s!H':!0", string ); */

    /* Pre-parse and lowercase search terms once before scanning dirlog.
     * Pack tokens NUL-separated in terms_buf (terminated by an extra '\0')
     * so even queries with >SLOCATE_FAST_TERMS tokens never truncate. */
    {
        const unsigned char *src = (const unsigned char *) (string ? string : "");
        char *dst = terms_buf;
        char *dst_end = terms_buf + MAXPATHLEN;

        while (*src != '\0' && dst < dst_end) {
            while (*src == ' ')
                src++;
            if (*src == '\0')
                break;

            char *tok_start = dst;
            while (*src != '\0' && *src != ' ' && dst < dst_end)
                *dst++ = (char) slocate_ascii_tolower(*src++);
            *dst++ = '\0';

            if (nterms < SLOCATE_FAST_TERMS) {
                terms[nterms] = tok_start;
                term_lens[nterms] = (size_t) (dst - tok_start - 1);
                nterms++;
            } else if (extra_terms == NULL) {
                extra_terms = tok_start;
            }
        }
        *dst = '\0';
    }

    while ((nread = fread(chunk_buf, sizeof(struct dirlog), DIRLOG_SCAN_CHUNK, file)) > 0) {
        size_t idx;

        for (idx = 0; idx < nread; idx++) {
            struct dirlog *npath = &chunk_buf[idx];
            size_t t;
            int matched = 1;

            if (check_dirlog_struct(npath) != 0) {
                errorlog("logs/dirlog seems damaged; skipping malformed record in slocate()");
                continue;
            }
            if (npath->status == 3)
                continue;

            for (t = 0; t < nterms; t++) {
                if (!slocate_contains_ci(npath->dirname, terms[t], term_lens[t])) {
                    matched = 0;
                    break;
                }
            }
            if (matched && extra_terms != NULL) {
                const char *et;
                for (et = extra_terms; *et != '\0'; et += strlen(et) + 1) {
                    if (!slocate_contains_ci(npath->dirname, et, strlen(et))) {
                        matched = 0;
                        break;
                    }
                }
            }
            if (!matched)
                continue;

            if (!check_home(npath->dirname) || !check_gpath(npath->dirname))
                continue;

            hms_format(npath->uptime);

            if (npath->status == 1)
                gl_auto_strcpy(tempbuf3, "!f*NUKED*");
            else if (npath->files == 0)
                gl_auto_strcpy(tempbuf3, "!b=Empty=");
            else {
                trim(dhmbuf);
                gl_auto_sprintf(tempbuf3, "!C(!E%dF!C/!E%.1fM!C/!E%s!C)", npath->files, (double) (npath->bytes / 1024000.0L), dhmbuf);
            }
            shown++;
            stringreply(msgcode, 260, 1, strip_homedir(npath->dirname), tempbuf3);
            /*lreply(msgcode, "!H%s %s!0", strip_homedir(npath->dirname), tempbuf3); */
        }
    }
    fclose(file);
    stringreply(msgcode, 261, 0, shown, shown > 1 ? "ies" : "y");
    /*reply(msgcode, " \n!C%d!H director%s found.!0", shown, shown > 1 ? "ies" : "y"); */
}

char *strip_homedir(char *path)
{
    char *thedir;
    struct passwd *p;
    size_t len;

    thedir = path;
    p = (struct passwd *) pw_locate(uf.name);
    if (p == NULL || p->pw_dir == NULL)
        return thedir;
    len = strlen(p->pw_dir);
    if ((len > 1 || *p->pw_dir != '/') &&
        strncmp(p->pw_dir, thedir, len) == 0 &&
        (p->pw_dir[len - 1] == '/' || thedir[len] == '/' || thedir[len] == '\0'))
        thedir += len;          /* if homedir is '/' we don't want to strip it */
    if (thedir[0] == '\0')
        return "/\0";
    return thedir;
}

void show_newx(int msgcode, char *reqdir, char *numtimes)
{
    struct aclcookie *cookie = NULL;
    char tempbuf[20], tempbuf2[BUFSIZ];
    int howmany;
    FILE *file;
    char currentfull[MAXPATHLEN];
    char dirlog[MAXPATHLEN], *direct;
    struct dirlog npath;
    struct dirlog chunk_buf[DIRLOG_SCAN_CHUNK];
    struct dirlog_rev_scanner scan;
    struct passwd *p;
    size_t direct_len;

    if (reqdir) {
        if (reqdir[0] == '.' && reqdir[1] == '\0') {
            gl_auto_check_sprintf(currentfull, MAXPATHLEN, "%s/", currentdir);
            direct = currentfull;
        } else
            direct = reqdir;
    } else {
        p = (struct passwd *) pw_locate(uf.name);
        direct = (p != NULL && p->pw_dir != NULL) ? p->pw_dir : "/";
    }
    direct_len = strlen(direct);
    howmany = atoi(numtimes);
    if (howmany < 1)
        howmany = 10;

    gl_auto_check_sprintf(dirlog, sizeof(dirlog), "%s/logs/dirlog", datapath);
    if ((file = fopen(dirlog, "rb")) == NULL)
        return;
    if (dirlog_rev_init(&scan, file, chunk_buf, DIRLOG_SCAN_CHUNK) != 0) {
        fclose(file);
        return;
    }
    cc.cookie_count = 1;
    while (cc.cookie_count <= howmany) {
        if (dirlog_rev_next(&scan, &npath, NULL) != 1)
            break;
        if (check_dirlog_struct(&npath) != 0) {
            errorlog("logs/dirlog seems damaged; skipping malformed record in show_newx()");
            continue;
        }
        if ((npath.status == 3) || (npath.status == 1)) {
            continue;
        }
        if (strncasecmp(npath.dirname, direct, direct_len) != 0) {
            continue;
        }
        if (check_gpath(npath.dirname) == 0)
            continue;
        if (npath.bytes > 1073741824)   /* if more than a gig */
            gl_auto_sprintf(tempbuf, "%3.3fG", (double) (npath.bytes / 1073741824.0L));
        else
            gl_auto_sprintf(tempbuf, "%3.1fM", (double) (npath.bytes / 1048576.0L));
        trim(tempbuf);
        hms_format(npath.uptime);
        gl_auto_check_strcpy(cc.cookie_temp5, dhmbuf, sizeof(cc.cookie_temp5));

        gl_auto_check_strcpy(cc.cookie_temp4, (char *) getuser(npath.uploader), sizeof(cc.cookie_temp4));

        /* If dir is empty, print Empty instead of 0/0.0  */
        if (npath.files == 0)
            gl_auto_strcpy(cc.cookie_temp3, "   =Empty= ");
        else
            gl_auto_sprintf(cc.cookie_temp3, "%3dF%7.7s", npath.files, tempbuf);

        gl_auto_check_strcpy(cc.cookie_temp1, npath.dirname, sizeof(cc.cookie_temp1));
        if (strrchr(npath.dirname, '/') == NULL)
            gl_auto_check_strcpy(cc.cookie_temp2, npath.dirname, sizeof(cc.cookie_temp2));
        else
            gl_auto_check_strcpy(cc.cookie_temp2, strrchr(npath.dirname, '/') + sizeof(char), sizeof(cc.cookie_temp2));
        while (getacookie("new.body", &cookie) && COOKIE[0]) {
            cookiefmt(msgcode, COOKIE, tempbuf2, sizeof(tempbuf2), NULL);
            lreply(msgcode, "%s", tempbuf2);
        }
        cc.cookie_count++;
    }
    fclose(file);
    return;
}
