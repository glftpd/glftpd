#include <config.h>
#include "headers.h"
#include <stdio.h>
#include <string.h>

#define	NFIELDS	4
#define	MAXMEM	1024



static char grpbuf[4 * BUFSIZ];
static char *grpfields[NFIELDS];
static FILE *grpfp;
static char *grpfile = grp_path;
static struct gl_group grent;

static int setgrent(void);
struct gl_group *getgroupid(int gid);
struct gl_group *fgetgrent(FILE * fp);
static struct gl_group *getgrent(void);

char *fgetsx(char *buf, int cnt, FILE * f)
{
    char *cp = buf;
    char *ep;

    while (cnt > 0) {
        if (fgets(cp, cnt, f) == 0) {
            if (cp == buf)
                return 0;
            else
                break;
        }

        if ((ep = (void *) strrchr(cp, '\\')) && *(ep + 1) == '\n') {
            if ((cnt -= ep - cp) > 0)
                *(cp = ep) = '\0';
        } else
            break;
    }
    return buf;
}

int fputsx(char *s, FILE * stream)
{
    int i;

    for (i = 0; *s; i++, s++) {
        if (putc(*s, stream) == EOF)
            return EOF;

        if (i > (BUFSIZ - 5)) {
            if (putc('\\', stream) == EOF || putc('\n', stream) == EOF)
                return EOF;

            i = 0;
        }
    }
    return 0;
}

struct gl_group *sgetgrent(char *buf)
{
    int i;
    char *cp;

    gl_auto_check_strcpy(grpbuf, buf, sizeof(grpbuf));

    if ((cp = (void *) strrchr(grpbuf, '\n')))
        *cp = '\0';

    memset(grpfields, 0, sizeof(grpfields));

    for (cp = grpbuf, i = 0; i < NFIELDS && cp; i++) {
        grpfields[i] = cp;
        if ((cp = (void *) strchr(cp, ':')))
            *cp++ = 0;
    }
    if (i != NFIELDS || *grpfields[2] == '\0')
        return 0;
    grent.gr_name = grpfields[0];
    grent.gr_passwd = grpfields[1];
    grent.gr_gid = atoi(grpfields[2]);
    grent.gr_slots = atoi(grpfields[3]);
    return (&grent);
}

int putgrent(struct gl_group *g, FILE * f)
{
    char buf[BUFSIZ * 4];

    if (!g || !f)
        return -1;

    if (!g->gr_slots)
        snprintf(buf, sizeof(buf), "%s:%s:%d:\n", g->gr_name, g->gr_passwd, g->gr_gid);
    else
        snprintf(buf, sizeof(buf), "%s:%s:%d:%d\n", g->gr_name, g->gr_passwd, g->gr_gid, g->gr_slots);


    if (fputsx(buf, f) == EOF || ferror(f))
        return -1;

    return 0;
}

struct gl_group *getgroupid(int gid)
{
    struct gl_group *grp;

    if (setgrent())
        return 0;
    /*
     * Search for an entry which matches the GID.  Return the
     * entry when a match is found.
     */
    while ((grp = (struct gl_group *) getgrent())) {
        if (grp->gr_gid == (gid_t) gid)
            break;
    }
    return grp;
}

int setgrent()
{
    if (!grpfp) {
        if (!(grpfp = fopen(grpfile, "r")))
            return -1;
    } else {
        if (fseek(grpfp, 0L, 0) != 0)
            return -1;
    }
    return 0;
}


struct gl_group *getgrent()
{
    if (!grpfp && setgrent())
        return 0;
    return fgetgrent(grpfp);
}

struct gl_group *fgetgrent(FILE * fp)
{
    char buf[BUFSIZ * 4];
    char *cp;

    if (fgetsx(buf, sizeof(buf), fp) != (char *) 0) {
        if ((cp = (char *) strchr(buf, '\n')))
            *cp = '\0';
        return (sgetgrent(buf));
    }
    return 0;
}
