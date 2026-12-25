#include <config.h>
#include "headers.h"
#include <sys/types.h>
#include <stdio.h>
#include <string.h>


#define	SBUFSIZ	64
#define	NFIELDS	7



static FILE *pwdfp;
static char pwdbuf[BUFSIZ];
static char *pwdfields[NFIELDS];
static struct passwd pwent;


struct passwd *sgetpwent(char *buf)
{
    register int i;
    register char *cp;
    char *ep;
    char **fields;
    char *buffer;
    struct passwd *pwd;
    {
        fields = pwdfields;
        buffer = pwdbuf;
        pwd = &pwent;
    }

    memset(pwdfields, 0, sizeof(pwdfields));

    gl_strcpy(buffer, buf, BUFSIZ);
    for (cp = buffer, i = 0; i < NFIELDS && cp; i++) {
        fields[i] = cp;
        while (*cp && *cp != ':')
            ++cp;

        if (*cp)
            *cp++ = '\0';
        else
            cp = 0;
    }
    if (i != NFIELDS || *fields[2] == '\0' || *fields[3] == '\0') {
        return 0;
    }
    pwd->pw_name = fields[0];
    pwd->pw_passwd = fields[1];
    {
        long parsed_uid, parsed_gid;
        if (fields[2][0] == '\0')
            return 0;
        parsed_uid = strtol(fields[2], &ep, 10);
        if (*ep != '\0' || parsed_uid < 0 || parsed_uid > 65535L)
            return 0;
        pwd->pw_uid = (ushort) parsed_uid;

        if (fields[3][0] == '\0')
            return 0;
        parsed_gid = strtol(fields[3], &ep, 10);
        if (*ep != '\0' || parsed_gid < 0 || parsed_gid > 65535L)
            return 0;
        pwd->pw_gid = (ushort) parsed_gid;
    }
    pwd->pw_gecos = fields[4];
    pwd->pw_dir = fields[5];
    i = strlen(pwd->pw_dir);
    if (i > 1 && pwd->pw_dir[i - 1] == '/')
        pwd->pw_dir[i - 1] = '\0';      /* truncate trailing / */
    pwd->pw_shell = fields[6];
    return (pwd);
}


struct passwd *fgetpwent(FILE *fp)
{
    char buf[BUFSIZ];

    if (fgets(buf, BUFSIZ, fp) != (char *) 0) {
        size_t len = strlen(buf);
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
            buf[--len] = '\0';
        return (sgetpwent(buf));
    }
    return 0;
}

int endpwent()
{
    if (pwdfp)
        if (fclose(pwdfp))
            return -1;
    pwdfp = 0;
    return 0;
}

struct passwd *getpwent()
{
    if (!pwdfp) {
        (void) setpwent();
        if (!pwdfp)
            return 0;
    }
    return fgetpwent(pwdfp);
}

struct passwd *getpwuid(uid_t uid)
{
    struct passwd *pwd;

    (void) setpwent();
    if (!pwdfp)
        return 0;

    while ((pwd = getpwent()))
        if (pwd->pw_uid == uid)
            break;

    return pwd;
}

struct passwd *getpwnam(const char *name)
{
    struct passwd *pwd;

    (void) setpwent();
    if (!pwdfp)
        return 0;

    while ((pwd = getpwent())) {
        if (strcmp(pwd->pw_name, name) == 0)
            break;
    }
    return pwd;
}

int setpwent()
{
    if (!pwdfp) {
        if (!(pwdfp = fopen(pwd_path, "r")))
            return -1;
    } else {
        if (fseek(pwdfp, 0L, 0) != 0) {
            fclose(pwdfp);
            pwdfp = 0;
            return -1;
        }
    }
    return 0;
}


int putpwent(struct passwd *p, FILE *f)
{
    int status;

    status = fprintf(f, "%s:%s", p->pw_name, p->pw_passwd) == EOF;
    status |= fprintf(f, ":%d:%d:%s", p->pw_uid, p->pw_gid, p->pw_gecos) == EOF;
    status |= fprintf(f, ":%s:%s\n", p->pw_dir, p->pw_shell) == EOF;
    return status;
}
