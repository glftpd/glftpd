/*  THE FOLLOWING FUCTIONS ALL ACCESS THE PASSWD FILE ITSELF AND NOT
    WHAT WAS ALLOCATED IN MEMORY WITH PWIO.C
*/

#include <config.h>
#include <pwd.h>
#include <sys/types.h>
#include <stdio.h>
#include <string.h>

#define	SBUFSIZ	64
#define	NFIELDS	7

extern char pwdpath[MAXPATHLEN];
static FILE *pwdfp;
static char pwdbuf[BUFSIZ];
static char *pwdfields[NFIELDS];
static struct passwd pwent;

int setpwent(void);

/*
 * sgetpwent - convert a string to a (struct passwd)
 *
 * sgetpwent() parses a string into the parts required for a password
 * structure.  Strict checking is made for the UID and GID fields and
 * presence of the correct number of colons.  Any failing tests result
 * in a NULL pointer being returned.
 *
 * NOTE: This function uses hard-coded string scanning functions for
 *	performance reasons.  I am going to come up with some conditional
 *	compilation glarp to improve on this in the future.
 */

struct passwd *sgetpwent(buf)
char *buf;
{
    register int i;
    register char *cp;
    char *ep;
    char **fields;
    char *buffer;
    struct passwd *pwd;
    /*
     * Get my pointers all set up.
     */
    {
	fields = pwdfields;
	buffer = pwdbuf;
	pwd = &pwent;
    }
    /*
     * Copy the string to a static buffer so the pointers into
     * the password structure remain valid.
     */
    strncpy(buffer, buf, BUFSIZ);
    pwdbuf[BUFSIZ - 1] = '\0';
    /*
     * Save a pointer to the start of each colon separated
     * field.  The fields are converted into NUL terminated strings.
     */
    for (cp = buffer, i = 0; i < NFIELDS && cp; i++) {
	fields[i] = cp;
	while (*cp && *cp != ':')
	    ++cp;

	if (*cp)
	    *cp++ = '\0';
	else
	    cp = 0;
    }
    /*
     * There must be exactly NFIELDS colon separated fields or
     * the entry is invalid.  Also, the UID and GID must be non-blank.
     */
    if (i != NFIELDS || *fields[2] == '\0' || *fields[3] == '\0') {
	return 0;
    }
    /*
     * Each of the fields is converted the appropriate data type
     * and the result assigned to the password structure.  If the
     * UID or GID does not convert to an integer value, a NULL
     * pointer is returned.
     */
    pwd->pw_name = fields[0];
    pwd->pw_passwd = fields[1];
    if (fields[2][0] == '\0' || ((pwd->pw_uid = strtol(fields[2], &ep, 10)) == 0 && *ep)) {
	return 0;
    }
    if (fields[3][0] == '\0' || ((pwd->pw_gid = strtol(fields[3], &ep, 10)) == 0 && *ep)) {
	return 0;
    }
    pwd->pw_gecos = fields[4];
    pwd->pw_dir = fields[5];
    pwd->pw_shell = fields[6];
    return (pwd);
}


/*
 * fgetpwent - get a password file entry from a stream
 *
 * fgetpwent() reads the next line from a password file formatted stream
 * and returns a pointer to the password structure for that line.
*/
struct passwd *fgetpwent(fp)
FILE *fp;
{
    char buf[BUFSIZ];

    if (fgets(buf, BUFSIZ, fp) != (char *) 0) {
	buf[strlen(buf) - 1] = '\0';
	return (sgetpwent(buf));
    }
    return 0;
}

/*
 * endpwent - close a password file
 *
 * endpwent() closes the password file if open.  if autoshadowing is
 * enabled the system must also end access to the shadow files since
 * the user is probably unaware it was ever accessed.
 */
int endpwent()
{
    if (pwdfp)
	if (fclose(pwdfp))
	    return -1;
    pwdfp = 0;
    return 0;
}

/*
 * getpwent - get a password entry from the password file
 *
 * getpwent() opens the password file, if not already opened, and reads
 * a single entry.  NULL is returned if any errors are encountered reading
 * the password file.
 */
struct passwd *getpwent()
{
    if (!pwdfp) {
	(void) setpwent();
	if (!pwdfp)
	    return 0;
    }
    return fgetpwent(pwdfp);
}

/*
 * getpwuid - locate the password entry for a given UID
 *
 */
struct passwd *getpwuid(uid)
uid_t uid;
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

/*
 * getpwnam - locate the password entry for a given name
*/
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

/*
 * setpwent - open the password file
 */
int setpwent(void)
{
    if (!pwdfp) {
	if (!(pwdfp = fopen(pwdpath, "r")))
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


/*
 * putpwent - Output a (struct passwd) in character format
 *
 *	putpwent() writes out a (struct passwd) in the format it appears
 *	in in flat ASCII files.
 *
 *	(Author: Dr. Micheal Newberry)
 */
int putpwent(p, f)
struct passwd *p;
FILE *f;
{
    int status;

    status = fprintf(f, "%s:%s", p->pw_name, p->pw_passwd) == EOF;
    status |= fprintf(f, ":%d:%d:%s", p->pw_uid, p->pw_gid, p->pw_gecos) == EOF;
    status |= fprintf(f, ":%s:%s\n", p->pw_dir, p->pw_shell) == EOF;
    return status;
}
