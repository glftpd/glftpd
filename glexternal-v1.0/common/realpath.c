#include "config.h"
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <string.h>

char *real_path(const char *pathname, char *result)
{
    struct stat sbuf;
    char curpath[MAXPATHLEN], workpath[MAXPATHLEN], linkpath[MAXPATHLEN], namebuf[MAXPATHLEN], *where, *ptr, *last;
    int len;

    /* check arguments! */


    if (result == NULL)		/* result must not be null! */
	return (NULL);

    if (pathname == NULL) {	/* if pathname is null, there is nothing to do */
	*result = '\0';
	return (NULL);
    }

    snprintf(curpath, sizeof(curpath), "%s", pathname);

    if (*pathname != '/') {
	if (!getcwd(workpath, MAXPATHLEN)) {
	    if (!getcwd(workpath, MAXPATHLEN)) {
		strcpy(result, ".");
		return (NULL);
	    }
	}
    } else
	*workpath = '\0';

    /* curpath is the path we're still resolving      */
    /* linkpath is the path a symbolic link points to */
    /* workpath is the path we've resolved            */

  loop:
    where = curpath;
    while (*where != '\0') {
	if (!strcmp(where, ".")) {
	    where++;
	    continue;
	}
	/* deal with "./" */
	if (!strncmp(where, "./", 2)) {
	    where += 2;
	    continue;
	}
	/* deal with "../" */
	if (!strncmp(where, "../", 3)) {
	    where += 3;
	    ptr = last = workpath;
	    while (*ptr != '\0') {
		if (*ptr == '/')
		    last = ptr;
		ptr++;
	    }
	    *last = '\0';
	    continue;
	}
	ptr = strchr(where, '/');
	if (ptr == (char *) NULL)
	    ptr = where + strlen(where) - 1;
	else
	    *ptr = '\0';

	snprintf(namebuf, sizeof(namebuf), "%s", workpath);
	for (last = namebuf; *last; last++)
	    continue;
	if ((last == namebuf) || (*--last != '/')) {
	    size_t nlen = strlen(namebuf);
	    if (nlen < sizeof(namebuf) - 1)
		snprintf(namebuf + nlen, sizeof(namebuf) - nlen, "/%s", where);
	} else {
	    size_t nlen = strlen(namebuf);
	    if (nlen < sizeof(namebuf) - 1)
		snprintf(namebuf + nlen, sizeof(namebuf) - nlen, "%s", where);
	}

	where = ++ptr;
	if (lstat(namebuf, &sbuf) == -1) {
	    snprintf(result, MAXPATHLEN, "%s", namebuf);
	    return (NULL);
	}
	/* was IFLNK */
	if ((sbuf.st_mode & S_IFMT) == S_IFLNK) {
	    len = readlink(namebuf, linkpath, sizeof(linkpath) - 1);
	    if (len <= 0) {
		snprintf(result, MAXPATHLEN, "%s", namebuf);
		return (NULL);
	    }
	    *(linkpath + len) = '\0';	/* readlink doesn't null-terminate
					 * result */
	    if (*linkpath == '/')
		*workpath = '\0';
	    if (*where) {
		size_t llen = strlen(linkpath);
		if (llen < sizeof(linkpath) - 1)
		    snprintf(linkpath + llen, sizeof(linkpath) - llen, "/%s", where);
	    }
	    snprintf(curpath, sizeof(curpath), "%s", linkpath);
	    goto loop;
	}
	if ((sbuf.st_mode & S_IFDIR) == S_IFDIR) {
	    snprintf(workpath, sizeof(workpath), "%s", namebuf);
	    continue;
	}
	if (*where) {
	    snprintf(result, MAXPATHLEN, "%s", namebuf);
	    return (NULL);	/* path/notadir/morepath */
	} else
	    snprintf(workpath, sizeof(workpath), "%s", namebuf);
    }
    snprintf(result, MAXPATHLEN, "%s", workpath);
    return (result);
}
