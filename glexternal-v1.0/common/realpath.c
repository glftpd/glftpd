#include "config.h"
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <string.h>

char *
real_path(const char *pathname, char *result)
{
    struct stat sbuf;
    char curpath[MAXPATHLEN],
      workpath[MAXPATHLEN],
      linkpath[MAXPATHLEN],
      namebuf[MAXPATHLEN],
     *where,
     *ptr,
     *last;
    int len;

    /* check arguments! */

  
    if (result == NULL) /* result must not be null! */
      return(NULL);

    if(pathname == NULL){ /* if pathname is null, there is nothing to do */
      *result = '\0'; 
      return(NULL);
    }

    strncpy(curpath, pathname, sizeof(curpath));

    if (*pathname != '/') {
	if (!getcwd(workpath,MAXPATHLEN)) {
	        if (!getcwd(workpath,MAXPATHLEN)) {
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
        if (ptr == (char *)NULL)
            ptr = where + strlen(where) - 1;
        else
            *ptr = '\0';

        strcpy(namebuf, workpath);
        for (last = namebuf; *last; last++)
            continue;
        if ((last == namebuf) || (*--last != '/'))
            strcat(namebuf, "/");
        strcat(namebuf, where);

        where = ++ptr;
        if (lstat(namebuf, &sbuf) == -1) {
            strcpy(result, namebuf);
            return (NULL);
        }
		/* was IFLNK */
        if ((sbuf.st_mode & S_IFMT) == S_IFLNK) {
            len = readlink(namebuf, linkpath, MAXPATHLEN);
            if (len == 0) {
                strcpy(result, namebuf);
                return (NULL);
            }
            *(linkpath + len) = '\0';   /* readlink doesn't null-terminate
                                         * result */
            if (*linkpath == '/')
                *workpath = '\0';
            if (*where) {
                strcat(linkpath, "/");
                strcat(linkpath, where);
            }
            strcpy(curpath, linkpath);
            goto loop;
        }
        if ((sbuf.st_mode & S_IFDIR) == S_IFDIR) {
            strcpy(workpath, namebuf);
            continue;
        }
        if (*where) {
            strcpy(result, namebuf);
            return (NULL);      /* path/notadir/morepath */
        } else
            strcpy(workpath, namebuf);
    }
    strcpy(result, workpath);
    return (result);
}
















