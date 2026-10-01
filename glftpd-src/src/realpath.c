#include <config.h>

#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <string.h>

#ifndef MAXSYMLINKS
#define MAXSYMLINKS 10
#endif

#include "headers.h"

/*char *real_path(const char *path, char *resolved); */
int symlinkcount = 0;

void gl_readlink(char *source, char *dest, int dest_size)
{
    char sourcebuf[MAXPATHLEN], tempbuf[MAXPATHLEN];
    char *nextpathptr, *ptr;

    memset(dest, 0, dest_size);
    dest[0] = '/';              /*add slash to beginning of dest */
    ptr = source + strlen(source) - 1;  /* position at end */
    if (*ptr == '/')
        *ptr = '\0';            /* remove last slash */
    if (*source == '/')
        source++;               /* skip first slash */
    gl_auto_check_strcpy(sourcebuf, source, sizeof(sourcebuf)); /* copy source to sourcebuf */

    nextpathptr = strchr(sourcebuf, '/');
    if (nextpathptr)            /* more than one component */
        *nextpathptr++ = '\0';  /* separate them and point to next component */

    while (sourcebuf[0]) {      /* while the component isn't null */
        strncat(dest, sourcebuf, dest_size - strlen(dest) - 1); /* append component to dest */
        memset(tempbuf, 0, sizeof(tempbuf));
        if (readlink(dest, tempbuf, sizeof(tempbuf)) <= 0) {    /* dest is a link? - no */
            strncat(dest, "/", dest_size - strlen(dest) - 1);   /* add slash to end of dest */
            if (nextpathptr) {  /* if there is another component */
                //memmove since hte buffers overlap
                memmove(sourcebuf, nextpathptr, strlen(nextpathptr) + 1);       /* put it at the beginning of sourcebuf */
            }
        } else if (tempbuf[0] == '/') { /* if dest is an absolute link */
            symlinkcount++;
            if (symlinkcount > MAXSYMLINKS) {
                strcpy(dest, "/toomanysymlinks");
                return;
            }
            gl_readlink(tempbuf, dest, dest_size);      /* use recursion to resolve tempbuf into dest */
            /*      strncat(dest, "/", dest_size - strlen(dest) - 1); *//* add slash to end of dest */
            if (nextpathptr) {  /* if there is another component */
                /* gl_auto_check_strcpy(sourcebuf, nextpathptr, sizeof(sourcebuf));     *//* put it at the beginning of sourcebuf */
                memmove(sourcebuf, nextpathptr, strlen(nextpathptr) + 1);
            }
        } else {                /* if relative link */
            symlinkcount++;
            /* create new sourcebuf: relativelink/restofsourcebuf */
            if (nextpathptr) {  /* if there is another component, append rest of sourcebuf to tempbuf */
                strncat(tempbuf, "/", sizeof(tempbuf) - strlen(tempbuf) - 1);
                strncat(tempbuf, nextpathptr, sizeof(tempbuf) - strlen(tempbuf) - 1);
            }
            gl_auto_check_strcpy(sourcebuf, tempbuf, sizeof(sourcebuf));        /* replace sourcebuf */
            nextpathptr = sourcebuf;    /* start at the beginning */

            ptr = dest + strlen(dest) - 1;      /* find end of dest */
            while (ptr > dest && *ptr && *ptr != '/')   /* find beginning of component */
                ptr--;
            *++ptr = '\0';      /* erase it, to be replaced by link that's now in sourcebuf */
        }
        if (!nextpathptr || sourcebuf[0] == '\0')
            break;              /* no more components in sourcebuf */
        if (symlinkcount > MAXSYMLINKS) {
            strcpy(dest, "/toomanysymlinks");
            return;
        }

        /* fixes symlink ending with / */
        while ((ptr = strstr(sourcebuf, "//")) != NULL) {
            *ptr = 0;
            //strcat(ptr, ptr + 1);
            // only memmove is allowed to work in overlapping memory
            memmove(ptr, ptr + 1, strlen(ptr + 1) + 1);
        }

        /* now copy next component to tempbuf */
        nextpathptr = strchr(sourcebuf, '/');
        if (nextpathptr)        /* more than one component */
            *nextpathptr++ = '\0';      /* separate them and point to next one */
        /* else only one more component left, so nextpathptr should stay null */

    }                           /* while */
}

char *gl_real_path(const char *pathname, char *result, int sresolv)
{
/* NOTE: size of result should always be >= MAXPATHLEN  !!! */
    const char *ptr = pathname;
    int len;
    char *workptr, *workptr2, *pathptr, tempbuf[MAXPATHLEN];

    symlinkcount = 0;
    /* Add the realpath to whats been given */
    if (ptr[0] == '/') {
        while (*ptr == '/')
            ptr++;
        pathptr = (char *) alloca(strlen(home) + strlen(ptr) + 2);
        attach(pathptr, home, ptr);
    } else {
        pathptr = (char *) alloca(strlen(currentdir) + strlen(ptr) + 2);
        attach(pathptr, currentdir, ptr);
    }

    /* Check if there are any symlinks and if so, resolve them if sresolv is true */
    if (sresolv) {
        gl_readlink(pathptr, tempbuf, sizeof(tempbuf));
        pathptr = tempbuf;
    }

    /* change // to / */
    while ((workptr = strstr(pathptr, "//"))) {
        *workptr = 0;
        /* only memmove is allowed to work in overlapping memory */
        memmove(workptr, workptr + 1, strlen(workptr + 1) + 1);
    }

    /* Remove '/./' and '/../' from the path */
    /* do /./ first, so "./../" goes one up */
    while ((workptr = strstr(pathptr, "/./")) != NULL) {
        *workptr = 0;
        //strcat(workptr, workptr + 2);
        // only memmove is allowed to work in overlapping memory
        memmove(workptr, workptr + 2, strlen(workptr + 2) + 1);
    }
    while ((workptr = strstr(pathptr, "/../")) != NULL) {
        *workptr = 0;           /* remove the first / from /../ */
        workptr += 3;
        workptr2 = strrchr(pathptr, '/');
        len = strlen(home);
        if (workptr2 == NULL || /* couldn't find a slash - replace from the beginning */
            workptr2 < pathptr + len)   /* we're outside of homedir */
            workptr2 = pathptr + len;
        if (workptr > workptr2) {       /* stuff to copy is further down the buffer */
            //strcpy(workptr2, workptr);        /* same-buffer copy */
            // only memmove is allowed to work in overlapping memory
            memmove(workptr2, workptr, strlen(workptr) + 1);
        }
    }

    workptr = pathptr + strlen(pathptr) - 1;    /* position at the end */
    while (workptr > pathptr && *workptr == '/')
        *workptr-- = '\0';      /* remove trailing slashes */

    gl_strcpy(result, pathptr, MAXPATHLEN);
    return (result);
}
