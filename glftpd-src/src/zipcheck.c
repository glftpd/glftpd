#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <extensions.h>

#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <ctype.h>

int check_file(char *name, uint32_t lcrc, int interactive, enum ZIPCHECK_STATUS status)
{
    struct aclmember *entry = NULL;
    struct stat st;
    char *actfilename, *actscript = NULL;
    char buf[BUFSIZ];
    char pathname[MAXPATHLEN];
    char *strptr, scrc[10], sstatus[10];
    int sys_retval = 0;
    FILE *cmdf;

    if ((actfilename = strrchr(name, '/')) == NULL)
        actfilename = name;
    else
        ++actfilename;

    while (getaclentry("post_check", &entry) && ARG0) {
        if (ARG1 == NULL || compare(ARG1, name, 1)) {   /* match current dir */
            actscript = strrchr(ARG0, '/') + 1;
            break;;
        }
    }
    if (actscript == NULL || stat(ARG0, &st) != 0)      /* zipscript not found */
        return 0;
    gl_auto_check_strcpy(pathname, name, sizeof(pathname));
    strptr = strrchr(pathname, '/');
    if (strptr)
        strptr[0] = '\0';

    gl_auto_check_sprintf(scrc, 10, "%08" PRIX32, lcrc);
    gl_auto_check_sprintf(sstatus, 10, "%d", (int) status);
    cmdf = glftpd_popen(ARG0, 4, actfilename, pathname, scrc, sstatus);
    if (!cmdf) {
        errorlog("Unable to execute post_check script '%s'", ARG0);
        return 0;
    } else {
        while (fgets(buf, sizeof buf, cmdf)) {
            int len = strlen(buf);
            if (len > 0 && buf[len - 1] == '\n')
                buf[--len] = '\0';
            if (interactive) {
                lreply(226, "%s", buf);
            }
        }
        sys_retval = ftpd_pclose(cmdf);
    }
    return (sys_retval);
}
