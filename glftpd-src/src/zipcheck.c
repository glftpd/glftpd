#include <config.h>
#include <pwd.h>
#include <userfile.h>
#include <extensions.h>

#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <ctype.h>


extern void reply(int n, char *fmt, ...);
extern void lreply(int n, char *fmt, ...);
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern int compare(char* wildcard, char* filename, int csens);
extern FILE *glftpd_popen(char *argv0, char *argv1, char *argv2, char *argv3, char *argv4);
extern int ftpd_pclose(FILE * iop);
extern void perror_reply( int code, char *string );
extern void errorlog(char *fmt, ...);

extern uid_t userid;
extern gid_t groupid;

int check_file(char *name, unsigned long lcrc) {
    struct aclmember *entry = NULL;
    struct stat st;
    char *actfilename, *actscript = NULL;
    char buf[BUFSIZ];
    char pathname[MAXPATHLEN];
    char *strptr, scrc[10];
    int sys_retval = 0;
    FILE *cmdf;

    if ((actfilename = strrchr(name, '/')) == NULL)
    	actfilename = name;
    else
    	++actfilename;

    while (getaclentry("post_check", &entry) && ARG0) {
	if (ARG1 == NULL || compare(ARG1, name, 1)) { /* match current dir */
	  actscript = strrchr(ARG0, '/') + 1;
	  break;;
	}
    }
    if (actscript == NULL || stat(ARG0, &st) != 0) /* zipscript not found */
	return 0;
    strncpy(pathname, name, sizeof(pathname));
    strptr = strrchr(pathname, '/');
    if (strptr)
      strptr[0] = '\0';

    sprintf(scrc, "%08lX", lcrc);
    cmdf = glftpd_popen(ARG0, actscript, actfilename, pathname, scrc);
    if (!cmdf) {
	errorlog("Unable to execute post_check script '%s'", ARG0);
        return 0;
    } else {
        while (fgets(buf, sizeof buf, cmdf)) {
            int len = strlen(buf);
            if (len>0 && buf[len-1]=='\n')
                buf[--len] = '\0';
            lreply(226, "%s", buf);
        }
        sys_retval = ftpd_pclose(cmdf);
    }
return (sys_retval);
}

