#include <config.h>

#include <sys/types.h>
#include <sys/wait.h>
#include <stdarg.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <sys/time.h>
#include <time.h>
#include <sys/resource.h>

#include "headers.h"

#define _PATH_DEVNULL  "/dev/null"
/* 
 * Special version of popen which avoids call to shell.  This insures noone
 * may create a pipe to a hidden program as a side effect of a list or dir
 * command. 
 */


static int *pids;
static int fds;
#define MAX_ARGV 100
#define MAX_GARGV 1000

/* This seems to be unused 
//SIG_DFL for sigchl is IGNORE !!!!, so here is my own handler
static void sigchld_handler(int val) {
	val=0;
//	signal(SIGCHLD, sigchld_handler);
//#ifdef WNOHANG
	while (waitpid(-1, NULL, WNOHANG) > 0) {}
//#endif
} */




FILE *glftpd_args_popen(const char *command, char **args)
{
    FILE *volatile iop;
    int pdes[2], pid, i;
    struct rlimit rlp;


    /* Update the section environement for scripts */
    load_environ(0);

    rlp.rlim_cur = rlp.rlim_max = RLIM_INFINITY;
    if (getrlimit(RLIMIT_NOFILE, &rlp))
        return (NULL);
    fds = rlp.rlim_cur;

    if (!pids) {
        if ((pids = (int *) malloc((u_int) (fds * sizeof(int)))) == NULL)
            return (NULL);
        memset((void *) pids, 0, fds * sizeof(int));
    }
    if (pipe(pdes) < 0)
        return (NULL);

//#ifdef SIGCHLD
//    signal(SIGCHLD, sigchld_handler);
//#endif
    iop = NULL;
    switch (pid = vfork()) {
    case -1:                   /* error */
        close(pdes[0]);
        close(pdes[1]);
        goto pfree;
        /* NOTREACHED */
    case 0:                    /* child */
        if (pdes[1] != 1) {

            close(1);
            close(2);

            dup2(pdes[1], 1);
            dup2(pdes[1], 2);   //output stderr into normal output

            //now that we duped it we can close it
            close(pdes[1]);
        }
        close(pdes[0]);

        //close all but 1,2
        for (i = 3; i < fds; i++)
            close(i);
        close(0);

        i = geteuid();
        delay_signaling();      /* we can't allow any signals while euid==0: kinch */
        seteuid(0);
        setgid(getegid());
        setuid(i);
        enable_signaling();     /* we can allow signals once again: kinch */
        execv(command, args);
        _exit(1);
    }
    iop = fdopen(pdes[0], "r");
    close(pdes[1]);
    pids[fileno(iop)] = pid;
  pfree:
    return (iop);
}

//arg0 is autofixed
FILE *glftpd_popen(const char *command, int count, ...)
{
    char *args[count + 2], **argp;      // arg0 + count + NULL termination
    va_list ap;
    int i;

    argp = args;
    args[0] = strdup(command);
    argp++;

    va_start(ap, count);

    for (i = count; i--; argp++)
        *argp = va_arg(ap, char *);

    *argp = NULL;
    va_end(ap);

    FILE *res = NULL;
    res = glftpd_args_popen(command, args);

    free(args[0]);

    return res;
}

//even command is parsed, count can be 0
//glftpd_tokenize_popen("/bin/sh -c /bin/test.sh 1 2 3",0); is ok
//all params are tokenized
FILE *glftpd_tokenize_popen(char *command, int count, ...)
{
    FILE *ret;
    char *args[MAX_ARGV];
    char *ptr;
    char *st;
    char tmpline[2000];
    char *line;
    va_list ap;
    int i, cnt = 0;

    va_start(ap, count);

    for (i = -1; i < count; i++) {
        if (i == -1) {
            line = command;
        } else {
            line = va_arg(ap, char *);
        }

//errorlog("line %s",line);

        gl_auto_check_strcpy(tmpline, line, sizeof(tmpline));
        st = tmpline;
        while ((ptr = strtok(st, " \t")) != NULL) {
            st = NULL;
            if (cnt == MAX_ARGV - 1) {
                break;
            }
//errorlog("ptr %s",ptr);

            args[cnt] = strdup(ptr);
            cnt++;
        }
    }
    args[cnt] = NULL;

    va_end(ap);

    ret = glftpd_args_popen(args[0], args);

    for (i = 0; i < cnt; i++) {
        free(args[i]);
    }
    return ret;
}

int ftpd_pclose(FILE *iop)
{
    register int fdes;
    int pid;
    sigset_t sig, omask;
    int stat_loc;

    /* pclose returns -1 if stream is not associated with a `popened'
     * command, or, if already `pclosed'. */
    if (pids == 0 || pids[fdes = fileno(iop)] == 0)
        return (-1);
    fclose(iop);
    sigemptyset(&sig);
    sigaddset(&sig, SIGINT);
    sigaddset(&sig, SIGQUIT);
    sigaddset(&sig, SIGHUP);
    sigprocmask(SIG_BLOCK, &sig, &omask);

    while ((pid = wait(&stat_loc)) != pids[fdes] && pid != -1);
    pids[fdes] = 0;
//#ifdef SIGCHLD
//    signal(SIGCHLD, SIG_IGN);
//#endif
    sigprocmask(SIG_SETMASK, &omask, (sigset_t *) NULL);
    if (pid == -1) {
        return -1;
    }

    if (!WIFEXITED(stat_loc)) {
        return -1;
    }

    return WEXITSTATUS(stat_loc);
}
