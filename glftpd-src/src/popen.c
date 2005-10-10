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

#define _PATH_DEVNULL  "/dev/null"
/* 
 * Special version of popen which avoids call to shell.  This insures noone
 * may create a pipe to a hidden program as a side effect of a list or dir
 * command. 
 */

extern void errorlog(char *fmt, ...);
extern void load_environ(int complete);
extern int delay_signaling();
extern int enable_signaling();
extern int blkfree(char **av0);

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
    FILE *iop;
    int pdes[2], pid, i, devnullfd;
    struct rlimit rlp;


    /* Update the section envoirement for scripts */
    load_environ(0);

#ifdef __GNUC__
    /* Avoid vfork clobbering */
    (void) &iop;
#endif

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
    case -1:			/* error */
	close(pdes[0]);
	close(pdes[1]);
	goto pfree;
	/* NOTREACHED */
    case 0:			/* child */
	if (pdes[1] != 1) {
	    dup2(pdes[1], 1);
	    close(2);
	    /* stderr output is written to fd 2, so make sure it isn't
	     * available to be assigned to another file */
	    if ((devnullfd = open(_PATH_DEVNULL, O_RDWR)) != -1) {
		if (devnullfd != 2) {
		    dup2(devnullfd, 2);
		    close(devnullfd);
		}
	    }
	    close(pdes[1]);
	}
	close(pdes[0]);
	for (i = 3; i < fds; i++)
	    close(i);
	close(0);
	i = geteuid();
	delay_signaling();	/* we can't allow any signals while euid==0: kinch */
	seteuid(0);
	setgid(getegid());
	setuid(i);
	enable_signaling();	/* we can allow signals once again: kinch */
	execv(command, args);
	_exit(1);
    }
    iop = fdopen(pdes[0], "r");
    close(pdes[1]);
    pids[fileno(iop)] = pid;
  pfree:
    return (iop);
}

//FIXME:first of va params must be scriptname (arg0)
FILE *glftpd_popen(const char *command, int count, ...)
{
    char *args[count + 1], **argp;	// count + NULL termination
    va_list ap;
    int i;
    va_start(ap, count);

    for (i = count, argp = args; i--; argp++)
	*argp = va_arg(ap, char *);

    *argp = NULL;
    va_end(ap);

    return glftpd_args_popen(command, args);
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
    char *actscript = NULL;

    if (count > 0) {
	va_start(ap, count);
    }
    for (i = -1; i < count; i++) {
	if (i == -1) {
	    line = command;
	} else {
	    line = va_arg(ap, char *);
	}

//errorlog("line %s",line);

	gl_strncpy(tmpline, line, sizeof(tmpline));
	st = tmpline;
	while ((ptr = strtok(st, " \t")) != NULL) {
	    st = NULL;
	    if (cnt == MAX_ARGV - 1) {
		break;
	    }
//errorlog("ptr %s",ptr);

	    args[cnt] = malloc(strlen(ptr) + 1);
	    strcpy(args[cnt], ptr);
	    cnt++;
	}
    }
    args[cnt] = NULL;

    if (count > 0) {
	va_end(ap);
    }
    //arg0 must be filename of executed command
    ptr = args[0];
    gl_strncpy(tmpline, ptr, sizeof(tmpline));
    actscript = strrchr(tmpline, '/') + 1;

    args[0] = malloc(strlen(actscript) + 1);
    strcpy(args[0], actscript);

//errorlog("%s %s",ptr,actscript);

    ret = glftpd_args_popen(ptr, args);

    free(ptr);
    for (i = 0; i < cnt; i++) {
	free(args[i]);
    }
    return ret;
}

int ftpd_pclose(FILE * iop)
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
    return (pid == -1 ? -1 : WEXITSTATUS(stat_loc));
}
