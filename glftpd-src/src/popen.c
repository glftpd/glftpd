#include <config.h>

#include <sys/types.h>
#include <sys/wait.h>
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

FILE *glftpd_popen(char *argv0, char *argv1, char *argv2, char *argv3, char *argv4) {
    FILE *iop;
    int pdes[2], 
       pid,i,devnullfd;
    struct rlimit rlp;

    /* Update the section envoirement for scripts */
    load_environ(0);

#ifdef __GNUC__
    /* Avoid vfork clobbering */
    (void) &iop;
#endif

    rlp.rlim_cur = rlp.rlim_max = RLIM_INFINITY;
    if (getrlimit( RLIMIT_NOFILE, &rlp ) )
    	return (NULL);
	fds = rlp.rlim_cur;

    if (!pids) {
        if ((pids = (int *) malloc((u_int) (fds * sizeof(int)))) == NULL)
              return (NULL);
        memset((void *)pids, 0, fds * sizeof(int));
    }
    if (pipe(pdes) < 0)
        return (NULL);

//#ifdef SIGCHLD
//    signal(SIGCHLD, sigchld_handler);
//#endif
    iop = NULL;
    switch (pid = vfork()) {
    case -1:                    /* error */
        close(pdes[0]);
        close(pdes[1]);
        goto pfree;
        /* NOTREACHED */
    case 0:                 /* child */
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
        delay_signaling(); /* we can't allow any signals while euid==0: kinch */        seteuid(0);
        setgid(getegid());
        setuid(i);
        enable_signaling(); /* we can allow signals once again: kinch */
        execl(argv0, argv1, argv2, argv3, argv4, 0);
        _exit(1);
    }
    iop = fdopen(pdes[0], "r");
    close(pdes[1]);
    pids[fileno(iop)] = pid;
pfree:
    return (iop);
}

FILE * ftpd_popen(char *program, char *type, int closestderr) {
    register char *cp;
    FILE *iop;
    int argc,
      gargc,
      pdes[2],
      pid,i,devnullfd;
    char **pop,
     *argv[MAX_ARGV],
     *gargv[MAX_GARGV],
     *vv[2];
    extern char **ftpglob(register char *v),
    **copyblk(register char **v),
     *strspl(register char *cp, register char *dp),
      *globerr;
        struct rlimit rlp;

#ifdef __GNUC__
    /* Avoid vfork clobbering */
    (void) &iop;
#endif

    /* Update the section envoirement for scripts */
    load_environ(0);


		rlp.rlim_cur = rlp.rlim_max = RLIM_INFINITY;
		if (getrlimit( RLIMIT_NOFILE, &rlp ) )
			return(NULL);
		fds = rlp.rlim_cur;
    if ((*type != 'r' && *type != 'w') || type[1])
        return (NULL);

    if (!pids) {
        if ((pids = (int *) malloc((u_int) (fds * sizeof(int)))) == NULL)
              return (NULL);
        memset((void *)pids, 0, fds * sizeof(int));
    }
    if (pipe(pdes) < 0)
        return (NULL);

    /* empty the array */
    memset(argv, 0, sizeof(argv));
    
    /* break up string into pieces */
    for (argc = 0, cp = program;argc < MAX_ARGV - 1 ; cp = NULL)
        if (!(argv[argc++] = strtok(cp, " \t\n")))
            break;

    /* glob each piece */
    gargv[0] = argv[0];
    for (gargc = argc = 1; argc < MAX_ARGV && argv[argc]; argc++) {
        if (!(pop = ftpglob(argv[argc])) || globerr != NULL) 
	{ /* globbing failed */
            vv[0] = strspl(argv[argc], "");
            vv[1] = NULL;
            pop = copyblk(vv);
        }
        argv[argc] = (char *) pop;  /* save to free later */
        while (*pop && gargc < (MAX_GARGV - 1 ))
            gargv[gargc++] = *pop++;
    }
    gargv[gargc] = NULL;

//#ifdef SIGCHLD
//    signal(SIGCHLD, sigchld_handler);
//#endif
    iop = NULL;
    switch (pid = vfork()) {
    case -1:                    /* error */
        close(pdes[0]);
        close(pdes[1]);
        goto pfree;
        /* NOTREACHED */
    case 0:                 /* child */
        if (*type == 'r') {
            if (pdes[1] != 1) {
                dup2(pdes[1], 1);
                if (closestderr) {
                    close(2);
                    /* stderr output is written to fd 2, so make sure it isn't
                     * available to be assigned to another file */
                    if ((devnullfd = open(_PATH_DEVNULL, O_RDWR)) != -1) {
                        if (devnullfd != 2) {
                            dup2(devnullfd, 2);
                            close(devnullfd);
                        }
                    }
                }
                else 
                    dup2(pdes[1], 2);  /* stderr, too! */
                close(pdes[1]);
            }
            close(pdes[0]);
        } else {
            if (pdes[0] != 0) {
                dup2(pdes[0], 0);
                close(pdes[0]);
            }
            close(pdes[1]);
        }
	for (i = 3; i < fds; i++)
                close(i);
	/* begin CERT suggested fixes */
	close(0); 
        i = geteuid();
	delay_signaling(); /* we can't allow any signals while euid==0: kinch */
        seteuid(0);
        setgid(getegid());
        setuid(i);
	enable_signaling(); /* we can allow signals once again: kinch */
	/* end CERT suggested fixes */
	execv(gargv[0], gargv);
        _exit(1);
    }
    /* parent; assume fdopen can't fail...  */
    if (*type == 'r') {
        iop = fdopen(pdes[0], type);
        close(pdes[1]);
    } else {
        iop = fdopen(pdes[1], type);
        close(pdes[0]);
    }
    pids[fileno(iop)] = pid;

  pfree:for (argc = 1; argc < MAX_ARGV && argv[argc]; argc++) {
        blkfree((char **) argv[argc]);
        free((char *) argv[argc]);
    }
    return (iop);
}

int ftpd_pclose(FILE * iop) {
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
    sigaddset(&sig,SIGQUIT);
    sigaddset(&sig, SIGHUP);
    sigprocmask( SIG_BLOCK, &sig, &omask);

    while ((pid = wait(&stat_loc)) != pids[fdes] && pid != -1) ;
    pids[fdes] = 0;
//#ifdef SIGCHLD
//    signal(SIGCHLD, SIG_IGN);
//#endif
    sigprocmask( SIG_SETMASK, &omask, (sigset_t *)NULL);
    return(pid == -1 ? -1 : WEXITSTATUS(stat_loc));
}
