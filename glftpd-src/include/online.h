/*#include <sys/param.h> */
#include <sys/time.h>

struct custscript {
    char name[21];
    char path[51];
    int when;
    struct custscript *next;
};

struct ONLINE {
    char tagline[64];
    char username[24];
    char status[256];		/* What the user is doing */
    short int ssl_flag;		/* 0 = no ssl, 1 = ssl on control, 2 = ssl on control and data */
    char host[256];		/* Remote host or ip of the user */
    char currentdir[256];
    long groupid;
    time_t login_time;
    struct timeval tstart;	/* The time of the last command. */
    struct timeval txfer;	/* The time of the last successfull transfer. */
    unsigned long long bytes_xfer;	/* bytes transferred so far. */
    unsigned long long bytes_txfer;	/* bytes since the last reset of txfer (speed calc) */
    pid_t procid;		/* Process ID */
};
