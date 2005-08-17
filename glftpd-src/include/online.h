#ifndef ONLINE_H
#define ONLINE_H

/*#include <sys/param.h> */
#include <sys/time.h>
#include <dirlog.h>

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


//pids.c
extern int PID;

extern dirlog_cache *shm_dirlog_cache;	//shm mapped dirlog cache

int init_shm(void);
void pid_hms_format(time_t testtime);
void glftpd_lock(void);
void glftpd_unlock(void);
int is_glftpd_locked(void);
void clear_pid(void);
int users_online(int hide);
int dokill(int msgcode, char *args);
int howmanygrp(gid_t which);
int howmanytimes(char *which);
int check_simul(char *name, int num);
int check_simul_xfers(char *name, int num, char type);
void display_time(void);
unsigned long get_global_rate(char *path, int direction);
void who(int msgcode, int mode);
int killuser(int msgcode, char *args);
void killghost(int msgcode, char *usertokill);
void check_rate(char *path, unsigned long user_rate, int direction);
#endif
