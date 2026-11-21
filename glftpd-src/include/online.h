#ifndef ONLINE_H
#define ONLINE_H

#include <sys/param.h>
#include <sys/time.h>
#include <dirlog.h>

struct custscript {
    char name[21];
    char path[51];
    int when;
    struct custscript *next;
};


//pids.c
extern int PID;

extern dirlog_cache *shm_dirlog_cache;  //shm mapped dirlog cache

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
struct xfer_rate_limit {
    unsigned long global_rate;
    char pathmask[MAXPATHLEN];
};

void resolve_global_rate(const char *path, int direction, struct xfer_rate_limit *out);
void check_rate_resolved(const struct xfer_rate_limit *rl, unsigned long user_rate, int direction);
unsigned long get_global_rate(char *path, int direction);
void who(int msgcode, int mode);
int killuser(int msgcode, char *args);
void killghost(int msgcode, char *usertokill);
void check_rate(char *path, unsigned long user_rate, int direction);
#endif
