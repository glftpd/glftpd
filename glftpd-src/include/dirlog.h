#ifndef DIRLOG_H
#define DIRLOG_H
#include <sys/param.h>

struct dirlog {
    ushort status;		/* 0 = NEWDIR, 1 = NUKE, 2 = UNNUKE, 3 = DELETED */
    time_t uptime;
    ushort uploader;
    ushort group;
    ushort files;
    unsigned long long bytes;
    char dirname[255];
    struct dirlog *nxt;
    struct dirlog *prv;
};

#define DIRLOG_CACHE_SIZE 512

struct dirlog_cache_entry {
    char name[MAXPATHLEN];
    long fpos;
    int status;			//0-unused, -1-not found in dirlog, 1-found in dirlog
};

typedef struct dirlog_cache_entry dirlog_cache;
extern long *last_dirlog_filesize;

void init_dirlog_cache(void);
void destroy_dirlog_cache(void);
void botscript_exec(const char *type, const char *arg);
void logdir(char *logdir);
void dirlog_update(char *dirpath, unsigned long long bytes, int mode);
void dirlog_edit(char *dirpath, char *newpath, int update);


//#define DEBUG_DIRLOG_CACHE

#endif
