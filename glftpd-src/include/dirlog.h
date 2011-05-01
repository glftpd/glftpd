#ifndef DIRLOG_H
#define DIRLOG_H
#include <sys/param.h>


#define DIRLOG_CACHE_SIZE 512

typedef struct dirlog_cache_entry dirlog_cache;
extern int32_t *last_dirlog_filesize;

void init_dirlog_cache(void);
void destroy_dirlog_cache(void);
void botscript_exec(const char *type, const char *arg);
void logdir(char *logdir);
void dirlog_update(char *dirpath, unsigned long long bytes, int mode);
void dirlog_edit(char *dirpath, char *newpath, int update);


//#define DEBUG_DIRLOG_CACHE

#endif
