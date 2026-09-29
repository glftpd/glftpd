#ifndef DIRLOG_H
#define DIRLOG_H
#include <sys/param.h>


#define DIRLOG_CACHE_SIZE 512

typedef struct dirlog_cache_entry dirlog_cache;
extern int32_t *last_dirlog_filesize;

void init_dirlog_cache(void);
void clean_dirlog_cache(void);
void logdir(char *logdir);
void dirlog_update(char *dirpath, unsigned long long bytes, int mode);
void dirlog_edit(char *dirpath, char *newpath, int update);
struct dirlog;                  /* defined in gl_globals.h; forward-declared so this
                                   prototype is valid regardless of include order */
int check_dirlog_struct(struct dirlog *dlog);

#endif
