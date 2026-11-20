#ifndef DIRLOG_H
#define DIRLOG_H
#include <stdint.h>
#include <stdio.h>
#include <sys/param.h>
#include <sys/types.h>


#define DIRLOG_CACHE_SIZE 4096
#define DIRLOG_HASH_BUCKETS 8192
#define DIRLOG_IPC_KEY_OFFSET 3
#define DIRLOG_SCAN_CHUNK 128

struct dirlog_cache_shm;
typedef struct dirlog_cache_shm dirlog_cache;
extern int64_t *last_dirlog_filesize;

struct dirlog;                  /* defined in gl_globals.h; forward-declared so this
                                   prototype is valid regardless of include order */

/* Reverse-chunked scanner state for walking /ftp-data/logs/dirlog backwards
 * without per-record lseek/read thrashing. Caller supplies buf[cap]. */
struct dirlog_rev_scanner {
    FILE *file;
    off_t remaining;
    off_t chunk_start;
    struct dirlog *buf;
    size_t cap;
    size_t idx;
};

void init_dirlog_cache(void);
void clean_dirlog_cache(void);
void logdir(char *logdir);
void dirlog_update(char *dirpath, unsigned long long bytes, int mode);
void dirlog_edit(char *dirpath, char *newpath, int update);
void dirlog_mark_deleted_tree(const char *dirpath_full);
void dirlog_mark_deleted_batch(const char * const *paths, size_t count);
int dirlog_rev_init(struct dirlog_rev_scanner *s, FILE *file, struct dirlog *buf, size_t cap);
int dirlog_rev_next(struct dirlog_rev_scanner *s, struct dirlog *out, off_t *out_fpos);
int check_dirlog_struct(struct dirlog *dlog);

#endif
