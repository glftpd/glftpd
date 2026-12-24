#include <config.h>
#include <userfile.h>
#include <dirlog.h>
#include <online.h>

#include <sys/param.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h>*/
#include <sys/stat.h>
#include "headers.h"

void botscript_exec(const char *type, const char *arg)
{
    botscript_exec2(type, arg, NULL);
}

static int botscript_has_bad_chars(const char *path)
{
    // Checked to avoid unwanted execution in badly written shellscripts.
    // It's not necessary for execve().
    for (const char *p = path; *p; p++) {
        if (strchr("&;|`", *p) != NULL) {
            errorlog("bad chars in path, not executing botscript. (path=%s)", path);
            return 1;
        }
    }
    return 0;
}

//static struct dirlog log;
void botscript_exec2(const char *type, const char *arg, const char *arg2)
{
    struct stat st;
    if (stat(botscript_path, &st) == 0) {
        char buf[128];
        FILE *fp;
        uid_t saved_euid = geteuid();
        int was_delaying = delaying;

        /* Execute botscript at the session user's EUID with signaling enabled so
         * callers inside seteuid(0)/delay_signaling() sections restore cleanly. */
        if (saved_euid != userid)
            seteuid(userid);
        if (was_delaying)
            enable_signaling();

        if (!botscript_all_characters) {
            if (botscript_has_bad_chars(arg) || (arg2 != NULL && botscript_has_bad_chars(arg2))) {
                goto out;
            }
        }
        if (arg2 == NULL) {
            fp = glftpd_popen(botscript_path, 2, (char *) type, (char *) arg);
        } else {
            fp = glftpd_popen(botscript_path, 3, (char *) type, (char *) arg, (char *) arg2);
        }
        if (fp != NULL) {
            while (fgets(buf, sizeof(buf), fp) != NULL);
            ftpd_pclose(fp);
        } else
            errorlog("error executing botscript: %s", strerror(errno));

      out:
        /* Re-enable delaying before restoring euid=0 (delay_signaling asserts if euid==0 && !delaying). */
        if (was_delaying)
            delay_signaling();
        if (saved_euid != userid)
            seteuid(saved_euid);
    }
}


//dirlog cache: hash-indexed LRU in shared memory mapping dirpath (255 bytes) -> file offset
//so lookups/evictions run in O(1) without scanning or shifting entries under glftpd_lock().

//get dirlog cache from shm, we must be locked !!!
dirlog_cache *get_dirlog_cache(void)
{
    char dirlogpath[MAXPATHLEN];
    int64_t fs = -1;
    struct stat st;
    assert(is_glftpd_locked());
    assert(shm_dirlog_cache);
    assert(last_dirlog_filesize);

    //we check if our remembered filesize is actual filesize
    gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);
    if (stat(dirlogpath, &st) == -1) {
        errorlog("dirlog file could not be stated (dirlogpath) %s (errno) %d", dirlogpath, errno);
        fs = -1;
    } else {
        fs = (int64_t) st.st_size;
    }
    if (fs != *last_dirlog_filesize) {
        errorlog("external utility modified dirlog, remembered filesize %" PRId64 " is not actual %" PRId64 ", this is not an error, cleaning cache...",
                 *last_dirlog_filesize, fs);
        init_dirlog_cache();
    }
    return shm_dirlog_cache;
}

void update_dirlog_filesize(void)
{
    char dirlogpath[MAXPATHLEN];
    int64_t fs = -1;
    struct stat st;
    assert(last_dirlog_filesize);

    //store actual dirlog size
    gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);
    if (stat(dirlogpath, &st) == -1) {
        errorlog("in return_dirlog_cache dirlog file could not be stated (dirlogpath) %s (errno) %d", dirlogpath, errno);
        fs = -1;
    } else {
        fs = (int64_t) st.st_size;
    }
    *last_dirlog_filesize = fs;
}


//smart function :P
void return_dirlog_cache(dirlog_cache *cache)
{
    assert(cache);
    assert(is_glftpd_locked());
    assert(cache == shm_dirlog_cache);
    assert(shm_dirlog_cache);
    update_dirlog_filesize();
    cache = NULL;
    return;
}

static uint32_t dirlog_hash_name(const char *s)
{
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *) s; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    return h;
}

static void cache_lru_unlink(dirlog_cache *cache, int16_t idx)
{
    int16_t prev = cache->entries[idx].lru_prev;
    int16_t next = cache->entries[idx].lru_next;

    if (prev != -1)
        cache->entries[prev].lru_next = next;
    else
        cache->lru_head = next;

    if (next != -1)
        cache->entries[next].lru_prev = prev;
    else
        cache->lru_tail = prev;

    cache->entries[idx].lru_prev = -1;
    cache->entries[idx].lru_next = -1;
}

static void cache_lru_push_front(dirlog_cache *cache, int16_t idx)
{
    cache->entries[idx].lru_prev = -1;
    cache->entries[idx].lru_next = cache->lru_head;
    if (cache->lru_head != -1)
        cache->entries[cache->lru_head].lru_prev = idx;
    else
        cache->lru_tail = idx;
    cache->lru_head = idx;
}

static void cache_hash_unlink(dirlog_cache *cache, int16_t idx)
{
    uint32_t b = cache->entries[idx].hash & (DIRLOG_HASH_BUCKETS - 1);
    int16_t cur = cache->buckets[b];
    int16_t prev = -1;

    for (int steps = 0; cur >= 0 && cur < DIRLOG_CACHE_SIZE && steps < DIRLOG_CACHE_SIZE; steps++) {
        if (cur == idx) {
            if (prev != -1)
                cache->entries[prev].hnext = cache->entries[idx].hnext;
            else
                cache->buckets[b] = cache->entries[idx].hnext;
            cache->entries[idx].hnext = -1;
            return;
        }
        prev = cur;
        cur = cache->entries[cur].hnext;
    }
}

void init_dirlog_cache(void)
{
    int i;
    dirlog_cache *cache;
    static_assert(DIRLOG_CACHE_SIZE <= INT16_MAX, "DIRLOG_CACHE_SIZE exceeds int16_t index range");
    static_assert((DIRLOG_HASH_BUCKETS & (DIRLOG_HASH_BUCKETS - 1)) == 0, "DIRLOG_HASH_BUCKETS must be power of two");
    assert(shm_dirlog_cache);
    cache = shm_dirlog_cache;
    cache->lru_head = -1;
    cache->lru_tail = -1;
    cache->free_head = 0;
    cache->reserved = 0;
    for (i = 0; i < DIRLOG_HASH_BUCKETS; i++)
        cache->buckets[i] = -1;
    for (i = 0; i < DIRLOG_CACHE_SIZE; i++) {
        cache->entries[i].name[0] = '\0';
        cache->entries[i].fpos = -1;
        cache->entries[i].hash = 0;
        cache->entries[i].status = 0;
        cache->entries[i].hnext = -1;
        cache->entries[i].lru_prev = -1;
        cache->entries[i].lru_next = (i + 1 < DIRLOG_CACHE_SIZE) ? (int16_t) (i + 1) : -1;
    }
    update_dirlog_filesize();
}

void clean_dirlog_cache(void)
{
    init_dirlog_cache();
}

//is the struct looking ok ?
//returns 1 if not correct, 0 if correct
int check_dirlog_struct(struct dirlog *dlog)
{
    assert(dlog);

    //this should be enough to find out of offset corruptions
    if (dlog->status > 3)
        return 1;

    /* find out buffer overflow possibilities */
    if (string_has_no_null(dlog->dirname, sizeof(dlog->dirname)))
        return 1;
    return 0;
}


//O(1) hash lookup for dirpath in shm cache, promoting matched slot to MRU head.
//returns filepos (>=0) if cached as present, or -1 if absent/not cached.
//sets *cache_index to the matched slot index or -1 if not in cache.
static int64_t search_cache_for_dir(dirlog_cache *cache, const char *dirpath, int *cache_index)
{
    uint32_t h;
    uint32_t b;
    int16_t cur;
    assert(dirpath);
    assert(cache);
    assert(cache_index);
    *cache_index = -1;

    h = dirlog_hash_name(dirpath);
    b = h & (DIRLOG_HASH_BUCKETS - 1);
    cur = cache->buckets[b];

    for (int steps = 0; cur >= 0 && cur < DIRLOG_CACHE_SIZE && steps < DIRLOG_CACHE_SIZE; steps++) {
        if (cache->entries[cur].status != 0 &&
            cache->entries[cur].hash == h &&
            strcmp(dirpath, cache->entries[cur].name) == 0) {
            log_debug(DEBUGLEVEL_DIRLOG, "found dir in cache %s with index %d should be pos %" PRId64 " status %d",
                      dirpath, cur, cache->entries[cur].fpos, cache->entries[cur].status);

            if (cur != cache->lru_head) {
                cache_lru_unlink(cache, cur);
                cache_lru_push_front(cache, cur);
            }
            *cache_index = cur;
            if (cache->entries[cur].status == -1)
                return -1;
            return cache->entries[cur].fpos;
        }
        cur = cache->entries[cur].hnext;
    }
    return -1;
}


//update cache
//if filepos is -1 we will know the dir is not present in dirlog file
static void add_dir_to_cache(dirlog_cache *cache, const char *dirpath, int64_t filepos)
{
    int existing = -1;
    int16_t idx;
    uint32_t h;
    uint32_t b;
    assert(dirpath);
    assert(cache);
    assert(filepos >= -1);

    log_debug(DEBUGLEVEL_DIRLOG, "adding dir to cache %s %" PRId64, dirpath, filepos);
    search_cache_for_dir(cache, dirpath, &existing);
    if (existing != -1) {
        if (cache->entries[existing].status != -1) {
            log_debug(DEBUGLEVEL_DIRLOG, "adding already existing dir!!!");
            assert(0);
        }
        cache->entries[existing].fpos = filepos;
        cache->entries[existing].status = (filepos == -1) ? -1 : 1;
        return;
    }

    if (cache->free_head != -1) {
        idx = cache->free_head;
        cache->free_head = cache->entries[idx].lru_next;
        cache->entries[idx].lru_next = -1;
    } else {
        idx = cache->lru_tail;
        assert(idx >= 0 && idx < DIRLOG_CACHE_SIZE);
        log_debug(DEBUGLEVEL_DIRLOG, "adding dir to caches start and deleting oldest %s", dirpath);
        cache_hash_unlink(cache, idx);
        cache_lru_unlink(cache, idx);
    }

    log_debug(DEBUGLEVEL_DIRLOG, "adding dir to caches %s position %d", dirpath, idx);

    h = dirlog_hash_name(dirpath);
    gl_auto_check_strcpy(cache->entries[idx].name, dirpath, sizeof(cache->entries[idx].name));
    cache->entries[idx].fpos = filepos;
    cache->entries[idx].hash = h;
    cache->entries[idx].status = (filepos == -1) ? -1 : 1;
    b = h & (DIRLOG_HASH_BUCKETS - 1);
    cache->entries[idx].hnext = cache->buckets[b];
    cache->buckets[b] = idx;
    cache_lru_push_front(cache, idx);
    return;
}


//remove dir from cache
static void remove_dir_from_cache(dirlog_cache *cache, const char *dirpath)
{
    int i;
    int16_t idx;
    assert(dirpath);
    assert(cache);

    log_debug(DEBUGLEVEL_DIRLOG, "removing dir from cache %s", dirpath);

    search_cache_for_dir(cache, dirpath, &i);

    //nothing to remove
    if (i == -1) {
        errorlog("nothing to remove");
        return;
    }

    idx = (int16_t) i;
    if (strcmp(dirpath, cache->entries[idx].name) != 0) {
        log_debug(DEBUGLEVEL_DIRLOG, "remove_dir_from_cache %s i %d,but in cache was %s", dirpath, i, cache->entries[idx].name);
    }
    cache_hash_unlink(cache, idx);
    cache_lru_unlink(cache, idx);
    cache->entries[idx].name[0] = '\0';
    cache->entries[idx].fpos = -1;
    cache->entries[idx].hash = 0;
    cache->entries[idx].status = 0;
    cache->entries[idx].lru_prev = -1;
    cache->entries[idx].lru_next = cache->free_head;
    cache->free_head = idx;
}


int dirlog_rev_init(struct dirlog_rev_scanner *s, FILE *file, struct dirlog *buf, size_t cap)
{
    struct stat st;

    if (!s || !file || !buf || cap == 0)
        return -1;
    if (fstat(fileno(file), &st) != 0)
        return -1;

    s->file = file;
    s->remaining = st.st_size / (off_t) sizeof(struct dirlog);
    s->chunk_start = 0;
    s->buf = buf;
    s->cap = cap;
    s->idx = 0;
    return 0;
}

int dirlog_rev_next(struct dirlog_rev_scanner *s, struct dirlog *out, off_t *out_fpos)
{
    if (s->idx == 0) {
        size_t chunk;
        off_t offset;

        if (s->remaining <= 0)
            return 0;

        chunk = (s->remaining > (off_t) s->cap) ? s->cap : (size_t) s->remaining;
        offset = (s->remaining - (off_t) chunk) * (off_t) sizeof(struct dirlog);
        if (fseeko(s->file, offset, SEEK_SET) != 0)
            return -1;
        if (fread(s->buf, sizeof(struct dirlog), chunk, s->file) != chunk)
            return -1;

        s->remaining -= (off_t) chunk;
        s->chunk_start = offset;
        s->idx = chunk;
    }

    s->idx--;
    *out = s->buf[s->idx];
    if (out_fpos)
        *out_fpos = s->chunk_start + (off_t) s->idx * (off_t) sizeof(struct dirlog);
    return 1;
}

static void dirlog_reset_damaged(const char *dirlogpath, FILE *file)
{
    char dirlogpath_damaged[MAXPATHLEN];
    FILE *newf;

    /* Move damaged dirlog aside and recreate empty file while cache/lock held */
    errorlog("your dirlog seems to be damaged, moving to .damaged and creating new one !!!");
    gl_auto_check_sprintf(dirlogpath_damaged, sizeof(dirlogpath_damaged), "%s/logs/dirlog.damaged", datapath);
    init_dirlog_cache();
    unlink(dirlogpath_damaged);
    rename(dirlogpath, dirlogpath_damaged);
    if (file)
        fclose(file);
    {
        int nfd = open(dirlogpath, O_CREAT | O_RDWR | O_APPEND, 0644);
        newf = (nfd >= 0) ? fdopen(nfd, "ab+") : NULL;
        if (nfd >= 0 && newf == NULL)
            close(nfd);
    }
    if (newf)
        fclose(newf);
}

/* Probe shm cache for dirpath and validate any cached offset against dirlog on disk.
 * Returns:  1 = cache hit (entry in *dlog, file offset in *out_pos, *filep open & positioned)
 *           0 = cache miss (need scan)
 *          -1 = negative cache hit (confirmed absent in dirlog)
 *          -2 = error or damaged dirlog (*filep closed if opened) */
static int dirlog_cache_lookup(dirlog_cache *cache, const char *dirlogpath, char *dirpath,
                               FILE **filep, struct dirlog *dlog, off_t *out_pos)
{
    int cache_index;
    int64_t cached_pos = search_cache_for_dir(cache, dirpath, &cache_index);

    if (cached_pos == -1 && cache_index != -1) {
        if (cache->entries[cache_index].status != -1) {
            errorlog("something was wrong with cache, the dir was found was status wasnt -1 for %s", dirpath);
            remove_dir_from_cache(cache, dirpath);
            return -1;
        }
        log_debug(DEBUGLEVEL_DIRLOG, "cache suggested that %s isnt in dirlog, we agree :)", dirpath);
        return -1;
    }

    if (cached_pos == -1)
        return 0;

    if (*filep == NULL) {
        *filep = fopen(dirlogpath, "r+b");
        if (*filep == NULL)
            return -2;
    }

    if (cached_pos < 0 || fseeko(*filep, (off_t) cached_pos, SEEK_SET) != 0 ||
        fread(dlog, sizeof(struct dirlog), 1, *filep) < 1 ||
        fseeko(*filep, (off_t) cached_pos, SEEK_SET) != 0) {
        remove_dir_from_cache(cache, dirpath);
        return 0;
    }

    if (check_dirlog_struct(dlog) != 0) {
        dirlog_reset_damaged(dirlogpath, *filep);
        *filep = NULL;
        return -2;
    }

    if (strcmp(dlog->dirname, dirpath) == 0) {
        log_debug(DEBUGLEVEL_DIRLOG, "cache helped us finding %s", dirpath);
        if (out_pos)
            *out_pos = (off_t) cached_pos;
        return 1;
    }

    log_debug(DEBUGLEVEL_DIRLOG, "cache suggested %s but found %s", dirpath, dlog->dirname);
    remove_dir_from_cache(cache, dirpath);
    return 0;
}

//search dirlog for the dir entry
//returns file pointing to the entry and the entry read in dlog,NULL if not found
FILE *find_in_dirlog(struct dirlog *dlog, char *dirpath_full)
{
    char dirlogpath[MAXPATHLEN];
    FILE *file = NULL;
    dirlog_cache *cache;
    struct dirlog chunk_buf[DIRLOG_SCAN_CHUNK];
    struct dirlog_rev_scanner scan;
    off_t rec_pos = 0;
    int rc;
    assert(dlog);
    assert(dirpath_full);

    // cut the dirpath to size of dirlog dirpath
    char dirpath[255];
    gl_trunc_strcpy(dirpath, dirpath_full, sizeof(dirpath));

    cache = get_dirlog_cache();
    gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);

    //1. see if have seen this dir already
    rc = dirlog_cache_lookup(cache, dirlogpath, dirpath, &file, dlog, &rec_pos);
    if (rc == 1)
        goto good_end;
    if (rc < 0)
        goto end;

    if (file == NULL) {
        file = fopen(dirlogpath, "r+b");
        if (file == NULL)
            goto end;
    }

    //2. not in cache, lets search the whole file from the end in buffered chunks
    if (dirlog_rev_init(&scan, file, chunk_buf, DIRLOG_SCAN_CHUNK) != 0)
        goto end;
    while ((rc = dirlog_rev_next(&scan, dlog, &rec_pos)) == 1) {
        if (check_dirlog_struct(dlog) != 0) {
            dirlog_reset_damaged(dirlogpath, file);
            file = NULL;
            goto end;
        }
        if (strcmp(dlog->dirname, dirpath) != 0) {
            continue;
        }
        //found it !!!
        if (fseeko(file, rec_pos, SEEK_SET) != 0)
            goto end;
        add_dir_to_cache(cache, dirpath, (int64_t) rec_pos);
        goto good_end;
    }

    if (rc == 0) {
        //its not in the file
        add_dir_to_cache(cache, dirpath, -1);
    }
  end:
    return_dirlog_cache(cache);
    if (file)
        fclose(file);
    return NULL;
  good_end:
    return_dirlog_cache(cache);
    return file;
}


//when new dir is created we reset dirlog or add new dirlog for it
void logdir(char *logdir)
{
    char dirlogpath[MAXPATHLEN];
    FILE *fpout;
    uid_t oldid = geteuid();
    struct dirlog log, searchlog;
    dirlog_cache *cache;
    assert(logdir);

    log_debug(DEBUGLEVEL_DIRLOG, "logdir() %s", logdir);

    delay_signaling();
    seteuid(0);
    glftpd_lock();

    /* Clear out structure */
    static_assert(sizeof(log) == sizeof(struct dirlog), "wrong dirlog size");
    bzero(&log, sizeof(struct dirlog));
    bzero(&searchlog, sizeof(struct dirlog));

    /* File structure */
    log.uptime = time(NULL);
    log.uptime += zonecorr;
    log.uploader = (uid_t) userid;
    log.group = (gid_t) groupid;

    // trunc the full name
    gl_trunc_strcpy(log.dirname, logdir, sizeof(log.dirname));

    fpout = find_in_dirlog(&searchlog, log.dirname);
    cache = get_dirlog_cache();
    if (fpout == NULL) {
        //not found, add to end; fopen("ab") may report ftell()==0 before write, so stat EOF explicitly
        gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);
        {
            int nfd = open(dirlogpath, O_CREAT | O_WRONLY | O_APPEND, 0644);
            fpout = (nfd >= 0) ? fdopen(nfd, "ab") : NULL;
            if (nfd >= 0 && fpout == NULL)
                close(nfd);
        }
        if (fpout != NULL) {
            struct stat st;
            off_t append_pos = (fstat(fileno(fpout), &st) == 0) ? st.st_size : -1;
            remove_dir_from_cache(cache, log.dirname);
            if (append_pos >= 0)
                add_dir_to_cache(cache, log.dirname, (int64_t) append_pos);
        }
    }
    if (fpout != NULL) {
        fwrite(&log, sizeof(struct dirlog), 1, fpout);
        fflush(fpout);
        fclose(fpout);
    }
    //update filesize
    return_dirlog_cache(cache);
    glftpd_unlock();
    seteuid(oldid);
    enable_signaling();
    return;
}


struct dirlog_update_target {
    char key[255];
    int state;                  /* 0 = pending scan, 1 = updated, -1 = cached absent */
};

static void dirlog_apply_delta(struct dirlog *entry, const char *dirname_key, unsigned long long bytes, int mode)
{
    if (entry->status == 3) {
        /* Was marked deleted: resurrect counters while preserving dirname. */
        static_assert(sizeof(*entry) == sizeof(struct dirlog), "wrong dirlog size");
        bzero(entry, sizeof(*entry));
        gl_trunc_strcpy(entry->dirname, dirname_key, sizeof(entry->dirname));
    }
    if (mode == 1) {
        if (entry->files > 0)
            entry->files--;
        if (bytes >= entry->bytes)
            entry->bytes = 0U;
        else
            entry->bytes -= bytes;
    } else {
        entry->files++;
        entry->bytes += bytes;
    }
}

static size_t dirlog_collect_update_targets(const char *dirpath, struct dirlog_update_target *stack_buf,
                                            size_t stack_cap, struct dirlog_update_target **out_targets)
{
    char tmp_path[MAXPATHLEN];
    struct dirlog_update_target *targets = stack_buf;
    size_t cap = stack_cap;
    size_t count = 0;

    gl_trunc_strcpy(tmp_path, dirpath, sizeof(tmp_path));
    {
        size_t len = strlen(tmp_path);
        if (len > 0 && tmp_path[len - 1] == '/')
            tmp_path[len - 1] = '\0';
    }

    while (tmp_path[0] != '\0') {
        log_debug(DEBUGLEVEL_DIRLOG, "updating %s", tmp_path);
        if (rights_check("dirlog", tmp_path, 2)) {
            char trunc_key[255];
            int dup = 0;
            gl_trunc_strcpy(trunc_key, tmp_path, sizeof(trunc_key));
            for (size_t i = 0; i < count; i++) {
                if (strcmp(targets[i].key, trunc_key) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                if (count == cap) {
                    size_t new_cap = cap * 2;
                    struct dirlog_update_target *grown = (targets == stack_buf)
                        ? malloc(new_cap * sizeof(*targets))
                        : realloc(targets, new_cap * sizeof(*targets));
                    if (grown) {
                        if (targets == stack_buf)
                            memcpy(grown, stack_buf, count * sizeof(*targets));
                        targets = grown;
                        cap = new_cap;
                    }
                }
                if (count < cap) {
                    gl_trunc_strcpy(targets[count].key, trunc_key, sizeof(targets[count].key));
                    targets[count].state = 0;
                    count++;
                }
            }
        }
        {
            char *pos = strrchr(tmp_path, '/');
            if (pos == NULL) {
                errorlog("something weird happened during dirlog_update %s and %s", dirpath, tmp_path);
                assert(0);
            }
            *pos = '\0';
        }
    }

    *out_targets = targets;
    return count;
}

//this updates status for a dir and its dirlogged ancestors in dirlog in a single pass
void dirlog_update(char *dirpath, unsigned long long bytes, int mode)
{
/* mode: 0 = add, 1 = subtract */
    char dirlogpath[MAXPATHLEN];
    FILE *file = NULL;
    uid_t oldid = geteuid();
    dirlog_cache *cache = NULL;
    struct dirlog log;
    struct dirlog_update_target stack_targets[32];
    struct dirlog_update_target *targets = stack_targets;
    size_t count;
    size_t pending = 0;
    assert(dirpath);

    delay_signaling();
    seteuid(0);
    glftpd_lock();

    log_debug(DEBUGLEVEL_DIRLOG, "dirlog_update() %s", dirpath);

    count = dirlog_collect_update_targets(dirpath, stack_targets,
                                          sizeof(stack_targets) / sizeof(stack_targets[0]),
                                          &targets);
    if (count == 0)
        goto unlock;

    cache = get_dirlog_cache();
    gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);

    /* 1. Resolve all ancestor levels present in the shm cache first. */
    for (size_t i = 0; i < count; i++) {
        off_t hit_pos = 0;
        int lres = dirlog_cache_lookup(cache, dirlogpath, targets[i].key, &file, &log, &hit_pos);

        if (lres == -2)
            goto end;
        if (lres == -1) {
            targets[i].state = -1;
            continue;
        }
        if (lres == 1) {
            dirlog_apply_delta(&log, targets[i].key, bytes, mode);
            if (fseeko(file, hit_pos, SEEK_SET) == 0) {
                fwrite(&log, sizeof(struct dirlog), 1, file);
                fflush(file);
            }
            targets[i].state = 1;
            continue;
        }
        pending++;
    }

    /* 2. Scan dirlog backwards once for all remaining uncached ancestors, stopping as soon as all are found. */
    if (pending > 0) {
        struct dirlog chunk_buf[DIRLOG_SCAN_CHUNK];
        struct dirlog_rev_scanner scan;
        off_t rec_pos = 0;
        int rc;

        if (file == NULL) {
            file = fopen(dirlogpath, "r+b");
            if (file == NULL)
                goto end;
        }
        if (dirlog_rev_init(&scan, file, chunk_buf, DIRLOG_SCAN_CHUNK) != 0)
            goto end;

        while (pending > 0 && (rc = dirlog_rev_next(&scan, &log, &rec_pos)) == 1) {
            if (check_dirlog_struct(&log) != 0) {
                dirlog_reset_damaged(dirlogpath, file);
                file = NULL;
                goto end;
            }
            for (size_t i = 0; i < count; i++) {
                if (targets[i].state != 0)
                    continue;
                if (strcmp(log.dirname, targets[i].key) != 0)
                    continue;

                add_dir_to_cache(cache, targets[i].key, (int64_t) rec_pos);
                dirlog_apply_delta(&log, targets[i].key, bytes, mode);
                if (fseeko(file, rec_pos, SEEK_SET) == 0)
                    fwrite(&log, sizeof(struct dirlog), 1, file);
                targets[i].state = 1;
                pending--;
                break;
            }
        }
        if (rc == 0 && pending > 0) {
            for (size_t i = 0; i < count; i++) {
                if (targets[i].state == 0)
                    add_dir_to_cache(cache, targets[i].key, -1);
            }
        }
        if (file)
            fflush(file);
    }

  end:
    if (file)
        fclose(file);
    if (cache)
        return_dirlog_cache(cache);
  unlock:
    if (targets != stack_targets)
        free(targets);
    glftpd_unlock();
    seteuid(oldid);
    enable_signaling();
    return;
}

void dirlog_edit(char *dirpath_full, char *newpath, int update)
{
    FILE *file;
    uid_t oldid = geteuid();
    struct dirlog log;
    assert(dirpath_full);
    char dirpath[255];
    gl_trunc_strcpy(dirpath, dirpath_full, sizeof(dirpath));

    log_debug(DEBUGLEVEL_DIRLOG, "dirlog_edit() %s something %d", dirpath, update);

    delay_signaling();
    seteuid(0);
    glftpd_lock();
    file = find_in_dirlog(&log, dirpath);
    if (file == NULL)
        goto end;
    if (newpath) {
        dirlog_cache *cache;
        gl_auto_check_strcpy(log.dirname, newpath, sizeof(log.dirname));
        cache = get_dirlog_cache();
        remove_dir_from_cache(cache, dirpath);
        add_dir_to_cache(cache, newpath, (int64_t) ftello(file));
        return_dirlog_cache(cache);
    }
    if (update) {
        log.status = update;
        log.uptime = time(NULL);
        log.uptime += zonecorr;
    }
    fwrite(&log, sizeof(struct dirlog), 1, file);
    fflush(file);
    fclose(file);
  end:
    glftpd_unlock();
    seteuid(oldid);
    enable_signaling();
    return;
}

typedef int (*dirlog_match_fn)(const char *dirname, const void *ctx);

struct dirlog_tree_ctx {
    char prefix[255];
    size_t len;
};

struct dirlog_batch_ctx {
    struct dirlog_tree_ctx *items;
    size_t count;
};

static void dirlog_init_tree_ctx(struct dirlog_tree_ctx *ctx, const char *path)
{
    gl_trunc_strcpy(ctx->prefix, path, sizeof(ctx->prefix));
    ctx->len = strlen(ctx->prefix);
    while (ctx->len > 1 && ctx->prefix[ctx->len - 1] == '/')
        ctx->prefix[--ctx->len] = '\0';
}

static int dirlog_path_matches_subtree(const char *dirname, const char *prefix, size_t prefix_len)
{
    if (strcmp(dirname, prefix) == 0)
        return 1;
    if (prefix_len > 0 && prefix_len < sizeof(((struct dirlog *) 0)->dirname) - 1 &&
        prefix[prefix_len - 1] != '/' &&
        strncmp(dirname, prefix, prefix_len) == 0 &&
        dirname[prefix_len] == '/')
        return 1;
    return 0;
}

static int dirlog_match_tree(const char *dirname, const void *ctx_ptr)
{
    const struct dirlog_tree_ctx *ctx = (const struct dirlog_tree_ctx *) ctx_ptr;
    return dirlog_path_matches_subtree(dirname, ctx->prefix, ctx->len);
}

static int dirlog_match_batch(const char *dirname, const void *ctx_ptr)
{
    const struct dirlog_batch_ctx *ctx = (const struct dirlog_batch_ctx *) ctx_ptr;
    for (size_t i = 0; i < ctx->count; i++) {
        if (dirlog_path_matches_subtree(dirname, ctx->items[i].prefix, ctx->items[i].len))
            return 1;
    }
    return 0;
}

/* Scan dirlog once in reverse chunks and mark every matching non-deleted entry as status=3. */
static void dirlog_mark_deleted_matching(dirlog_match_fn match, const void *ctx)
{
    char dirlogpath[MAXPATHLEN];
    dirlog_cache *cache;
    uid_t oldid = geteuid();
    FILE *file = NULL;
    struct dirlog chunk_buf[DIRLOG_SCAN_CHUNK];
    struct dirlog_rev_scanner scan;
    struct dirlog entry;
    off_t rec_pos = 0;
    time_t now;
    int rc;

    delay_signaling();
    seteuid(0);
    glftpd_lock();

    cache = get_dirlog_cache();
    gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);
    file = fopen(dirlogpath, "r+b");
    if (file == NULL)
        goto end;

    if (dirlog_rev_init(&scan, file, chunk_buf, DIRLOG_SCAN_CHUNK) != 0)
        goto end;

    now = time(NULL) + zonecorr;
    while ((rc = dirlog_rev_next(&scan, &entry, &rec_pos)) == 1) {
        if (check_dirlog_struct(&entry) != 0) {
            dirlog_reset_damaged(dirlogpath, file);
            file = NULL;
            goto end;
        }
        if (entry.status != 3 && match(entry.dirname, ctx)) {
            entry.status = 3;
            entry.uptime = now;
            if (fseeko(file, rec_pos, SEEK_SET) != 0 ||
                fwrite(&entry, sizeof(struct dirlog), 1, file) < 1) {
                break;
            }
        }
    }
    fflush(file);
  end:
    if (file)
        fclose(file);
    return_dirlog_cache(cache);
    glftpd_unlock();
    seteuid(oldid);
    enable_signaling();
}

void dirlog_mark_deleted_tree(const char *dirpath_full)
{
    struct dirlog_tree_ctx ctx;
    assert(dirpath_full);

    dirlog_init_tree_ctx(&ctx, dirpath_full);
    dirlog_mark_deleted_matching(dirlog_match_tree, &ctx);
}

void dirlog_mark_deleted_batch(const char * const *paths, size_t count)
{
    struct dirlog_batch_ctx ctx;
    if (!paths || count == 0)
        return;

    ctx.items = malloc(count * sizeof(*ctx.items));
    if (!ctx.items) {
        for (size_t i = 0; i < count; i++)
            dirlog_edit((char *) paths[i], NULL, 3);
        return;
    }
    for (size_t i = 0; i < count; i++)
        dirlog_init_tree_ctx(&ctx.items[i], paths[i]);
    ctx.count = count;
    dirlog_mark_deleted_matching(dirlog_match_batch, &ctx);
    free(ctx.items);
}
