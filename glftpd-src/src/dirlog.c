#include <config.h>
#include <userfile.h>
#include <dirlog.h>
#include <online.h>

#include <sys/param.h>
#include <errno.h>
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


//dirlog cache, names are always null after last entry
//the cache maps dirlog file position to dirname
//so we dont have to search the whole file
//the cache is updated per request, so first request does the file search
//and next one just checks cached position

//get dirlog cache from shm, we must be locked !!!
dirlog_cache *get_dirlog_cache(void)
{
    char dirlogpath[MAXPATHLEN];
    int32_t fs = -1;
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
        fs = st.st_size;
    }
    if (fs != *last_dirlog_filesize) {
        errorlog("external utility modified dirlog, remembered filesize %" PRId32 " is not actual %" PRId32 ", this is not an error, cleaning cache...",
                 *last_dirlog_filesize, fs);
        init_dirlog_cache();
    }
    return shm_dirlog_cache;
}

void update_dirlog_filesize(void)
{
    char dirlogpath[MAXPATHLEN];
    int32_t fs = -1;
    struct stat st;
    assert(last_dirlog_filesize);

    //store actual dirlog size
    gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);
    if (stat(dirlogpath, &st) == -1) {
        errorlog("in return_dirlog_cache dirlog file could not be stated (dirlogpath) %s (errno) %d", dirlogpath, errno);
        fs = -1;
    } else {
        fs = st.st_size;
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

void init_dirlog_cache(void)
{
    int i;
    dirlog_cache *cache;
    assert(shm_dirlog_cache);
    cache = shm_dirlog_cache;
    for (i = 0; i < DIRLOG_CACHE_SIZE; i++) {
        cache[i].name[0] = '\0';
        cache[i].fpos = -1;
        cache[i].status = 0;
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


//look for seek pos of this dir in our cache
//return -1 if not found
//cache index will have position in cache array to found entry or -1
//this function always moves found entry to the from of the cache
//makes searching faster and makes sure stuff isnt removed unless
//its not used
static long search_cache_for_dir(dirlog_cache *cache, char *dirpath, int *cache_index)
{
    int i, a;
    dirlog_cache tmp_entry;
    assert(dirpath);
    assert(cache);
    assert(cache_index);
    *cache_index = -1;
    for (i = 0; i < DIRLOG_CACHE_SIZE; i++) {

        //end of cache list
        if (cache[i].status == (0)) {
            break;
        }
        if (strcmp(dirpath, cache[i].name) == 0) {

            //found it in cache
            log_debug(DEBUGLEVEL_DIRLOG, "found dir in cache %s with index %d should be pos %d status %d", dirpath, i, cache[i].fpos, cache[i].status);

            //we found it in cache, move it to the start
            //so frequently used dirs are not removed from cache
            if (i != 0) {
                tmp_entry = cache[i];
                for (a = i - 1; a >= 0; a--) {
                    cache[a + 1] = cache[a];
                }
                cache[0] = tmp_entry;
            }
            *cache_index = 0;
            if (cache[0].status == -1) {
                return -1;
            }
            return cache[0].fpos;
        }
    }
    return -1;
}


//update cache
//the dir must not exist in cache
//if filepos is -1 we will know the dir is not present in dirlog file
static void add_dir_to_cache(dirlog_cache *cache, char *dirpath, long filepos)
{
    int i, a;
    assert(dirpath);
    assert(cache);
    assert(filepos >= -1);

    {
        int index;
        log_debug(DEBUGLEVEL_DIRLOG, "adding dir to cache %s %ld", dirpath, filepos);
        if (search_cache_for_dir(cache, dirpath, &index) != -1) {
            log_debug(DEBUGLEVEL_DIRLOG, "adding already existing dir!!!");
            assert(0);
        }
    }

    //find empty place
    for (i = 0; i < DIRLOG_CACHE_SIZE; i++) {
        if (cache[i].status == 0) {
            goto add;
        }
    }

    log_debug(DEBUGLEVEL_DIRLOG, "adding dir to caches start and deleting oldest %s", dirpath);

    //no free space,delete oldest and add to the start
    for (a = DIRLOG_CACHE_SIZE - 1; a > 0; a--) {
        cache[a] = cache[a - 1];
    }
    i = 0;
  add:

    log_debug(DEBUGLEVEL_DIRLOG, "adding dir to caches %s position %d", dirpath, i);

    gl_auto_check_strcpy(cache[i].name, dirpath, sizeof(cache[i].name));
    cache[i].fpos = filepos;
    if (filepos == -1) {
        cache[i].status = -1;
    } else {
        cache[i].status = 1;
    }
    return;
}


//remove dir from cache
static void remove_dir_from_cache(dirlog_cache *cache, char *dirpath)
{
    int i, a;
    assert(dirpath);
    assert(cache);

    log_debug(DEBUGLEVEL_DIRLOG, "removing dir from cache %s", dirpath);

    search_cache_for_dir(cache, dirpath, &i);

    //nothing to remove
    if (i == -1) {
        errorlog("nothing to remove");
        return;
    }

    if (strcmp(dirpath, cache[i].name) != 0) {
        log_debug(DEBUGLEVEL_DIRLOG, "remove_dir_from_cache %s i %d,but in cache was %s", dirpath, i, cache[i].name);
    }
    //found it
    //remove it
    for (a = i + 1; a < DIRLOG_CACHE_SIZE; a++) {
        cache[a - 1] = cache[a];
    }
    cache[DIRLOG_CACHE_SIZE - 1].name[0] = '\0';
    cache[DIRLOG_CACHE_SIZE - 1].fpos = -1;
    cache[DIRLOG_CACHE_SIZE - 1].status = 0;
}


//search dirlog for the dir entry
//returns file pointing to the entry and the entry read in dlog,NULL if not found
FILE *find_in_dirlog(struct dirlog *dlog, char *dirpath_full)
{
    char dirlogpath[MAXPATHLEN];
    char dirlogpath_damaged[MAXPATHLEN];
    struct stat st;
    long pos;
    FILE *file;
    int cached_pos;
    int cache_index;
    dirlog_cache *cache;
    assert(dlog);
    assert(dirpath_full);

    // cut the dirpath to size of dirlog dirpath
    char dirpath[255];
    gl_trunc_strcpy(dirpath, dirpath_full, sizeof(dirpath));

    cache = get_dirlog_cache();
    gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);
    file = fopen(dirlogpath, "r+b");
    if (file == NULL)
        goto end;

    //1. see if have seen this dir already
    cached_pos = search_cache_for_dir(cache, dirpath, &cache_index);
    if (cached_pos != -1) {
        if (fseek(file, cached_pos, SEEK_SET) != 0)
            goto badcache;
        if (fread(dlog, sizeof(struct dirlog), 1, file) < 1)
            goto badcache;
        if (fseek(file, cached_pos, SEEK_SET) != 0)
            goto badcache;

        //read what we remember from cache
        if (check_dirlog_struct(dlog) != 0) {
            //damaged dirlog
            goto damaged;
        }
        if (strcmp(dlog->dirname, dirpath) == 0) {
            //wow our cache actually found the dir
            //so all the work wasnt for nothing :)

            log_debug(DEBUGLEVEL_DIRLOG, "cache helped us finding %s", dirpath);
            goto good_end;
        }
        log_debug(DEBUGLEVEL_DIRLOG, "cache suggested %s but found %s", dirpath, dlog->dirname);

      badcache:
        remove_dir_from_cache(cache, dirpath);
        cache_index = -1;
    }
    if (cache_index != -1) {
        //ok it was in cache
        //status must be -1 (not in dirlog file)
        //because if it was the first path would be used
        if (cache[cache_index].status != -1) {
            errorlog("something was wrong with cache, the dir was found was status wasnt -1 for %s", dirpath);
            remove_dir_from_cache(cache, dirpath);
            goto end;
        }
        //we know the file isnt in dirlog at all
        log_debug(DEBUGLEVEL_DIRLOG, "cache suggested that %s isnt in dirlog, we agree :)", dirpath);
        goto end;
    }
    //2. not in cache, lets search the whole file from the end
    if (fseek(file, 0L, SEEK_END) != 0)
        goto end;
    if (stat(dirlogpath, &st) != 0)
        goto end;
    pos = (st.st_size / sizeof(struct dirlog));
    for (; pos; pos--) {
        if (fseek(file, -(sizeof(struct dirlog)), SEEK_CUR) != 0)
            goto end;
        if (fread(dlog, sizeof(struct dirlog), 1, file) < 1)
            break;
        if (fseek(file, -(sizeof(struct dirlog)), SEEK_CUR) != 0)
            goto end;
        if (check_dirlog_struct(dlog) != 0) {

            //damaged dirlog
            goto damaged;
        }
        if (strcmp(dlog->dirname, dirpath) != 0) {
            continue;
        }
        //found it !!!
        add_dir_to_cache(cache, dirpath, ftell(file));
        goto good_end;
    }

    //its not in the file
    add_dir_to_cache(cache, dirpath, -1);
    goto end;
  damaged:
    //this is ugly but this is the only way to avoid damaged dirlog files
    //as soon as detected, delete it
    errorlog("your dirlog seems to be damaged, moving to .damaged and creating new one !!!");
    gl_auto_check_sprintf(dirlogpath_damaged, sizeof(dirlogpath_damaged), "%s/logs/dirlog.damaged", datapath);
    init_dirlog_cache();
    unlink(dirlogpath_damaged);
    rename(dirlogpath, dirlogpath_damaged);
    if (file)
        fclose(file);
    file = NULL;
    file = fopen(dirlogpath, "ab+");
    if (file)
        fclose(file);
    file = NULL;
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
        //not found, add to end
        gl_auto_check_sprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);
        fpout = fopen(dirlogpath, "ab");
        remove_dir_from_cache(cache, log.dirname);
        add_dir_to_cache(cache, log.dirname, ftell(fpout));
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


//this updates status for a dir inside dirlog
//so it also updates all subdirs recursively
//if new file arrived to /site/a/b/c/d/cd1 we need to update
//all dirs in dirlog, for this we use our cache now
//with the cache we want to make sure that often used dirs
//are not removed so we always move those to the start
//(done inside search_cache_for_dir)
//TODO:this function could be faster if find_in_dirlog was updating cache
//for all subdirs so next searches would be precached during first
//iteration but since we cache eventually its no problem
void dirlog_update(char *dirpath, unsigned long long bytes, int mode)
{
/* mode: 0 = add, 1 = subtract */
    FILE *file;
    uid_t oldid = geteuid();
    struct dirlog log;
    char tmp_path[MAXPATHLEN];
    assert(dirpath);
    delay_signaling();
    seteuid(0);
    glftpd_lock();

    // trunc the full name
    gl_trunc_strcpy(tmp_path, dirpath, sizeof(tmp_path));

    log_debug(DEBUGLEVEL_DIRLOG, "dirlog_update() %s %s", dirpath, tmp_path);

    //strip ending /
    {
        int len = strlen(tmp_path);
        if (tmp_path[len - 1] == '/') {
            tmp_path[len - 1] = '\0';
        }
    }

    //go thru all dirs and always remove last /
    //so /a/b/c -> /a/b ...
    while (strcmp(tmp_path, "") != 0) {

        log_debug(DEBUGLEVEL_DIRLOG, "updating %s", tmp_path);

        //is the path dirlogged ?
        if (rights_check("dirlog", tmp_path, 2)) {
            file = find_in_dirlog(&log, tmp_path);
            if (file != NULL) {
                if (log.status == 3) {
                    //was deleted before
                    //resurrect it with empty stuff
                    static_assert(sizeof(log) == sizeof(struct dirlog), "wrong dirlog size");
                    bzero(&log, sizeof(struct dirlog));
                }
                if (mode == 1) {
                    if (log.files > 0)
                        log.files--;
                    if (bytes >= log.bytes)
                        log.bytes = 0U;

                    else
                        log.bytes -= bytes;
                } else {
                    log.files++;
                    log.bytes += bytes;
                }
                fwrite(&log, sizeof(struct dirlog), 1, file);
                fflush(file);
                fclose(file);
            }                   //file != NULL
        }                       //was dirlogged
        {
            char *pos;
            pos = strrchr(tmp_path, '/');
            if (pos == NULL) {
                errorlog("something weird happened during dirlog_update %s and %s", dirpath, tmp_path);
                assert(0);
            }
            *pos = '\0';
        }
    }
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
        add_dir_to_cache(cache, newpath, ftell(file));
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
