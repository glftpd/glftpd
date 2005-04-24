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

extern char *trim(char *str);
extern int show_message(int msgcode, char *msgname);
extern int delay_signaling();
extern int enable_signaling();

extern uid_t userid;
extern gid_t groupid;
extern char datapath[MAXPATHLEN];
extern char botscript_path[MAXPATHLEN];
extern int zonecorr;
extern void errorlog(char *fmt, ...);
extern FILE *glftpd_popen(const char *command, int count, ...);
extern int ftpd_pclose(FILE * iop);

//static struct dirlog log;

void botscript_exec(const char *type, const char *arg)
{
    struct stat st;
    if (stat(botscript_path, &st) == 0) {
	char buf[128];
	FILE *fp;
	const char *p, *script;
	// Checked to avoid unwanted execution in badly written shellscripts.
	// It's not necessary for execve().
	for (p = arg; *p; p++)
	    if (strchr("&;|`", *p) != NULL) {
		errorlog("bad chars in path, not executing botscript. (path=%s)", arg);
		return;
	    }
	script = strrchr(botscript_path, '/') + 1;
	fp = glftpd_popen(botscript_path, 3, (char *) script, (char *) type, (char *) arg);
	if (fp != NULL) {
	    while (fgets(buf, sizeof(buf), fp) != NULL);
	    ftpd_pclose(fp);
	} else
	    errorlog("error executing botscript: %s", strerror(errno));
    }
}


//dirlog cache, names are always null after last entry
//the cache maps dirlog file position to dirname
//so we dont have to search the whole file
//the cache is updated per request, so first request does the file search
//and next one just checks cached position


//get dirlog cache from shm, we must be locked !!!
dirlog_cache *get_dirlog_cache()
{
    assert(is_glftpd_locked());
    assert(shm_dirlog_cache);
    return shm_dirlog_cache;
}

//smart function :P
void return_dirlog_cache(dirlog_cache * cache)
{
    assert(cache);
    assert(is_glftpd_locked());
    assert(cache == shm_dirlog_cache);
    assert(shm_dirlog_cache);
    return;
}


//char *names_cache[DIRLOG_CACHE_SIZE];
//long fpos_cache[DIRLOG_CACHE_SIZE];

void init_dirlog_cache()
{
    int i;
    dirlog_cache *cache;

    cache = get_dirlog_cache();
    for (i = 0; i < DIRLOG_CACHE_SIZE; i++) {
	cache[i].name[0] = '\0';
	cache[i].fpos = -1;
    }
}

void destroy_dirlog_cache()
{
    init_dirlog_cache();
}

//is the struct looking ok ?
//returns 1 if not correct, 0 if correct
static int check_dirlog_struct(struct dirlog *dlog)
{
    assert(dlog);

    //this should be enough to find out of offset corruptions
    if (dlog->status > 3)
	return 1;

    return 0;
}

//look for seek pos of this dir in our cache
//return -1 if not found
static long search_cache_for_dir(dirlog_cache * cache, char *dirpath)
{
    int i;
    assert(dirpath);
    assert(cache);

    for (i = 0; i < DIRLOG_CACHE_SIZE; i++) {
	if (cache[i].name[0] == '\0') {
	    continue;
	}
	if (cache[i].fpos == (-1)) {
	    continue;
	}
	if (strcmp(dirpath, cache[i].name) == 0) {
	    //found it in cache

#ifdef DEBUG_DIRLOG_CACHE
	    errorlog("found dir in cache %s should be pos %ld", dirpath, cache[i].fpos);
#endif

	    return cache[i].fpos;
	}
    }
    return -1;
}

//update cache
static void add_dir_to_cache(dirlog_cache * cache, char *dirpath, long filepos)
{
    int i, a;

    assert(dirpath);
    assert(cache);
    assert(filepos >= 0);

#ifdef DEBUG_DIRLOG_CACHE
    errorlog("adding dir to cache %s %ld", dirpath, filepos);
#endif

    //find empty place
    for (i = 0; i < DIRLOG_CACHE_SIZE; i++) {
	if (cache[i].name[0] == '\0') {
	    gl_strncpy(cache[i].name, dirpath, MAXPATHLEN);
	    cache[i].fpos = filepos;
	    return;
	}
    }

#ifdef DEBUG_DIRLOG_CACHE
    errorlog("adding dir to caches end %s", dirpath);
#endif

    //no free space,delete oldest
    for (a = 1; a < DIRLOG_CACHE_SIZE; a++) {
	gl_strncpy(cache[a - 1].name, cache[a].name, MAXPATHLEN);
	cache[a - 1].fpos = cache[a].fpos;
    }
    gl_strncpy(cache[DIRLOG_CACHE_SIZE - 1].name, dirpath, MAXPATHLEN);
    cache[DIRLOG_CACHE_SIZE - 1].fpos = filepos;
}

//remove dir from cache
static void remove_dir_from_cache(dirlog_cache * cache, char *dirpath)
{
    int i, a;

    assert(dirpath);
    assert(cache);

#ifdef DEBUG_DIRLOG_CACHE
    errorlog("removing dir from cache %s", dirpath);
#endif

    //find empty place
    for (i = 0; i < DIRLOG_CACHE_SIZE; i++) {
	if (cache[i].name[0] == '\0') {
	    continue;
	}
	if (strcmp(dirpath, cache[i].name) == 0) {
	    //found it
	    //remove it
	    for (a = i + 1; a < DIRLOG_CACHE_SIZE; a++) {
		gl_strncpy(cache[a - 1].name, cache[a].name, MAXPATHLEN);
		cache[a - 1].fpos = cache[a].fpos;
	    }
	    cache[DIRLOG_CACHE_SIZE - 1].name[0] = '\0';
	    cache[DIRLOG_CACHE_SIZE - 1].fpos = -1;
	}
    }
}

//search dirlog for the dir entry
//returns file pointing to the entry and the entry read in dlog,NULL if not found
FILE *find_in_dirlog(struct dirlog *dlog, char *dirpath)
{
    char dirlogpath[MAXPATHLEN];
    char dirlogpath_damaged[MAXPATHLEN];
    struct stat st;
    long pos;
    FILE *file;
    int cache_pos;
    dirlog_cache *cache;
    assert(dlog);
    assert(dirpath);

    cache = get_dirlog_cache();

    snprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);

    file = fopen(dirlogpath, "r+b");
    if (file == NULL)
	goto end;

    //1. see if have seen this dir already
    cache_pos = search_cache_for_dir(cache, dirpath);
    if (cache_pos != -1) {
	if (fseek(file, cache_pos, SEEK_SET) != 0)
	    goto badcache;

	if (fread(dlog, sizeof(struct dirlog), 1, file) < 1)
	    goto badcache;
	if (fseek(file, cache_pos, SEEK_SET) != 0)
	    goto badcache;
	//read what we remember from cache
	if (check_dirlog_struct(dlog) != 0) {
	    //damaged dirlog
	    goto damaged;
	}
	if (strcmp(dlog->dirname, dirpath) == 0) {
	    //wow our cache actually found the dir
	    //so all the work wasnt for nothing :)

#ifdef DEBUG_DIRLOG_CACHE
	    errorlog("cache helped us finding %s", dirpath);
#endif
	    goto good_end;
	}
#ifdef DEBUG_DIRLOG_CACHE
	errorlog("cache suggested %s but found %s", dirpath, dlog->dirname);
#endif
      badcache:
	remove_dir_from_cache(cache, dirpath);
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

    goto end;

  damaged:
    //this is ugly but this is the only way to avoid damaged dirlog files
    //as soon as detected, delete it
    errorlog("your dirlog seems to be damaged, moving to .damaged !!!");
    snprintf(dirlogpath_damaged, sizeof(dirlogpath), "%s/logs/dirlog.damaged", datapath);
    unlink(dirlogpath_damaged);
    rename(dirlogpath, dirlogpath_damaged);
  end:
    return_dirlog_cache(cache);
    if (file)
	fclose(file);
    return NULL;
  good_end:
    return_dirlog_cache(cache);
    return file;
}

void logdir(char *logdir)
{
    char dirlogpath[MAXPATHLEN];
    FILE *fpout;
    uid_t oldid = geteuid();
    struct dirlog log;

    assert(logdir);

#ifdef DEBUG_DIRLOG_CACHE
    errorlog("logdir() %s", logdir);
#endif

    delay_signaling();
    seteuid(0);
    glftpd_lock();

    fpout = find_in_dirlog(&log, logdir);

    /* Clear out structure */
    log.status = 0;		/* 0 = NEWDIR */
    log.uptime = (time_t) 0;
    bzero(log.dirname, sizeof(log.dirname));
    log.uploader = (uid_t) 0;
    log.group = (gid_t) 0;
    log.files = 0;
    log.bytes = 0U;
    log.nxt = NULL;
    log.prv = NULL;

    /* File structure */
    log.uptime = time(NULL);
    log.uptime += zonecorr;
    gl_strncpy(log.dirname, logdir, sizeof(log.dirname));
    log.uploader = (uid_t) userid;
    log.group = (gid_t) groupid;


    if (fpout == NULL) {
	dirlog_cache *cache;

	//not found, add to end
	snprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);
	fpout = fopen(dirlogpath, "ab");

	cache = get_dirlog_cache();
	add_dir_to_cache(cache, logdir, ftell(fpout));
	return_dirlog_cache(cache);
    }

    if (fpout == NULL)
	goto end;
    fwrite(&log, sizeof(struct dirlog), 1, fpout);
    fflush(fpout);
    fclose(fpout);
    botscript_exec("NEWDIR", log.dirname);
  end:
    glftpd_unlock();
    seteuid(oldid);
    enable_signaling();
    return;
}

void dirlog_update(char *dirpath, unsigned long long bytes, int mode)
{
/* mode: 0 = add, 1 = subtract */
    FILE *file;
    uid_t oldid = geteuid();
    struct dirlog log;

    assert(dirpath);

    delay_signaling();
    seteuid(0);
    glftpd_lock();

#ifdef DEBUG_DIRLOG_CACHE
    errorlog("dirlog_update() %s", dirpath);
#endif

    file = find_in_dirlog(&log, dirpath);
    if (file == NULL)
	goto end;

    if (log.status == 3) {
	//was deleted before
	//resurrect it with empty stuff
	log.status = 0;		/* 0 = NEWDIR */
	log.uptime = (time_t) 0;
	bzero(log.dirname, sizeof(log.dirname));
	log.uploader = (uid_t) 0;
	log.group = (gid_t) 0;
	log.files = 0;
	log.bytes = 0U;
	log.nxt = NULL;
	log.prv = NULL;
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
  end:
    glftpd_unlock();
    seteuid(oldid);
    enable_signaling();
    return;
}

void dirlog_edit(char *dirpath, char *newpath, int update)
{
    FILE *file;
    uid_t oldid = geteuid();
    struct dirlog log;

    assert(dirpath);

#ifdef DEBUG_DIRLOG_CACHE
    errorlog("dirlog_edit() %s something %d", dirpath, update);
#endif

    delay_signaling();
    seteuid(0);
    glftpd_lock();

    file = find_in_dirlog(&log, dirpath);
    if (file == NULL)
	goto end;

    if (newpath) {
	dirlog_cache *cache;

	gl_strncpy(log.dirname, newpath, sizeof(log.dirname));
	cache = get_dirlog_cache();
	remove_dir_from_cache(cache, dirpath);
	add_dir_to_cache(cache, newpath, ftell(file));
	return_dirlog_cache(cache);
    }
    if (update) {
	log.status = update;
	log.uptime = time(NULL);
	log.uptime += zonecorr;
	if (update == 3) {
	    botscript_exec("DELDIR", log.dirname);
	}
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
