#include <config.h>
#include <sys/param.h>
#include <userfile.h>
#include <extensions.h>

#include <strings.h>
#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <ctype.h>

#include "headers.h"



void show_xdupe(char *fullname, int replymode);

/*
 * dupechk() reads $glftpd/ftp-data/logs/dupefile to check whether a given
 * filename has already been uploaded to the site.
 *
 * The original version (up to 1.30) has read this file record by record,
 * resulting in poor performance with large dupefiles.
 *
 * There are several ways how to improve this:
 * 
 * 1. Don't read the file record by record, but in larger blocks. This
 *    results in better usage of sequential disk i/o and hardware buffers
 *    as well as less context changes (as fread() ends up in the kernel).
 *
 * 2. Read the file backwards. This conflicts with option 1, as it kills
 *    the sequential disk i/o (unless we read large enough chunks). However,
 *    it greatly improves the chance of finding a dupe fast, especially
 *    if the dupefile is just growing fast. This also requires new dupes
 *    to be added at the end of the dupefile, not somewhere in the middle if
 *    there's an unused/deleted slow as before.
 *
 * 3. Use a cache, so the disk is only accessed when the cache couldn't tell
 *    us whether it's a dupe.
 *
 * 4. Remember the time threshold position in the dupefile - only entries
 *    which are at most X days old must be checked, all others can be ignored.
 *    This is easy when checking entries in reverse order if they are sorted
 *    chronologically.
 *  
 */

struct dupefile *df_cache = NULL;
struct dupefile *df_buffer = NULL;
/* 
 * use approx. 512kb memory for cache. this seems to be a fair amount, as
 * we never spent more than 1 MB per user for dupe-checking then.
 * in the long run, it might be an idea to realize the dupefile cache as
 * shared memory for all glftpd processes, this would also make cache
 * updating and invalidation on site undupe/file deletion easier. 
 * 
 * */
size_t df_cache_size = (512 * 1024) / sizeof(struct dupefile);
int df_cache_num_entries = 0;
time_t cache_time;

/* 
 * We use fcntl for locking. As we require only one lock per glftpd
 * process, use a global variable for it. 
 * 
 */
struct flock fl;

void lock_dupefile(FILE *fd)
{
    fl.l_type = F_WRLCK;        /* F_RDLCK, F_WRLCK, F_UNLCK    */
    fl.l_whence = SEEK_SET;     /* SEEK_SET, SEEK_CUR, SEEK_END */
    fl.l_start = 0;             /* Offset from l_whence         */
    fl.l_len = 0;               /* length, 0 = to EOF           */
    fl.l_pid = getpid();        /* our PID                      */

    fcntl(fileno(fd), F_SETLKW, &fl);   /* set the lock, waiting if necessary */
}

void unlock_dupefile(FILE *fd)
{
    fl.l_type = F_UNLCK;        /* tell it to unlock the region */
    fcntl(fileno(fd), F_SETLK, &fl);    /* set the region to unlocked */
}


int add_dupe(char *filename_to_add)
{
    int days = 0;
    FILE *file;
    char actname[255];
    time_t timenfo = time(NULL) + zonecorr;
    char dupefile[MAXPATHLEN];
    struct aclmember *entry;
    struct dupefile log;
    int random;
    uid_t oldid = geteuid();
    FILE *oldfile, *newfile;
    char newfilename[MAXPATHLEN], backupfile[MAXPATHLEN];
    struct dupefile *inbuf, *outbuf;
    int have_read, must_write, i;
    struct stat st;

    if (strrchr(filename_to_add, '/') == NULL)
        gl_trunc_strcpy(actname, filename_to_add, sizeof(actname));
    else
        gl_trunc_strcpy(actname, strrchr(filename_to_add, '/') + 1, sizeof(actname));

    entry = NULL;
    while (getaclentry("ignore_type", &entry)) {
        int cnt;
        for (cnt = 0; cnt < MAXARGS && entry->arg[cnt]; ++cnt) {
            if (match(actname, entry->arg[cnt]))
                return 0;
        }
    }

    entry = NULL;
    if (getaclentry("dupe_check", &entry) && ARG0)
        days = atoi(ARG0);

    if (!days)
        return 0;

    /*
     *   we want new dupe entries to be appended to the end of the dupefile
     *   now (see comments to dupechk() above). thus, it's no longer necessary
     *   to scan the whole dupefile for an deleted or too old entry which can
     *   be overwritten anymore.
     *   however, to keep the dupefile still self-managing, i.e. it shouldn't
     *   grow unlimited (especially as there is no dupefile-cleaning tool
     *   available in the distribution), we enforce the "compression" of the
     *   dupefile by picking a random number between 1 and 1000. If the random
     *   number equals any arbitrary number, we compress the dupefile. Thus,
     *   the dupefile gets compressed after every 1000th added file in average.
     *   Why 1000? It doesn't really matter, as the dupefile size doesn't 
     *   affect the dupecheck performance anymore. We just want to remove
     *   unnecessary entries every now and then, so the dupefile doesn't waste
     *   HDD space.
     *   "Compression" is done by removing all dupe entries with a timestamp
     *   older than X days (as set in glftpd.conf). As "deleted" dupes are
     *   set to timestamp 0, no special handling for them is required.
     *
     */

    gl_auto_check_sprintf(dupefile, sizeof(dupefile), "%s/logs/dupefile", datapath);
    delay_signaling();
    seteuid(0);

    timenfo -= 86400 * days;

/*   if ((file = fopen( dupefile, "r+b" )) == NULL) {
     seteuid(oldid);
     enable_signaling();
     return 0;
   }
		
   while (!feof(file)) 
   {
   	if (fread(&log, sizeof(struct dupefile), 1, file) < 1)
		continue;
	if (log.timeup > timenfo)  // If dupe entry is within dupe_check ignore 
		continue;
	else {
		fseek(file, -(sizeof(struct dupefile)), SEEK_CUR);
	      	break;
	}
   }		
*/

    /* append the dupe entry to the dupefile */
    {
        int dfd = open(dupefile, O_CREAT | O_WRONLY | O_APPEND, 0644);
        file = (dfd >= 0) ? fdopen(dfd, "ab") : NULL;
        if (dfd >= 0 && file == NULL)
            close(dfd);
    }
    if (file == NULL) {
        seteuid(oldid);
        enable_signaling();
        return 0;
    }

    lock_dupefile(file);        /* acquire lock */

    log.timeup = time(NULL) + zonecorr;
    memset(log.uploader, '\0', sizeof(log.uploader));
    memset(log.filename, '\0', sizeof(log.filename));
    gl_auto_check_strcpy(log.uploader, uf.name, sizeof(log.uploader));
    gl_auto_check_strcpy(log.filename, actname, sizeof(log.filename));
    fwrite(&log, sizeof(struct dupefile), 1, file);

    unlock_dupefile(file);      /* release lock */

    fflush(file);
    fclose(file);

    /* throw the dice */
    random = rand() % 5000;
    if (random < 5) {           // 1:1000 chance

        /* compress the dupefile */
        /* log_wtmp("DEBUG: \"compressing dupefile\""); */
        gl_auto_check_sprintf(newfilename, MAXPATHLEN, "%s.%d", dupefile, getpid());
        gl_auto_check_sprintf(backupfile, MAXPATHLEN, "%s.old", dupefile);

        inbuf = calloc(df_cache_size, sizeof(struct dupefile));
        outbuf = calloc(df_cache_size, sizeof(struct dupefile));
        if ((inbuf == NULL) || (outbuf == NULL)) {
            goto jumpout;
        }

        oldfile = fopen(dupefile, "rb");
        if (oldfile == NULL)
            goto jumpout;
        {
            int nfd = open(newfilename, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            newfile = (nfd >= 0) ? fdopen(nfd, "wb") : NULL;
            if (nfd >= 0 && newfile == NULL)
                close(nfd);
        }
        if (newfile == NULL) {
            fclose(oldfile);
            goto jumpout;
        }

        lock_dupefile(oldfile); /* acquire lock */

        while (1) {

            have_read = fread(inbuf, sizeof(struct dupefile), df_cache_size, oldfile);

            if (have_read <= 0)
                break;

            must_write = 0;

            for (i = 0; i < have_read; i++) {
                if (inbuf[i].timeup > timenfo) {
                    outbuf[must_write].timeup = inbuf[i].timeup;
                    gl_trunc_strcpy(outbuf[must_write].uploader, inbuf[i].uploader, sizeof(outbuf[must_write].uploader));
                    gl_trunc_strcpy(outbuf[must_write].filename, inbuf[i].filename, sizeof(outbuf[must_write].filename));
                    must_write++;
                }
            }

            fwrite(outbuf, sizeof(struct dupefile), must_write, newfile);

        }

        unlock_dupefile(oldfile);       /* release lock */

        if (fstat(fileno(oldfile), &st) == 0) {
            fchmod(fileno(newfile), st.st_mode);        //inherit mode from old dupefile
        }

        fclose(oldfile);
        fclose(newfile);

        unlink(backupfile);
        rename(dupefile, backupfile);
        unlink(dupefile);
        rename(newfilename, dupefile);
    }

  jumpout:
    seteuid(oldid);
    enable_signaling();

    return 1;
}

/* set up the dupefile cache */
void dupechk_create_cache(FILE *dupefile, char *dupefilename)
{
    struct stat stats;

    if (df_cache != NULL) {     /* delete old cache */
        free(df_cache);
        df_cache = NULL;
    }

    /* get some memory */
    df_cache = calloc(df_cache_size, sizeof(struct dupefile));

    if (df_cache == NULL)
        return;                 // no memory available, no cache :(

    /* check whether dupefile is larger or smaller than our cache */
    if (stat(dupefilename, &stats) == -1)
        return;                 // error fstat'ing !?

    if ((stats.st_size / sizeof(struct dupefile)) > df_cache_size) {
        /* dupefile is larger than cache, so buffer the tail only */
        fseek(dupefile, -(df_cache_size * sizeof(struct dupefile)), SEEK_END);
        df_cache_num_entries = fread(df_cache, sizeof(struct dupefile), df_cache_size, dupefile);
    } else {
        /* dupefile fits into cache completely */
        df_cache_num_entries = fread(df_cache, sizeof(struct dupefile), df_cache_size, dupefile);
    }

    /* set the timestamp on the cache */
    time(&cache_time);

    return;
}

/*
 *  dupechk_cache() : run dupecheck on the dupefile data we got cached
 */
int dupechk_cache(char *dupename, time_t timenfo, char ignore_case, char *fullname, char *dupefile)
{
    int i;
    time_t now;
    struct stat s;

    /*
     *  First, check whether the cache is still valid. We check the dupefile's
     *  modification time if the cache is older than 10 seconds. That's
     *  necessary to avoid missing unduping done by others. 
     *  
     */

    if (df_cache == NULL)
        return 0;

    time(&now);
    if ((now - cache_time) > 10) {      /* cache might be invalid */
        if (stat(dupefile, &s) == 0) {
            if (s.st_mtime > cache_time) {
                /* cache file has changed since we last read it. 
                 * thus, simply return here, cache will be refreshed
                 * automatically. */
                return 0;
            }
            /* otherwise, the dupe file still has not changed, so the
             * cache is known to be valid. */
        }
    }

    /* check the cache, backwards as well. wonder whether forward scanning
     * would be smarter, depends on the CPU cache hits/misses probably.
     * Should be optimized using a profiler one day ( in gl2 ;) ). */
    for (i = df_cache_num_entries - 1; i >= 0; i--) {

        /* we're going backwards and the cache is sorted by upload time,
         * so we can bail out if we've found the first too old entry. 
         * (ignore entries with timestamp 0, those are deleted dupes)   */
        if (df_cache[i].timeup == 0)
            continue;
        if (df_cache[i].timeup < timenfo)
            return 0;

        /* other checks are same as in the non-cache case */
        if (ignore_case == 0) {
            if (strcmp(df_cache[i].filename, dupename) != 0)
                continue;
        } else {
            if (strcasecmp(df_cache[i].filename, dupename) != 0)
                continue;
        }

        /* It is a dupe, so announce and return 1.  */
        hms_format(df_cache[i].timeup);

        if (send_xdupe)
            show_xdupe(fullname, 553);
        stringreply(553, 20, 1, dupename);
        /*lreply(553, "!H%s!h: !BThis file looks like a dupe!!!0", dupename); */
        stringreply(553, 21, 0, df_cache[i].uploader, dhmbuf);
        /*reply(553, "!hIt was uploaded by %.23s !h(!E%s!h ago).!0", df_cache[i].uploader, dhmbuf); */

        return 1;
    }

    /* if we get here, no dupe has been found in cache */
    return 0;
}

int dupechk(char *dupename, time_t timenfo, char ignore_case, char *fullname)
{
    FILE *fp;
    char dupefile[MAXPATHLEN];
    int first_chunk = 1;
    struct stat stats;
    off_t left_to_check;
    int num_read, i;

    gl_auto_check_sprintf(dupefile, sizeof(dupefile), "%s/logs/dupefile", datapath);
    if ((fp = fopen(dupefile, "rb")) == NULL)
        return 0;

    /* create cache if it doesn't exist yet */
    if (df_cache == NULL) {
        dupechk_create_cache(fp, dupefile);
    }

    /* check the cache first */
    if (dupechk_cache(dupename, timenfo, ignore_case, fullname, dupefile) == 1) {
        /* dupe was found in cache */
        fclose(fp);
        return 1;
    }

    /* OK, we had a cache miss, so it's either not a dupe or we have to
     * find it in the dupefile. 
     *
     * So, let's try to read the dupefile in a smart way... */

    /* first, make sure we got some memory for buffering the disk
     * reads. we're allocating this once on the heap, so we don't
     * have to waste time on memory allocation each time this function
     * is called. */
    if (df_buffer == NULL) {
        df_buffer = calloc(df_cache_size, sizeof(struct dupefile));
    }
    if (df_buffer == NULL)
        return 0;               /* out of memory, dupechecking disabled */

    if (stat(dupefile, &stats) == -1)
        return 0;               // error fstat'ing !?
    left_to_check = stats.st_size / sizeof(struct dupefile);

    // while (!feof(fp)) {
    while (left_to_check > 0) {

        if (((size_t) left_to_check) < df_cache_size) {
            /* we can read the whole thing */
            fseek(fp, 0, SEEK_SET);
            num_read = fread(df_buffer, sizeof(struct dupefile), left_to_check, fp);
            left_to_check = 0;
        } else {
            /* read the next chunk */
            left_to_check -= df_cache_size;
            fseek(fp, (left_to_check * sizeof(struct dupefile)), SEEK_SET);
            num_read = fread(df_buffer, sizeof(struct dupefile), df_cache_size, fp);
        }

        /* if we've just read the first chunk, it's a good idea to update
         * the cache, as ppl might be logged in quite a while on 0day/mp3
         * sites and the files uploaded most recently are the most 
         * important ones, so we want them in cache. */
        if (first_chunk == 1) {
            first_chunk = 0;
            if (df_cache != NULL) {
                df_cache_num_entries = num_read;
                memcpy(df_cache, df_buffer, num_read * sizeof(struct dupefile));
                time(&cache_time);      /* update the timestamp */
            }
        }

        /* now check the just-read entries backwards */
        for (i = num_read - 1; i >= 0; i--) {
            /* if we hit the first too old entry, we can quit.
             * note: deleting a dupe just sets its timestamp to 0, so ignore
             * those */
            if (df_buffer[i].timeup == 0)
                continue;
            if (df_buffer[i].timeup < timenfo) {
                fclose(fp);
                return 0;
            }

            if (ignore_case == 0) {     /* file.zip doesn't dupe File.zip */
                if (strcmp(df_buffer[i].filename, dupename) != 0)
                    continue;
            } else {            /* ignoring case like Windows, file.zip = File.zip */
                if (strcasecmp(df_buffer[i].filename, dupename) != 0)
                    continue;
            }

            /* It is a dupe, so return 1.  */
            hms_format(df_buffer[i].timeup);
            if (send_xdupe)
                show_xdupe(fullname, 553);
            stringreply(553, 20, 1, dupename);
            /*lreply(553, "!H%s!h: !BThis file looks like a dupe!!!0", dupename); */
            stringreply(553, 21, 0, df_buffer[i].uploader, dhmbuf);
            /*reply(553, "!hIt was uploaded by %.23s !h(!E%s!h ago).!0", df_buffer[i].uploader, dhmbuf); */
            fclose(fp);
            return 1;

        }                       /* end of for-loop "check all entries backwards" */

    }

    fclose(fp);
    return 0;
}

void sitefdupe(int msgcode, char *args)
{
    struct searches {
        char word[MAXPATHLEN];
        struct searches *next;
    };
    struct searches *list_head, *list = NULL;
    FILE *fp;
    char frame_buf[64], dupefile[MAXPATHLEN], *ptr;
    char tempbuf[MAXPATHLEN], workbuf[MAXPATHLEN], dupe[MAXPATHLEN];
    int ct, listed = 0, found = 0, total = 0, max = 20;
    struct dupefile log;
    struct tm *tmptr;

    gl_auto_check_sprintf(dupefile, sizeof(dupefile), "%s/logs/dupefile", datapath);
    if ((fp = fopen(dupefile, "r")) == NULL)
        return;

    /* Parse the options given by the client */
    gl_auto_check_strcpy(tempbuf, args, sizeof(tempbuf));
    ptr = strtok(tempbuf, " ");
    if (!ptr)
        return;
    if (is_numeric(ptr)) {
        max = atoi(ptr);
        ptr = strtok(NULL, " ");
    }

    if (!ptr)
        return;

    gl_auto_check_strcpy(dupe, ptr, sizeof(dupe));
    for (ct = 0; dupe[ct]; ++ct)
        dupe[ct] = tolower(dupe[ct]);

    list_head = NULL;
    while (!feof(fp)) {
        total++;
        if (fread(&log, sizeof(struct dupefile), 1, fp) < 1)
            continue;

        /* Skip unduped files */
        if (log.timeup == 0)
            continue;

        gl_auto_check_strcpy(workbuf, log.filename, sizeof(workbuf));
        for (ct = 0; workbuf[ct]; ++ct)
            workbuf[ct] = tolower(workbuf[ct]);

        if (!strstr(workbuf, dupe))
            continue;

        if (found < max) {
            if (!found) {
                list_head = (struct searches *) malloc(sizeof(struct searches));
                list = list_head;
            } else {
                list->next = (struct searches *) malloc(sizeof(struct searches));
                list = list->next;
            }
            list->next = NULL;
            {
                time_t tmp = log.timeup;
                struct tm tm_buf;
                tmptr = localtime_r(&tmp, &tm_buf);
                if (tmptr)
                    strftime(frame_buf, 64, "%m%d%y", tmptr);
                else
                    snprintf(frame_buf, sizeof(frame_buf), "000000");
            }
            snprintf(tempbuf, sizeof(tempbuf), "%s %s", frame_buf, log.filename);
            gl_auto_check_strcpy(list->word, tempbuf, sizeof(list->word));
            listed++;
        }
        found++;
    }
    fclose(fp);
    if (found) {
        list = list_head;
        while (list != NULL) {
            struct searches *next = list->next;
            lreply(msgcode, "%s", list->word);
            free(list);
            list = next;
        }
        stringreply(msgcode, 365, 1, listed, found, total);
        /*lreply(msgcode, " \n!C%d !cof !C%d !cdupes listed. (!D%ld !ctotal)!0", listed, found, total) */
    }
    return;
}

int run_pre_check(char *file_to_check)
{
    struct aclmember *entry;
    struct stat st;
    FILE *cmdf;
    char pathname[MAXPATHLEN];
    char *strptr;
    char work_buff[BUFSIZ];

    entry = NULL;
    while (getaclentry("pre_check", &entry) && ARG0) {
        if (ARG1 != NULL && !compare(ARG1, file_to_check, 1))
            continue;
        if (stat(ARG0, &st) != 0)
            break;              /* if script doesn't exist, move on to dupecheck */
        gl_auto_check_strcpy(pathname, file_to_check, sizeof(pathname));
        strptr = strrchr(pathname, '/');
        if (strptr) {
            *strptr = '\0';     /* replace slash with null (for pathname) */
            strptr++;
        } else {                /* i can't imagine why this would happen, but just in case */
            strptr = file_to_check;
            pathname[0] = '/';
            pathname[1] = '\0';
        }
        cmdf = glftpd_popen(ARG0, 2, strptr, pathname);
        if (!cmdf) {
            errorlog("Unable to execute pre_check script '%s'", ARG0);
            stringreply(553, 56, 0, strptr);
            return 1;
        }
        while (fgets(work_buff, sizeof work_buff, cmdf)) {
            int len = strlen(work_buff);
            if (len > 0 && work_buff[len - 1] == '\n')
                work_buff[--len] = '\0';
            if (work_buff[0] == '#' && work_buff[1] == '0')
                lreply(150, "%s", work_buff + 2);
            else
                lreply(553, "%s", work_buff);
        }

        int cnt = ftpd_pclose(cmdf);

        if (cnt) {
            if (cnt == 1 || cnt == 127)
                stringreply(553, 56, 0, strptr);
            /*reply(553, "!H%s!h: !BDupescript could not be executed.!0", strptr); */
            else
                stringreply(553, 55, 0, strptr);
            /*reply(553, "!H%s!h: !BUpload denied by pre_check script (also called dupescript).!0", strptr); */
            return 1;
        }
        break;
    }
    return 0;
}

int check_dupe(char *file_to_check)
{
    struct aclmember *entry;
    time_t curtime = time(NULL);        /* Current time */
    char dnbuff[255];           /* File_to_check stripped off dir */
    int days = 0;
    char ignore_case = 0;       /* act like UNIX by default */

    curtime += zonecorr;

    entry = NULL;
    if (getaclentry("dupe_check", &entry) && ARG0)
        days = atoi(ARG0);
    if (!days)
        return 0;

    if (ARG1 && strcmp(ARG1, "yes") == 0)
        ignore_case = 1;        /* like windows, ignoring case, using strcasecmp */

    if (strrchr(file_to_check, '/') == NULL)
        gl_trunc_strcpy(dnbuff, file_to_check, sizeof(dnbuff));
    else
        gl_trunc_strcpy(dnbuff, strrchr(file_to_check, '/') + 1, sizeof(dnbuff));

    entry = NULL;
    while (getaclentry("ignore_type", &entry)) {
        for (int cnt = 0; cnt < MAXARGS && entry->arg[cnt]; ++cnt) {
            if (match(dnbuff, entry->arg[cnt]))
                return 0;
        }
    }
    curtime -= 86400 * days;
    if (dupechk(dnbuff, curtime, ignore_case, file_to_check))
        return 1;               /* A dupe!  */
    return 0;                   /* No dupe  */
}


/*
 *  deleting dupes isn't necessary so often (only on file deletion,
 *  site undupe, or when uploading a file failed).
 *  unfortunately, the whole dupefile has to be searched for the dupe.
 *
 *  I've left this untouched and let it go record by record, as I don't
 *  mind the delay for the user in the described cases.
 *
 *  Only thing added was cache invalidation.
 *
 */
int dupedel(char *dupename, time_t datenfo, int report)
{
    FILE *fp;
    char dupefile[MAXPATHLEN];
    uid_t oldid = geteuid();
    int found = 0;
    struct dupefile log;

    gl_auto_check_sprintf(dupefile, sizeof(dupefile), "%s/logs/dupefile", datapath);
    delay_signaling();
    seteuid(0);
    if ((fp = fopen(dupefile, "r+b")) == NULL)
        goto end;

    lock_dupefile(fp);          /* get lock */

    while (!feof(fp)) {
        if (fread(&log, sizeof(struct dupefile), 1, fp) < 1)
            continue;
        if (log.timeup < datenfo)
            continue;
        if (match(log.filename, dupename)) {
            fseek(fp, -(sizeof(struct dupefile)), SEEK_CUR);
            log.timeup = (time_t) 0;
            fwrite(&log, sizeof(struct dupefile), 1, fp);
            fflush(fp);
            if (report)
                stringreply(200, 245, 1, log.filename);
            /*lreply(200, "!gUnduped!G: !g%s!0", log.filename); */
            found++;
        }
    }

    unlock_dupefile(fp);        /* release lock */

    fclose(fp);
  end:
    seteuid(oldid);
    enable_signaling();
    cache_time = 0;             /* invalidate local dupe cache */

    return (found);
}

void delete_dupe(char *file_to_delete, int report)
{
    time_t curtime = time(NULL);        /* Current time */
    char dnbuff[255];
    int days = 0;
    struct aclmember *entry;

    curtime += zonecorr;
    /*
     * Dupe checker can be DISABLED by setting dupe_check to 0
     */
    entry = NULL;
    if (getaclentry("dupe_check", &entry) && ARG0)
        days = atoi(ARG0);
    if (!days)
        return;                 /* Dupe checker disabled */

    if (strrchr(file_to_delete, '/') == NULL)
        gl_trunc_strcpy(dnbuff, file_to_delete, sizeof(dnbuff));
    else
        gl_trunc_strcpy(dnbuff, strrchr(file_to_delete, '/') + 1, sizeof(dnbuff));

    entry = NULL;
    while (getaclentry("ignore_type", &entry)) {
        for (int cnt = 0; cnt < MAXARGS && entry->arg[cnt]; ++cnt) {
            if (match(dnbuff, entry->arg[cnt]))
                return;
        }
    }

    curtime -= 86400 * days;
    int dupe_res = dupedel(dnbuff, curtime, report);
    if (report) {
        stringreply(200, 246, 1, dupe_res);
        /*reply(200, " \n!G%d !gdupes deleted.!0", dupe_res); */
    }
    return;
}

/* xdupe stuff by hoopy */
void get_xdupemode(void)
{                               /* Answer to XDUPE command without parameter */
    if (send_xdupe)
        stringreply(200, 247, 0, send_xdupe);
    /*reply(200, "Extended dupe mode %d is enabled.", send_xdupe); */
    else
        stringreply(200, 248, 0);
    /*reply(200, "Extended dupe mode is disabled."); */
    return;
}

void set_xdupemode(char *mode)
{                               /* Answer to XDUPE command with parameter */
    char *endp = NULL;
    long val;
    int value;

    errno = 0;
    val = strtol(mode, &endp, 10);
    if (endp == mode)
        value = 0;
    else if (errno == ERANGE || val < 0 || val > 4)
        value = 3;
    else
        value = (int) val;

    /*
       Valid modes are: 0 - turned off
       1 - turned on, multiple filenames per line
       2 - turned on, one filename per line up to 70 chars
       3 - turned on, one filename per line, no size limit
     */

    if (value) {
        send_xdupe = value;
        stringreply(200, 249, 0, send_xdupe);
        /*reply(200, "Activated extended dupe mode %d.", send_xdupe); */
    } else {
        send_xdupe = 0;
        stringreply(200, 250, 0);
        /*reply(200, "Disabled extended dupe mode."); */
    }
    return;
}

int check_xdupe(char *storepath)
{                               /* Check whether filename matches xdupe-filemask in glftpd.conf */
    char *filename;
    struct aclmember *entry;
    char *defaults[] = { "*.zip", "*.[Rr][0-9][0-9]", "*.[Rr][Aa][Rr]", "*.[mM][pP][3]", NULL };
    char **patterns = defaults;
    int i;

    entry = NULL;
    if (!getaclentry("xdupe", &entry)) {
        //no xdupe line in config, use defaults
        patterns = defaults;
    } else {
        if (ARG0 == NULL) {
            //lets guess that user want no xdupe
            return 0;
        }
        patterns = entry->arg;
    }

    filename = strrchr(storepath, '/');
    if (filename)
        filename++;
    else
        filename = storepath;
    for (i = 0; patterns[i]; i++)
        if (match(filename, patterns[i]))
            return 1;
    return 0;
}


void show_xdupe(char *fullname, int replymode)
{
    char *mydirname, *filename;
    struct stat s;
    char fn[MAXPATHLEN];
    DIR *mydir;
    struct dirent *entry;
    char myreply[1024];

    /* Initialize myreply */
    sprintf(myreply, "X-DUPE:");        /* length = 7 */

    /* Allocate memory for copy of string */
    mydirname = malloc(sizeof(char) * (strlen(fullname) + 1));
    if (mydirname == NULL) {
        lreply_always(replymode, "local resource failure: malloc()");
        return;
    }

    memcpy(mydirname, fullname, strlen(fullname) + 1);

    /* Strip filename from given string */
    filename = strrchr(mydirname, '/');
    if (filename != NULL)
        *filename = '\0';
    /* mydirname now is the name of our directory */

    /* Open directory for reading of filename entries */
    mydir = opendir(mydirname);
    if (mydir == NULL) {
        lreply_always(replymode, "local system error: opendir()");
        free(mydirname);
        return;
    }

    /* Read directory entry by entry */
    while ((entry = readdir(mydir))) {
        if (!check_xdupe(entry->d_name))
            continue;
        snprintf(fn, MAXPATHLEN - 1, "%s/%s", mydirname, entry->d_name);
        if (stat(fn, &s) != 0)
            continue;
        if (!S_ISREG(s.st_mode))        /* not a regular file */
            continue;
        if (xdupe_file_check == 1) {
            /* Legacy mode: report incomplete files (>0 bytes), but skip 0-byte files */
            if (s.st_size <= 0)
                continue;
        } else if (xdupe_file_check == 2) {
            /* Strict mode: skip 0-byte files and incomplete transfers (finished files are 0644) */
            if (s.st_size <= 0 || (s.st_mode & 0777) != 0644)
                continue;
        }
        /* Mode 0 (default): report any regular file that exists on disk (including 0-byte and incomplete) */
        /* Being in here means we found a file to show as x-dupe */
        switch (send_xdupe) {
        case 3:                /* mode 3 = 1 file per line, no size limit */
            lreply_always(replymode, "%s%s", "X-DUPE: ", entry->d_name);
            break;
        case 2:                /* mode 2 = 1 file per line, line 80 chars max */
            /* With "553- " as prefix we can use 75 chars max */
            gl_trunc_sprintf(myreply, 75, "X-DUPE: %s", entry->d_name);
            lreply_always(replymode, "%s", myreply);
            break;
        case 1:                /* mode 1 = several filenames per line, 80 chars max */
            if ((1 + strlen(myreply) + strlen(entry->d_name)) <= 75) {  /* filename is short enough to fit into current line */
                strcat(myreply, " ");   /* separate filenames with a blank */
                strcat(myreply, entry->d_name);
            } else {            /* line would be too long, so print it and start next */
                lreply_always(replymode, "%s", myreply);
                gl_trunc_sprintf(myreply, 75, "X-DUPE: %s", entry->d_name);
                /* ^^^ automatically truncates it if too long */
            }
            break;
        case 4:                /* all files on one big 1024 bytes long line */
            if ((strlen(myreply) + strlen(entry->d_name)) <= (sizeof(myreply) - 5)) {
                strcat(myreply, " ");
                strcat(myreply, entry->d_name);
            }
            /* else do nothing - maybe next filename will be shorter? */
            break;
        default:
            closedir(mydir);
            free(mydirname);
            return;
        }
    }                           /* Leaving this while-loop means we finished reading all directory entries */

    /* Clean up */
    closedir(mydir);

    /* Might be necessary to flush our reply buffer */
    if ((send_xdupe == 1 || send_xdupe == 4) && (strlen(myreply) > 7))
        lreply_always(replymode, "%s", myreply);

    /* We're done */
    free(mydirname);
    return;
}
