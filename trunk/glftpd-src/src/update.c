#include 	<config.h>
#include 	<dirlog.h>

#include 	<sys/stat.h>
#include	<string.h>
#include 	<sys/file.h>
#include	<fcntl.h>
#include	<dirent.h>
#include 	<stdio.h>
#include	<errno.h>
#include 	<sys/param.h>

/*#define S_IRWXA		(S_IRWXU | S_IRWXG | S_IRWXO) */

static struct dirlog *start = NULL;
static struct dirlog *finish = NULL;

void dup_log();
void update (char *dir);
int write_dirlog();
int read_dirlog();
void storelog();
void free_dirlog();
int update_log (struct dirlog log);
void get_dir_size(char *dirname, int *files, long *bytes);

extern char datapath[MAXPATHLEN];

extern int compare(char* wildcard, char* filename, int csens);
extern int delay_signaling();
extern int enable_signaling();
extern void reply (int n, char *fmt,...);
extern void lreply (int n, char *fmt,...);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);

void update(char *dir) {
        DIR *dirf = NULL;
        struct dirent *dn;
        struct stat st;
 	struct dirlog log;
        char temppath [MAXPATHLEN];
        char nambuf [MAXPATHLEN];
	long bytes;
	int files;
	uid_t oldid = geteuid();

	delay_signaling();
	seteuid(0);
	if ( read_dirlog() )
		goto error;
        if (getcwd(nambuf, MAXPATHLEN) == NULL)
		goto error;
	if ((dirf = opendir (nambuf)) == NULL)
		goto error;
        while ((dn = readdir(dirf))) {
                if (!strcmp(dn->d_name, ".") || !strcmp(dn->d_name, ".."))
                        continue;
		if (!compare(dir, dn->d_name, 0)) {
			stringreply(200, 313, 1, dn->d_name);
			/*lreply(200, "Skipping %s", dn->d_name); */
			continue;
		}
                snprintf(temppath, sizeof(temppath), "%s/%s", nambuf, dn->d_name);
                if (stat (temppath, &st) < 0)
			continue;
                if ( S_ISDIR(st.st_mode) && (st.st_mode & S_IRWXU) == S_IRWXU) {   	
                        log.status = 0;
			log.uptime = (time_t)st.st_mtime;
			log.uploader = (uid_t)st.st_uid;
			log.group = (gid_t)st.st_gid;
			strncpy(log.dirname, temppath, sizeof(log.dirname));
			bytes = 0L;
			files = 0;
			get_dir_size(temppath, &files, &bytes);
			log.files = files;
			log.bytes = bytes;
			if (update_log(log)) 
				goto error;
			stringreply(200, 314, 1, log.dirname);
			/*lreply(200, "!gUpdating!G: !g%s!0",log.dirname); */
                } else
		  stringreply(200, 315, 1, temppath);
		  /*lreply(200, "Skipping %s: mode is not 7xx", temppath); */
        }
        closedir(dirf);
	if ( write_dirlog() )
		goto error;
	free_dirlog();
	seteuid(oldid);
	enable_signaling();
	stringreply(200, 7, 0);
/*	lreply(200, "");
	reply(200, "Command successful."); */
	return;
error:
	if (dirf) closedir(dirf);
	free_dirlog();
	seteuid(oldid);
	enable_signaling();
	stringreply(200, 316, 0);
	/*reply(200, "!GError updating directory database.!0"); */
	return;
}

void get_dir_size(char *dirname, int *files, long *bytes) {
	DIR *dirg;
	struct dirent *dp;
        struct stat st;
	char temppath[MAXPATHLEN];

	dirg = opendir(dirname);
	if (dirg) {
	  while (1) {
	     dp = readdir(dirg);
	     if (!dp)
	     	break;
	     if (!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, "..") || 
		     !strcmp(dp->d_name, ".message"))
		continue;
	     snprintf(temppath, MAXPATHLEN, "%s/%s", dirname, dp->d_name);
	     stat (temppath, &st);
	     if (S_ISREG(st.st_mode)) {
	     	*(files) += 1;
	     	*(bytes) += st.st_size;
	     } else if ( S_ISDIR(st.st_mode) )
		get_dir_size(temppath, files, bytes);
	  }
 	closedir(dirg);
	}
}

int update_log(struct dirlog log) {
	struct dirlog *p_log, *n_log;
/*
	char *actname;
	
 	if ((actname = strrchr(log.dirname, '/')) == NULL)
		actname = log.dirname;
	else
		++actname;
*/
	for (p_log = start; p_log != NULL; p_log = p_log->nxt) {
		if (strcmp(p_log->dirname, log.dirname) == 0) {  /* Compare dirname with log path */
/*		if (strstr(p_log->dirname, actname)) {   Compare dirname with log path */
			dup_log(p_log, &log);
			return 0;
		}
	}
	if ((n_log = (struct dirlog *)malloc(sizeof(struct dirlog))) == NULL) 
		return 1;
	dup_log(n_log, &log);
	storelog(n_log, &start, &finish);	
	return 0;
}


int read_dirlog(void) {
	char work_buf[MAXPATHLEN];
	FILE *file;
	struct dirlog *log;
	int error = 0;

	snprintf(work_buf, sizeof(work_buf), "%s/logs/dirlog", datapath);
	if ((file = fopen(work_buf, "rb")) == NULL) {
		if (errno == ENOENT) return 0;	 /* no dirlog available. */
		return 1;   
	}
	while (1) {
		if ((log = (struct dirlog *)malloc(sizeof(struct dirlog))) == NULL) {
			++error;
			break;
		}
		fread(log, sizeof(struct dirlog), 1, file);
		if (ferror(file)) {
			free(log);
			++error;
			break;
		}
		if (feof(file)) {
			free(log);
			break;
		} else
			storelog(log, &start, &finish);
	}
	fclose(file);
	return(error);
}


int write_dirlog(void) {
	char work_buf[MAXPATHLEN];
	char lock_buf[MAXPATHLEN];
	FILE *file;
	struct stat st;
	struct dirlog *log;
	int error = 0;

	snprintf(work_buf, sizeof(work_buf), "%s/logs/dirlog", datapath);
	snprintf(lock_buf, sizeof(lock_buf), "%s.lock", work_buf);
	if (stat(work_buf, &st) < 0) error++;
	if ((file = fopen(lock_buf, "w+b")) == NULL) {
	        return 1;
	}
	for (log = start; log != NULL; log = log->nxt)
		if (fwrite(log, sizeof(struct dirlog), 1, file) < 1) {
			++error;
			break;
		}
	fflush(file);
	fclose(file);
	chmod(lock_buf, (mode_t)st.st_mode);
	if (error) {
		unlink(lock_buf);
		return 1;
	} else
		rename(lock_buf, work_buf);
	return 0;
}

void storelog(struct dirlog *i, struct dirlog **start, struct dirlog **finish) {
  struct dirlog *old = NULL;
  struct dirlog *p;

  if (*finish == NULL) {
      i->nxt = NULL;
      i->prv = NULL;
      *finish = i;
      *start = i;
      return;
    }
  p = *start;
  while (p) {
      if (p->uptime < i->uptime) {
          old = p;
          p = p->nxt;
      } else {
          if (p->prv) {
              p->prv->nxt = i;
              i->nxt = p;
              i->prv = p->prv;
              p->prv = i;
              return;
          }
          i->nxt = p;
          i->prv = NULL;
          p->prv = i;
          *start = i;
          return;
     }
  }
  old->nxt = i;
  i->nxt = NULL;
  i->prv = old;
  *finish = i;
}


void free_dirlog(void) {
   struct dirlog *log, *ptr;

   if (start == NULL)
        return;
   log = finish;
   while (log != NULL) {
        ptr = log->nxt;
        free(log);
        log = ptr;
   }
   start = finish = NULL;
}


void dup_log(struct dirlog *to, struct dirlog *from) {
	to->status = from->status;
	to->uptime = from->uptime;
	to->uploader = from->uploader;
	to->group = from->group;
	to->files = from->files;
	to->bytes = from->bytes;
	strcpy(to->dirname, from->dirname);
}

