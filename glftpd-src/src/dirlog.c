#include <config.h>
#include <userfile.h>
#include <dirlog.h>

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
extern FILE *glftpd_popen(char *argv0, char *argv1, char *argv2, char *argv3, char *argv4);
extern int ftpd_pclose(FILE * iop);

static struct dirlog log;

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
	fp = glftpd_popen(botscript_path, (char *) script, (char *) type, (char *) arg, NULL);
	if (fp != NULL) {
	    while (fgets(buf, sizeof(buf), fp) != NULL);
	    ftpd_pclose(fp);
	} else
	    errorlog("error executing botscript: %s", strerror(errno));
    }
}

void logdir(char *logdir)
{
    char dirlog[MAXPATHLEN];
    FILE *fpout;
    uid_t oldid = geteuid();

    /* Clear out structure */
    log.status = 0;		/* 0 = NEWDIR */
    log.uptime = (time_t) 0;
    bzero(log.dirname, 255);
    log.uploader = (uid_t) 0;
    log.group = (gid_t) 0;
    log.files = 0;
    log.bytes = 0U;
    log.nxt = NULL;
    log.prv = NULL;

    /* File structure */
    log.uptime = time(NULL);
    log.uptime += zonecorr;
    strncpy(log.dirname, logdir, 255);
    log.uploader = (uid_t) userid;
    log.group = (gid_t) groupid;

    snprintf(dirlog, sizeof(dirlog), "%s/logs/dirlog", datapath);
    seteuid(0);
    fpout = fopen(dirlog, "ab");
    if (fpout == NULL)
	goto end;
    fwrite(&log, sizeof(struct dirlog), 1, fpout);
    fflush(fpout);
    fclose(fpout);
    botscript_exec("NEWDIR", log.dirname);
  end:
    seteuid(oldid);
    enable_signaling();
    return;
}

void dirlog_update(char *dirpath, unsigned long long bytes, int mode)
{
/* mode: 0 = add, 1 = subtract */
    FILE *file;
    char dirlogpath[MAXPATHLEN];
    uid_t oldid = geteuid();

    snprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);

    delay_signaling();
    seteuid(0);
    if ((file = fopen(dirlogpath, "r+b")) == NULL)
	goto end;
    while (!feof(file)) {
	if (fread(&log, sizeof(struct dirlog), 1, file) < 1)
	    break;
	if (strncmp(log.dirname, dirpath, strlen(log.dirname)) != 0)
	    continue;
	if (log.status == 3)
	    continue;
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
	fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);
	fwrite(&log, sizeof(struct dirlog), 1, file);
	fflush(file);
    }
    fclose(file);
  end:
    seteuid(oldid);
    enable_signaling();
    return;
}

void dirlog_edit(char *dirpath, char *newpath, int update)
{
    FILE *file;
    struct stat st;
    long pos;
    uid_t oldid = geteuid();
    char dirlogpath[MAXPATHLEN];

    snprintf(dirlogpath, sizeof(dirlogpath), "%s/logs/dirlog", datapath);

    delay_signaling();
    seteuid(0);
    file = fopen(dirlogpath, "r+b");
    if (file == NULL)
	goto end;
    stat(dirlogpath, &st);
    pos = (st.st_size / sizeof(struct dirlog));
    fseek(file, 0L, SEEK_END);
    for (; pos; pos--) {
	fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);
	if (fread(&log, sizeof(struct dirlog), 1, file) < 1)
	    break;
	fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);
	if (strcmp(log.dirname, dirpath) != 0)
	    continue;
	else {
	    if (newpath)
		strncpy(log.dirname, newpath, sizeof(log.dirname));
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
	    break;
	}
    }
    fclose(file);
  end:
    seteuid(oldid);
    enable_signaling();
    return;
}
