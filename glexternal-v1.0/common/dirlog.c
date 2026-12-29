#include "config.h"
#include "userfile.h"
#include <sys/param.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h> */
#include <sys/stat.h>
#include <sys/types.h>

#include <util.h>

/***************************************************************************
        DIRLOG_EDIT
****************************************************************************/
void dirlog_edit(char *dirpath, char *newpath, int update)
{
    FILE *file;
    struct stat st;
    struct dirlog dlog;
    off_t rec_size = (off_t) sizeof(struct dirlog);
    off_t pos;
    mode_t oldmask;
    char dirlogpath[MAXPATHLEN];
    char dirpath_trunc[sizeof(dlog.dirname)];

    strncpy(dirpath_trunc, dirpath, sizeof(dirpath_trunc) - 1);
    dirpath_trunc[sizeof(dirpath_trunc) - 1] = '\0';

    snprintf(dirlogpath, MAXPATHLEN, "%s%s/logs/dirlog", rootpath, datapath);

    oldmask = umask(0000);
    file = fopen(dirlogpath, "r+b");
    if (file == NULL) {
	goto end;
    }
    if (fstat(fileno(file), &st) != 0) {
	fclose(file);
	goto end;
    }
    pos = (st.st_size > 0) ? (st.st_size / rec_size) : 0;
    for (; pos > 0; pos--) {
	off_t off = (pos - 1) * rec_size;
	if (fseeko(file, off, SEEK_SET) != 0)
	    break;
	if (fread(&dlog, sizeof(struct dirlog), 1, file) < 1)
	    break;
	dlog.dirname[sizeof(dlog.dirname) - 1] = '\0';
	if (strcmp(dlog.dirname, dirpath_trunc) != 0)
	    continue;
	if (newpath) {
	    strncpy(dlog.dirname, newpath, sizeof(dlog.dirname) - 1);
	    dlog.dirname[sizeof(dlog.dirname) - 1] = '\0';
	}
	if (update) {
	    dlog.status = update;
	    dlog.uptime = time(NULL);
	}
	if (fseeko(file, off, SEEK_SET) != 0)
	    break;
	if (fwrite(&dlog, sizeof(struct dirlog), 1, file) < 1)
	    break;
	fflush(file);
	break;
    }
    fclose(file);
  end:
    umask(oldmask);
    return;
}
