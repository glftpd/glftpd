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

static void nukelog_sanitize(struct nukelog *n)
{
    n->nuker[sizeof(n->nuker) - 1] = '\0';
    n->unnuker[sizeof(n->unnuker) - 1] = '\0';
    n->nukee[sizeof(n->nukee) - 1] = '\0';
    n->reason[sizeof(n->reason) - 1] = '\0';
    n->dirname[sizeof(n->dirname) - 1] = '\0';
}

/****************************************************************************
   NUKELOG_UPDATE
****************************************************************************/

void nukelog_update(char *nuker, char *nukee, int mult, float bytes, char *nukedir, char *reason)
{
    struct nukelog nukelog;
    char dirlog[MAXPATHLEN];
    FILE *fpout;
    mode_t oldmask;
    oldmask = umask(0000);

    /* Clear out structure */
    memset(&nukelog, 0, sizeof(nukelog));

    /* File structure */
    nukelog.nuketime = time(NULL);
    strncpy(nukelog.dirname, nukedir, sizeof(nukelog.dirname) - 1);
    nukelog.dirname[sizeof(nukelog.dirname) - 1] = '\0';
    strncpy(nukelog.reason, reason, sizeof(nukelog.reason) - 1);
    nukelog.reason[sizeof(nukelog.reason) - 1] = '\0';
    strncpy(nukelog.nuker, nuker, sizeof(nukelog.nuker) - 1);
    nukelog.nuker[sizeof(nukelog.nuker) - 1] = '\0';
    strncpy(nukelog.nukee, nukee, sizeof(nukelog.nukee) - 1);
    nukelog.nukee[sizeof(nukelog.nukee) - 1] = '\0';
    nukelog.bytes = bytes;
    nukelog.mult = mult;


    snprintf(dirlog, MAXPATHLEN, "%s%s/logs/nukelog", rootpath, datapath);
    {
	int nfd = open(dirlog, O_CREAT | O_WRONLY | O_APPEND, 0644);
	fpout = (nfd >= 0) ? fdopen(nfd, "ab") : NULL;
	if (nfd >= 0 && fpout == NULL)
	    close(nfd);
    }
    if (fpout == NULL) {
	goto end;
    }
    fwrite(&nukelog, sizeof(struct nukelog), 1, fpout);
    fflush(fpout);
    fclose(fpout);
  end:
    umask(oldmask);
    return;
}

/*--- end of nukelog() -------------------------------------------------------*/
/****************************************************************************
        NUKELOG_EDIT
****************************************************************************/
void nukelog_edit(char *dirpath, char *unnuker, char *reason)
{
    FILE *file;
    struct stat st;
    struct nukelog nukelog;
    off_t rec_size = (off_t) sizeof(struct nukelog);
    off_t pos;
    mode_t oldmask;
    char nukelogpath[MAXPATHLEN];
    char dirpath_trunc[sizeof(nukelog.dirname)];

    strncpy(dirpath_trunc, dirpath, sizeof(dirpath_trunc) - 1);
    dirpath_trunc[sizeof(dirpath_trunc) - 1] = '\0';

    snprintf(nukelogpath, MAXPATHLEN, "%s%s/logs/nukelog", rootpath, datapath);

    oldmask = umask(0000);
    file = fopen(nukelogpath, "r+b");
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
	if (fread(&nukelog, sizeof(struct nukelog), 1, file) < 1)
	    break;
	nukelog_sanitize(&nukelog);
	if (nukelog.status != 0 || strcmp(nukelog.dirname, dirpath_trunc) != 0)
	    continue;
	nukelog.status = 1;
	strncpy(nukelog.unnuker, unnuker, sizeof(nukelog.unnuker) - 1);
	nukelog.unnuker[sizeof(nukelog.unnuker) - 1] = '\0';
	strncpy(nukelog.reason, reason, sizeof(nukelog.reason) - 1);
	nukelog.reason[sizeof(nukelog.reason) - 1] = '\0';
	nukelog.nuketime = time(NULL);
	if (fseeko(file, off, SEEK_SET) != 0)
	    break;
	if (fwrite(&nukelog, sizeof(struct nukelog), 1, file) < 1)
	    break;
	fflush(file);
    }
    fclose(file);
  end:
    umask(oldmask);
    return;
}
