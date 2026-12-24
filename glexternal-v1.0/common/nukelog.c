#include "config.h"
#include "userfile.h"
#include <sys/param.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h> */
#include <sys/stat.h>

#include <util.h>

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
    nukelog.status = 0;
    nukelog.nuketime = (time_t) 0;
    bzero(nukelog.dirname, sizeof(nukelog.dirname));
    bzero(nukelog.reason, sizeof(nukelog.reason));
    bzero(nukelog.nuker, sizeof(nukelog.nuker));
    bzero(nukelog.unnuker, sizeof(nukelog.unnuker));
    bzero(nukelog.nukee, sizeof(nukelog.nukee));
    nukelog.bytes = 0;
    nukelog.mult = 0;
    memset(nukelog.dummy, 0, 8);


    /* File structure */
    nukelog.nuketime = time(NULL);
    strncpy(nukelog.dirname, nukedir, sizeof(nukelog.dirname));
    strncpy(nukelog.reason, reason, sizeof(nukelog.reason));
    strncpy(nukelog.nuker, nuker, sizeof(nukelog.nuker));
    strncpy(nukelog.nukee, nukee, sizeof(nukelog.nukee));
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
    long pos;
    mode_t oldmask;
    char nukelogpath[MAXPATHLEN];

    snprintf(nukelogpath, MAXPATHLEN, "%s%s/logs/nukelog", rootpath, datapath);

    oldmask = umask(0000);
    file = fopen(nukelogpath, "r+b");
    if (file == NULL) {
	goto end;
    }
    stat(nukelogpath, &st);
    pos = (st.st_size / sizeof(struct nukelog));
    fseek(file, 0L, SEEK_END);
    for (; pos; pos--) {
	fseek(file, -(sizeof(struct nukelog)), SEEK_CUR);
	if (fread(&nukelog, sizeof(struct nukelog), 1, file) < 1)
	    break;
	fseek(file, -(sizeof(struct nukelog)), SEEK_CUR);
	if (strcmp(nukelog.dirname, dirpath) != 0)
	    continue;
	else {
	    nukelog.status = 1;
	    strncpy(nukelog.unnuker, unnuker, sizeof(nukelog.unnuker));
	    strncpy(nukelog.reason, reason, sizeof(nukelog.reason));
	    nukelog.nuketime = time(NULL);
	    fwrite(&nukelog, sizeof(struct nukelog), 1, file);
	    fflush(file);
	}
    }
    fclose(file);
  end:
    umask(oldmask);
    return;
}
