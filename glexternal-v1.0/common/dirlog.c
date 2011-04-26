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

struct dirlog {
	ushort status;	   /* 0 = NEWDIR, 1 = NUKE, 2 = UNNUKE, 3 = DELETED */
	time_t uptime;
	ushort uploader;
	ushort group;
	ushort files;
	unsigned long bytes;
	char dirname[255];
	struct dirlog *nxt;
	struct dirlog *prv;
};


/***************************************************************************
        DIRLOG_EDIT
****************************************************************************/
void
dirlog_edit(char *dirpath, char *newpath, int update)
{
        FILE *file;
	struct stat st;
	struct dirlog dlog;
	long pos;
	mode_t oldmask;
        char dirlogpath[MAXPATHLEN];


        snprintf(dirlogpath, MAXPATHLEN, "%s%s/logs/dirlog", rootpath, datapath);

        oldmask = umask(0000);
        file = fopen(dirlogpath, "r+b");
        if (file == NULL)
        {
                goto end;
        }
	stat(dirlogpath, &st);
	pos = (st.st_size / sizeof(struct dirlog) );
	fseek(file, 0L, SEEK_END);
        for (; pos; pos--)
	{
		fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);
	 	if (fread(&dlog, sizeof(struct dirlog), 1, file) < 1)
                        break;
                fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);
		if (strcmp(dlog.dirname, dirpath) != 0)
                        continue;
                else {
		  if (newpath)
			strncpy(dlog.dirname, newpath, sizeof(dlog.dirname));
		  if (update) {
			dlog.status = update;
			dlog.uptime = time(NULL);
		  }
		  fwrite(&dlog, sizeof(struct dirlog), 1, file);
		  fflush(file);
                  break;
                }
        }
        fclose(file);
end:
        umask(oldmask);
        return;
}

