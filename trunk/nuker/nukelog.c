#include "config.h"
#include "userfile.h"
#include <sys/param.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h> */
#include <sys/stat.h>

extern void reply (int n, char *fmt,...);
extern char *trim (char *str);
extern char datapath[MAXPATHLEN];

struct nukelog {
	ushort status;	   /* 0 = NUKED, 1 = UNNUKED */
	time_t nuketime;
	char nuker[12];
	char unnuker[12];
	char nukee[12];
	ushort mult;
	float bytes;
	char reason[60];
	char dirname[255];
	struct nukelog *nxt;
	struct nukelog *prv;
};

/****************************************************************************
   NUKELOG_UPDATE
****************************************************************************/

void nukelog_update(char *nuker, char *nukee, ushort mult, float bytes, char *nukedir, char *reason) {
 	struct nukelog nukelog; 
   	char dirlog[MAXPATHLEN];
	FILE *fpout;
	mode_t oldmask;
	oldmask = umask (0000);

	/* Clear out structure */
	nukelog.status = 0;
	nukelog.nuketime = (time_t)0;
	bzero(nukelog.dirname, sizeof(nukelog.dirname));
	bzero(nukelog.reason, sizeof(nukelog.reason));
	bzero(nukelog.nuker, sizeof(nukelog.nuker));
	bzero(nukelog.unnuker, sizeof(nukelog.unnuker));
	bzero(nukelog.nukee, sizeof(nukelog.nukee));
	nukelog.bytes = 0;
	nukelog.mult = 0;
	nukelog.nxt = NULL;
	nukelog.prv = NULL;


	/* File structure */
	nukelog.nuketime = time(NULL);
	strncpy(nukelog.dirname, nukedir, sizeof(nukelog.dirname));
	strncpy(nukelog.reason, reason, sizeof(nukelog.reason));
	strncpy(nukelog.nuker, nuker, sizeof(nukelog.nuker));
	strncpy(nukelog.nukee, nukee, sizeof(nukelog.nukee));
	nukelog.bytes = bytes;
	nukelog.mult = mult;

	 
	snprintf (dirlog, MAXPATHLEN, "%s/logs/nukelog", datapath);
	fpout = fopen (dirlog, "ab" );
	if (fpout == NULL)
	{
		goto end;
	}
	fwrite (&nukelog, sizeof( struct nukelog ), 1, fpout);
	fflush (fpout);
	fclose (fpout);
end:
	umask (oldmask);
	return;
}
/*--- end of nukelog() -------------------------------------------------------*/
/****************************************************************************
        NUKELOG_EDIT
****************************************************************************/
void
nukelog_edit(char *dirpath, char *unnuker, char *reason)
{
        FILE *file;
	struct stat st;
	struct nukelog nukelog;
	long pos;
        mode_t oldmask;
        char nukelogpath[MAXPATHLEN];

        snprintf(nukelogpath, MAXPATHLEN, "%s/logs/nukelog", datapath);

        oldmask = umask(0000);
        file = fopen(nukelogpath, "r+b");
        if (file == NULL)
        {
                goto end;
        }
	stat(nukelogpath, &st);
	pos = (st.st_size / sizeof(struct nukelog) ); 
	fseek(file, 0L, SEEK_END);
        for (; pos; pos--)
	{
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

