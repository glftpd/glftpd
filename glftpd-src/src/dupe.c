#include <sys/param.h>
#include <config.h>
#include <userfile.h>
#include <extensions.h>

#include <strings.h>
#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>

extern void reply( int n, char *fmt, ... );
extern void lreply( int n, char *fmt, ... );
extern void hms_format (time_t testtime);
extern int enable_signaling();
extern int delay_signaling();
extern int match( char *s, char *p );
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern int compare(char* wildcard, char* filename, int csens);
extern int ftpd_pclose(FILE * iop);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);

extern struct UF uf;
extern int zonecorr;
extern char dhmbuf[20];		
extern char datapath[MAXPATHLEN];

extern int send_xdupe;

struct dupefile {
	char filename[256];
	time_t timeup;
	char uploader[25];
};
void show_xdupe (char *fullname, int replymode);

int add_dupe(char *filename_to_add) {
   int	  days = 0;
   FILE   *file;  
   char   actname[255];
   time_t timenfo = time( NULL ) + zonecorr;
   char	  dupefile[MAXPATHLEN];
   struct aclmember *entry;
   struct dupefile log;
   uid_t oldid = geteuid();

   if (strrchr( filename_to_add, '/' ) == NULL )
      strncpy(actname, filename_to_add, sizeof(actname));
   else
      strncpy(actname, strrchr( filename_to_add, '/') + 1, sizeof(actname));

   entry = NULL;
   while (getaclentry("ignore_type", &entry)) {
	int cnt;
	for (cnt=0; cnt<MAXARGS; cnt++) {
		if (entry->arg[cnt] == NULL) break;
		if (match(actname, entry->arg[cnt])) 
			return 0;
	}
   }
		
   entry = NULL;
   if (getaclentry("dupe_check", &entry) && ARG0) 
   	days = atoi(ARG0);

   if (!days) return 0;

   snprintf( dupefile, sizeof(dupefile), "%s/logs/dupefile", datapath );
   delay_signaling();
   seteuid(0);
   if ((file = fopen( dupefile, "r+b" )) == NULL) {
     seteuid(oldid);
     enable_signaling();
     return 0;
   }
   timenfo -= 86400 * days;
		
   while (!feof(file)) 
   {
   	if (fread(&log, sizeof(struct dupefile), 1, file) < 1)
		continue;
	if (log.timeup > timenfo)  /* If dupe entry is within dupe_check ignore */
		continue;
	else {
		fseek(file, -(sizeof(struct dupefile)), SEEK_CUR);
	      	break;
	}
   }		
   log.timeup = time(NULL) + zonecorr;
   memset(log.uploader, '\0', sizeof(log.uploader));
   memset(log.filename, '\0', sizeof(log.filename));
   strncpy(log.uploader, uf.name, 23);
   strncpy(log.filename, actname, 254);				  					 		
   fwrite( &log, sizeof(struct dupefile), 1, file);
   fflush(file);
   fclose(file);
   seteuid(oldid);
   enable_signaling();
   return 1;
}


int dupechk(char *dupename, time_t timenfo, char ignore_case, char *fullname) {
	FILE *fp;
	char dupefile[MAXPATHLEN];
	struct dupefile log;

 	snprintf(dupefile, sizeof(dupefile), "%s/logs/dupefile", datapath);
	if ((fp = fopen(dupefile, "rb")) == NULL)
		return 0;

	fseek(file, 0L, SEEK_END);
	while (ftell(fp) != 0L) {
		if (fseek(file, -(sizeof(struct dirlog)), SEEK_CUR) != 0)
			break;
		if (fread(&log, sizeof(struct dupefile), 1, fp) < 1) {
			fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);
			continue;
		} else
			fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);

		if (log.timeup < timenfo) /* If log entry is older than dupe time break out */
			break;

		if (ignore_case == 0) { /* file.zip doesn't dupe File.zip */
		  if (strcmp(log.filename, dupename) != 0)
		    continue;
		} else { /* ignoring case like Windows, file.zip = File.zip */
		  if (strcasecmp(log.filename, dupename) != 0)
		    continue;
		}
		/* It is a dupe, so return 1.  */
		hms_format(log.timeup);
		if (send_xdupe) show_xdupe (fullname, 553);
		stringreply(553, 20, 1, dupename);
		/*lreply(553, "!H%s!h: !BThis file looks like a dupe!!!0", dupename); */
		stringreply(553, 21, 0, log.uploader, dhmbuf);
		/*reply(553, "!hIt was uploaded by %.23s !h(!E%s!h ago).!0", log.uploader, dhmbuf); */
		fclose(fp);
		return 1;
	}    
	fclose(fp);
	return 0;
}

void sitefdupe(int msgcode, char *args) {
	struct searches {
		char *word;
		struct searches *next;
	};
	struct searches *list_head, *list;
	FILE *fp;
	char frame_buf[64], dupefile[MAXPATHLEN], *ptr;
	char tempbuf[MAXPATHLEN], workbuf[MAXPATHLEN], dupe[MAXPATHLEN];
	int ct, listed = 0, found = 0, total = 0, max = 20;
	struct dupefile log;
	struct tm *tmptr;

	snprintf(dupefile, sizeof(dupefile), "%s/logs/dupefile", datapath);
	if ((fp = fopen(dupefile, "r")) == NULL)
		return;

	/* Parse the options given by the client */
	strncpy(tempbuf, args, sizeof(tempbuf));
	ptr = strtok(tempbuf, " ");
	if (is_numeric(ptr)) {
	  max = atoi(ptr);
	  ptr = strtok(NULL, " ");
	}

	strncpy(dupe, ptr, sizeof(dupe));
	for (ct=0; ct < strlen(dupe); ct++)
		dupe[ct] = tolower(dupe[ct]);

	list_head = NULL;
	while (!feof(fp)) {
		total++;
		if (fread(&log, sizeof(struct dupefile), 1, fp) < 1) 
			continue;

		strncpy(workbuf, log.filename, sizeof(workbuf));
		for (ct=0; ct < strlen(workbuf); ct++)
			workbuf[ct] = tolower(workbuf[ct]);

		if (!strstr(workbuf, dupe))
			continue;

		if (found < max) {
		  if (!found) {
			list_head = (struct searches *)malloc(sizeof(struct searches));
			list = list_head;
		  } else {
			list->next = (struct searches *)malloc(sizeof(struct searches));
			list = list->next;
		  }
		  ptr = (struct tm *)localtime(&log.timeup);
		  strftime(frame_buf, 64, "%m%d%y",ptr);
		  snprintf(tempbuf, sizeof(tempbuf), "%s %s", frame_buf, log.filename);
		  strcpy(list->word, tempbuf);
		  listed++;
		}
		found++;
	}
	fclose(fp);
	if (found) {
		list=list_head;
		while (list_head!=NULL) {
			list_head=list->next;
			lreply(msgcode, "%s", list->word);
			free(list->word);
			free(list);
			list=list_head;
		}
		stringreply(msgcode, 365, 1, listed, found, total);
		/* lreply(msgcode,"!C%d !cof !C%d !cdupes listed. (!D%ld !ctotal)!0",listed, found, total) */
	}
	return;
}

int check_dupe( char *file_to_check ) {
   time_t  curtime = time(NULL);		/* Current time */
   char    dnbuff[255]; 	/* File_to_check stripped off dir */
   char    *parg;   
   static int     cnt = 0;	/* Counter */
   int     days = 0;
   char    work_buff[BUFSIZ], ignore_case = 0; /* act like UNIX by default */
   struct  stat st;
   struct  aclmember *entry;
   FILE *cmdf, *glftpd_popen();											 
   char pathname[MAXPATHLEN];
   char *strptr;
	
	curtime += zonecorr;
	entry = NULL; 
	while (getaclentry("pre_check", &entry) && ARG0) {
		if (ARG1 != NULL && !compare(ARG1, file_to_check, 1))
			continue;
	   	if (stat(ARG0, &st) != 0)
			break; /* if script doesn't exist, move on to dupecheck */
		parg = strrchr(ARG0, '/') + 1;
		strncpy(pathname, file_to_check, sizeof(pathname));
		strptr = strrchr(pathname, '/');
		if (strptr) {
			*strptr = '\0'; /* replace slash with null (for pathname) */
			strptr++; 
		} else { /* i can't imagine why this would happen, but just in case */
			strptr = file_to_check;
			pathname[0] = '/';
			pathname[1] = '\0';
		}
		cmdf = glftpd_popen(ARG0, parg, strptr, pathname, NULL);
		if (!cmdf) {
			errorlog("Unable to execute pre_check script '%s'", ARG0);
			return 0;
		} else {
			while (fgets(work_buff, sizeof work_buff, cmdf)) {
				int len = strlen(work_buff);
				if (len>0 && work_buff[len-1]=='\n')
					work_buff[--len] = '\0';
				if (work_buff[0] == '#' && work_buff[1] == '0')
				  lreply(150, "%s", work_buff+2);
				else
				  lreply(553, "%s", work_buff);
				/*FFLUSH(stdout); */
			}
			cnt = ftpd_pclose(cmdf);
		}
		if (cnt >= 2) {
			stringreply(553, 55, 0, strptr);
			/*reply(553, "!H%s!h: !BUpload denied by dupescript.!0", strptr);*/
			return 1;
		}
		if (cnt == 1 || cnt == 127) {
			stringreply(553, 56, 0, strptr);
			/*reply(553, "!H%s!h: !BDupescript could not be executed.!0", strptr);*/
			return 1;
		}
		break;
	}

	entry = NULL;
	if (getaclentry("dupe_check", &entry) && ARG0) 
		days = atoi(ARG0);
	if (!days) return 0;

	if (ARG1 && strcmp(ARG1, "yes") == 0)
	  ignore_case = 1; /* like windows, ignoring case, using strcasecmp */

   	if (strrchr( file_to_check, '/' ) == NULL )
      		strncpy(dnbuff, file_to_check, sizeof(dnbuff));
   	else
   		strncpy(dnbuff, strrchr(file_to_check, '/') + 1, sizeof(dnbuff));

	entry = NULL;
        while (getaclentry("ignore_type", &entry)) {
                for (cnt=0; cnt<MAXARGS; cnt++) {
                        if (entry->arg[cnt] == NULL) break;
                        if (match(dnbuff, entry->arg[cnt])) return 0;
                }
        }
   	curtime -= 86400 * days;
   	if (dupechk(dnbuff, curtime, ignore_case, file_to_check))
      		return 1;	/* A dupe!  */
        return 0;	/* No dupe  */
}


int dupedel(char *dupename, time_t datenfo, int report) {
	FILE *fp;
	char dupefile[MAXPATHLEN];
	uid_t oldid = geteuid();
	int found = 0;
	struct dupefile log;

	snprintf(dupefile, sizeof(dupefile), "%s/logs/dupefile", datapath);
	delay_signaling();
	seteuid(0);
	if ((fp = fopen(dupefile, "r+b")) == NULL) 
		goto end;

	while (!feof(fp)) {
		if (fread(&log, sizeof(struct dupefile), 1, fp) < 1)
			continue;
		if (log.timeup < datenfo)
			continue;
		if (match(log.filename, dupename)) {   
/*  		if (compare(dupename, log.filename, 1)) {  */
   			fseek(fp, -(sizeof(struct dupefile)), SEEK_CUR);
			log.timeup = (time_t)0;
			fwrite(&log, sizeof(struct dupefile), 1, fp);
			fflush(fp);
			if (report)
				stringreply(200, 245, 1, log.filename);
				/*lreply(200,"!gUnduped!G: !g%s!0",log.filename); */
			found++;
	     	}
	}
	fclose(fp);
end:
	seteuid(oldid);
	enable_signaling();
	return (found); 	
}
	 
void delete_dupe(char *file_to_delete, int report) {
	time_t curtime = time(NULL);		/* Current time */
	char dnbuff[255];
	static int cnt;		/* Counter */
	int days = 0;
	struct  aclmember *entry;

	curtime += zonecorr;
	/*
	 * Dupe checker can be DISABLED by setting dupe_check to 0
	 */
	entry = NULL;
	if (getaclentry("dupe_check", &entry) && ARG0) 
		days = atoi(ARG0);
	if (!days)
		return;  /* Dupe checker disabled */

        if (strrchr(file_to_delete, '/') == NULL)
                strncpy(dnbuff, file_to_delete, sizeof(dnbuff));
        else
                strncpy(dnbuff, strrchr(file_to_delete, '/') + 1, sizeof(dnbuff));

	entry = NULL; 
        while (getaclentry("ignore_type", &entry)) {
                for (cnt=0; cnt<MAXARGS; cnt++) {
                        if (entry->arg[cnt] == NULL) break;
                        if (match(dnbuff, entry->arg[cnt])) 
				return;
                }
        }

	curtime -= 86400 * days;
	cnt = dupedel(dnbuff, curtime, report);
	if (report) {
		stringreply(200, 246, 1, cnt);
		/*lreply(200,"");
		lreply(200,"!G%d !gdupes deleted.!0",cnt); */
	}
	return;	
}

/* xdupe stuff by hoopy */
void get_xdupemode (void) /* Answer to XDUPE command without parameter */
{
	if (send_xdupe)
		stringreply(200, 247, 0, send_xdupe);
		/*reply (200, "Extended dupe mode %d is enabled.", send_xdupe); */
	else
		stringreply(200, 248, 0);
		/*reply (200, "Extended dupe mode is disabled."); */
	return;
}

void set_xdupemode (char *mode) /* Answer to XDUPE command with parameter */
{
	int value = atoi(mode);

	/*
		Valid modes are: 0 - turned off
                                 1 - turned on, multiple filenames per line
                                 2 - turned on, one filename per line up to 70 chars
                                 3 - turned on, one filename per line, no size limit
        */

	if (value)
	{
		send_xdupe = ((value < 0) || (value > 4)) ? 3 : value;
		/*reply (200, "Activated extended dupe mode %d.", send_xdupe); */
		stringreply(200, 249, 0, send_xdupe);
	}
	else
	{
		send_xdupe = 0;
		stringreply(200, 250, 0);
		/*reply (200, "Disabled extended dupe mode."); */
	}
	return; 
}

int check_xdupe(char *storepath) { /* Check whether filename matches xdupe-filemask in glftpd.conf */
	char *filename;
	struct aclmember *entry;
	int i;

        entry = NULL;
        if (!getaclentry("xdupe", &entry) || ARG0 == NULL)
	  return 0;

	filename = strrchr(storepath, '/');
	if (filename)
	  filename++;
	else
	  filename = storepath;
	for (i=0; entry->arg[i]; i++)
	  if (match(filename, entry->arg[i]))
            return 1;
	return 0;
}


void show_xdupe (char *fullname, int replymode) {
	char *mydirname, *filename;
	struct stat s;
	char   fn[MAXPATHLEN];
	DIR *mydir;
	struct dirent *entry;
	char   myreply[1024];

	/* Initialize myreply */
	sprintf (myreply, "X-DUPE:"); /* length = 7 */
	
	/* Allocate memory for copy of string */
	mydirname = malloc (sizeof(char) * (strlen(fullname) + 1));
	if (mydirname == NULL) 
	{ 
		lreply (replymode, "local resource failure: malloc()");
		return;
	}

	strcpy(mydirname, fullname);

	/* Strip filename from given string */
	filename = strrchr (mydirname, '/');
	if (filename != NULL) *filename = '\0';
	/* mydirname now is the name of our directory */

	/* Open directory for reading of filename entries */
	mydir = opendir (mydirname);
	if (mydir == NULL)
	{
		lreply (replymode, "local system error: opendir()");
		return;
	}

	/* Read directory entry by entry */
	while ((entry = readdir(mydir))) {
		if (!check_xdupe(entry->d_name))
		  continue;
		snprintf (fn, MAXPATHLEN-1, "%s/%s", mydirname, entry->d_name);
		if ( stat(fn, &s) != 0)
		  continue;
		if (!S_ISREG(s.st_mode)) /* not a regular file */
		  continue;
		if (s.st_size <= 0)
		  continue;
		/* Being in here means we found a file to show as x-dupe */
		switch (send_xdupe) {
		  case 3: /* mode 3 = 1 file per line, no size limit */
			lreply (replymode, "%s%s", "X-DUPE: ", entry->d_name); 
			break;
		  case 2: /* mode 2 = 1 file per line, line 80 chars max */
		          /* With "553- " as prefix we can use 75 chars max */
			snprintf (myreply, 75, "X-DUPE: %s", entry->d_name);
			lreply (replymode, myreply);
			break;
		  case 1:  /* mode 1 = several filenames per line, 80 chars max */
			if ((1 + strlen(myreply) + strlen(entry->d_name)) <= 75) 
			{ /* filename is short enough to fit into current line */
				strcat (myreply, " "); /* separate filenames with a blank */
				strcat (myreply, entry->d_name);
			} else { /* line would be too long, so print it and start next */
				lreply (replymode, myreply);
				snprintf (myreply, 75, "X-DUPE: %s", entry->d_name);
				/* ^^^ automatically truncates it if too long */
			}
			break;
		  case 4: /* all files on one big 1024 bytes long line */
			if ((strlen(myreply) + strlen(entry->d_name)) <= (sizeof(myreply) - 5)) {
				strcat(myreply, " ");
				strcat(myreply, entry->d_name);
			}
			/* else do nothing - maybe next filename will be shorter? */
			break;
		  default:
			closedir(mydir);
			return;
		}
	} /* Leaving this while-loop means we finished reading all directory entries */
	
	/* Clean up */
	closedir (mydir);

	/* Might be necessary to flush our reply buffer */
	if ((send_xdupe == 1 || send_xdupe == 4) && (strlen(myreply) > 7))
	  lreply (replymode, myreply);

	/* We're done */
	return;	
}


