#include <config.h>
#include <userfile.h>
#include <extensions.h>
#include <sys/param.h>
#include <errno.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/time.h>
#include <time.h>
/*#include <sys/fcntl.h>*/
#include <sys/stat.h>
#include <sys/types.h>

extern void reply (int n, char *fmt,...);
extern void lreply (int n, char *fmt,...);
extern char *trim (char *str);
extern void hms_format(time_t dirtime); 				 
extern struct aclcookie *getacookie(char *keyword, struct aclcookie **next);
extern void cookiefmt( int msgcode, char *inbuf, char *outbuf, struct stat *st);
extern int delay_signaling();
extern int enable_signaling();

extern char datapath[MAXPATHLEN];
extern int zonecorr;
extern struct cookie_struct cc;
extern char dhmbuf[ 20 ];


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

void nukelog_update(char *nuker, char *nukee, int mult, float bytes,
		    char *nukedir, char *reason) {
 	struct nukelog nukelog; 
   	char dirlog[MAXPATHLEN];
	FILE *fpout;
	uid_t oldid = geteuid();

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
	nukelog.nuketime = time(NULL) + zonecorr;
	strncpy(nukelog.dirname, nukedir, sizeof(nukelog.dirname));
	strncpy(nukelog.reason, reason, sizeof(nukelog.reason));
	strncpy(nukelog.nuker, nuker, sizeof(nukelog.nuker));
	strncpy(nukelog.nukee, nukee, sizeof(nukelog.nukee));
	nukelog.bytes = bytes;
	nukelog.mult = mult;

	 
	snprintf (dirlog, sizeof(dirlog), "%s/logs/nukelog", datapath);
	delay_signaling();
	seteuid(0);
	fpout = fopen (dirlog, "ab" );
	if (fpout == NULL) {
		goto end;
	}
	fwrite (&nukelog, sizeof( struct nukelog ), 1, fpout);
	fflush (fpout);
	fclose (fpout);
end:
	seteuid(oldid);
	enable_signaling();
	return;
}


void nukelog_edit(char *dirpath, char *unnuker, char *reason) {
        FILE *file;
	struct stat st;
	struct nukelog nukelog;
	long pos;
        char nukelogpath[MAXPATHLEN];
	uid_t oldid = geteuid();

        snprintf(nukelogpath, sizeof(nukelogpath), "%s/logs/nukelog", datapath);
	delay_signaling();
	seteuid(0);
        file = fopen(nukelogpath, "r+b");
        if (file == NULL)
                goto end;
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
			nukelog.nuketime = time(NULL) + zonecorr;
	                fwrite(&nukelog, sizeof(struct nukelog), 1, file);
			fflush(file);
                }
        }
        fclose(file);
end:
	seteuid(oldid);
	enable_signaling();
        return;
}

void list_nukes( int msgcode, char *numtimes ) {
   struct nukelog npath;
   struct aclcookie *cookie = NULL;
   char   tempbuf2[255];
   char   dirlog[MAXPATHLEN];
   int    howmany;
   FILE   *file;

   cc.cookie_count = 1;   	
   howmany = atoi(numtimes);	
   if ( howmany < 1 )
	howmany = 10;
		  	
   snprintf(dirlog, sizeof(dirlog), "%s/logs/nukelog", datapath);
   if ((file = fopen(dirlog, "rb")) == NULL) 
	return;
   fseek(file, 0L, SEEK_END);
   while ( cc.cookie_count <= howmany )
   {                          
      if (fseek(file, -(sizeof(struct nukelog)), SEEK_CUR) != 0)
      	break;
      if (fread(&npath, sizeof(struct nukelog), 1, file) < 1)
      	break;
      else
       	fseek(file, -(sizeof(struct nukelog)), SEEK_CUR);
      if (npath.status != 0)
      	continue;

      hms_format( npath.nuketime );
        strncpy(cc.cookie_temp6, dhmbuf, sizeof(cc.cookie_temp6));
	strncpy(cc.cookie_temp5, npath.reason, sizeof(cc.cookie_temp5));
	strncpy(cc.cookie_temp4, npath.nukee, sizeof(cc.cookie_temp4));
	strncpy(cc.cookie_temp7, npath.nuker, sizeof(cc.cookie_temp7));      
	strncpy(cc.cookie_temp2, npath.dirname, sizeof(cc.cookie_temp2));
      if (strrchr(npath.dirname, '/') == NULL)
		strncpy(cc.cookie_temp1, npath.dirname, sizeof(cc.cookie_temp1));
      else
		strncpy(cc.cookie_temp1, strrchr(npath.dirname, '/') + sizeof(char), sizeof(cc.cookie_temp1));

       sprintf( cc.cookie_temp3, "%2dx%5.1fM", npath.mult, (float)npath.bytes);
       while (getacookie("nukes.body", &cookie) && COOKIE) {
	       	cookiefmt(msgcode, COOKIE, tempbuf2, NULL);
      		lreply( msgcode, "%s", tempbuf2 );
       }	
       cc.cookie_count++;
   }
   fclose(file);
   return;
}

void list_unnukes( int msgcode, char *numtimes ) {
   struct nukelog npath;
   struct aclcookie *cookie = NULL;
   char   tempbuf2[255];
   int    howmany;
   char   dirlog[MAXPATHLEN];
   FILE   *file;

   cc.cookie_count = 1;
   howmany = atoi(numtimes);
   if ( howmany < 1 )
   	howmany = 10;

   snprintf(dirlog, sizeof(dirlog), "%s/logs/nukelog", datapath);
   if ((file = fopen(dirlog, "rb")) == NULL) 
	return;
   fseek(file, 0L, SEEK_END);
   while ( cc.cookie_count <= howmany )
   {
      if (fseek(file, -(sizeof(struct nukelog)), SEEK_CUR) != 0)
      	break;
      if (fread(&npath, sizeof(struct nukelog), 1, file) < 1)
      	break;
      else
      	fseek(file, -(sizeof(struct nukelog)), SEEK_CUR);
      if (npath.status != 1)
      	continue;
      hms_format( npath.nuketime );
      strncpy(cc.cookie_temp6, dhmbuf, sizeof(cc.cookie_temp6));
      strncpy(cc.cookie_temp2, npath.dirname, sizeof(cc.cookie_temp2));
      strncpy(cc.cookie_temp7, npath.nuker, sizeof(cc.cookie_temp7));
      strncpy(cc.cookie_temp4, npath.nukee, sizeof(cc.cookie_temp4));
      strncpy(cc.cookie_temp5, npath.reason, sizeof(cc.cookie_temp5));
      if (strrchr(npath.dirname, '/') == NULL)
                strncpy(cc.cookie_temp1, npath.dirname, sizeof(cc.cookie_temp1));
      else
                strncpy(cc.cookie_temp1, strrchr(npath.dirname, '/') + sizeof(char), sizeof(cc.cookie_temp1)); 
		     		
      sprintf( cc.cookie_temp3, "%2dx%5.1fM", npath.mult, (float)npath.bytes);
      while (getacookie("unnukes.body", &cookie) && COOKIE) {
	      	cookiefmt(msgcode, COOKIE, tempbuf2, NULL);  
	      	lreply( msgcode, "%s", tempbuf2 );
      }
     cc.cookie_count++;
   }
   fclose(file);
   return;
}
