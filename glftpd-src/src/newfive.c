#include <config.h>
#include <pwd.h>
#include <userfile.h>
#include <extensions.h>
#include <dirlog.h>
#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <ctype.h>

extern int zonecorr;
extern struct cookie_struct cc;
extern struct UF uf;

extern char datapath[MAXPATHLEN];                             
extern void errorlog( char *fmt, ... );
extern int check_gpath(const char *checkpath);
extern int check_home(const char *dirpath);
extern int cwd( char *path );
extern struct passwd * pw_locate (char *name);
extern char *getuser (uid_t uid);
extern struct aclcookie *getacookie(char *keyword, struct aclcookie **next);
extern void cookiefmt( int msgcode, char *inbuf, char *outbuf, struct stat *st);
extern char *trim( char *str );
extern void reply( int n, char *fmt, ... );
extern void lreply( int n, char *fmt, ... );
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);

extern char currentdir[MAXPATHLEN];
                              
char dhmbuf[ 20 ];

char *strip_homedir(char *path);
void slocate( int msgcode, char *string);

void hms_format( time_t dirtime ) {
   time_t timenow = time( NULL ) + zonecorr;
   time_t difftime;
   int    days = 0;
   int    hours = 0;
   int    minutes = 0;
   int	  seconds = 0;
   
   difftime = timenow - dirtime;
   
   while ( difftime >= (time_t)86400 )
   {
      difftime -= (time_t)86400;
      days++;
   }
   
   while ( difftime >= (time_t)3600 )
   {
      difftime -= (time_t)3600;
      hours++;
   }          
   
   while ( difftime >= (time_t)60 )
   {
      difftime -= (time_t)60;
      minutes++;
   }
   
   seconds = (int)difftime;

    if ( days != 0 )
       sprintf( dhmbuf, "%2dd %2dh", days, hours );
    else if ( hours != 0 )
       sprintf( dhmbuf, "%2dh %2dm", hours, minutes );
    else 
       sprintf( dhmbuf, "%2dm %2ds", minutes, seconds );
}

int cwdx( char *reqdir, char *numtimes ) {
   struct dirlog npath;
   int    howmany;
   FILE   *file;
   char   dirlog[MAXPATHLEN];

   howmany = atoi(numtimes);
   snprintf(dirlog, sizeof(dirlog), "%s/logs/dirlog", datapath);
   if ((file = fopen(dirlog, "rb")) == NULL) {
	stringreply(550, 257, 0);
   	/*reply( 550, "!GError opening dirlog database. Contact SITEOP.!0"); */
   	errorlog("Error opening dirlog database for user %s.", uf.name);
	return 1;
   }
   fseek(file, 0L, SEEK_END);
   while (howmany) {
   	if (fseek(file, -(sizeof(struct dirlog)), SEEK_CUR) != 0)
   	  goto bad;
   	if (fread(&npath, sizeof(struct dirlog), 1, file) < 1)
   	  goto bad;
  	else
     	  fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);
   	if (npath.status == 3 || npath.status == 1)
   	  continue;
   	if (!check_gpath(npath.dirname) || !check_home(npath.dirname))
	  continue;
   	howmany--;
   }
   fclose(file);
/*   if (!check_gpath(npath.dirname) || !check_home(npath.dirname)) {
	reply(550, "Invalid Directory");
	return;
   }	
*/
   return cwd(strip_homedir(npath.dirname));
bad:
   fclose(file);
   stringreply(550, 258, 0);
   /*reply( 550, "!GError obtaining directory match.!0"); */
   return 1;
}

void slocate(int msgcode, char *string) {
   int shown = 0;
   int ct;
   char actname[MAXPATHLEN], strname[MAXPATHLEN];
   char tempbuf3[BUFSIZ], *ptr;
   struct dirlog npath;
   char dirlog[MAXPATHLEN];
   FILE *file;

   snprintf(dirlog, sizeof(dirlog), "%s/logs/dirlog", datapath);
   if ((file = fopen(dirlog, "rb")) == NULL) 
	return;
   fseek(file, 0L, SEEK_SET);	

   stringreply(msgcode, 259, 1, string);
/*
   lreply(msgcode, "!HDoing case-insensitive search for '!C%s!H':!0", string );
   lreply(msgcode, "!A(Values displayed after dir names are Files/Megs/Age)!0" );	
*/

   strncpy(strname, string, MAXPATHLEN);
   for (ct=0; ct < (int)strlen(strname); ct++)
  	strname[ct] = tolower(strname[ct]);

   while (1) {
   	if (fread(&npath, sizeof(struct dirlog), 1, file) < 1)
   		break;
   	if (feof(file))
   		break;
   	if (!check_gpath(npath.dirname) || !check_home(npath.dirname))
		continue;

	strncpy(strname, string, MAXPATHLEN);
	for (ct=0; ct < (int)strlen(strname); ct++)
		strname[ct] = tolower(strname[ct]);
   	strncpy(actname, npath.dirname, MAXPATHLEN);
   	for (ct=0; ct < (int)strlen(actname); ct++)
   		actname[ct] = tolower(actname[ct]);

	ptr = strtok(strname, " ");
	ct = 0;
 	while (ptr != NULL) {
		if (strstr(actname, ptr) == NULL)
			ct++;
		ptr = strtok(NULL, " ");
	}

	if (ct)
		continue;
	
   	hms_format( npath.uptime );
     
   	if (npath.status == 1)    
   		sprintf(tempbuf3,"!f*NUKED*");
   	else if (npath.files == 0)  
   		sprintf(tempbuf3,"!b=Empty=");
   	else {
        	trim(dhmbuf);
   		snprintf(tempbuf3, BUFSIZ, "!C(!E%dF!C/!E%.1fM!C/!E%s!C)",npath.files, 
			(double)(npath.bytes / 1024000.0L), dhmbuf); 
   	}
   	shown++;
   	stringreply(msgcode, 260, 1, strip_homedir(npath.dirname), tempbuf3);
   	/*lreply( msgcode, "!H%s %s!0", strip_homedir(npath.dirname), tempbuf3); */
   }
   fclose(file);
   stringreply(msgcode, 261, 0, shown);
/*
   lreply(msgcode, "");
   reply( msgcode, "!C%d!H directories found.!0", shown );    
*/
}

char *strip_homedir(char *path) {
   char *thedir;
   struct passwd *p;

   thedir = path;
   p = (struct passwd *)pw_locate(uf.name);
   if ((strlen(p->pw_dir) > 1 || *p->pw_dir != '/') && strncmp(p->pw_dir, thedir, strlen(p->pw_dir)) == 0)
     thedir += strlen(p->pw_dir); /* if homedir is '/' we don't want to strip it */
  if (thedir[0] == '\0')
    return "/\0";
  return thedir;
}

void show_newx( int msgcode, char *reqdir, char *numtimes ) {
   struct aclcookie *cookie = NULL;
   char   tempbuf[20], tempbuf2[BUFSIZ];
   int    howmany;
   FILE   *file;
   char   dirlog[MAXPATHLEN], *direct;
   struct dirlog npath;   
   struct passwd *p;

   if (reqdir) {
     if (reqdir[0] == '.' && reqdir[1] == '\0')
       direct = currentdir;
     else
       direct = reqdir;
   } else {
     p = (struct passwd *)pw_locate(uf.name);
     direct = p->pw_dir;
   }
   howmany = atoi(numtimes);
   if ( howmany < 1 )
   	howmany = 10;
	
   snprintf(dirlog, sizeof(dirlog), "%s/logs/dirlog", datapath);
   if ((file = fopen(dirlog, "rb")) == NULL) 
   	return;
   fseek(file, 0L, SEEK_END); 
   cc.cookie_count = 1;
   while (cc.cookie_count <= howmany) {
      if (fseek(file, -(sizeof(struct dirlog)), SEEK_CUR) != 0)
        break;
      if (fread(&npath, sizeof(struct dirlog), 1, file) < 1)
      	break;
      else
      	fseek(file, -(sizeof(struct dirlog)), SEEK_CUR);
      if ((npath.status == 3) || (npath.status == 1)) {
	continue;
      }
      if (check_gpath(npath.dirname)==0)
       continue;
      if (strncasecmp(npath.dirname, direct, strlen(direct)) != 0) {
     	continue;  
      }	
      if (npath.bytes > 1073741824) /* if more than a gig */
        sprintf( tempbuf, "%3.3fG", (double)( npath.bytes / 1073741824.0L ) );
      else
        sprintf( tempbuf, "%3.1fM", (double)( npath.bytes / 1024000.0L ) );
      trim(tempbuf);
      hms_format( npath.uptime );
	strncpy(cc.cookie_temp5, dhmbuf, sizeof(cc.cookie_temp5));

	strncpy(cc.cookie_temp4,(char *)getuser(npath.uploader),sizeof(cc.cookie_temp4) );
	
	/* If dir is empty, print Empty instead of 0/0.0  */
	if (npath.files == 0) 
	    sprintf(cc.cookie_temp3,"   =Empty= ");
	else 
	    sprintf(cc.cookie_temp3,"%3dF%7.7s",npath.files, tempbuf);

	strncpy(cc.cookie_temp1, npath.dirname, sizeof(cc.cookie_temp1));
	if (strrchr(npath.dirname, '/') == NULL)
		strncpy(cc.cookie_temp2, npath.dirname, sizeof(cc.cookie_temp2));
	else
		strncpy(cc.cookie_temp2, strrchr(npath.dirname, '/') + sizeof(char), sizeof(cc.cookie_temp2));
	while (getacookie("new.body", &cookie) && COOKIE) {
		cookiefmt(msgcode, COOKIE, tempbuf2, NULL);
        	lreply( msgcode, "%s", tempbuf2 );
	}
   	cc.cookie_count++;
   }
  fclose(file);
  return;
}
