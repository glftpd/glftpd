#include "userfile.h"
#include "extensions.h"
#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>
extern char	rootpath[MAXPATHLEN];
extern char     datapath[MAXPATHLEN];
int load_userfile( char *username );
int update_user(struct UF user);
void wait_for_unlock ( char *username );
void unlock_userfile ( char *username );
void lock_userfile   ( char *username );
int  lockload_userfile ( char *username );

/***************************************************************************
	TRIM
***************************************************************************/

char *
trim( char *str )
{
	char *ibuf;
	char *obuf;
												 
   if ( str )
   {
   	for ( ibuf = obuf = str; *ibuf; )
      {
        	while ( *ibuf && ( isspace ( *ibuf ) ) )
         	ibuf++;
        	if ( *ibuf && ( obuf != str ) )
            *( obuf++ ) = ' ';
        	while ( *ibuf && ( !isspace ( *ibuf ) ) )
            *( obuf++ ) = *( ibuf++ );
      }
      *obuf = '\0';
   }
   return( str );
}
/*-- end of trim() -------------------------------------------------------*/


/***************************************************************************
	UPDATE_USER
	Writes a user's info file back out.
***************************************************************************/

int update_user(struct UF user) {
	register int ct, len;
	struct stat st;
	struct aclmember *entry = NULL;
	int fdes = -1;		/* File descriptor */
	int delay = 0;
	int result = 0;
	off_t fsize;
	mode_t	oldmask;
	char work_buff[BUFSIZ];		/* Work buffer */
	char userfile[MAXPATHLEN];
	char userlock[MAXPATHLEN];
#define LINSIZE 1024
	char CREDITS[LINSIZE] = "CREDITS ";
	char RATIO[LINSIZE] = "RATIO ";
	char ALLUP[LINSIZE] = "ALLUP ";
	char ALLDN[LINSIZE] = "ALLDN ";
	char WKUP[LINSIZE] = "WKUP ";
	char WKDN[LINSIZE] = "WKDN ";
	char DAYUP[LINSIZE] = "DAYUP ";
	char DAYDN[LINSIZE] = "DAYDN ";
	char MONTHUP[LINSIZE] = "MONTHUP ";
	char MONTHDN[LINSIZE] = "MONTHDN ";
	char NUKE[LINSIZE] = "NUKE ";
	char *file_buff, *p;


	/* Don't update userfile is user is flagged ANONYMOUS */
	if (strchr(user.flags, '8') != NULL) {
		unlock_userfile(user.name);
		return 1;
	}
        snprintf(userfile, MAXPATHLEN, "%s%s/users/%s", rootpath, datapath, user.name);
	snprintf(userlock, MAXPATHLEN, "%s.%u", userfile, getpid());
        if (stat(userfile, &st) < 0 || !S_ISREG(st.st_mode)) {
		printf("Can't stat userfile %s, or it is not a plain file\n", userfile);
		unlock_userfile(user.name);
		return 1;
	}
	fsize = st.st_size * 4;
	if ( (file_buff = (char *)malloc(fsize)) == NULL) {
		unlock_userfile(user.name);
		return 1;
	}
	memset(file_buff,'\0',fsize);
	p = file_buff;
	/*
	 * General information fields:
	 */

	len = sprintf(file_buff, "USER %s\n", (user.custom[0] != '\0') ? user.custom : user.name);
	file_buff += len;
	len = sprintf(file_buff, "GENERAL %d,%lu %d %lu %lu\n", user.wkly_sec, user.weekly_allotment, user.idle_time, user.traffic_down, user.traffic_up);
	file_buff += len;
	len = sprintf(file_buff, "LOGINS %d %d %d %d\n", user.num_logins,
	  user.num_logins_ip, user.max_downloads, user.max_uploads);
	file_buff += len;
	len = sprintf(file_buff, "TIMEFRAME %d %d\n", user.inhour, user.outhour);
	file_buff += len;
	len = sprintf(file_buff, "FLAGS %.100s\n", user.flags);
	file_buff += len;
	len = sprintf(file_buff, "TAGLINE %.64s\n", user.tagline);
	file_buff += len;
	len = sprintf(file_buff, "DIR %.64s\n", user.startup_dir);
	file_buff += len;
	/*
	 * Xfer information fields:
	 */
	ct = 0;
	while (ct < 10 && getaclentry("stat_section", &entry) && ARG1 != NULL) {
		sprintf(work_buff, "%ld ", user.statsection[ct].credits);
		strcat(CREDITS, work_buff);
		sprintf(work_buff, "%d ", user.statsection[ct].ratio);
		strcat(RATIO, work_buff);
		sprintf(work_buff, "%d %lu %lu ", user.statsection[ct].files_up, user.statsection[ct].bytes_up, user.statsection[ct].seconds_up);
		strcat(ALLUP, work_buff);
		sprintf(work_buff, "%d %lu %lu ", user.statsection[ct].files_down, user.statsection[ct].bytes_down, user.statsection[ct].seconds_down);
		strcat(ALLDN, work_buff);
		sprintf(work_buff, "%d %lu %lu ", user.statsection[ct].files_up_wk, user.statsection[ct].bytes_up_wk, user.statsection[ct].seconds_up_wk);
		strcat(WKUP, work_buff);
		sprintf(work_buff, "%d %lu %lu ", user.statsection[ct].files_down_wk, user.statsection[ct].bytes_down_wk, user.statsection[ct].seconds_down_wk);
		strcat(WKDN, work_buff);
		sprintf(work_buff, "%d %lu %lu ", user.statsection[ct].files_up_day, user.statsection[ct].bytes_up_day, user.statsection[ct].seconds_up_day);
		strcat(DAYUP, work_buff);
		sprintf(work_buff, "%d %lu %lu ", user.statsection[ct].files_down_day, user.statsection[ct].bytes_down_day, user.statsection[ct].seconds_down_day);
		strcat(DAYDN, work_buff);
		sprintf(work_buff, "%d %lu %lu ", user.statsection[ct].files_up_month, user.statsection[ct].bytes_up_month, user.statsection[ct].seconds_up_month);
		strcat(MONTHUP, work_buff);
		sprintf(work_buff, "%d %lu %lu ", user.statsection[ct].files_down_month, user.statsection[ct].bytes_down_month, user.statsection[ct].seconds_down_month);
		strcat(MONTHDN, work_buff);
		sprintf(work_buff, "%lu %d %lu ", user.statsection[ct].last_nuked, user.statsection[ct].times_nuked, user.statsection[ct].bytes_nuked);
		strcat(NUKE, work_buff);
		ct++;
	}
	len = sprintf(file_buff, "%s\n", CREDITS);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", RATIO);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", ALLUP);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", ALLDN);
	file_buff += len;
  	len = sprintf(file_buff, "%s\n", WKUP);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", WKDN);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", DAYUP);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", DAYDN);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", MONTHUP);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", MONTHDN);
	file_buff += len;
	len = sprintf(file_buff, "%s\n", NUKE);
	file_buff += len;
	len = sprintf(file_buff, "TIME %d %ld %d %ld\n", user.login_times, user.last_on, user.time_limit, user.time_on_today);
	file_buff += len;
	len = sprintf(file_buff, "SLOTS %d %d\n", user.gadmin_max, user.gadmin_leech);
	file_buff += len;
	/*
	 * GROUPS:
	 */
	for (ct = 0; ct < 10 && user.group_user[ct][0] != '\0'; ct++) {
			len = sprintf(file_buff, "GROUP %.15s\n", user.group_user[ct]);
			file_buff += len;
	}
	for (ct = 0; ct < 10 && user.group_priv[ct][0] != '\0'; ct++) {
			len = sprintf(file_buff, "PRIVATE %.100s\n", user.group_priv[ct]);
			file_buff += len;
	}
	for (ct = 0; ct < 10 && user.ip[ct][0] != '\0'; ct++) {
			len = sprintf(file_buff, "IP %.100s\n", user.ip[ct]);
			file_buff += len;
	}

	oldmask = umask(0000);
	fdes = open(userlock, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fdes < 0) {
		result++;
                goto end;
	}
	
        lseek(fdes, 0, L_SET);
	if (write(fdes, p, strlen(p)) != strlen(p) || close(fdes) != 0) {
		unlink(userlock);
		result++;
		printf("Creation of userfile for %s failed.\n", userfile);
	} else {
		if (rename(userlock, userfile) != 0)
			printf("Couldn't rename userfile for %s\n", userfile);
	        if (chown(userfile, (uid_t)st.st_uid, (gid_t)st.st_gid) != 0)
			printf("Chown on userfile %s failed\n", userfile);
		if (chmod(userfile, (mode_t)st.st_mode) != 0) /* Keep old permissions */
			printf("Chmod on userfile %s failed\n", userfile);
	}
end:
	if (p) free(p);
	p = NULL;
	umask(oldmask);
	unlock_userfile(user.name);
 	return (result);
}
/*-- end of update_user() ------------------------------------------------*/



/***************************************************************************
  CLEAR_UF_STRUCT
  Clears uf struct, setting default values where applicable.
***************************************************************************/

void 
clear_ug_struct( void )
{
   int ct;
      												    
   memset( ug.name, '\0', sizeof( ug.name ) );
   memset( ug.custom, '\0', sizeof( ug.custom ) );
   memset( ug.flags, '\0', sizeof( ug.flags ) );
   ug.traffic_down = 0L;
   ug.traffic_up = 0L;
   ug.weekly_allotment = 0L;
   ug.wkly_sec = 0;
   ug.idle_time = -1;
   strcpy(ug.startup_dir, "/\0");
   strcpy( ug.tagline, "No TagLine Set");
   ug.num_logins = 1;
   ug.num_logins_ip = 0;
   ug.max_downloads = -1;
   ug.max_uploads = -1;
   ug.inhour = 0;
   ug.outhour = 0;
   
   for (ct = 0; ct < 10; ct++) {
      ug.statsection[ct].ratio = -1;
      ug.statsection[ct].credits = 0L;
      ug.statsection[ct].files_up = 0;
      ug.statsection[ct].bytes_up = 0L;
      ug.statsection[ct].seconds_up = 0L;	
      ug.statsection[ct].files_down = 0;
      ug.statsection[ct].bytes_down = 0L;
      ug.statsection[ct].seconds_down = 0L;
      ug.statsection[ct].files_up_wk = 0;
      ug.statsection[ct].bytes_up_wk = 0L;
      ug.statsection[ct].seconds_up_wk = 0L;	           
      ug.statsection[ct].files_down_wk = 0;
      ug.statsection[ct].bytes_down_wk = 0L;
      ug.statsection[ct].seconds_down_wk = 0L;
      ug.statsection[ct].files_up_day = 0;
      ug.statsection[ct].bytes_up_day = 0L;
      ug.statsection[ct].seconds_up_day = 0L;
      ug.statsection[ct].files_down_day = 0;
      ug.statsection[ct].bytes_down_day = 0L;
      ug.statsection[ct].seconds_down_day = 0L;
      ug.statsection[ct].files_up_month = 0;
      ug.statsection[ct].bytes_up_month = 0L;
      ug.statsection[ct].seconds_up_month = 0L;
      ug.statsection[ct].files_down_month = 0;
      ug.statsection[ct].bytes_down_month = 0L;
      ug.statsection[ct].seconds_down_month = 0L;
      ug.statsection[ct].last_nuked = (time_t)0;
      ug.statsection[ct].times_nuked = 0;
      ug.statsection[ct].bytes_nuked = 0L;
      memset(ug.group_user[ct], '\0', sizeof(ug.group_user[ct]));
      memset(ug.group_priv[ct], '\0', sizeof(ug.group_priv[ct]));
      memset(ug.ip[ct], '\0', sizeof(ug.ip[ct]));
   }
   ug.statsection[0].ratio = 3;
   ug.login_times = 0;						  
   ug.last_on = (time_t)0;
   ug.time_limit = 0;
   ug.time_on_today = 0L;
   ug.gadmin_max = -1;   					 
   ug.gadmin_leech = -1;

   return;
}
/*-- end of clear_uf_struct() --------------------------------------------*/
										  
/***************************************************************************
	PARSEVAL
	Parses values in user datafile.
***************************************************************************/

void 
userfile_parseval( struct USERRECORD lvalue )
{
   int ct, cnt;					
   struct aclmember *entry;

   if (!lvalue.arg[0])
   	return;
						
   if ( strcmp( lvalue.keyword, "GENERAL" ) == 0 ) {
      if (lvalue.arg[0][1] == ',') {
	if (isdigit(lvalue.arg[0][0]))
          ug.wkly_sec = lvalue.arg[0][0]-48;
        lvalue.arg[0]+=2;
      }
      ug.weekly_allotment = strtoul(lvalue.arg[0], (char **)NULL, 0);
      if (lvalue.arg[1])
	      ug.idle_time = atoi(lvalue.arg[1]);
      if (lvalue.arg[2])
      	      ug.traffic_down = strtoul(lvalue.arg[2], (char **)NULL, 0);
      if (lvalue.arg[3])
	      ug.traffic_up = strtoul(lvalue.arg[3], (char **)NULL, 0);
      return;
   }  

   if (strcmp(lvalue.keyword, "LOGINS") == 0) {
      ug.num_logins = atoi(lvalue.arg[0]);
      if (lvalue.arg[1])
	ug.num_logins_ip = atoi(lvalue.arg[1]);
      if (lvalue.arg[2])
	ug.max_downloads = atoi(lvalue.arg[2]);
      if (lvalue.arg[3])
	ug.max_uploads = atoi(lvalue.arg[3]);
      return;
   }

   if (strcmp(lvalue.keyword, "TIMEFRAME") == 0) {
      if (lvalue.arg[0])
        ug.inhour = atoi(lvalue.arg[0]);
      if (lvalue.arg[1])
        ug.outhour = atoi(lvalue.arg[1]);
   }
	
   if ( strcmp( lvalue.keyword, "DIR" ) == 0 ) {
      strncpy( ug.startup_dir, lvalue.arg[0], sizeof(ug.startup_dir));
      trim(ug.startup_dir);
      return;
   }
   if ( strcmp( lvalue.keyword, "FLAGS" ) == 0 )
   {
      strncpy( ug.flags, lvalue.arg[0], sizeof(ug.flags));
      trim(ug.flags);
      return;
   }

   if ( strcmp( lvalue.keyword, "CREDITS" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
	if (lvalue.arg[ct]) ug.statsection[cnt].credits = atol(lvalue.arg[ct++]);
	cnt++;
      }
      return;
   }

   if (strcmp(lvalue.keyword, "RATIO") == 0) {
      ct = 0;
      entry = NULL;
      while(ct < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) {
          ug.statsection[ct].ratio = atoi(lvalue.arg[ct]);
          ct++;
        }
      }
      return;
   }
   	
   if ( strcmp( lvalue.keyword, "ALLUP" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) ug.statsection[cnt].files_up = atoi( lvalue.arg[ct++]);
        if (lvalue.arg[ct]) ug.statsection[cnt].bytes_up = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
        if (lvalue.arg[ct]) ug.statsection[cnt].seconds_up = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
        cnt++;
      }
      return;
   }
	
   if ( strcmp( lvalue.keyword, "ALLDN" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) ug.statsection[cnt].files_down = atoi( lvalue.arg[ct++]);
        if (lvalue.arg[ct]) ug.statsection[cnt].bytes_down = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
        if (lvalue.arg[ct]) ug.statsection[cnt].seconds_down = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
        cnt++;
      }
      return;
   }
	
   if ( strcmp( lvalue.keyword, "WKUP" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) ug.statsection[cnt].files_up_wk = atoi( lvalue.arg[ct++]);
        if (lvalue.arg[ct]) ug.statsection[cnt].bytes_up_wk = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
        if (lvalue.arg[ct]) ug.statsection[cnt].seconds_up_wk = strtoul(lvalue.arg[ct++], (char **)NULL, 0);	
        cnt++;
      }
      return;
   }
                           
   if ( strcmp( lvalue.keyword, "WKDN" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) ug.statsection[cnt].files_down_wk = atoi( lvalue.arg[ct++]);
        if (lvalue.arg[ct]) ug.statsection[cnt].bytes_down_wk = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
        if (lvalue.arg[ct]) ug.statsection[cnt].seconds_down_wk = strtoul(lvalue.arg[ct++], (char **)NULL, 0);	
 	cnt++;
      }
      return;
   }
 
   if ( strcmp( lvalue.keyword, "DAYUP" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) ug.statsection[cnt].files_up_day = atoi( lvalue.arg[ct++]);
        if (lvalue.arg[ct]) ug.statsection[cnt].bytes_up_day = strtoul(lvalue.arg[ct++], (char **)NULL, 0);	
        if (lvalue.arg[ct]) ug.statsection[cnt].seconds_up_day = strtoul(lvalue.arg[ct++], (char **)NULL, 0);	
        cnt++;
      }	
      return;
   }

   if ( strcmp( lvalue.keyword, "DAYDN" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) ug.statsection[cnt].files_down_day = atoi( lvalue.arg[ct++] );
        if (lvalue.arg[ct]) ug.statsection[cnt].bytes_down_day = strtoul(lvalue.arg[ct++], (char **)NULL, 0);	
        if (lvalue.arg[ct]) ug.statsection[cnt].seconds_down_day = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
	cnt++;
      }
      return;
   }

   if ( strcmp( lvalue.keyword, "MONTHUP" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) ug.statsection[cnt].files_up_month = atoi( lvalue.arg[ct++] );
        if (lvalue.arg[ct]) ug.statsection[cnt].bytes_up_month = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
        if (lvalue.arg[ct]) ug.statsection[cnt].seconds_up_month = strtoul(lvalue.arg[ct++], (char **)NULL, 0);	      	
	cnt++;
      }
      return;
   }
   	
   if ( strcmp( lvalue.keyword, "MONTHDN" ) == 0 )
   {
     ct = 0;
     cnt = 0;
     entry = NULL;
     while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
      if (lvalue.arg[ct]) ug.statsection[cnt].files_down_month = atoi( lvalue.arg[ct++] );
      if (lvalue.arg[ct]) ug.statsection[cnt].bytes_down_month = strtoul(lvalue.arg[ct++], (char **)NULL, 0);	
      if (lvalue.arg[ct]) ug.statsection[cnt].seconds_down_month = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
      cnt++;
     }
     return;
   }

   if ( strcmp( lvalue.keyword, "NUKE" ) == 0 )
   {
      ct = 0;
      cnt = 0;
      entry = NULL;
      while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        if (lvalue.arg[ct]) ug.statsection[cnt].last_nuked = atol(lvalue.arg[ct++] );
	if (lvalue.arg[ct]) ug.statsection[cnt].times_nuked = atoi(lvalue.arg[ct++] );
	if (lvalue.arg[ct]) ug.statsection[cnt].bytes_nuked = strtoul(lvalue.arg[ct++], (char **)NULL, 0);
	cnt++;
      }
      return;
    }

   if ( strcmp( lvalue.keyword, "SLOTS" ) == 0 )
   {
     ug.gadmin_max = atoi(lvalue.arg[0]);
     if (lvalue.arg[1])
	ug.gadmin_leech = atoi(lvalue.arg[1]);
     return;
   }

   if ( strcmp( lvalue.keyword, "TIME" ) == 0 )
   {
      ug.login_times = atoi( lvalue.arg[0]);
      if (lvalue.arg[1])
	      ug.last_on = atol(lvalue.arg[1]);
      if (lvalue.arg[2])
	      ug.time_limit = atoi(lvalue.arg[2]);

      if (lvalue.arg[3] && ug.last_on )
      {
		char datethen[30];
		char datenow[30];
		time_t timenow = time(NULL);
		
		sprintf( datethen, "%-24.24s", ctime(&ug.last_on) );
		sprintf( datenow, "%-24.24s", ctime(&timenow) );
		if ( !memcmp( datenow, datethen, 10 ) )
			ug.time_on_today = atol( lvalue.arg[3] );
		else
			ug.time_on_today = 0L;
      }
      else ug.time_on_today = 0L;	
      return;
   }                         
     						
   if ( strcmp( lvalue.keyword, "GROUP" ) == 0 )
	{
		for ( ct = 0; ct < 10; ct++ )
			if ( ug.group_user[ ct ][ 0 ] == '\0')
			{
				strncpy( ug.group_user[ct], lvalue.arg[0], sizeof(ug.group_user[ct]));
            			trim( ug.group_user[ ct ] ); 
				return;
			}
	}
	 
   if ( strcmp( lvalue.keyword, "PRIVATE" ) == 0 )
	{
		for ( ct = 0; ct < 10; ct++ )
			if ( ug.group_priv[ ct ][ 0 ] == '\0')
			{
				strncpy( ug.group_priv[ ct ], lvalue.arg[0], sizeof(ug.group_priv[ct]));
			        trim( ug.group_priv[ ct ] ); 
				return;
			}
	}
	
   if ( strcmp( lvalue.keyword, "IP" ) == 0 )
	{
		for ( ct = 0; ct < 10; ct++ )
			if ( ug.ip[ ct ][ 0 ] == '\0')
			{
				strcpy( ug.ip[ ct ], lvalue.arg[0]);
		            	trim( ug.ip[ ct ] ); 
				return;
			}
	}
}  
/*-- end of userfile_parseval() -------------------------------------------*/



/***************************************************************************
	LOAD_USERFILE
	Loads user data for user "username".
	returns 1 on error, 0 otherwise.
***************************************************************************/

int
load_userfile( char *username )
{
	char *ptr, *aclptr;
	FILE *userfile;
	int cnt;
	char *aclbuf, *line;
	struct stat finfo;
	char fname_buff[MAXPATHLEN];
	struct USERRECORD record;


        wait_for_unlock (username);
        
	clear_ug_struct();
	strncpy(ug.name, username, sizeof(ug.name)); 

	snprintf(fname_buff, MAXPATHLEN, "%s%s/users/%s", rootpath, datapath, ug.name);
	if ((userfile = fopen(fname_buff, "r")) == NULL) {
		return 1;
	}
	if (fstat(fileno(userfile), &finfo) != 0) {
		fclose(userfile);
		return 1;
	}
	if (finfo.st_size == 0) {
		aclbuf = (char *)calloc(1,1);
	} else {
		if (!(aclbuf = (char *)malloc((unsigned) finfo.st_size + 1))) {
			(void)fclose(userfile);
			return 1;
		}
		if (!fread(aclbuf, (size_t)finfo.st_size, 1, userfile)) {
			aclbuf = NULL;
			(void)fclose(userfile);
			free(aclbuf);
			return 1;
		}
		*(aclbuf + finfo.st_size) = '\0';
	}
	(void)fclose(userfile);
	
	if (!aclbuf || !(*aclbuf)) {
		free(aclbuf);
		return 1;
	}
	aclptr = aclbuf;
	while (*aclptr != '\0') {
		line = aclptr;
		while (*aclptr && *aclptr != '\n')
			aclptr++;
		*aclptr++ = (char) NULL;
		
		if ((ptr = strchr(line, '#')) != NULL)
			*ptr = '\0';

		ptr = strtok(line, " \t");
		if (ptr) {
			if (strcmp(ptr, "UNFO") == 0) {
				strncpy(ug.tagline, line+5, sizeof(ug.tagline));
				trim(ug.tagline);
				continue;
			}
			if (strcmp(ptr, "USER") == 0) {
				strncpy(ug.custom, line+5, sizeof(ug.custom));
				trim(ug.custom);
				continue;
			}
			if (strcmp(ptr, "TAGLINE") == 0) {
				strncpy(ug.tagline, line+8, sizeof(ug.tagline));
				trim(ug.tagline);
				continue;
			}
			strcpy(record.keyword, ptr);
		 	cnt = 0;
			while ((ptr = strtok(NULL, " \t")) != NULL) {
				if (cnt > MAX_ARGS)   /*MAX ARGS allowed in LINE */
					break;
				record.arg[cnt++] = ptr;
			}
			for (; cnt < MAX_ARGS; cnt++)
				record.arg[cnt] = NULL;
			userfile_parseval(record);
		}
	}

	free(aclbuf);
	return 0;
}

/*-- end of load_userfile() ----------------------------------------------*/

/* userfile lock stuff */

void wait_for_unlock (char *username)
{
  char lockfilename[MAXPATHLEN];
  FILE *lockfile;
  int times_tried = 0;      /* timeout counter */
  int max_tries   = 20;     /* timeout setting */
  int retry_delay = 200000; /* in microseconds */
  char locktext[50];        /* lockfiles may contain status messages */

  sprintf (lockfilename, "%s/users/%s.lock", datapath, username);	
  
  while (times_tried < max_tries)
  {
     times_tried++;
     
     lockfile = fopen (lockfilename, "rt");
  
     if (lockfile == NULL) return; /* there was no lockfile */
  
     /* OK, if we are here, we got a lockfile in existance... */
     fgets  (locktext, 50, lockfile); /* get its status text */
     fclose (lockfile);               /* and close the file */
	
     /* compare the status text to our PID, if it's the same
        we made the lockfile ourselves and can return */
     
     if ( getpid() == atoi (locktext) ) return;
     
     /* if we are here, the lockfile was created by another
        process, so weªll have to wait and try again... */
	
     usleep (retry_delay); /* delay next try a bit */
  } /* timeout loop */
	
  /* if we are here, we got a timeout waiting for the lockfile */
  /* to vanish. So we'll force an unlock and return... */
  
  unlock_userfile (username);
  fprintf(stderr," --> WARNING: Forcing unlock for %s! <--- \n", username);
  return;	
}


void unlock_userfile (char *username)
{
  char lockfilename[MAXPATHLEN];
  uid_t oldid = geteuid();
  
  /* all we have to do is to get the lockfile removed.
     Unfortunately (?) we have to become root to do so
     because the lockfiles get created by user root whoªs
     the only one with write access in the users-dir. */
  
  sprintf (lockfilename, "%s/users/%s.lock", datapath, username);

/*  delay_signaling(); */
  seteuid(0);
  
    remove (lockfilename);
  
  seteuid(oldid);
/*  enable_signaling(); */

  return;	
}

void lock_userfile (char *username)
{
  char lockfilename[MAXPATHLEN];
  FILE *lockfile;
  uid_t oldid = geteuid();

  /* here we're creating the lockfile semaphore for the userfile.
     itªs named "username.lock"	in the /ftp-data/users path and
     contains a single line of text - our current PID (process ID).
     this way the other functions will figure out whether they
     can ignore the lockfile because the same session of glFTPd has
     created them or whether the lockfile was put there by another
     session or an external program.
     for write access to the directory we need to switch to root UID
  
     first of all we need to make sure no other process is currently
     locking the userfile. */
  
  wait_for_unlock (username);
  
  /* now, let's lock it ourselves */
  
  sprintf (lockfilename, "%s/users/%s.lock", datapath, username);

/*  delay_signaling(); */
  seteuid(0);
  
    lockfile = fopen (lockfilename, "wt");
    if (lockfile == NULL) {
      seteuid(oldid);
      return;
    }
    fprintf (lockfile, "%d", getpid()); /* put our PID as status text in it */
    fclose  (lockfile);
  
  seteuid(oldid);
/*  enable_signaling(); */
  
  return;	
}

int lockload_userfile ( char *username )
{
  /* now this one is the same as load_userfile() except that it's locking 
     the userfile before reading it. Use this function if and just if youªre
     calling update_user() after reading and modifying the userfile, for
     example after a file transfer is finished and stats get updated. */
  
  lock_userfile (username); /* calls wait_for_unlock first itself */
  return load_userfile(username); /* wow, now that's a surprise =) */
}

