#include <config.h>
#include <pwd.h>
#include <userfile.h>
#include <extensions.h>
#include <flagdefs.h>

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

struct UF_CACHE *ufc_head = NULL;
static time_t userdir;  /* mtime of /glftpd/ftp-data/users */

int load_userfile( char *username );
int update_user( struct UF user );
void free_uf_cache();
char *trim( char *str );
time_t daystart( void );
time_t weekstart( void );
time_t monthstart( void );
void load_users(void);
int isuser( char *checkname );
size_t commafmt( char *buf, int	bufsize, unsigned long N );
void wait_for_unlock ( char *username );
void unlock_userfile ( char *username );
int lock_userfile   ( char *username );
int lockload_userfile ( char *username );
int parse_user( char *username );

char defhomedir[255];

extern char *home;
extern char newusername[24];
extern char envsection[];
extern int zonecorr;
extern char authuser[];
extern char remoteip[];
extern struct passwd *pw;
extern int euro;
extern int usecolor;
extern int logged_in;
extern int use_cache;
extern struct UF uf;
extern struct UF ug;

extern int enable_signaling();
extern int delay_signaling();
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern int has_type(char *flags, int type);
extern void reply( int n, char *fmt, ... );
extern void lreply( int n, char *fmt, ... );
extern void load_environ(void);
extern void sysoplog( char *fmt, ... );
extern void errorlog( char *fmt, ... );
extern char datapath[MAXPATHLEN];				

int in_timeframe(short int inh, short int outh) {
  char *cdate;
  time_t tmptime;
  short int nowhour, inhour, outhour;

  if (inh < 0 || inh > 23 || outh < 0 || outh > 23)
    return 1;
  inhour = inh;
  outhour = outh;
  if (outhour == inhour)
    return 1;
  tmptime = time(NULL) + zonecorr;
  cdate = ctime(&tmptime);
  strtok(cdate, " ");
  strtok(NULL, " ");
  strtok(NULL, " ");
  cdate = strtok(NULL, " ");
  if (cdate[1] == ':')
    cdate[1] = '\0';
  else
    cdate[2] = '\0';
  nowhour = atoi(cdate);
  if (inhour > outhour) {
    if (nowhour >= inhour)
      nowhour -= 24;
    inhour -= 24;
  }
  if (nowhour < outhour && nowhour >= inhour)
    return 1;
  return 0;
}

void load_users(void) {
	register struct UF_CACHE *ufc;
	char userpath[MAXPATHLEN];
	DIR *dirf;
	struct stat st;
	struct dirent *dn;

	if (ufc_head != NULL) return;   /* struct has already been filled */

	ufc = ufc_head;
	snprintf(userpath, sizeof(userpath), "%s/users", datapath);
	dirf = opendir(userpath);
	if ( !dirf ) return;
	while (1) {
		dn = readdir(dirf);
		if (!dn) break;
		snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
		stat (userpath, &st);
		if (S_ISREG(st.st_mode)) {
			if (parse_user(dn->d_name)) continue;
			ufc = (struct UF_CACHE *)malloc(sizeof(struct UF_CACHE));
			if (ufc == NULL) {  /* System out of memory, disable cache */
				use_cache = 0;
				free_uf_cache();
                                closedir(dirf);
                                return;
			}
			ufc->usr = ug;
			ufc->uf_ino = (ino_t)st.st_ino;
			ufc->next = ufc_head;
			ufc_head = ufc;
 		}
	}
	userdir = time(NULL) + zonecorr;
  closedir(dirf);
}

void free_uf_cache(void) {
	register struct UF_CACHE *ufc, *ptr;

	if (ufc_head == NULL)
		return;

	ufc = ufc_head;
	while (ufc) {
		ptr = ufc->next;
		free(ufc);
		ufc = ptr;
	}
	ufc_head = NULL;
}

int load_userfile(char *username) { /* returns: 1 on failure, 0 on success */
	register struct UF_CACHE *ufc;
	char userpath[MAXPATHLEN];
	struct stat st;

        wait_for_unlock (username);
	if (!isuser(username))
		return 1;

	if (!use_cache) /* Bypass cache system */
		return parse_user(username);

	snprintf(userpath, sizeof(userpath), "%s/users", datapath);
	if (stat(userpath, &st) != 0)	/* Stat users parent dir for mtime */
		return 1;
	if (st.st_mtime > userdir) { /* A change occurred.. Reset CACHE */
		free_uf_cache();
		load_users();
	}
			
	for (ufc = ufc_head; ufc != NULL; ufc = ufc->next) {
		if (!strcmp(ufc->usr.name, username)) {
			snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, username);
			if (stat(userpath, &st) != 0) 
				return 1;
			if (st.st_ino != (ino_t)ufc->uf_ino) {
				if (parse_user(username)) return 1;
				ufc->usr = ug;  /* Fill in struct with new data */
				ufc->uf_ino = (ino_t)st.st_ino;
				return 0;
			}
			ug = ufc->usr;
			return 0;
		}
	}
	return (parse_user(username)); /* User not in cache, try loading directly. */
}

int check_tagline(void) {
	struct aclmember *entry = NULL;

	if (getaclentry("tagline", &entry) && ARG0 != NULL) {
	   if (strcmp(ARG0, uf.tagline) == 0)
		return 1;
	}
	return 0;
}


void load_environ(void) {
	static char putbuf[7][60];

	snprintf(putbuf[0], 60, "USER=%s", uf.name); putenv(putbuf[0]);
	snprintf(putbuf[1], 60, "FLAGS=%s", uf.flags); putenv(putbuf[1]);
	snprintf(putbuf[2], 60, "TAGLINE=%s", uf.tagline); putenv(putbuf[2]);
	snprintf(putbuf[3], 60, "GROUP=%s", uf.group_user[0]); putenv(putbuf[3]);
	snprintf(putbuf[4], 60, "PGROUP=%s", uf.group_priv[0]); putenv(putbuf[4]);
	snprintf(putbuf[5], 60, "RATIO=%d", uf.statsection[0].ratio); putenv(putbuf[5]);
	snprintf(putbuf[6], 60, "HOST=%s@%s", authuser, remoteip); putenv(putbuf[6]);
	snprintf(putbuf[7], 60, "HOME=%s", home); putenv(putbuf[7]);
	putenv(envsection);
}		
int isuser( char *checkname ) {
	struct stat st;
	char userpath[MAXPATHLEN];
	char len;
	
	len = strlen(checkname);
	if (len > 4 && strncasecmp(".lock", checkname+len-5, 5) == 0)
		return 0;
	//site addip ../../ fix
	if (strchr(checkname,'/')!=NULL) {
	    return 0;
	}
	snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, checkname);
	if (stat(userpath, &st) == 0 && S_ISREG(st.st_mode))
			return 1;
	return 0;		
}

time_t monthstart( void ) {
        struct tm *timebuf;            /* "struct tm" time buffer */
        time_t    curtime;               /* Current time */
        time_t   midnight;            /* Time at midnight */

        time( &curtime );                                                       /* Get current time */
	curtime += zonecorr;

        timebuf = localtime( &curtime );        /* Fill tm struct */

	timebuf->tm_mday = 1;
        timebuf->tm_hour = 0;               /* Set tm struct to midnight */
        timebuf->tm_min = 0;
        timebuf->tm_sec = 0;

        midnight = mktime( timebuf );         /* Get time_t from tm struct */
	return (midnight);
}

time_t weekstart( void ) {
	struct tm *timebuf;			/* "struct tm" time buffer */
	time_t    curtime;			/* Current time */
	time_t 	 midnight;			/* Time at midnight */
	int       offset;	      		/* # of days since sunday */
	char      daybuf[ 4 ];		/* Day of week expressed as a string */
	char	*days[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
 	char 	*edays[7] = { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };
											
	
	time( &curtime );							/* Get current time */
	curtime += zonecorr;
  
	timebuf = localtime( &curtime );		/* Fill tm struct */
	
	timebuf->tm_hour = 0;		  /*set tm struct to midnight */
	timebuf->tm_min = 0;
	timebuf->tm_sec = 0;
	
	midnight = mktime( timebuf );	      /* Get time_t from tm struct */
	
	sprintf( daybuf, "%.3s", 
		ctime( &midnight ) ); 				/* Get day of week as string */
			
	if (!euro) 					/* Get days since Sunday */
		for ( offset = 0;
			strcmp( days[ offset ], daybuf ) && offset < 7; 
			offset++ );
	else
		for (offset = 0; strcmp( edays[offset], daybuf) && offset < 7; offset++);

	return ( midnight - ( offset * 86400 ) );
}


time_t daystart( void ) {
        struct tm *timebuf;                     /* "struct tm" time buffer */
        time_t    curtime;                      /* Current time */
        time_t   midnight;                      /* Time at midnight */
   
   

        time( &curtime );                                                       /* Get current time */
	curtime += zonecorr;

        timebuf = localtime( &curtime );                /* Fill tm struct */

        timebuf->tm_hour = 0;                                   /* Set tm struct to midnight */
        timebuf->tm_min = 0;
        timebuf->tm_sec = 0;

        midnight = mktime( timebuf );                   /* Get time_t from tm struct */

        return ( midnight );
}

size_t commafmt(char *buf, int bufsize, unsigned long N) {
	int len = 1, posn = 1, sign = 1;
	char *ptr = buf + bufsize - 1;

	if ( 2 > bufsize ) {
ABORT: 
		*buf = '\0';
		return 0;
	}

   *ptr-- = '\0';
   --bufsize;
	
   if ( 0L > N ) {
   	sign = -1;
      N = -N;
   }

   for ( ; len <= bufsize; ++len, ++posn ) {
   	*ptr-- = (char)( ( N % 10L ) + '0' );
   	if ( 0L == ( N /= 10L ) )
      	break;
   	if ( 0 == ( posn % 3 ) )
   	{
      	*ptr-- = ',';
         ++len;
   	}
   	if ( len >= bufsize )
         goto ABORT;
   }

   if ( 0 > sign ) {
   	if ( len >= bufsize )
      	goto ABORT;
      *ptr-- = '-';
      ++len;
   }

   memmove( buf, ++ptr, len + 1 );
   return (size_t)len;
}

char * trim( char *str ) {
	char *ibuf;
	char *obuf;
												 
   if ( str ) {
   	for ( ibuf = obuf = str; *ibuf; ) {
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

int update_user(struct UF user) {
	register int ct, len;
	struct stat st;
	struct aclmember *entry;
	int fdes = -1;		/* File descriptor */
	char work_buff[BUFSIZ];		/* Work buffer */
	char userfile[MAXPATHLEN], userlock[MAXPATHLEN];
	char *CREDITS, *RATIO, *ALLUP, *ALLDN, *WKUP, *WKDN;
	char *DAYUP, *DAYDN, *MONTHUP, *MONTHDN, *NUKE, *file_buff, *p;
	char result = 0;
	uid_t oldid = geteuid(), owner = (uid_t)0;
	gid_t group = (gid_t)0;
	off_t fsize = (off_t)4096;
	mode_t	fmode;

	/* Don't update userfile if user is flagged ANONYMOUS */
	if (logged_in && has_type(uf.flags, _ANONYMOUS_)) {
		unlock_userfile(user.name);
		return 0;
	}

#define LINEBUFF 512

	CREDITS = (char *)alloca(LINEBUFF);
	if (!CREDITS) { unlock_userfile(user.name); return 1; }
	strcpy(CREDITS, "CREDITS ");
	RATIO = (char *)alloca(LINEBUFF);
	if (!RATIO) { unlock_userfile(user.name); return 1; }
	strcpy(RATIO, "RATIO ");
	ALLUP = (char *)alloca(LINEBUFF);
	if (!ALLUP) { unlock_userfile(user.name); return 1; }
	strcpy(ALLUP, "ALLUP ");
	ALLDN = (char *)alloca(LINEBUFF);
	if (!ALLDN) { unlock_userfile(user.name); return 1; }
	strcpy(ALLDN, "ALLDN ");
	WKUP = (char *)alloca(LINEBUFF);
	if (!WKUP) { unlock_userfile(user.name); return 1; }
	strcpy(WKUP, "WKUP ");
	WKDN = (char *)alloca(LINEBUFF);
	if (!WKDN) { unlock_userfile(user.name); return 1; }
	strcpy(WKDN, "WKDN ");
	DAYUP = (char *)alloca(LINEBUFF);
	if (!DAYUP) { unlock_userfile(user.name); return 1; }
	strcpy(DAYUP, "DAYUP ");
	DAYDN = (char *)alloca(LINEBUFF);
	if (!DAYDN) { unlock_userfile(user.name); return 1; }
	strcpy(DAYDN, "DAYDN ");
	MONTHUP = (char *)alloca(LINEBUFF);
	if (!MONTHUP) { unlock_userfile(user.name); return 1; }
	strcpy(MONTHUP, "MONTHUP ");
	MONTHDN = (char *)alloca(LINEBUFF);
	if (!MONTHDN) { unlock_userfile(user.name); return 1; }
	strcpy(MONTHDN, "MONTHDN ");
	NUKE = (char *)alloca(LINEBUFF);
	if (!NUKE) { unlock_userfile(user.name); return 1; }
	strcpy(NUKE, "NUKE ");

#undef LINEBUFF

        snprintf(userfile, sizeof(userfile), "%s/users/%s", datapath, user.name);
        snprintf(userlock, sizeof(userlock), "%s.%u", userfile, getpid() );
        if (stat(userfile, &st) < 0) {
                fmode = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	} else {
	  if (!S_ISREG(st.st_mode)) {
		errorlog("Error: userfile %s is not a regular file", userfile);
		unlock_userfile(user.name);
		return 1;
	  }
	  fsize = st.st_size * 4;
	  owner = st.st_uid;
	  group = st.st_gid;
	  fmode = st.st_mode;
	  if ((fmode & 0644) < 420) {
	    errorlog("Permissions on userfile %s were %o instead of 644 or better", userfile, (fmode & 0777));
	    fmode = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
          }
	}

	file_buff = (char *)alloca( fsize ); 
	if (file_buff == NULL) {
		errorlog("Couldn't allocate %d bytes while updating userfile %s",
			fsize, user.name);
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
	ct = 0; entry = NULL;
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
	delay_signaling();
        seteuid(0);
        fdes = open(userlock, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fdes < 0) {
		errorlog("Unable to create userfile %s", userlock);
		result++;
                goto end;
	}
	
        lseek(fdes, 0, L_SET);
	if (write(fdes, p, strlen(p)) != strlen(p) || close(fdes) != 0) {
		if (unlink(userlock) != 0)
		  errorlog("Unable to remove temp userfile %s: %d", userlock, errno);
		errorlog("Creation of userfile for %s failed.", userfile);
	} else {
		/* We use rename so the inode changes */
		if (rename(userlock, userfile) != 0)
			errorlog("Couldn't update userfile for %s, rename error is %d",
				 userfile, errno);
		if (chown(userfile, (uid_t)owner, (gid_t)group) != 0)  /* Keep old owner and group info */
			errorlog("Chown on userfile %s failed", userfile);
		if (chmod(userfile, (mode_t)fmode) != 0) /* Keep old permissions */
			errorlog("Chmod on userfile %s failed", userfile);
	}
end:
	if (strcmp(user.name, pw->pw_name) == 0)
		uf = user;  /* Update our own struct */
	unlock_userfile ( user.name );
	seteuid(oldid);
	enable_signaling();
	
	return result;
}

static void clear_ug_struct( void ) {
   register int ct;
      												    
   memset( ug.name, '\0', sizeof( ug.name ) );
   memset( ug.flags, '\0', sizeof( ug.flags ) );
   memset( ug.custom, '\0', sizeof( ug.custom ) );
   ug.traffic_down = 0L;
   ug.traffic_up = 0L;
   ug.weekly_allotment = 0L;
   ug.wkly_sec = 0;
   ug.idle_time = -1;
   strcpy( ug.tagline, "No TagLine Set");
   strcpy(ug.startup_dir, "/\0");
   ug.num_logins = 1;
   ug.num_logins_ip = 0;
   ug.max_downloads = -1;
   ug.max_uploads = -1;
   ug.inhour = 0;
   ug.outhour = 0;
   
   for (ct = 0; ct < 10; ct++) {
      ug.statsection[ct].credits = 0L;
      ug.statsection[ct].ratio = -1;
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
}
										  
void userfile_parseval( struct USERRECORD lvalue ) {
   register int ct, cnt;					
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
      ug.inhour = atoi(lvalue.arg[0]);
      if (lvalue.arg[1])
	ug.outhour = atoi(lvalue.arg[1]);
      return;
   }
    if (strcmp(lvalue.keyword, "DIR") == 0) {
      strncpy(ug.startup_dir, lvalue.arg[0], sizeof(ug.startup_dir));
      trim(ug.startup_dir);
      return;
    }

   if ( strcmp( lvalue.keyword, "FLAGS" ) == 0 ) {
      strncpy( ug.flags, lvalue.arg[0], sizeof(ug.flags));
      trim(ug.flags);
      return;
   }

   if ( strcmp( lvalue.keyword, "CREDITS" ) == 0 ) {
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
   	
   if ( strcmp( lvalue.keyword, "ALLUP" ) == 0 ) {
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
	
   if ( strcmp( lvalue.keyword, "ALLDN" ) == 0 ) {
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
		time_t timenow = time(NULL) + zonecorr;
		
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
	
   if ( strcmp( lvalue.keyword, "IP" ) == 0 ) {
	for ( ct = 0; ct < 10; ct++ )
		if ( ug.ip[ ct ][ 0 ] == '\0') {
			strncpy( ug.ip[ ct ], lvalue.arg[0], sizeof(ug.ip[ct]));
	            	trim( ug.ip[ ct ] ); 
			return;
		}
   }
	/* this is for default.group files */
    if (strcmp(lvalue.keyword, "HOMEDIR") == 0) {
      char *tmpptr;
      if (tmpptr = strstr(lvalue.arg[0], "$gluser")) {
        *tmpptr++ = '\0';
        strncpy(defhomedir, lvalue.arg[0], sizeof(defhomedir)); /* copy 1st part */
        strncat(defhomedir, newusername, sizeof(defhomedir) - strlen(defhomedir) - 1); /* append username */
        tmpptr = strchr(tmpptr, '/'); /* check if there are more directories */
        if (tmpptr) /* if so */
          strncat(defhomedir, tmpptr, sizeof(defhomedir) - strlen(defhomedir) - 1); /* append them */
      } else
        strncpy(defhomedir, lvalue.arg[0], sizeof(defhomedir));
      trim(defhomedir);
      return;
    }

}

int parse_user( char *username ) { /* returns: 1 on failure, 0 on success */
	char *ptr, *aclptr;
	FILE *userfile;
	int cnt;
	char *aclbuf, *line;
	struct stat finfo;
	char fname_buff[MAXPATHLEN + 1];
	struct USERRECORD record;

	clear_ug_struct();
	strncpy(ug.name, username, sizeof(ug.name)); 

	snprintf(fname_buff, sizeof(fname_buff), "%s/users/%s", datapath, ug.name);
	if ((userfile = fopen(fname_buff, "r")) == NULL) {
		errorlog("Err: Userfile for %s could not be opened.", ug.name);
		return 1;
	}
	if (fstat(fileno(userfile), &finfo) != 0) {
		errorlog("Err: Userfile for %s is bad.", ug.name);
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
			if (strcmp(ptr, "TAGLINE") == 0) {
				strncpy(ug.tagline, line+8, sizeof(ug.tagline));
				trim(ug.tagline);
				continue;
			}
			if (strcmp(ptr, "USER") == 0) {
				strncpy(ug.custom, line+5, sizeof(ug.custom));
				trim(ug.custom);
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
	/* don't load anonymous users' userfiles because their stats
	   would reset, and we don't want that */
	if (!strcmp(username, uf.name) && !has_type(uf.flags, _ANONYMOUS_))
		uf = ug;
	free(aclbuf);
	return 0;
}

/* userfile lock stuff */

void wait_for_unlock (char *username) {
  char lockfilename[MAXPATHLEN];
  FILE *lockfile;
  int times_tried = 0;      /* timeout counter */
  int max_tries   = 20;     /* timeout setting */
  int retry_delay = 200000; /* in microseconds */
  char locktext[50];        /* lockfiles may contain status messages */

  if (use_cache) return;	/* don't want lock files if using user cache */
  sprintf (lockfilename, "%s/users/%s.lock", datapath, username);	
  
  while (times_tried < max_tries) {
     times_tried++;
     
     lockfile = fopen (lockfilename, "rt");
  
     if (lockfile == NULL) return;
  
     fgets  (locktext, 50, lockfile);
     fclose (lockfile);
	
     if ( getpid() == atoi (locktext) ) return;
     
     /* if we are here, the lockfile was created by another
        process, so we큞l have to wait and try again... */
	
     usleep (retry_delay); /* delay next try a bit */
  } /* timeout loop */
	
  /* if we are here, we got a timeout waiting for the lockfile
     to vanish. So we큞l force an unlock and return... */
  
  unlock_userfile (username);
  errorlog(" --> WARNING: Forcing unlock for %s! <--- ", username);
  return;	
}


void unlock_userfile (char *username)
{
  char lockfilename[MAXPATHLEN];
  uid_t oldid = geteuid();
  
  /* all we have to do is to get the lockfile removed. 
     Unfortunately (?) we have to become root to do so
     because the lockfiles get created by user root who큦
     the only one with write access in the users-dir. */
  
  if (use_cache) return;	/* don't want lock files if using user cache */
  sprintf (lockfilename, "%s/users/%s.lock", datapath, username);

  delay_signaling();
  seteuid(0);
  
    remove (lockfilename);
  
  seteuid(oldid);
  enable_signaling();

  return;	
}

int lock_userfile (char *username) {
  char lockfilename[MAXPATHLEN], i;
  FILE *lockfile;
  uid_t oldid = geteuid();

  if (!isuser(username))
    return 1; /* failure */
  
  sprintf (lockfilename, "%s/users/%s.lock", datapath, username);

  wait_for_unlock (username);
  delay_signaling();
  seteuid(0);
  
  /* now, let큦 lock it ourselves */
  for (i=0; i<5; i++) { /* loop here, in case someone locked it again */
    lockfile = fopen (lockfilename, "wt");
    if (lockfile != NULL)
        break;
    sleep(1);
  }
  if (lockfile == NULL) {
    seteuid(oldid);
    enable_signaling();
    return 1; /* failure */
  }
  fprintf (lockfile, "%d", getpid()); /* put our PID as status text in it */
  fclose  (lockfile);
  
  seteuid(oldid);
  enable_signaling();
  
  return 0; /* success */
}

int lockload_userfile ( char *username ) {
  /* now this one is the same as load_userfile() except that it큦 locking
     the userfile before reading it. Use this function if and just if you큥e
     calling update_user() after reading and modifying the userfile, for
     example after a file transfer is finished and stats get updated. */
  
/*  if (!isuser(username))
    return 1;  
    commented out because lock_userfile() already does isuser() */

  if (lock_userfile(username)) /* calls wait_for_unlock first itself */
    return 1; /* couldn't lock */
  return load_userfile(username); /* wow, now that큦 a surprise =) */
}


