#include <config.h>
#include <userfile.h>
#include <extensions.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h>*/
#include <sys/stat.h>

extern void reply (int n, char *fmt,...);
extern void lreply (int n, char *fmt,...);
extern char *trim (char *str);
extern int show_message (int msgcode, char *msgname);
extern int delay_signaling();
extern int enable_signaling();
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);

extern int zonecorr;
extern uid_t userid;
extern time_t logintime;
extern int ul_this_call;
extern int dl_this_call;
extern long dlbytes_this_call;
extern long ulbytes_this_call;
extern struct UF uf;

int connection_lost = 0;
int connection_timeout = 0;
int connection_adduser = 0;
int connection_nuked = 0;

int show_lastonline (int msgcode) {
	struct aclmember *entry = NULL;
  	char linebuf[BUFSIZ], linebuf2[BUFSIZ];
  	char username[24], group[24], tagline[80];
  	char timeon[24], timeoff[24];
  	FILE *fp;
  	int shown = 0;

	if (!getaclentry("lastonline", &entry) || !ARG0) {
		stringreply(msgcode, 570, 1);
		return 0; 
	}
  	fp = fopen (ARG0, "r");
  	if ( fp == NULL ) {  
		stringreply(msgcode, 570, 1);
		/*sprintf( buff, "LastOnline Not Available" );
		lreply( msgcode, "!G%-78.78s!0", buff ); */
	  	return 0;
  	}

    while (1) {
      fgets (linebuf, BUFSIZ, fp);
      if (feof (fp))
      	break;
      memcpy(username, linebuf, 11);
      memcpy(group, linebuf + 12, 9);
      memcpy(tagline, linebuf + 22, 21);
      memcpy(timeon, linebuf + 44, 5);
      memcpy(timeoff, linebuf + 50, 5);
      username[11] = '\0';
      trim (username);
      group[9] = '\0';
      trim (group);
      tagline[21] = '\0';
      trim (tagline);
      timeon[5] = '\0';
      timeoff[5] = '\0';
      fgets (linebuf2, BUFSIZ, fp);
      trim(linebuf2); 

      stringreply(msgcode, 25, 1, username, group, tagline, timeon, timeoff, linebuf2);
      /*lreply(msgcode, "%-11.11s %-9.9s %-21.21s %-5.5s %-5.5s %-18.18s", 
      		username, group, tagline, timeon, timeoff, linebuf2); */
      shown++;
   }
      fclose (fp); 
      return( shown );
}

void add_lastonline (void) {
  #define MAXLINES 50
  char oneliner[80], work_buff[MAXPATHLEN];
  char tempbuff[BUFSIZ], tempfile[MAXPATHLEN];
  char timeoffline[20], timeonline[20];
  char line1[BUFSIZ], line2[BUFSIZ];
  FILE *fpin, *fpout;
  int found = 0, startnum = 0, x, total;
  time_t timebuff;
  struct tm *ptr; 
  uid_t oldid = geteuid();
  struct  aclmember *entry = NULL;
  struct REQUEST {
  		char line1[80];
		char line2[80];
  } oneliners[ MAXLINES ];
  
  /* (Attempt to) open the temp file */
  if (getaclentry("lastonline", &entry) == NULL || ARG0 == NULL)
  	return;

  if (atoi(ARG1) <= 0)
	return;

  if (ARG2 && atoi(ARG2) > 0 && !ul_this_call && !dl_this_call
      && !connection_adduser && !connection_nuked)
    if ((atoi(ARG2) == 2) || (atoi(ARG2) == 1 && connection_timeout))
	return;   /* do not log timed out connections if argument 3 is 1 */
		  /* and do not log idle connections if argument 3 is 2 */

  snprintf (tempfile, sizeof(tempfile), "%s.%u.temp", ARG0, getpid());
  delay_signaling();
  seteuid(0);
  fpout = fopen (tempfile, "w" );
  if (fpout == NULL) {
	seteuid(oldid);
	enable_signaling();
	return;
  }

  /* (Attempt to) open the lastonline file */
  fpin = fopen (ARG0, "r" );
/*  if (fpin == NULL && errno != ENOENT) {
  ^^^ why was it like that? it caused lots of problems.. ENOENT means no such file or directory.. means file doesn't exist, so we SHOULD exit.............!!!! */
  if (fpin == NULL) {
	fclose(fpout);
   	unlink (tempfile);
	seteuid(oldid);  
	enable_signaling();
    	return;
  }
  total = atoi(ARG1);
  if (total > MAXLINES)
    total = MAXLINES;

   /* Read & write... */
	while (found < total && fpin ) {
		bzero( line1, BUFSIZ );
		bzero( line2, BUFSIZ );
  
		fgets( line1, BUFSIZ, fpin );
		if ( feof( fpin ) )
			break;

		fgets( line2, BUFSIZ, fpin );
		if ( feof( fpin ) )
			break;

		strncpy( oneliners[ found ].line1, line1, sizeof(oneliners[found].line1) );
		strncpy( oneliners[ found ].line2, line2, sizeof(oneliners[found].line2) );

	  found++;
	}				
	if ( found == total )
		startnum = 1;
	if ( startnum < 0 )
		startnum = 0;

	for ( x = startnum; x < found; x++ )
	{
		fputs( oneliners[x].line1, fpout );
		fputs( oneliners[x].line2, fpout );
	}

  timebuff = time(NULL);
  timebuff += zonecorr;
  ptr = (struct tm *)localtime(&timebuff); 
  strftime(timeoffline, 10, "%H:%M",ptr); 
  ptr = (struct tm *)localtime(&logintime);
  strftime(timeonline, 10, "%H:%M",ptr);

  sprintf (work_buff, "%-11.11s %-9.9s %-21.21s %-5.5s %-5.5s\n", 
  	uf.name, uf.group_user[0], uf.tagline, timeonline, timeoffline);
  fputs (work_buff, fpout);

  bzero(work_buff, sizeof(work_buff));
  bzero(oneliner, sizeof(oneliner));
  bzero(tempbuff, sizeof(tempbuff));

  if (ul_this_call) {
   if (ulbytes_this_call > 1024000)
    sprintf(work_buff,"-----%.0fM",(float)(ulbytes_this_call / 1024000.0) );
   else 
    sprintf(work_buff,"-----%.0fK",(float)(ulbytes_this_call / 1024.0) );
    x = strlen(work_buff) - 5;
    memcpy(tempbuff, work_buff + x, 5);
    tempbuff[6] = '\0';
    strncpy(oneliner, tempbuff, sizeof(oneliner));
  } else 
    sprintf(oneliner,"-----");
  strcat(oneliner, ":");
 

  if (dl_this_call) {
    if (dlbytes_this_call > 1024000)
      sprintf(work_buff,"-----%.0fM",(float)(dlbytes_this_call / 1024000.0) );
    else
      sprintf(work_buff,"-----%.0fK",(float)(dlbytes_this_call / 1024.0) );
      x = strlen(work_buff) - 5;
      memcpy(tempbuff, work_buff + x, 5);
      tempbuff[6] = '\0';
      strcat(oneliner, tempbuff);
  } else
    strcat(oneliner,"-----");
  strcat(oneliner, " ");

  if (ul_this_call)
      strcat(oneliner, "U");	/* User uploaded */
  else
      strcat(oneliner, "-");
  
  if (dl_this_call)
      strcat(oneliner, "D");   /* User downloaded */
  else
      strcat(oneliner, "-");


  if (connection_lost)	/* Lost Connection */
     strcat(oneliner, "L");
  else 
     strcat(oneliner, "-");


  if (connection_timeout)	 /* User Timed out */
     strcat(oneliner, "T");
  else
     strcat(oneliner, "-");


  if (connection_adduser)      /* User added */
     strcat(oneliner, "A");
  else
     strcat(oneliner, "-");

  if (connection_nuked)	 /* User nuked a dir */
     strcat(oneliner, "N\n");
  else
     strcat(oneliner, "-\n");

  fputs(oneliner, fpout);
  
  	fclose (fpin);
  	fclose (fpout);

  	unlink (ARG0);
  	rename (tempfile, ARG0);
	seteuid(oldid);
}
