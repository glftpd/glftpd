#include <config.h>
#include <userfile.h>
#include <extensions.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h>*/
#include <sys/stat.h>
#include <time.h>

extern void reply (int n, char *fmt,...);
extern void lreply (int n, char *fmt,...);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);
extern char *trim (char *str);
extern int show_message (int msgcode, char *msgname);
extern int delay_signaling();
extern int enable_signaling();
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);

extern uid_t userid;
extern struct UF uf;

int show_oneliners (int msgcode) {
	struct aclmember *entry = NULL;
  	char linebuf[BUFSIZ];
  	char sent_by[24], timebuff[24];
  	time_t sent_when;
	struct tm *tmptr;
  	FILE *fp;
  	int shown = 0;

	if (!getaclentry("oneliners", &entry) || !ARG0)
		return 0; 
 	fp = fopen (ARG0, "r");
  	if ( fp == NULL ) {  
		stringreply(msgcode, 571, 1);
		/*lreply(msgcode, "!GNo Oneliners.!0"); */
	  	return 0;
  	}
	memset(sent_by, '\0', sizeof(sent_by));
	memset(timebuff, '\0', sizeof(timebuff));
    while (1) {
      fgets (linebuf, BUFSIZ, fp);
      if (feof (fp))
			break;
      strncpy (sent_by, linebuf, 24);
      strncpy (timebuff, linebuf + 24, 24);
      sent_when = (time_t) strtoul (timebuff, (char **) NULL, 0);

      tmptr = localtime(&sent_when);
      sprintf(timebuff, "%02d%02d !Z%-9.9s", tmptr->tm_mon+1, tmptr->tm_mday, sent_by);

      fgets (linebuf, BUFSIZ, fp);
      trim (linebuf);
      linebuf[strlen (linebuf)] = '\0';

      stringreply(msgcode, 572, 1, timebuff, linebuf);
      /*lreply(msgcode, "!E[!0!g%s!E] !g%-57.57s!0",
		timebuff, linebuf); */

      shown++;
   }

  	fclose (fp); 
  	return( shown );
}

int add_oneliner (char *oneliner) {
  char work_buff[MAXPATHLEN];
  char tempfile[MAXPATHLEN], numbuff[25];
  char line1[BUFSIZ], line2[BUFSIZ];
  FILE *fpin, *fpout;
  int found = 0, x, startnum = 0;
  uid_t oldid = geteuid();
  struct  aclmember *entry = NULL;
  struct REQUEST {
  		char line1[50];
		char line2[80];
  } oneliners[ 50 ];
  			  
  /* (Attempt to) open the temp file */
  if (!getaclentry("oneliners", &entry) || !ARG0) {
	stringreply(200, 573, 0);
	/*reply(200, "Oneliners are turned off, sorry."); */
  	return 1;
  }
  snprintf (tempfile, sizeof(tempfile), "%s.%u.temp", ARG0, getpid ());
  delay_signaling();
  seteuid(0);
  fpout = fopen (tempfile, "w" );
  if (fpout == NULL) { 
	stringreply(200, 574, 0);
    	/*reply (200, "!BOneliner not added - can't create temp file.!0"); */
	seteuid(oldid);
	enable_signaling();
	return 1;
  }

  /* (Attempt to) open the oneliners file */
  fpin = fopen (ARG0, "r" );
  if (fpin == NULL && errno != ENOENT) {
   	unlink (tempfile);
	stringreply(200, 575, 0);
    	/*reply (200, "!BOneliner not added - can't read oneliners file.!0"); */
	seteuid(oldid);
	enable_signaling();
	return 1;
  }

   /* Read & write... */
  while (found < atoi(ARG1) && fpin ) {
	bzero( line1, BUFSIZ );
	bzero( line2, BUFSIZ );

	fgets( line1, BUFSIZ, fpin );
	if ( feof( fpin ) )
		break;
	fgets( line2, BUFSIZ, fpin );
	if ( feof( fpin ) )
		break;

	strncpy( oneliners[ found ].line1, line1, 50 );
	strncpy( oneliners[ found ].line2, line2, 80 );

	found++;
  }				
  if ( found == atoi(ARG1) )
		startnum = 1;
/*  if ( startnum < 0 )
	startnum = 0; */

  for ( x = startnum; x < found; x++ ) {
	fputs( oneliners[x].line1, fpout );
	fputs( oneliners[x].line2, fpout );
  }

  sprintf (numbuff, "%ld", time (NULL));
  sprintf (work_buff, "%-24.24s%-24.24s\n", uf.name, numbuff);
  fputs (work_buff, fpout);

  sprintf (work_buff, "%-57.57s\n", oneliner); 
  fputs(work_buff, fpout);

  fclose (fpin);
  fclose (fpout);

  unlink(ARG0);
  rename(tempfile, ARG0);
  seteuid(oldid);
  enable_signaling();
  if (strlen(oneliner) > 57)
	stringreply(200, 576, 0);
	/*reply(200, "!HYour oneliner was too long! Only the first 57 characters were added.!0"); */
  else
	stringreply(200, 577, 0);
  	/*reply (200, "!HYour oneliner has been added.!0"); */
  return 0;
}
