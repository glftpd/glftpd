#include "config.h"
#include "pwd.h"
#include "userfile.h"
#include "extensions.h"
#include <unistd.h>
#include <stdio.h>
#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h> */
#include <sys/stat.h>
#include <sys/types.h>

extern struct passwd *getpwuid(uid_t uid);
extern char datapath[MAXPATHLEN];
extern void reply (int n, char *fmt,...);
extern char *trim (char *str);
extern time_t weekstart (void);
extern time_t monthstart (void);
extern time_t daystart (void);
extern int load_userfile (char *username);
extern int lockload_userfile (char *username);
extern void update_user (struct UF user);
extern size_t commafmt (char *buf, int bufsize, unsigned long N);
extern char *strrev (char *str);
extern char *real_path(char *pathname, char *result);
extern void log_wtmp(char *line, ... );
extern char *nuke_cookie_fmt(char *inbuf, char *outbuf);
extern char botscript[MAXPATHLEN];
void free_unnuke_queue(void);

extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern void dirlog_edit(char *dirpath, char *newpath, int update);
extern void unlock_userfile ( char *username );
extern void nukelog_edit(char *dirpath, char *unnuker, char *reason);
extern int has_type(char *flags, int type);
extern int get_section(char *cwd);
extern int has_access(char *command, int quiet, int argstart, struct aclmember *altentry);
extern int compare(char* wildcard, char* filename, int csens);
extern int comparedir(char* wildcard, char* filename, int csens);
extern int get_credit_section(char *cwd);

struct unnuke_queue {
	char dir[MAXPATHLEN];
	struct unnuke_queue *next;
};
static struct unnuke_queue *first_queue = NULL;
static void isreg(struct stat st);

static long nukebytes; 
static int unnuked;
static char filebuf[MAXPATHLEN];
static char namebuf[MAXPATHLEN];
static char names[20][24];
static unsigned long nukedbyt[20];
static int ratio[20];
static int numnames;
static int multiplier = 1;
static int section = 0;
static int nuke_credits;
int aratio;
/***************************************************************************
  UNNUKE
  unnuke command...
  USAGE: SITE UNNUKE <directory>
***************************************************************************/

void unnuke (int msgcode, char *args) {
  	struct unnuke_queue *unnuke_queue;
  	char *tokptr, tempbuf[MAXPATHLEN + 1], nukedir[MAXPATHLEN + 1];
  	char message[BUFSIZ] = "\0", workbuf[MAXPATHLEN], bytesbuf[25];
  	DIR *dirf;
  	struct dirent *dn;
  	struct stat st;
  	int ct;
	struct  aclmember *entry = NULL;
  

	unnuked = 0;	
	numnames = 0;
	nukebytes = 0L;
	nuke_credits = 0L;
	/* Initialize names array. */
  	for (ct = 0; ct < 20; ct++)
 	   	names[ct][0] = '\0';
  					
 	
     	if ((tokptr = strchr(args, '{' )) != NULL) {
		tokptr++;
  		for (ct = 0; ct < MAXPATHLEN; ct++)
		{
    			if (tokptr[ct] == '}' )
				break;
			args++;
			workbuf[ct] = tokptr[ct];
	 	}
		workbuf[ct+1] = '\0';
		tokptr = strtok(args, " ");
	} else {
	    tokptr = strtok(args, " ");
	    strncpy (workbuf, tokptr, sizeof(workbuf));
	}
 
	strncpy(nukedir, workbuf, sizeof(nukedir));

   /*
    * Get message
    */
	do {  
   		tokptr = strtok ('\0', " ");
        	if (tokptr) {
	  	strcat(message, tokptr);
	   	strcat(message, " ");
		}
	} while (tokptr);
	trim (message);
	if (message[0] == '\0') 
	    strcpy(message, "None");
	   
  	if (strlen (message) > 60) {
      		reply (msgcode, "Message cannot be longer than 60 characters.");
      		return;
   	}
   	
    if (getaclentry("nukedir_style", &entry) && ARG1 && atoi(ARG1) < 2) { 
    	reply(msgcode, "System isn't configured to support the UNNUKE command.");
    	return;
    }

    real_path(nukedir, namebuf);		
/*    unnuke_cookie_fmt(namebuf, tempbuf); */
    nuke_cookie_fmt(namebuf, tempbuf);
    if (rename(tempbuf, namebuf) != 0) {
/*		if (rename(namebuf, tempbuf) != 0) { */
	    		reply(msgcode, "%s: This directory was not nuked.", nukedir);
    			return;
/*		} 
  		strcpy(namebuf, tempbuf); */

    }
/*    strcpy(namebuf, tempbuf); */
    chmod(namebuf, 0777);
    dirlog_edit(namebuf, NULL, 2);

   dirf = opendir (namebuf); 
   while (1) {		      /* Get multiplier from nukedir */
        dn = readdir (dirf);
        if (!dn)
           break;
        sprintf (filebuf, "%s/%s", namebuf, dn->d_name);
        stat (filebuf, &st);
        if (S_ISDIR (st.st_mode) && strcmp(dn->d_name, ".") && strcmp(dn->d_name, "..")) {
		if (strstr(dn->d_name, "NUKED") != NULL) {
                        tokptr = strchr(dn->d_name, ' ' );
                        tokptr++;
			ct = 0;
			while (tokptr[ct] != 'x') {
				workbuf[ct] = tokptr[ct];
				ct++;
			}
			workbuf[ct] = '\0';
			multiplier = atoi(workbuf);
		 	rmdir(dn->d_name);
		}
         }  
   }  	
   rewinddir(dirf); 
   strcpy(tempbuf, namebuf);
   while (1) {
	fflush(stdout);
   	dn = readdir (dirf);
      	if (!dn) {
	 	unnuke_queue = first_queue;
		if (unnuke_queue) {
			closedir(dirf);
			dirf = opendir(unnuke_queue->dir);
			strcpy(tempbuf, unnuke_queue->dir);
			dirlog_edit(tempbuf, NULL, 2);
			first_queue = unnuke_queue->next;
			continue;
		}
		closedir(dirf);
		break;
	}
        sprintf (filebuf, "%s/%s", tempbuf, dn->d_name);			 
        stat (filebuf, &st);
	if (S_ISDIR(st.st_mode)) {
		int ct = strlen(filebuf);
		chmod(filebuf, 0777);
		if (!( filebuf[ct-1] == '.' && filebuf[ct-2] == '.' && filebuf[ct-3] == '/' )
			&& !(filebuf[ct-1] == '.' && filebuf[ct-2] == '/' )) 
			if (rmdir(filebuf) != 0) {
				unnuke_queue = (struct unnuke_queue *)malloc(sizeof(struct unnuke_queue));
				strcpy(unnuke_queue->dir, filebuf);
				unnuke_queue->next = first_queue;
				first_queue = unnuke_queue;	
				continue;
			}
	}
	if (S_ISREG(st.st_mode)) 
		isreg(st);
   }     	
   free_unnuke_queue();

  	for (ct = 0; ct < 20; ct++) {
   		if (names[ct][0] != '\0') {
			if (lockload_userfile(names[ct])) {
				unlock_userfile(names[ct]);
				continue;
			}
			ug.statsection[section].times_nuked--;
			ug.statsection[section].bytes_nuked -= (unsigned long)(nukedbyt[ct] / 1048576U);
			update_user(ug);
	  		trim( message );
	   		nukelog_edit (namebuf, uf.name, message);
			log_wtmp("UNNUKE: \"%s\" \"%s\" \"%s\" \"%d %3.1f\" \"%s\"",namebuf, uf.name, names[ct], multiplier, (float)(nukedbyt[ct] / 1048576U), message);
		}
  	}
   commafmt (bytesbuf, 25, nukebytes);
   reply(msgcode, "UnNUKE Completed.");
   reply(msgcode, "----------------------------------------------------------------------");
   reply(msgcode, "User(s): %-4d       Files: %-5d       Total bytes: %-s", numnames, unnuked, bytesbuf);
   reply(msgcode, "----------------------------------------------------------------------");
   for (ct = 0; ct < numnames; ct++)
   	if (names[ct][0]) {
	  float cred=0;
	  if (multiplier && ratio[ct])
	    cred = (nukedbyt[ct] / 1048576.0) * (ratio[ct] + multiplier - 1);
	  reply(msgcode,"User: %-13.13s Bytes: %5.1fMB     Credit Gain: %5.1fMB",
		names[ct], (float)(nukedbyt[ct] / 1048576.0), cred);
	} else break;
   reply(msgcode, "----------------------------------------------------------------------");
   entry = NULL;
   if (stat(botscript, &st) == 0) {
       snprintf(filebuf, MAXPATHLEN, "%s UNNUKE %s", botscript, nukedir);
       system(filebuf);
   }           
}
  
/***************************************************************************
	ISREG
***************************************************************************/
static void isreg(struct stat st) {
	struct passwd *p;
	struct aclmember *entry = NULL;
	int ct, ct2;
	time_t avg_sec;
/*	char *actname;
	
	if ((actname = strrchr(filebuf, '/')) == NULL)
	    actname = filebuf;
	else
	    actname++;
	    
	ct = 0; ct2 = 0; entry = NULL;
	while (getaclentry("ignore_type", &entry)) {
	    for (ct2=0; ct2<MAXARGS; ct2++) {
		if (entry->arg[ct2] == NULL) break;
		if (match(actname, entry->arg[ct2])) ct++;
	    }
	}
	
	if (ct)
	    goto end;    	        
*/		

    if (st.st_size == 0)    /* zero-byte file */
	return;

	unnuked++;
	nukebytes += (long)st.st_size;
        if ((p = getpwuid (st.st_uid)) != NULL) {
                for (ct = 0; ct < 20; ct++) {
                 if (strcmp (names[ct], p->pw_name) == 0) {
		        nukedbyt[ct] += (unsigned long) st.st_size;
			break;
		 } else if (names[ct][0] == '\0') {
                        nukedbyt[ct] = (unsigned long) st.st_size;
                        strcpy (names[ct], p->pw_name);
                        numnames++;
                        break;
                 }
                }
		if (ct == 20 || lockload_userfile (p->pw_name) || has_type(ug.flags, 8)) {
			unlock_userfile(p->pw_name);
                        return;
		}
		ct2 = get_section(namebuf);
		if (ug.statsection[ct2].ratio == -1)
			ct2 = 0;
		aratio = ug.statsection[ct2].ratio;
		ratio[ct] = aratio;
                entry = NULL;
                while (getaclentry("creditcheck", &entry) && ARG1) {
                  if (ARG2 && !has_access("creditcheck", 1, 2, entry))
                    continue;
                  if (comparedir(ARG0, namebuf, 1)) {
                    ratio[ct] = atoi(ARG1);
                    break;
                  }
                }
/*
                while (getaclentry("creditcheck", &entry) && ARG0) {
                 if (compare(ARG0, namebuf, 0)) 
                        ratio[ct] = atoi(ARG1);
                }
*/
		if (multiplier && ratio[ct] != 0 && aratio != 0) {
                	ct2 = get_credit_section(namebuf);
			nuke_credits = ((long)st.st_size / 1024U) * (ratio[ct] +
			 multiplier - 1);
                	ug.statsection[ct2].credits += (long)( nuke_credits );
                }
	  	ct2 = 0;
		while (getaclentry("nostatdir", &entry) && ARG0 != NULL) {
			if (compare(ARG0, namebuf, 0))
				ct2++;
		}	
		if (ct2 == 0) 
		{
		ct2 = get_section(namebuf);
	        section = ct2; /* nuke stats */	
		if (ug.statsection[ct2].files_up > 0) {
                        avg_sec = (time_t) (ug.statsection[ct2].seconds_up / ug.statsection[ct2].files_up);
                        ug.statsection[ct2].seconds_up += avg_sec;
                }
                ug.statsection[ct2].files_up++;
                ug.statsection[ct2].bytes_up += ((long)st.st_size / 1024U);

		/*weekstart */
                if (st.st_mtime >= weekstart() ) {
                        if (ug.statsection[ct2].files_up_wk > 0) {
                        	avg_sec = (time_t) (ug.statsection[ct2].seconds_up_wk / ug.statsection[ct2].files_up_wk);
                                ug.statsection[ct2].seconds_up_wk += avg_sec;
                        }
                        ug.statsection[ct2].files_up_wk++;
                        ug.statsection[ct2].bytes_up_wk += ((long) st.st_size / 1024U);
                }
  
		/*daystart */
                if (st.st_mtime >= daystart() ) {
                        if (ug.statsection[ct2].files_up_day > 0) {
                                avg_sec = (time_t) (ug.statsection[ct2].seconds_up_day / ug.statsection[ct2].files_up_day);
				ug.statsection[ct2].seconds_up_day += avg_sec;
                        }
                        ug.statsection[ct2].files_up_day++;
                        ug.statsection[ct2].bytes_up_day += ((long) st.st_size / 1024U);
                }
	  	/*montstart */
	        if (st.st_mtime >= monthstart() ) {
                        if (ug.statsection[ct2].files_up_month > 0) {
                                avg_sec = (time_t) (ug.statsection[ct2].seconds_up_month / ug.statsection[ct2].files_up_month);
				ug.statsection[ct2].seconds_up_month += avg_sec;
                        }
                        ug.statsection[ct2].files_up_month++;
                        ug.statsection[ct2].bytes_up_month += ((long) st.st_size / 1024U);
		}
		}
         update_user (ug);
        }
	
}

/*-------------------------------------------------------------------------*/
/***************************************************************************
	FREE_UNNUKE_QUEUE()
****************************************************************************/
void
free_unnuke_queue(void)
{
	struct unnuke_queue *unnuke_queue;

	unnuke_queue = first_queue;
	for (; unnuke_queue; unnuke_queue--)
		free(unnuke_queue);
	free(unnuke_queue);

	first_queue = NULL;
}
/*------------------------------------------------------------------------*/
