#include <config.h>
#include <pwd.h>
#include <userfile.h>
#include <extensions.h>
#include <flagdefs.h>

#include <stdio.h>
#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h>*/
#include <sys/stat.h>
#include <sys/types.h>

extern struct passwd *get_pw_uid(uid_t uid);
extern char datapath[MAXPATHLEN];
extern void reply (int n, char *fmt,...);
extern void lreply (int n, char *fmt,...);
extern char *trim (char *str);
extern time_t weekstart (void);
extern time_t monthstart (void);
extern time_t daystart (void);
extern int load_userfile (char *username);
extern void dirlog_edit(char *dirpath, char *newpath, int update);
extern void nukelog_edit(char *dirpath, char *unnuker, char *reason);
extern int has_type(char *flags, int type);
extern void unlock_userfile (char *username );
extern int get_section(char *cwd);
extern int get_credit_section(char *cwd);
extern int compare(char* wildcard, char* filename, int csens);
extern int comparedir(char* wildcard, char* filename, int csens);
extern int rights_check(char *right, char *name, int strip);
extern int delay_signaling();
extern struct aclmember *getaclentry(char *keyword,struct aclmember **next);
extern int enable_signaling();
extern int lockload_userfile (char *username);
extern int update_user (struct UF user);
extern size_t commafmt (char *buf, int bufsize, unsigned long N);
/*extern char *strrev (char *str); */
extern char *gl_real_path(char *pathname, char *result, int sresolv);
extern void log_wtmp(char *line, ... );
extern char *nuke_cookie_fmt(char *inbuf, char *outbuf);

extern int logging;
extern int aratio;
extern char *home;
extern char botscript_path[MAXPATHLEN];
extern struct UF uf;
extern struct UF ug;

void free_unnuke_queue(void);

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
static unsigned long long nukedbyt[20];
static int ratio[20];
static int numnames;
static int multiplier = 1;
static int section = 0;
static long nuke_credits;
/***************************************************************************
  UNNUKE
  unnuke command...
  USAGE: SITE UNNUKE <directory>
***************************************************************************/

int unnuke (int msgcode, char *args) {
  	struct unnuke_queue *unnuke_queue;
  	char *tokptr, tempbuf[MAXPATHLEN], nukedir[MAXPATHLEN];
  	char message[BUFSIZ] = "\0", workbuf[MAXPATHLEN], bytesbuf[25];
  	DIR *dirf;
  	struct dirent *dn;
  	struct stat st;
  	int ct;
  	uid_t oldid = geteuid();
	struct  aclmember *entry = NULL;
  
	unnuked = 0;	
	numnames = 0;
	nukebytes = 0L;
	nuke_credits = 0L;
	/* Initialize names array. */
  	for (ct = 0; ct < 10; ct++)
 	   	names[ct][0] = '\0';
  					
 	
     	if ((tokptr = strchr(args, '{' )) != NULL) {
		tokptr++;
  		for (ct = 0; ct < MAXPATHLEN; ct++) {
    			if (tokptr[ct] == '}' )
				break;
			args++;
			workbuf[ct] = tokptr[ct];
	 	}
		workbuf[ct] = '\0';
		tokptr = strtok(args, " ");
	} else {
	    tokptr = strtok(args, " ");
            if (!tokptr) {
	      stringreply(msgcode, 271, 0);
              /*reply(msgcode, "!GDirectory not specified!0"); */
              return 1;
            }
	    strncpy (workbuf, tokptr, sizeof(workbuf));
	}
 
 	if (strrchr(workbuf, '/') == NULL)
		strncpy(nukedir, workbuf, sizeof(nukedir));
	else
		strncpy(nukedir, strrchr(workbuf, '/') + 1, sizeof(nukedir));

   /*
    * Get message
    */
	do {  
   		tokptr = strtok ('\0', " ");
        	if (tokptr) {
		  	strncat(message, tokptr, sizeof(message) - strlen(message) - 1);
		   	strncat(message, " ", sizeof(message) - strlen(message) - 1);
		}
	} while (tokptr);
	trim (message);
	if (message[0] == '\0') 
	    strcpy(message, "None");
	   
  	if (strlen (message) > 60) {
		stringreply(msgcode, 275, 0);
      		/*reply (msgcode, "!HMessage cannot be longer than 60 characters.  Type !DSITE NUKE!H for help.!0"); */
      		return 1;
   	}
   	
	gl_real_path(nukedir, namebuf, 1);
	if (getaclentry("nukedir_style", &entry) && ARG1 && atoi(ARG1) < 2) { 
		stringreply(msgcode, 280, 0);
		/*reply(msgcode, "!HSystem isn't configured to support the UNNUKE command.!0"); */
		return 1;
	}
    delay_signaling();
    seteuid(0);
    nuke_cookie_fmt(namebuf, tempbuf);
    if (rename(tempbuf, namebuf) != 0) {
/*    		unnuke_cookie_fmt(namebuf, tempbuf);
		if (rename(namebuf, tempbuf) != 0) { */
			stringreply(msgcode, 281, 0, nukedir);
	    		/*reply(msgcode, "!C%s!H: This directory was not nuked.!0", nukedir); */
			seteuid(oldid);
			enable_signaling();
			return 1;
/*		}
		strcpy(namebuf, tempbuf); */
    }
    chmod(namebuf, 0777);
    dirlog_edit(namebuf, NULL, 2);

   dirf = opendir (namebuf); 
   while (1) {		      /* Get multiplier from nukedir */
        dn = readdir (dirf);
        if (!dn)
           break;
        snprintf (filebuf, sizeof(filebuf), "%s/%s", namebuf, dn->d_name);
        stat (filebuf, &st);
        if (S_ISDIR (st.st_mode) && strcmp(dn->d_name, ".") && strcmp(dn->d_name, "..")) {
		if (strstr(dn->d_name, "NUKED") != NULL) {
                        tokptr = strtok(dn->d_name, " ");
                        tokptr = strtok('\0', " ");
                        if (tokptr) {
                	        tokptr[strlen(tokptr)-1] = '\0';
	                        multiplier = atoi(tokptr);
                        }
		 	rmdir(dn->d_name);
			break;
		}
         }  
   }  	
   rewinddir(dirf);
   strcpy(tempbuf, namebuf);
   while (1) {
/*	FFLUSH(stdout); */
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
        snprintf (filebuf, sizeof(filebuf), "%s/%s", tempbuf, dn->d_name);			 
        stat (filebuf, &st);
	if (S_ISDIR(st.st_mode)) {
		int ct = strlen(filebuf);
		chmod(filebuf,0777);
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

   for (ct = 0; ct < 20; ct++)
  	if (names[ct][0]) {
		if (lockload_userfile(names[ct]))
			continue;
		ug.statsection[section].times_nuked--;
		ug.statsection[section].bytes_nuked -= (unsigned long)(nukedbyt[ct] / 1048576U);
		update_user(ug);
  		trim( message );
   		nukelog_edit (namebuf, uf.name, message);
	      	if (logging)
			log_wtmp("UNNUKE: \"%s\" \"%.23s\" \"%.23s\" \"%d %.1f\" \"%s\"",
			namebuf, uf.name, names[ct], multiplier,
			(float)(nukedbyt[ct] / 1048576.0), message);
	}

   commafmt (bytesbuf, 25, nukebytes);
   stringreply(msgcode, 282, 1);
   /*lreply(msgcode, "!CUnNUKE Completed.!0"); */
   stringreply(msgcode, 265, 1);
   /*lreply(msgcode, "!E----------------------------------------------------------------------!0"); */
   stringreply(msgcode, 283, 1, numnames, unnuked, bytesbuf);
   /*lreply(msgcode, "!gUser(s): !G%-4d       !gFiles: !G%-5d       !gTotal bytes: !G%-s!0",
	numnames, unnuked, bytesbuf); */
   stringreply(msgcode, 265, 1);
   /*lreply(msgcode, "!e----------------------------------------------------------------------!0"); */
   for (ct = 0; ct < 20; ct++)
   	if (names[ct][0]) {
	    float cred=0;
	    if (multiplier && ratio[ct])
		cred = (nukedbyt[ct] / 1048576.0) * (ratio[ct] + multiplier - 1);
	    stringreply(msgcode, 284, 1, names[ct], (float)(nukedbyt[ct]/1048576.0), cred);
	    /*lreply(msgcode,"!gUser: !G%-13.13s !gBytes: !G%5.1fMB     !gCredit Gain: !G%5.1fMB!0", 
		names[ct], (float)(nukedbyt[ct] / 1048576.0), cred); */
	} else break;
   stringreply(msgcode, 265, 1);
   /*lreply(msgcode, "!E----------------------------------------------------------------------!0"); */
   sprintf(filebuf, "%s UNNUKE '%s'", botscript_path, nukedir);
   system(filebuf);  /* Still uid 0 at this point */
   seteuid(oldid);
   enable_signaling();
   stringreply(msgcode, 7, 0);
   /*reply(msgcode, "Command successful."); */
   return 0;
}
  
static void isreg(struct stat st) {
    struct passwd *p;
    struct aclmember *entry = NULL;
    int ct, ct2;
    struct UF uftemp;
    time_t avg_sec;
/*
    char *actname;
    long size_limit = 0L;
    if (getaclentry("nukedir_style", &entry) && ARG2)
    	size_limit = atol(ARG2);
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
     if (st.st_size < size_limit) ct++;
     if (!ct) {
*/

	if (st.st_size == 0)	/* zero-byte file - those are most likely */
	  return;  /* some kind of accidents that weren't counted in 'files
		    uploaded' stats, so we don't want to increase file count */

	unnuked++;
	nukebytes += (long)st.st_size;
        if ((p = get_pw_uid (st.st_uid)) != NULL) {
                for (ct = 0; ct < 20; ct++) {
                 if (strcmp (names[ct], p->pw_name) == 0) {
		        nukedbyt[ct] += (unsigned long long) st.st_size;
			break;
		 } else if (names[ct][0] == '\0') {
                        nukedbyt[ct] = (unsigned long long) st.st_size;
                        strcpy (names[ct], p->pw_name);
                        numnames++;
                        break;
                 }
                }
		if (ct == 20 || lockload_userfile (p->pw_name) || has_type(ug.flags, _ANONYMOUS_)) {
			unlock_userfile(p->pw_name);
                        return;
		}
		ct2 = get_section(namebuf);
		if (ug.statsection[ct2].ratio == -1)
		  ct2 = 0;
                aratio = ug.statsection[ct2].ratio;
		ratio[ct] = aratio;

    uftemp = uf;
    uf = ug; /* this is to trick has_access, which looks at uf, not ug */ 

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
			nuke_credits = ( ((long)st.st_size / 1024U) * (ratio[ct] + (multiplier - 1)));
                	ug.statsection[ct2].credits += (long)( nuke_credits );
                }
	  
     	    ct2 = rights_check("nostats", namebuf, 1);

    uf = uftemp;         
	     if (ct2 == 0) {
		  ct2 = get_section(namebuf);
	          section = ct2; /* nuke stats */
		  if (ug.statsection[ct2].files_up > 0) {
                        avg_sec = (time_t) (ug.statsection[ct2].seconds_up / ug.statsection[ct2].files_up);
                        ug.statsection[ct2].seconds_up += avg_sec;
                }
                ug.statsection[ct2].files_up++;
                ug.statsection[ct2].bytes_up += ((long)st.st_size / 1024U);

		/* weekstart */
                if (st.st_mtime >= weekstart() ) {
                        if (ug.statsection[ct2].files_up_wk > 0) {
                        	avg_sec = (time_t) (ug.statsection[ct2].seconds_up_wk / ug.statsection[ct2].files_up_wk);
                                ug.statsection[ct2].seconds_up_wk += avg_sec;
                        }
                        ug.statsection[ct2].files_up_wk++;
                        ug.statsection[ct2].bytes_up_wk += ((long) st.st_size / 1024U);
                }

		/* daystart */
                if (st.st_mtime >= daystart() ) {
                        if (ug.statsection[ct2].files_up_day > 0) {
                                avg_sec = (time_t) (ug.statsection[ct2].seconds_up_day / ug.statsection[ct2].files_up_day);
				ug.statsection[ct2].seconds_up_day += avg_sec;
                        }
                        ug.statsection[ct2].files_up_day++;
                        ug.statsection[ct2].bytes_up_day += ((long) st.st_size / 1024U);
                }
	  	/* monthstart */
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

void free_unnuke_queue(void) {
	struct unnuke_queue *unnuke_queue;

	unnuke_queue = first_queue;
	for (; unnuke_queue; unnuke_queue--)
		free(unnuke_queue);
	free(unnuke_queue);

	first_queue = NULL;
}
