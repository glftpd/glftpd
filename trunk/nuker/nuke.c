#include "config.h"
#include "pwd.h"
#include "userfile.h"
#include "extensions.h"
/*#include "flagdefs.h" */
#include <stdio.h>
#include <dirent.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h> */
#include <sys/stat.h>
#include <sys/types.h>
#include <ctype.h>

extern struct passwd *getpwuid(uid_t uid);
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
extern void log_wtmp( char *line, ... );
extern char *real_path(char *pathname, char *result);
extern char botscript[MAXPATHLEN];

struct nuke_queue {
	char dir[MAXPATHLEN];
	struct nuke_queue *next;
};
static struct nuke_queue *first_queue = NULL;

void free_nuke_queue(void);
char *nuke_cookie_fmt(char *inbuf, char *outbuf);
static void isreg(struct stat st);

int delete_files(char *dirname);
int update_nukees(char *dirname);
int add_nukelog(char *message);
int output_result(void);

extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern void dirlog_edit(char *dirpath, char *newpath, int update);
extern void nukelog_update(char *nuker, char *nukee, ushort mult, float bytes, char *nukedir, char *reason);
extern int get_credit_section(char *cwd);
extern int rights_check(char *right, char *name, int strip);
extern int has_type(char *flags, int type);
extern void unlock_userfile ( char *username );
extern int get_section(char *cwd);
extern int has_access(char *command, int quiet, int argstart, struct aclmember *altentry);
extern int compare(char* wildcard, char* filename, int csens);
extern int comparedir(char* wildcard, char* filename, int csens);

static int multiplier = 1;
static long nukebytes;
static int nuked;
static long nuke_credits;
static char names[20][24];
static unsigned long nukedbyt[20];
static int ratio[20];
int aratio = 1;
static int numnames;
static int msgcode;
static int section = 0;
static char namebuf[MAXPATHLEN];
static char filebuf[MAXPATHLEN];
static char bytesbuf[24];
/***************************************************************************
  NUKE
  Nuke command...
  USAGE: SITE NUKE <directory> <#times> <message>
***************************************************************************/

void nuke_empty_dir(char *dirname, char *message) {
    struct  aclmember *entry = NULL;
    unsigned long amnt=0;
    int ct;
    float bytes;
    struct passwd *p;
    struct stat st;
    char nukee[24];
    nuke_credits = 0;
    

    /* get the empty_dir nuke penalty */
    if (getaclentry("empty_nuke", &entry) && ARG0)  
	nukedbyt[0] = (unsigned long) (atol(ARG0) * 1024);
    else
	nukedbyt[0] = 0;	

    /* get the name of the nukee */
    stat(namebuf, &st);
    if ((p = getpwuid(st.st_uid)) == NULL)
	strcpy(names[0], "[UNKNOWN]");
    else
	strcpy(names[0], p->pw_name);	    
    strcpy(nukee, names[0]);
    entry = NULL;

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0)
	reply(msgcode, "FAILED DELETING FILES"); 
    if (rmdir(dirname) != 0)  /* delete the nuked dir  */
	reply(msgcode, "FAILED DELETING DIR");

    dirlog_edit(dirname, NULL, 1);  /* change the dirlog */

    /* update the user_nuke stats */
    if (!lockload_userfile(nukee)) {
	ug.statsection[section].last_nuked = time(NULL);
	ug.statsection[section].times_nuked++;
	ug.statsection[section].bytes_nuked += (unsigned long)(nukedbyt[0] / 1048576U);
	update_user(ug);
    }
    
    /* add the info to the nukelog  */
    trim( message );
    bytes = (float)(nukedbyt[0] / 1048576.0);	
    nukelog_update(uf.name, names[0], multiplier, (float)bytes, dirname, message);
    log_wtmp("NUKE: \"%s\" \"%s\" \"%s\" \"%d %3.1f\" \"%s\"",
	     namebuf, uf.name, nukee, multiplier, (float)bytes, message);

    /*ouput the result of the nuke and remove the credits from the nukee */
    reply(msgcode, "Empty DIR Nuke");
    reply(msgcode, "-------------------------------------------------------------------------");
    nuke_credits = 0L;
    entry = NULL;
    if (getaclentry("empty_nuke", &entry) && ARG0) {
	amnt=atol(ARG0);
        nuke_credits = amnt * multiplier;
    	if (!lockload_userfile(nukee)) {
    	    ct = get_credit_section(dirname);
	    ug.statsection[ct].credits -= (long)(nuke_credits);
    	    update_user(ug);
	} 
    }
    reply(msgcode,"Nukee: %-12.12s     Penalty: %5.1fMB      Credit Lost: %5.1fMB",nukee, (float)(amnt / 1024.0), (float)(amnt / 1024.0) * multiplier);
    reply(msgcode, "-------------------------------------------------------------------------"); 
    entry = NULL;
    if (stat(botscript, &st) == 0) {
	snprintf(filebuf, MAXPATHLEN, "\'%s\' NUKE \'%s\'", botscript, dirname);
	system(filebuf);
    }
}

void nuke_style0(char *dirname, char *message) {

    /* get nuke info's 
       update the user_nuke stats and credits */
    update_nukees(dirname);
    
    /*delete the dir an all in it */
    if (delete_files(dirname) != 0)
	reply(msgcode, "FAILED DELETING FILES"); 
    if (rmdir(dirname) != 0)  /* delete the nuked dir  */
	reply(msgcode, "FAILED DELETING DIR");

    /* change the dirlog */
    dirlog_edit(dirname, NULL, 1);

    /* add the info to the nukelog  */
    add_nukelog(message);
    
    /* output the result */
    output_result(); 

}

void nuke_style1(char *dirname, char *message) {
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN];
    mode_t oldmask;
    int ct;
    DIR *dirp;
    
    /* check if there already is a NUKED dir like this one  */
    nuke_cookie_fmt(dirname, workbuf);
    dirp = opendir(workbuf);
    if (dirp) {
	reply(msgcode, "There already is a dir called %s, ABORTING", workbuf);
	return;
    }	    

    /* get nuke info's
       update the user_nuke stats and credits */
    update_nukees(dirname);
    
    /*delete the dir an all in it */
    if (delete_files(dirname) != 0)
	reply(msgcode, "FAILED DELETING FILES"); 

    bzero(workbuf, sizeof(workbuf));
    nuke_cookie_fmt(dirname, workbuf);
    if (rename (dirname, workbuf) != 0) {
	if (rmdir(dirname) != 0) /* delete the nuked dir because we could not rename */
	    reply(msgcode, "FAILED DELETING DIR");
    } else {
        for (ct = 0; message[ct]; ct++) {
	    if (iscntrl(message[ct]))
		message[ct] = '_';
	    else switch (message[ct]) {
	        case '*': case ';': case '>': case '<':
	        case ']': case '[': case '/': case '}':
	        case '{': message[ct] = '_';
	        default: break;
	    }
	}
	sprintf (workbuf2, "%s/NUKED %dx by %s - %s", workbuf, multiplier, uf.name, message);
	oldmask = umask(0000);
	mkdir (workbuf2, (mode_t) 0555);
	chmod(workbuf, S_IROTH|S_IXOTH|S_IRGRP|S_IXGRP|S_IRUSR|S_IXUSR);
	umask(oldmask);
    }

    /* change the dirlog */
    dirlog_edit(dirname, NULL, 1);

    /* add the info to the nukelog  */
    add_nukelog(message);
    
    /* output the result */
    output_result(); 
}

void nuke_style2(char *dirname, char *message) {
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN];
    mode_t oldmask;
    int ct;
    DIR *dirp;

    /* check if there already is a NUKED dir like this one  */
    nuke_cookie_fmt(dirname, workbuf);
    dirp = opendir(workbuf);
    if (dirp) {
	reply(msgcode, "There already is a dir called %s, ABORTING", workbuf);
	return;
    }	    

    /* get nuke info's
       update the user_nuke stats and credits */
    update_nukees(dirname);
    
    bzero(workbuf, sizeof(workbuf));
    nuke_cookie_fmt(dirname, workbuf);
    if (rename (dirname, workbuf) != 0) {
    /*delete the dir an all in it because we could not rename */
        if (delete_files(dirname) != 0)
	    reply(msgcode, "FAILED DELETING FILES");
	if (rmdir(dirname) != 0)  
	    reply(msgcode, "FAILED DELETING DIR");
    } else {
        for (ct = 0; message[ct]; ct++) {
	    if (iscntrl(message[ct]))
		message[ct] = '_';
	    else switch (message[ct]) {
	        case '*': case ';': case '>': case '<':
	        case ']': case '[': case '/': case '}':
	        case '{': message[ct] = '_';
	        default: break;
	    }
	}
	sprintf (workbuf2, "%s/NUKED %dx by %s - %s", workbuf, multiplier, uf.name, message);
	oldmask = umask(0000);
	mkdir (workbuf2, (mode_t) 0555);
	chmod(workbuf, S_IROTH|S_IXOTH|S_IRGRP|S_IXGRP|S_IRUSR|S_IXUSR);
	umask(oldmask);
    }
    
    /* change the dirlog */
    dirlog_edit(dirname, NULL, 1);

    /* add the info to the nukelog  */
    add_nukelog(message);
    
    /* output the result */
    output_result(); 
}

unsigned long get_total_dir_size(char *dirname) {
    DIR *dirp;
    struct dirent *dn;
    struct stat st;
    char filebuf[MAXPATHLEN];
    float total=0;

    dirp = opendir(dirname);
    if (dirp == NULL)
	return 0;
    while (dn = readdir(dirp)) {
	if (strcmp(dn->d_name, ".")!=0 && strcmp(dn->d_name, "..")!=0) {
            snprintf(filebuf, MAXPATHLEN, "%s/%s", dirname, dn->d_name); /* we dont need \0 ? */
	    if (stat(filebuf, &st) != 0) {
	        closedir(dirp); /* this should never happen */
		return total;
	    }
	    if (S_ISDIR(st.st_mode))  /* recurse subdirectories */
	        total += get_total_dir_size(filebuf);
	    else  /* files */
	        total += st.st_size;
	}
    }
    closedir(dirp);
    return total;
}

int delete_files(char *dirname) {
    DIR *dirp;
    struct dirent *dn;
    struct stat st;
    char filebuf[MAXPATHLEN];

    dirp = opendir(dirname);
    if (dirp == NULL)
	return 0;
    while (dn = readdir(dirp)) {
	if (strcmp(dn->d_name, ".")!=0 && strcmp(dn->d_name, "..")!=0) {
            snprintf(filebuf, MAXPATHLEN, "%s/%s", dirname, dn->d_name); /* we dont need \0 ? */
	    if (stat(filebuf, &st) != 0) {
	        closedir(dirp); /* this should never happen */
		return 1;
	    }
	    if (S_ISDIR(st.st_mode)) {  /* recurse subdirectories */
	        delete_files(filebuf);
		if (rmdir(filebuf) != 0)
		    return 1;
	    } else { /* files */
	        if (unlink(filebuf) != 0)
		    return 1;
	    }	
	}
    }
    closedir(dirp);
    return 0;
}

int output_result(void) {
    struct  aclmember *entry = NULL;
    struct stat st;
    int ct;
    
    reply(msgcode, "Nuke Completed.");
    reply(msgcode, "-------------------------------------------------------------------------");
    commafmt(bytesbuf, 25, nukebytes);
    reply(msgcode, "Nukee(s): %-3d       Files: %-5d       Total bytes: %-s", numnames, nuked, bytesbuf);
    reply(msgcode, "-------------------------------------------------------------------------");
    for (ct = 0; ct < numnames; ct++) {
   	if (names[ct]) {
	    float cred=0;
	    if (ratio[ct] && multiplier)
	      cred = (nukedbyt[ct] / 1048576.0) * (ratio[ct] + multiplier - 1);
	    reply(msgcode,"Nukee: %-12.12s Bytes: %5.1fMB     Credit Lost: %5.1fMB", 
	          names[ct], (float)(nukedbyt[ct] / 1048576.0), cred);
	} else break;
    } 
    reply(msgcode, "-------------------------------------------------------------------------"); 
    entry = NULL;
    if (stat(botscript, &st) == 0) {
	snprintf(filebuf, MAXPATHLEN, "\'%s\' NUKE \'%s\'", botscript, namebuf);
	system(filebuf);
    }
    return 0;
}

int add_nukelog(char *message) {
    int ct;
    float bytes;
    
    /* Add line(s) to nukelog */
    for (ct = 0; ct < 20; ct++) {
      if (names[ct][0] != '\0') {
	if (!lockload_userfile(names[ct])) {
    	    ug.statsection[section].last_nuked = time(NULL);
	    ug.statsection[section].times_nuked++;
	    ug.statsection[section].bytes_nuked += (unsigned long)(nukedbyt[ct] / 1048576U);
	    update_user(ug);
	}
  	trim( message );
  	bytes = (float)(nukedbyt[ct] / 1048576.0);
	nukelog_update(uf.name, names[ct], multiplier, (float)bytes, namebuf, message);
	log_wtmp("NUKE: \"%s\" \"%s\" \"%s\" \"%d %3.1f\" \"%s\"", 
		namebuf, uf.name, names[ct], multiplier, (float)bytes, message);
      }
    }
    return 0;
}

int update_nukees(char *dirname) {
    char tempbuf[MAXPATHLEN];
    struct nuke_queue *nuke_queue;
    DIR *dirf;
    struct dirent *dn;
    struct stat st;

    strcpy(tempbuf, dirname);
    dirf = opendir(dirname);
    while (1) {	
    	dn = readdir (dirf);
	if (!dn) {
		nuke_queue = first_queue;
		if (nuke_queue) {
			closedir(dirf);
			if (tempbuf && strcmp(dirname,tempbuf))
				chmod(tempbuf,0555);
			dirf = opendir(nuke_queue->dir);
			strcpy(tempbuf, nuke_queue->dir);
			dirlog_edit(tempbuf, NULL, 1);
			first_queue = nuke_queue->next;
			continue;
		}		
		if (tempbuf && strcmp(dirname,tempbuf))
			chmod(tempbuf,0555);
		closedir(dirf);
	       	break;
	}
    	snprintf (filebuf, MAXPATHLEN, "%s/%s", tempbuf, dn->d_name);				  	
	stat (filebuf, &st);
	if (S_ISDIR(st.st_mode)) {
		int ct = strlen(filebuf);
		if (!( filebuf[ct-1] == '.' && filebuf[ct-2] == '.' && filebuf[ct-3] == '/' )
			&& !(filebuf[ct-1] == '.' && filebuf[ct-2] == '/' ))
			if (rmdir(filebuf) < 0) {
  				nuke_queue = (struct nuke_queue *)malloc(sizeof(struct nuke_queue));
				strcpy(nuke_queue->dir, filebuf);
				nuke_queue->next = first_queue;
				first_queue = nuke_queue;
				continue;
			}		
	}	
	if (S_ISREG(st.st_mode))
		isreg(st);
    }  /* end loop */
    free_nuke_queue();
    return 0;
}

void nuke (int msg, char *args) {
  	char *tokptr;
  	char nukedir[MAXPATHLEN], message[BUFSIZ] = "\0";
  	DIR *dirf;
  	int ct, style;
	long size_limit;
	struct  aclmember *entry = NULL;
  
	/* Initialize variables */
	aratio = 1;
	section = 0;
	nuked = 0;
	nukebytes = 0L;	
	msgcode = msg;
 	nuke_credits = 0L;
	size_limit = 0;
	numnames = 0;
  	for (ct = 0; ct < 20; ct++)
    		names[ct][0] = '\0';
  					
			 
   /*
    * Get dir to nuke & count bytes
    */
     	if ((tokptr = strchr(args, '{' )) != NULL) {
		tokptr++;
  		for (ct = 0; ct < MAXPATHLEN; ct++)
		{
    			if (tokptr[ct] == '}' )
				break;
			args++;
			nukedir[ct] = tokptr[ct];
	 	}
		nukedir[ct+1] = '\0';
		tokptr = strtok(args, " ");
	} else {
	    tokptr = strtok(args, " ");
	    strncpy (nukedir, tokptr, sizeof(nukedir));
	}

   /*
    * Get nuke multiplier
    */
      tokptr = strtok( '\0', " " );
      if ( tokptr )
      {
      	multiplier = atoi( tokptr );
      	entry = NULL;
      	if (getaclentry("multiplier_max", &entry) && ARG0) {
	      	if ( multiplier > atoi(ARG0) || multiplier < 0 ) {
			reply(msgcode, "Invalid Nuke Factor.");
			return;
	      	}
	} 
      } else {
   	reply (msgcode, "Factor required." );
        return;
      }
  
   /*
    * Get message
    */
   do {
      tokptr = strtok ('\0', " ");
      if (tokptr) {
      	strcat (message, tokptr);
      	strcat (message, " ");
      }
   } while (tokptr);  
   
   trim (message);
   if (message[0] == '\0') {
      reply (msgcode, "Please include a message describing why you nuked this release!!");
      return;
   }
   if (strlen (message) > 60) {
      reply (msgcode, "Nuke reason cannot be longer than 60 characters.");
      return;
   }
	 
   /*
    * Traverse directory, nuking files and other directories and accumulating
    * number of credits to remove from user...
    */
    real_path(nukedir, namebuf); 

    if (!rights_check("nuke", namebuf, 0)) {
    	reply(550, "%s does not have nuke rights for %s.", uf.name, nukedir);
	return;
    }

    dirf = opendir (namebuf);
    if (!dirf) {
     reply (msgcode, "%s: Invalid directory.", nukedir);
     return;
    }

    entry = NULL;
    if (getaclentry("nukedir_style", &entry) && ARG1) {
        style = atoi(ARG1);
        if (ARG2)
          size_limit = atol(ARG2);
    } else {
        style = 2;
        size_limit = 50000;
    }
    if (get_total_dir_size(namebuf) <= size_limit) {
        nuke_empty_dir(namebuf, message);
        return;
    }

    if (style == 0) {
	nuke_style0(namebuf, message);
	return;
    }
    if (style == 1) {
	nuke_style1(namebuf, message);
	return;
    }
    if (style == 2) {
	nuke_style2(namebuf, message);
	return;
    }
}
/*-- end of nuke() -------------------------------------------------------*/

static void isreg(struct stat st) {
    struct aclmember *entry = NULL;
    int ct, ct2;
    struct passwd *p;
    time_t avg_sec;

    nuked++;
    nukebytes+= (long)st.st_size;
    if ((p = (struct passwd *)getpwuid (st.st_uid)) == NULL) {
	/* If the user was not found, nuke UNKNOWN */
	for (ct = 0; ct < 20; ct++) {
		if (strcmp(names[ct], "UNKNOWN") == 0) {
			nukedbyt[ct] += (unsigned long) st.st_size;
			break;
		} else if (names[ct][0] == '\0') {
			nukedbyt[ct] = (unsigned long) st.st_size;
			strcpy(names[ct], "UNKNOWN");
			numnames++;
			break;
		}
	}
	goto end; /* can't modify userfile for UNKNOWN */
    }

    if (st.st_size == 0)    /* zero-byte file */
	goto end;
   
    for (ct = 0; ct < 20; ct++) {
	if (strcmp (names[ct], p->pw_name) == 0) {
           nukedbyt[ct] += (unsigned long) st.st_size;
           break;
        } else if (names[ct][0] == '\0') {
           nukedbyt[ct] = (unsigned long) st.st_size;
           strncpy (names[ct], p->pw_name, sizeof(names[ct]));
           numnames++;
           break;
	}
    }
  
    if (ct == 20)	 /*more than 20 users in release. */
	goto end;
    
    if ( lockload_userfile (p->pw_name) || has_type(ug.flags, '8')) {
	unlock_userfile(p->pw_name);
        goto end;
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
	nuke_credits = (long)(((long)st.st_size / 1024U) * (ratio[ct] + multiplier - 1));
	ct2 = get_credit_section(namebuf);
	ug.statsection[ct2].credits -= (long)( nuke_credits );
    }

    ct2 = rights_check("nostats", namebuf, 1);
    if (ct2 == 0) {
        ct2 = get_section(namebuf);
        section = ct2; /* Nuke stats */

	/* alltime mod */
	if (ug.statsection[ct2].files_up > 0) {
          avg_sec = (time_t) (ug.statsection[ct2].seconds_up / ug.statsection[ct2].files_up);
	  if ( avg_sec < 0 )
		avg_sec = 0;
          if ( ug.statsection[ct2].files_up > 1 )
		ug.statsection[ct2].files_up--;
          else
		ug.statsection[ct2].files_up = 0;
          if (ug.statsection[ct2].bytes_up > ((long) st.st_size / 1024U))
		ug.statsection[ct2].bytes_up -= ((long) st.st_size / 1024U);
          else
		ug.statsection[ct2].bytes_up = 0L;
          if ( ug.statsection[ct2].seconds_up > avg_sec ) {
		if ( avg_sec )
		    ug.statsection[ct2].seconds_up -= avg_sec;
          } else
		    ug.statsection[ct2].seconds_up = 0L;
        }

        /* week mod */
        if (st.st_mtime >= weekstart () && ( ug.statsection[ct2].files_up_wk > 0 && ug.statsection[ct2].bytes_up_wk > 0 )) {
            avg_sec = (time_t) (ug.statsection[ct2].seconds_up_wk / ug.statsection[ct2].files_up_wk);	
    	    if ( avg_sec < 0 )
	        avg_sec = 0;
            if ( ug.statsection[ct2].files_up_wk > 1 )
    		ug.statsection[ct2].files_up_wk--;
	    else
    	        ug.statsection[ct2].files_up_wk = 0;
    	    if (ug.statsection[ct2].bytes_up_wk > ((long) st.st_size / 1024U))
        	ug.statsection[ct2].bytes_up_wk -= ((long) st.st_size / 1024U);
	    else
        	ug.statsection[ct2].bytes_up_wk = 0L;
    	    if (ug.statsection[ct2].seconds_up_wk > avg_sec) {
        	if ( avg_sec )
            	    ug.statsection[ct2].seconds_up_wk -= avg_sec;
    	    } else
        	ug.statsection[ct2].seconds_up_wk = 0;
	}

	/* Day mod */
	if (st.st_mtime >= daystart() && (ug.statsection[ct2].files_up_day > 0 && ug.statsection[ct2].bytes_up_day > 0 )) {
    	    avg_sec = (time_t) (ug.statsection[ct2].seconds_up_day / ug.statsection[ct2].files_up_day);
    	    if (avg_sec < 0)
        	avg_sec = 0;
    	    if (ug.statsection[ct2].files_up_day > 1 )
        	ug.statsection[ct2].files_up_day--;
    	    else
        	ug.statsection[ct2].files_up_day = 0;
    	    if (ug.statsection[ct2].bytes_up_day > ((long) st.st_size / 1024U))
        	ug.statsection[ct2].bytes_up_day -= ((long) st.st_size / 1024U);
    	    else
        	ug.statsection[ct2].bytes_up_day = 0L;
    	    if (ug.statsection[ct2].seconds_up_day > avg_sec) {
        	if (avg_sec)
            	    ug.statsection[ct2].seconds_up_day -= avg_sec;
    	    } else
        	ug.statsection[ct2].seconds_up_day = 0;
	}


	/* month mod */
	if (st.st_mtime >= monthstart() && (ug.statsection[ct2].files_up_month > 0 && ug.statsection[ct2].bytes_up_month > 0)) {
    	    avg_sec = (time_t) (ug.statsection[ct2].seconds_up_month / ug.statsection[ct2].files_up_month);
	    if (avg_sec < 0)
        	avg_sec = 0;
    	    if (ug.statsection[ct2].files_up_month > 1 )
        	ug.statsection[ct2].files_up_month--;
    	    else
        	ug.statsection[ct2].files_up_month = 0;
    	    if (ug.statsection[ct2].bytes_up_month > ((long) st.st_size / 1024U))
        	ug.statsection[ct2].bytes_up_month -= ((long) st.st_size / 1024U);
	    else
        	ug.statsection[ct2].bytes_up_month = 0L;
    	    if (ug.statsection[ct2].seconds_up_month > avg_sec) {
        	if (avg_sec)
            	    ug.statsection[ct2].seconds_up_month -= avg_sec;
    	    } else
                ug.statsection[ct2].seconds_up_month = 0;
	}	

    }
    update_user (ug);

end:

  return;

}
/***************************************************************************
	NUKE_COOKIE_FMT
****************************************************************************/
char * nuke_cookie_fmt(char *inbuf, char *outbuf) {
  char *outptr; 
  char *inptr;
  int x = 0;
  struct aclmember *entry = NULL;

  strcpy(outbuf, inbuf);
  inptr = strrchr(inbuf, '/') +1;
  outptr = strrchr(outbuf, '/') +1;
  if (getaclentry("nukedir_style", &entry) && ARG0) {
   while( ARG0[x] != '\0') {
       if ( ARG0[x] != '%' )
         *outptr++ = ARG0[x];
       else {
         switch (ARG0[++x]) {
   	    	case 'N':
			while (*inptr)	
				*outptr++ = *inptr++; 
			break;
		case '%':
			*outptr++ = '%';
			break;
		default:
			*outptr++ = '%';
			*outptr++ = '?';
			break;
	 }
       }
   x++;
   }
   *outptr = (char)NULL;
  }
  return outbuf;
}
/*-------------------------------------------------------------------------*/
/***************************************************************************
	UNNUKE_COOKIE_FMT()
***************************************************************************/
char *
unnuke_cookie_fmt(char *inbuf, char *outbuf)
{
 	char *actname;
	char basename[MAXPATHLEN];
	char output[MAXPATHLEN];
	char *inptr;
	int x = 0;
	struct aclmember *entry = NULL;

     if (getaclentry("nukedir_style", &entry) && ARG0) {
	for (x = 0; x < strlen(ARG0); x++) {
	    if ( (ARG0[x] == '%') && (ARG0[x+1] == 'N') )
		break;
	}
	strncpy(basename, inbuf, sizeof(basename));
	inptr = strrchr(basename, '/');
        *inptr = '\0';
	if ((actname = strrchr(inbuf, '/')) == NULL)
		actname = inbuf;
	else
		++actname;
	snprintf(output, MAXPATHLEN, "%s/%s", basename, actname+x );
	x = (strlen(ARG0) - x);
	x -= 2;
	output[strlen(output)-x] = '\0';
	strcpy(outbuf, output);
	return (outbuf);
     }
     return (outbuf);
}
		
/****************************************************************************
	FREE_NUKE_QUEUE()
****************************************************************************/
void
free_nuke_queue(void)
{
	struct nuke_queue *nuke_queue;
	
	nuke_queue = first_queue;
	for (; nuke_queue; nuke_queue--)
		free(nuke_queue);
	free(nuke_queue);

	first_queue = NULL;
}
/*------------------------------------------------------------------------*/			
		

