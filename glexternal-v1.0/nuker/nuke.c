#define _GNU_SOURCE
#include "glassert.h"
#include <config.h>
#include <pwd.h>
#include <userfile.h>
#include <extensions.h>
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
extern time_t weekstart (void);
extern time_t monthstart (void);
extern time_t daystart (void);
extern int load_userfile (char *username);
extern int lockload_userfile (char *username);
extern char *strrev (char *str);
extern void log_wtmp( char *line, ... );
extern char *real_path(char *pathname, char *result);
extern char botscript[MAXPATHLEN];


struct nuke_queue {
	char nukee[24];
	unsigned long long bytes;
	unsigned int files;		/* number of all files uploaded     */
	unsigned int day_files;		/* number of daily uploaded files   */
	unsigned int week_files;	/* number of weekly uploaded files  */
	unsigned int month_files;	/* number lf monthly uploaded files */
	int ratio;
	struct nuke_queue *next;
};
static struct nuke_queue *nuke_queue, *nuke_queue_head = NULL;

void free_nuke_queue(void);
char *nuke_cookie_fmt(char *inbuf, char *outbuf);
char *nukesubdir_cookie_fmt(char *outbuf, int multiplier, char *username, char *message);

int delete_files(char *dirname);

void add_file_info(struct stat *st);
int update_nukees(void);
int add_nukelog(char *message);
int output_result(void);

extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern void dirlog_edit(char *dirpath, char *newpath, int update);
extern void nukelog_update(char *nuker, char *nukee, int mult, float bytes, char *nukedir, char *reason);
extern void nukelog_edit(char *dirpath, char *unnuker, char *reason);
extern int get_credit_section(char *cwd);
extern int rights_check(char *right, char *name, int strip);
extern int has_type(char *flags, int type);
extern void unlock_userfile ( char *username );
extern int get_section(char *cwd);
extern int has_access(char *command, int quiet, int argstart, struct aclmember *altentry);
extern int compare(char* wildcard, char* filename, int csens);
extern int comparedir(char* wildcard, char* filename, int csens);

static int numnukees;

static long nukebytes;

static int multiplier = 1;
static long nukebytes;
static int nuked;
static unsigned long nuke_credits;

int nuke_flag = 0; /* 1=nuke -1=unnuke */
static int numnames;
static int msgcode;
static int section = 0;
static char namebuf[MAXPATHLEN];
static char filebuf[MAXPATHLEN];
/***************************************************************************
  NUKE
  Nuke command...
  USAGE: SITE NUKE <directory> <#times> <message>
***************************************************************************/

void nuke_empty_dir(char *dirname, char *message) {
    struct  aclmember *entry = NULL;
    unsigned long long amnt=0;
    int ct;
    float bytes;
    struct passwd *p;
    struct stat st;
    char nukee[24];
    unsigned long long nukedbyt;
    nuke_credits = 0;
    

    /* get the empty_dir nuke penalty */
    if (getaclentry("empty_nuke", &entry) && ARG0)  
	nukedbyt = (unsigned long long) (atol(ARG0) * 1024);
    else
	nukedbyt = 0;	

    /* get the name of the nukee */
    stat(namebuf, &st);
    if ((p = getpwuid(st.st_uid)) == NULL)
	strcpy(nukee, "[UNKNOWN]");
    else
	strcpy(nukee, p->pw_name);	    
    entry = NULL;

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0)
	printf("FAILED DELETING FILES\n"); 
    if (rmdir(dirname) != 0)  /* delete the nuked dir  */
	printf("FAILED DELETING DIR\n");

    dirlog_edit(dirname, NULL, 1);  /* change the dirlog */

    /* update the user_nuke stats */
    if (!lockload_userfile(nukee)) {
	ug.statsection[section].last_nuked = time(NULL);
	ug.statsection[section].times_nuked++;
	ug.statsection[section].bytes_nuked += (unsigned long long)(nukedbyt / 1048576U);
	update_user(ug);
    }
    
    /* add the info to the nukelog  */
    trim( message );
    bytes = (float)(nukedbyt / 1048576.0);	
    nukelog_update(uf.name, nukee, multiplier, (float)bytes, dirname, message);
    log_wtmp("NUKE: \"%s\" \"%s\" \"%d\" \"%s\" \"%s %3.1f\"",
	     namebuf, uf.name, multiplier, message, nukee, (float) (bytes * 1024));

    /*ouput the result of the nuke and remove the credits from the nukee */
    printf("Empty DIR Nuke\n");
    printf("-------------------------------------------------------------------------\n");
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
    printf("Nukee: %-12.12s     Penalty: %5.1fMB      Credit Lost: %5.1fMB\n", nukee, (float)(amnt / 1024.0), (float)(amnt / 1024.0) * multiplier);
    printf( "-------------------------------------------------------------------------\n"); 
    entry = NULL;
    if (stat(botscript, &st) == 0) {
	snprintf(filebuf, MAXPATHLEN, "\'%s\' NUKE \'%s\'", botscript, dirname);
	system(filebuf);
    }
}

/******************************
fucntion: nuke_style0
delete all nuked directories
*******************************/

void nuke_style0(char *dirname, char *message) {

    /* get nuke info's 
       update the user_nuke stats and credits */
   
	update_nukees();
    
    /*delete the dir an all in it */
    if (delete_files(dirname) != 0)
	printf( "FAILED DELETING FILES\n"); 
    if (rmdir(dirname) != 0)  /* delete the nuked dir  */
	printf( "FAILED DELETING DIR\n");

    /* change the dirlog */
    dirlog_edit(dirname, NULL, 1);

    /* add the info to the nukelog  */
    add_nukelog(message);
    
    /* output the result */
    output_result(); 

    /* free the mem. space taken by the nuke_queue struct */
    free_nuke_queue();
}

/*******************************
function: nuke_style1
delete files, keep directories
********************************/

void nuke_style1(char *dirname, char *message) {
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN], workbuf3[MAXPATHLEN];
    mode_t oldmask;
    int ct;
    DIR *dirp;
    
    /* check if there already is a NUKED dir like this one  */
    nuke_cookie_fmt(dirname, workbuf);
    dirp = opendir(workbuf);
    if (dirp) {
	printf( "There already is a dir called %s, ABORTING\n", workbuf);
	return;
    }	    

    /* get nuke info's
       update the user_nuke stats and credits  */
	update_nukees();
    
    /*delete the dir an all in it */
    if (delete_files(dirname) != 0)
	printf( "FAILED DELETING FILES\n"); 

    bzero(workbuf, sizeof(workbuf));
    nuke_cookie_fmt(dirname, workbuf);
    if (rename (dirname, workbuf) != 0) {
	if (rmdir(dirname) != 0) /* delete the nuked dir because we could not rename */
	    printf( "FAILED DELETING DIR\n");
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
        nukesubdir_cookie_fmt(workbuf3, multiplier, uf.name, message);
        snprintf(workbuf2, sizeof(workbuf2), "%s/NUKED %s", workbuf, workbuf3);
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

    /* free the mem. space taken by the nuke_queue struct */
    free_nuke_queue();
}

/***************************
function: nuke_style2
keep files and directories
****************************/
void nuke_style2(char *dirname, char *message) {
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN], workbuf3[MAXPATHLEN];
    mode_t oldmask;
    int ct;
    DIR *dirp;

    /* check if there already is a NUKED dir like this one  */
    nuke_cookie_fmt(dirname, workbuf);
    dirp = opendir(workbuf);
    if (dirp) {
	printf( "There already is a dir called %s, ABORTING\n", workbuf);
	return;
    }	    

    /* get nuke info's
       update the user_nuke stats and credits */
	update_nukees();
    
    bzero(workbuf, sizeof(workbuf));
    nuke_cookie_fmt(dirname, workbuf);
    if (rename (dirname, workbuf) != 0) {
    /*delete the dir an all in it because we could not rename */
        if (delete_files(dirname) != 0)
	    printf( "FAILED DELETING FILES\n");
	if (rmdir(dirname) != 0)  
	    printf( "FAILED DELETING DIR\n");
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
        nukesubdir_cookie_fmt(workbuf3, multiplier, uf.name, message);
        snprintf(workbuf2, sizeof(workbuf2), "%s/NUKED %s", workbuf, workbuf3);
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

    /* free the mem. space taken by the nuke_queue struct */
    free_nuke_queue();
}

/*************************************************
function: get_total_dir_size()
Gets: directory name
Does: recursively adds up the subdirectories (if such exist)
	and for each directory, list all files and calls add_file_info
	to add them up to the correct user (by uid).
	Note: it doesnt only get the total dir, it adds the info to the user.
	so it shouldnt be called twice...
Returns: the total dir size
**************************************************/
unsigned long long get_total_dir_size(char *dirname) {
    DIR *dirp;
    struct dirent *dn;
    struct stat *st;
    char filebuf[MAXPATHLEN];
    float total=0;

    st=(struct stat *)malloc(sizeof(struct stat));
    dirp = opendir(dirname);
    if (dirp == NULL)
	return 0;
    while ((dn = readdir(dirp))) {
		if (strcmp(dn->d_name, ".")!=0 && strcmp(dn->d_name, "..")!=0) {
			snprintf(filebuf, MAXPATHLEN, "%s/%s", dirname, dn->d_name); /* we dont need \0 ? */
			if (stat(filebuf, st) != 0) {
				closedir(dirp); /* this should never happen */
				return total;
			}
			if (S_ISDIR(st->st_mode))  /* recurse subdirectories */
				total += get_total_dir_size(filebuf);
			else { /* files */
				total += st->st_size;
				add_file_info(st);
			}
		}
	}
    closedir(dirp);
    free(st);
    return total;
}

/******************************************
function: add_file_info()
Gets: filename (stat structure)
Does: add filename size to exising nukee or creates new one, using file's pid -> user name.
Returns: Nothing.
*******************************************/
void add_file_info(struct stat *st) {
	char temp_name[24];
	struct  aclmember *entry = NULL;
	struct nuke_queue *q_ptr;
	struct passwd *p;
	int k;

	if ((p = (struct passwd *)getpwuid (st->st_uid)) == NULL)
		strcpy(temp_name, "UNKNOWN");
	else
		strncpy(temp_name, p->pw_name, sizeof(temp_name));

	/* Look for the user, if exist add the file size to the bytes var */
	for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
		if (strcmp(q_ptr->nukee, temp_name) == 0) {
			q_ptr->bytes += (unsigned long long) st->st_size;
			q_ptr->files++;
			/* If current file modify time is greater than the till now greatest
			   then set greatest modify time to this file's modity time */
			if (st->st_mtime >= daystart() ) q_ptr->day_files++;
			if (st->st_mtime >= weekstart() ) q_ptr->week_files++;
			if (st->st_mtime >= monthstart() ) q_ptr->month_files++;
			return;
		}
	}
	/* Ok if we here, its a new user, allocate memory, set the new name and
		add that file to the bytes (which is zero) */
	if (nuke_queue_head == NULL) {
		nuke_queue_head = (struct nuke_queue *)malloc(sizeof(struct nuke_queue));
		nuke_queue = nuke_queue_head;
	} else {
		nuke_queue->next = (struct nuke_queue *)malloc(sizeof(struct nuke_queue));
		nuke_queue = nuke_queue->next;
	}
	nuke_queue->next = NULL;
	strcpy(nuke_queue->nukee, temp_name);
	nuke_queue->bytes = (unsigned long long) st->st_size;
	nuke_queue->files = 1;
	if (st->st_mtime >= daystart() ) nuke_queue->day_files = 1;
	if (st->st_mtime >= weekstart() ) nuke_queue->week_files = 1;
	if (st->st_mtime >= monthstart() ) nuke_queue->month_files = 1;

	/* Handle ratio, need only one time because it depens on the user ratio on that section */
	if (!load_userfile(nuke_queue->nukee)) { /* Just load user file to ug */
		k=get_section(namebuf);	/* get section by path */
		if (ug.statsection[k].ratio == -1) k=0;	/* if cant find section, use default (0) */
		nuke_queue->ratio=ug.statsection[k].ratio;
		while (getaclentry("creditcheck", &entry) && ARG2) {
			if (compare(ARG0, namebuf, 1) && has_access("creditcheck", 1, 2, entry)) {
				nuke_queue->ratio = atoi(ARG1);
				break;
			}
		}
	} else nuke_queue->ratio=0; /* if it cant load userfile, ratio is 0... */
	numnukees++;

	return;
}

int delete_files(char *dirname) {
    DIR *dirp;
    struct dirent *dn;
    struct stat st;
    char filebuf[MAXPATHLEN];

    dirp = opendir(dirname);
    if ((dirp == NULL)) return 0;
    while ((dn = readdir(dirp))) {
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
    struct nuke_queue *q_ptr;
    struct stat st;
    char bytesbuf[24];
    float cred=0;
    
    if (nuke_flag==1) 
		printf( "Nuke Completed.\n");
	else 
		printf( "UnNuke Completed.\n");

    printf( "-------------------------------------------------------------------------\n");
    commafmt(bytesbuf, 24, nukebytes);
    if (nuke_flag==1)
		printf( "Nukee(s): %-3d       Files: %-5d       Total bytes: %-s\n", numnames, nuked, bytesbuf);
	else
		printf( "User(s): %-4d       Files: %-5d       Total bytes: %-s\n", numnames, nuked, bytesbuf);

    printf( "-------------------------------------------------------------------------\n");
    for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
	cred = 0;
	if (q_ptr->ratio && multiplier)
		cred = (q_ptr->bytes / 1048576.0) * (q_ptr->ratio + multiplier - 1);
		if (nuke_flag==1)
			printf("Nukee: %-12.12s Bytes: %5.1fMB     Credit Lost: %5.1fMB\n",
			q_ptr->nukee, (float)(q_ptr->bytes / 1048576.0), cred);
		else
			printf("User: %-13.13s Bytes: %5.1fMB     Credit Gain: %5.1fMB\n",
			q_ptr->nukee, (float)(q_ptr->bytes / 1048576.0), cred);
    }
    printf( "-------------------------------------------------------------------------\n"); 
    if (stat(botscript, &st) == 0) {
		if (nuke_flag==1)
			snprintf(filebuf, MAXPATHLEN, "\'%s\' NUKE \'%s\'", botscript, namebuf);
		else
			snprintf(filebuf, MAXPATHLEN, "\'%s\' UNNUKE \'%s\'", botscript, namebuf /*nukedir*/);
		system(filebuf);
	}
    return 0;
}

int add_nukelog(char *message) {
	struct nuke_queue *q_ptr;
	float bytes;
	char msglog[MAXPATHLEN];
	char tmpbuf[1024];

	/* Add line(s) to nukelog */    
	if (nuke_flag==1) { /* nuke */
		sprintf(msglog,"NUKE: \"%s\" \"%s\" \"%d\" \"%s\"",
			namebuf, uf.name, multiplier, message);
	} else { /* unnuke */
		sprintf(msglog,"UNNUKE: \"%s\" \"%s\" \"%d\" \"%s\"",
	        namebuf, uf.name, multiplier, message);
	}
	
	for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
		trim( message );
		bytes = (float)(q_ptr->bytes / 1048576.0);
		if (nuke_flag==1) { /* nuke */
			nukelog_update(uf.name, q_ptr->nukee, multiplier, (float)bytes, namebuf, message);
		} else { /* unnuke */
			nukelog_edit (namebuf, uf.name, message);
		}
		snprintf(tmpbuf, sizeof(tmpbuf), " \"%s %3.1f\"", q_ptr->nukee, (float)(bytes*1024));
		strcat(msglog, tmpbuf);
    	}
	log_wtmp(msglog);
	return 0;
}

void nuke (int msg, char *args) {
  	char *tokptr;
  	char nukedir[MAXPATHLEN], message[BUFSIZ] = "\0";
  	DIR *dirf;
  	int ct, style,i;
	long size_limit;
	struct  aclmember *entry = NULL;
	struct stat	statbuf;
	
	/* Initialize variables */

	section = 0;
	nuked = 0;
	nukebytes = 0L;	
	msgcode = msg;
 	nuke_credits = 0L;
	size_limit = 0;
	numnames = 0;

	nuke_flag = 1; /* Nuke */
			 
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
	if ( tokptr ) {
		for(i=0;tokptr[i];++i)
			if(strchr("0123456789",tokptr[i])==NULL)
			{
				printf("invalid multiplier: %s\n",tokptr);
				return;
			}
		multiplier = atoi( tokptr );
		entry = NULL;
      	if (getaclentry("multiplier_max", &entry) && ARG0) {
			if ( multiplier > atoi(ARG0) || multiplier < 0 ) {
				printf( "Invalid Nuke Factor.\n");
				return;
	      	}
		} 
	} else {
   		printf("Factor required.\n");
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
      printf("Please include a message describing why you nuked this directory!!\n");
      return;
   }
   if (strlen (message) > 128) {
      printf("Nuke reason cannot be longer than 128 characters.\n");
      return;
   }


   /*
    * Traverse directory, nuking files and other directories and accumulating
    * number of credits to remove from user...
    */
    real_path(nukedir, namebuf); 

    if (!rights_check("nuke", namebuf, 0)) {
    	printf("%s does not have nuke rights for %s.\n", uf.name, nukedir);
	return;
    }

    dirf = opendir (namebuf);
    if (!dirf) {
     printf("%s: Invalid directory.\n", nukedir);
     return;
    }

	if(lstat(nukedir,&statbuf)==-1)
	{
		printf("stat(): %s\n",strerror(errno));
		return;
	}
	if(S_ISLNK(statbuf.st_mode))
	{
		printf("%s is a symlink, can't nuke symlinks.\n",nukedir);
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
	/* We will be filling the nukee queue now...  */
    if (get_total_dir_size(namebuf) <= size_limit) {
        nuke_empty_dir(namebuf, message);
        return;
    }
	/* Done, its nuke time ! */
    if (style == 0) { /* 0 = delete all nuked directories */
		nuke_style0(namebuf, message);
		return;
    }
    if (style == 1) { /* 1 = delete files, keep directories */
		nuke_style1(namebuf, message);
		return;
    }
    if (style == 2) { /* 2 = keep files and directories */
		nuke_style2(namebuf, message);
		return;
    }
}


void unnuke (int msgcode, char *args) {
  	char *tokptr, tempbuf[MAXPATHLEN + 1], nukedir[MAXPATHLEN + 1];
  	char message[BUFSIZ] = "\0", workbuf[MAXPATHLEN]; 
	DIR *dirf;
  	struct dirent *dn;
  	struct stat st;
  	int ct;
	struct  aclmember *entry = NULL;
  

	nuked = 0;
	numnames = 0;
	nukebytes = 0L;
	nuke_credits = 0L;
	nuke_flag = -1; /* -1 = unnuke */
 	
	/*
	 * Get dir to unnuke
	 */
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
	   
  	if (strlen (message) > 128) {
      	  printf("Message cannot be longer than 128 characters.\n");
      	  return;
   	}
   	
	if (getaclentry("nukedir_style", &entry) && ARG1 && atoi(ARG1) < 2) { 
	  printf( "System isn't configured to support the UNNUKE command.\n");
	  return;
	}
   
	
	/*
	 * Traverse directory, unnuking files and other directories and accumulating
	 * number of credits to add back to user...
	 */
	real_path(nukedir, namebuf);		

	if (!rights_check("unnuke", namebuf, 0)) {
    	    printf("%s does not have unnuke rights for %s.\n", uf.name, nukedir);
	    return;
	}

	nuke_cookie_fmt(namebuf, tempbuf);
	if (rename(tempbuf, namebuf) != 0) {     /*	if (rename(namebuf, tempbuf) != 0) { */
	    	printf( "%s: This directory was not nuked.\n", nukedir);
    		return;
	}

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
			if (rmdir(filebuf)==-1)
				printf("Error %d: %s (%s)\n",errno,strerror(errno),filebuf);
		  }
        	}  
	}

	closedir(dirf);

	get_total_dir_size(namebuf);

	update_nukees();

	/* add the info to the nukelog  */
	add_nukelog(message);

	/* output the result */
	output_result(); 

	/* free the mem. space taken by the nuke_queue struct */
	free_nuke_queue();

}

/***********************************************
Function: update_nukees()
Gets: Nothing
Does: goes over the nukee queue, updates every user stats according to the queue
Returns: 0 success, -1 failed
************************************************/
int update_nukees(void) {
	struct nuke_queue *q_ptr;
	time_t avg_sec;
	int ct2;

	/* this loops goes over nuke_queue and nukes each and every user. */
	for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
		/* If its UNKNOWN theres no one to take credits /update stats from. */
		if (strcmp(q_ptr->nukee,"UNKNOWN") == 0) return -1;

		/* Some sanity checks... */
		if (q_ptr->bytes==0) return -1;

		/* I hope u aint anonymous, eh ? */
		if ( lockload_userfile (q_ptr->nukee) || has_type(ug.flags, '8')) {
			/* shit, u are! */
			unlock_userfile(q_ptr->nukee); /* close the userfile */
			return -1; /* goto hell */
		}
		/* Ok lets nuke the bastard!
		But first some statistics i guess... */
		nuked++;
		nukebytes+=q_ptr->bytes; /* whats that ? */
		
		ct2 = get_credit_section(namebuf);
		if (multiplier && q_ptr->ratio != 0) {
			nuke_credits = (unsigned long)((q_ptr->bytes / 1024U) * (q_ptr->ratio + multiplier - 1));
			/*printf("credits: %ld , nuke_credits: %ld\n", (long)ug.statsection[ct2].credits, (long)( nuke_credits )); //DEBUG */
			ug.statsection[ct2].credits -= nuke_flag * (unsigned long long)( nuke_credits ); 
		}

		if (nuke_flag == 1) ug.statsection[ct2].last_nuked = time(NULL);
		ug.statsection[ct2].times_nuked += nuke_flag;
		if (nuke_flag == -1 && ug.statsection[ct2].bytes_nuked < (unsigned long long)(q_ptr->bytes / 1048576U)) 
			ug.statsection[ct2].bytes_nuked = 0;
		else
			ug.statsection[ct2].bytes_nuked += nuke_flag * (unsigned long long)(q_ptr->bytes / 1048576U);

		ct2 = rights_check("nostats", namebuf, 1);
		if (ct2 == 0) {
			ct2 = get_section(namebuf);
			section = ct2; /* Nuke stats */

			/**** alltime mod ****/
			if (ug.statsection[ct2].files_up > 0 || nuke_flag == -1) {
				if (ug.statsection[ct2].files_up > 0)
					avg_sec = (time_t) (ug.statsection[ct2].seconds_up / ug.statsection[ct2].files_up);
				else avg_sec = 0;
				if ( avg_sec < 0 ) avg_sec = 0;

				/* Handle FILES UP */
				if ( ug.statsection[ct2].files_up > q_ptr->files || nuke_flag == -1) /* or unnuke */
					ug.statsection[ct2].files_up -= nuke_flag * q_ptr->files;
				else
					ug.statsection[ct2].files_up = 0;

				/* Handle BYTES UP */
				if (ug.statsection[ct2].bytes_up > (q_ptr->bytes / 1024U) || nuke_flag == -1)
					ug.statsection[ct2].bytes_up -= nuke_flag * (q_ptr->bytes / 1024U);
				else
                    ug.statsection[ct2].bytes_up = 0L;
			
				/* Handle SECONDS UP */
				if ( (ug.statsection[ct2].seconds_up > avg_sec || nuke_flag == -1) && avg_sec)
					ug.statsection[ct2].seconds_up -= nuke_flag * avg_sec;
				else
					ug.statsection[ct2].seconds_up = 0L;
			} /* alltime if */

			/**** Week mod ****/
			if (/*q_ptr->mtime >= weekstart()*/ q_ptr->week_files > 0 && 
			((ug.statsection[ct2].files_up_wk > 0 && ug.statsection[ct2].bytes_up_wk > 0) || nuke_flag == -1)) {

				if (ug.statsection[ct2].files_up_wk > 0)
					avg_sec = (time_t) (ug.statsection[ct2].seconds_up_wk / ug.statsection[ct2].files_up_wk);	
				else avg_sec = 0;
    			if ( avg_sec < 0 ) avg_sec = 0;

				/* Handle FILES UP (WEEK) */
				if ( ug.statsection[ct2].files_up_wk > q_ptr->week_files || nuke_flag == -1 )
    				ug.statsection[ct2].files_up_wk -= nuke_flag * q_ptr->week_files;
				else
					ug.statsection[ct2].files_up_wk = 0;
    	    
				/* Handle BYTES UP (WEEK) */
				if (ug.statsection[ct2].bytes_up_wk > (q_ptr->bytes / 1024U) || nuke_flag == -1 )
					ug.statsection[ct2].bytes_up_wk -= nuke_flag * (q_ptr->bytes / 1024U);
				else
					ug.statsection[ct2].bytes_up_wk = 0L;

				/* Handle SECONDS UP (WEEK) */
				if ((ug.statsection[ct2].seconds_up_wk > avg_sec || nuke_flag == -1) && avg_sec ) 
            	    ug.statsection[ct2].seconds_up_wk -= nuke_flag * avg_sec;
    			else
                    ug.statsection[ct2].seconds_up_wk = 0;
			} /* Week if */

			/**** Day mod ****/
			
			if ( /*q_ptr->mtime >= daystart()*/ q_ptr->day_files > 0 && 
			((ug.statsection[ct2].files_up_day > 0 && ug.statsection[ct2].bytes_up_day > 0 ) || nuke_flag == -1)) {
				if (ug.statsection[ct2].files_up_day > 0)
					avg_sec = (time_t) (ug.statsection[ct2].seconds_up_day / ug.statsection[ct2].files_up_day);
				else avg_sec = 0;
				if (avg_sec < 0) avg_sec = 0;
				
				/* Handle FILES UP (DAY) */
				if (ug.statsection[ct2].files_up_day > q_ptr->day_files || nuke_flag == -1)
                    ug.statsection[ct2].files_up_day -= nuke_flag * q_ptr->day_files;
                else
                    ug.statsection[ct2].files_up_day = 0;

				/* Handle BYTES UP (DAY) */
                if (ug.statsection[ct2].bytes_up_day > (q_ptr->bytes / 1024U) || nuke_flag == -1)
                    ug.statsection[ct2].bytes_up_day -= nuke_flag * (q_ptr->bytes / 1024U);
                else
					ug.statsection[ct2].bytes_up_day = 0L;

				/* Handle SECONDS UP (DAY) */
                if ((ug.statsection[ct2].seconds_up_day > avg_sec || nuke_flag == -1) && avg_sec)
            	    ug.statsection[ct2].seconds_up_day -= nuke_flag * avg_sec;
				else
                    ug.statsection[ct2].seconds_up_day = 0;
			} /* day if */

            /**** Month mod ****/
			if ( /* q_ptr->mtime >= monthstart()*/ q_ptr->month_files > 0 &&
			((ug.statsection[ct2].files_up_month > 0 && ug.statsection[ct2].bytes_up_month > 0) || nuke_flag == -1)) {
				if (ug.statsection[ct2].files_up_month > 0)
					avg_sec = (time_t) (ug.statsection[ct2].seconds_up_month / ug.statsection[ct2].files_up_month);
				else avg_sec = 0;
				if (avg_sec < 0) avg_sec = 0;

				/* Handle FILES UP (MONTH) */
				if (ug.statsection[ct2].files_up_month > q_ptr->month_files || nuke_flag == -1)
                    ug.statsection[ct2].files_up_month -= nuke_flag * q_ptr->month_files;
                else
                    ug.statsection[ct2].files_up_month = 0;

				/* Handle BYTES UP (MONTH) */
                if (ug.statsection[ct2].bytes_up_month > (q_ptr->bytes / 1024U) || nuke_flag == -1)
                    ug.statsection[ct2].bytes_up_month -= nuke_flag * (q_ptr->bytes / 1024U);
                else
                    ug.statsection[ct2].bytes_up_month = 0L;

				/* Handle SECONDS UP (MONTH) */
                if ((ug.statsection[ct2].seconds_up_month > avg_sec || nuke_flag == -1)&& avg_sec)
            	    ug.statsection[ct2].seconds_up_month -= nuke_flag * avg_sec;
				else
                    ug.statsection[ct2].seconds_up_month = 0;
			} /* month if */
		} /* ct2 if */
		update_user (ug);
	} /* for loop */
	return 0;
/* End of update_nukees() */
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
   *outptr = (char)0;
  }
  return outbuf;
}

char *nukesubdir_cookie_fmt(char *outbuf, int multiplier, char *username, char *message)
{
    int x = 0;
    struct aclmember *entry = NULL;
    char *outptr = outbuf;
    char *multiplier_str; 
    int res = asprintf(&multiplier_str, "%dx", multiplier);
    ASSERT(res != -1);

    char *format = "%D by %U - %M";
    if (getaclentry("nukesubdir_style", &entry) && ARG0) {
        format = ARG0;
    }

    while (format[x] != '\0') {
        if (format[x] != '%')  
            *outptr++ = format[x];
        else {
            switch (format[++x]) {
            case 'M':
                {
                int i = 0;
                while (message[i])
                    *outptr++ = message[i++];
                break;
                }
            case 'U': 
                {
                int i = 0;
                while (username[i])
                    *outptr++ = username[i++];
                break;
                }
            case 'D': 
                {
                int i = 0;
                while (multiplier_str[i])
                    *outptr++ = multiplier_str[i++];
                break;
                }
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
    *outptr = (char) 0;
    free(multiplier_str);
    return outbuf;
}

/*-------------------------------------------------------------------------*/
/****************************************************************************
	FREE_NUKE_QUEUE()
****************************************************************************/
void free_nuke_queue(void) {
	nuke_queue = nuke_queue_head;
	while (nuke_queue_head != NULL) {
		nuke_queue_head = nuke_queue->next;
		free(nuke_queue);
		nuke_queue = nuke_queue_head;
	}
	nuke_queue_head = NULL;
}
/*------------------------------------------------------------------------*/			

