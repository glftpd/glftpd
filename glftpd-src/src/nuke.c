#include <config.h>
#include <pwd.h>
#include <userfile.h>
#include <extensions.h>
#include <flagdefs.h>

#include <stdio.h>
#include <dirent.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <sys/file.h>
/*#include <sys/fcntl.h>*/
#include <sys/stat.h>
#include <sys/types.h>
#include <ctype.h>

extern void nukelog_update(char *, char *, int, float, char *, char *);
extern struct passwd *get_pw_uid(uid_t uid);
extern void reply (int n, char *fmt,...);
extern void lreply (int n, char *fmt,...);
extern char *trim (char *str);
extern time_t weekstart (void);
extern time_t monthstart (void);
extern time_t daystart (void);
extern int load_userfile (char *username);
extern int lockload_userfile (char *username);
extern int update_user (struct UF user);
extern size_t commafmt (char *buf, int bufsize, unsigned long N);
/*extern char *strrev (char *str); */
extern void log_wtmp( char *line, ... );
extern char *gl_real_path(char *pathname, char *result, int sresolv);
extern int rights_check(char *right, char *name, int strip);
extern int check_gpath(const char *checkpath);
extern int has_type(char *flags, int type);
extern void unlock_userfile (char *username );
extern int compare(char* wildcard, char* filename, int csens);
extern int comparedir(char* wildcard, char* filename, int csens);
extern struct aclmember *getaclentry(char *keyword,struct aclmember **next);
extern int get_credit_section(char *cwd);
extern void dirlog_edit(char *dirpath, char *newpath, int update);
extern int get_section(char *cwd);
extern int check_home(const char *dirpath);
extern int delay_signaling();
extern int enable_signaling();

extern int connection_nuked;
extern int logging;
extern int zonecorr;
extern char *home;
extern char botscript_path[MAXPATHLEN];
extern struct UF uf;
extern struct UF ug;

struct nuke_queue {
	char dir[MAXPATHLEN];
	struct nuke_queue *next;
};
static struct nuke_queue *first_queue = NULL;

void free_nuke_queue(void);
void nuke_cookie_fmt(char *inbuf, char *outbuf);
static void isreg(struct stat st);
int delete_files(char *dirname);
int update_nukees(char *dirname);
int add_nukelog(char *dirname, char *message);
int output_result(char *dirname);

int aratio;

static int multiplier = 1;
static unsigned long long nukebytes;
static int nuked;  /* 0 = Dir is empty, >0 = legitmate nuke */
static long nuke_credits;
static char names[20][24];
static unsigned long long nukedbyt[20];
static int ratio[20];
static int numnames;
static int msgcode;
static int section;
/*char filesindir;*/
static char filebuf[MAXPATHLEN];
static char nukepath[MAXPATHLEN];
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
	nukedbyt[0] = (unsigned long long) (atol(ARG0) * 1024);
    else
	nukedbyt[0] = 0;

    /* get the name of the nukee */
    stat(dirname, &st);
    if ((p = get_pw_uid(st.st_uid)) == NULL)
	strcpy(names[0], "[UNKNOWN]");
    else
	strcpy(names[0], p->pw_name);
    strcpy(nukee, names[0]);
    entry = NULL;

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0) {
	stringreply(msgcode, 262, 1);
	/*lreply(msgcode, "!HFAILED DELETING FILES!0"); */
	return;
    }
    if (rmdir(dirname) != 0)  { /* delete the nuked dir */
	stringreply(msgcode, 263, 1);
	/*lreply(msgcode, "!HFAILED DELETING DIR!0"); */
	return;
    }

    dirlog_edit(dirname, NULL, 1);  /* change the dirlog */

    /* update the user_nuke stats */
    if (!lockload_userfile(nukee)) {
	ug.statsection[section].last_nuked = time(NULL);
	ug.statsection[section].times_nuked++;
	ug.statsection[section].bytes_nuked += (unsigned long)(nukedbyt[0] / 1048576U);
	update_user(ug);
    }

    /* add the info to the nukelog */
    trim( message );
    bytes = (float)(nukedbyt[0] / 1048576.0);
    nukelog_update(uf.name, names[0], multiplier, (float)bytes, dirname, message);
    if (logging)
		log_wtmp("NUKE: \"%s\" \"%s\" \"%s\" \"%d %3.1f\" \"%s\"",
	    	dirname, uf.name, nukee, multiplier, (float)bytes, message);

    /*ouput the result of the nuke and remove the credits from the nukee */
    stringreply(msgcode, 264, 1);
    stringreply(msgcode, 265, 1);
/*    lreply(msgcode, "!CEmpty DIR Nuke!0");
    lreply(msgcode, "!E------------------------------------------------------------------------- !0");
*/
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
    stringreply(msgcode, 266, 1, nukee, (float)(amnt/1024.0), (float)(amnt/1024.0) * multiplier);
    /*lreply(msgcode,"!gNukee: !G%-12.12s     !gPenalty: !G%5.1fMB      !gCredit Lost: !G%5.1fMB!0",nukee, (float)(amnt / 1024.0), (float)(amnt / 1024.0) * multiplier); */
    stringreply(msgcode, 265, 1);
/*    lreply(msgcode, "!E-------------------------------------------------------------------------!0");
*/
    entry = NULL;
    if (stat(botscript_path, &st) == 0) {
	snprintf(filebuf, MAXPATHLEN, "\'%s\' NUKE \'%s\'", botscript_path, dirname);
	system(filebuf);
    }
}

void nuke_style0(char *dirname, char *message) {

    /* get nuke info's
       update the user_nuke stats and credits */
    update_nukees(dirname);

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0) {
	stringreply(msgcode, 262, 1);
	/*lreply(msgcode, "!HFAILED DELETING FILES!0"); */
	return;
    }
    if (rmdir(dirname) != 0) { /* delete the nuked dir */
	stringreply(msgcode, 263, 1);
	/*lreply(msgcode, "!HFAILED DELETING DIR!0"); */
	return;
    }

    /* change the dirlog */
    dirlog_edit(dirname, NULL, 1);

    /* add the info to the nukelog */
    add_nukelog(dirname, message);

    /* output the result */
    output_result(dirname);

}

void nuke_style1(char *dirname, char *message) {
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN];
/*    mode_t oldmask; */
    int ct;
    DIR *dirp;

    /* check if there already is a NUKED dir like this one */
    nuke_cookie_fmt(dirname, workbuf);
    dirp = opendir(workbuf);
    if (dirp) { /* directory already exists */
	closedir(dirp);
	for (ct = 2; ct < 30000; ct++) { /* find a different dirname */
	  snprintf(workbuf2, sizeof(workbuf2), "%s.%d", workbuf, ct);
	  if (mkdir(workbuf2, (mode_t) 0444) == 0)
	    break;
	}
	if (ct == 30000) {
	  stringreply(msgcode, 267, 1, workbuf);
	  /*lreply(msgcode, "!HThere already is a dir called %s, ABORTING!0", workbuf); */
	  return;
	}
	rmdir(workbuf2);
	strncpy(workbuf, workbuf2, sizeof(workbuf));
    }

    /* get nuke info's update the user_nuke stats and credits */
    update_nukees(dirname);

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0) {
	stringreply(msgcode, 262, 1);
	/*lreply(msgcode, "!HFAILED DELETING FILES!0"); */
	return;
    }

/*    bzero(workbuf, sizeof(workbuf));
    nuke_cookie_fmt(dirname, workbuf); */
    if (rename (dirname, workbuf) != 0) {
	if (rmdir(dirname) != 0) { /* delete the nuked dir because we could not rename */
	    stringreply(msgcode, 263, 1);
	    /*lreply(msgcode, "!HFAILED DELETING DIR!0"); */
	    return;
	}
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
/*	oldmask = umask(0000); */
	mkdir (workbuf2, (mode_t) 0444);
	chmod(workbuf, S_IROTH|S_IXOTH|S_IRGRP|S_IXGRP|S_IRUSR|S_IXUSR);
/*	umask(oldmask); */
    }

    /* change the dirlog */
    dirlog_edit(dirname, NULL, 1);

    /* add the info to the nukelog */
    add_nukelog(dirname, message);

    /* output the result */
    output_result(dirname);
}

void nuke_style2(char *dirname, char *message) {
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN];
/*    mode_t oldmask; */
    int ct;
    DIR *dirp;

    /* check if there already is a NUKED dir like this one */
    nuke_cookie_fmt(dirname, workbuf);
    dirp = opendir(workbuf);
    if (dirp) {
	closedir(dirp);
	for (ct = 2; ct < 30000; ct++) { /* find a different dirname */
	  snprintf(workbuf2, sizeof(workbuf2), "%s.%d", workbuf, ct);
	  if (mkdir(workbuf2, (mode_t) 0444) == 0)
	    break;
	}
	if (ct == 30000) {
	  stringreply(msgcode, 267, 1, workbuf);
	  /*lreply(msgcode, "!HThere already is a dir called %s, ABORTING!0", workbuf); */
	  return;
	}
	rmdir(workbuf2);
	strncpy(workbuf, workbuf2, sizeof(workbuf));
    }

    /* get nuke info's update the user_nuke stats and credits */
    update_nukees(dirname);

/*    bzero(workbuf, sizeof(workbuf));
    nuke_cookie_fmt(dirname, workbuf); */
    if (rename (dirname, workbuf) != 0) {
    /*delete the dir an all in it because we could not rename */
        if (delete_files(dirname) != 0) {
	    stringreply(msgcode, 262, 1);
	    /*lreply(msgcode, "!HFAILED DELETING FILES!0"); */
	    return;
	}
	if (rmdir(dirname) != 0) {
	    stringreply(msgcode, 263, 1);
	    /*lreply(msgcode, "!HFAILED DELETING DIR!0"); */
	    return;
	}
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
/*	oldmask = umask(0000); */
	mkdir (workbuf2, (mode_t) 0444);
	chmod(workbuf, S_IROTH|S_IXOTH|S_IRGRP|S_IXGRP|S_IRUSR|S_IXUSR);
/*	umask(oldmask); */
    }

    /* change the dirlog */
    dirlog_edit(dirname, NULL, 1);

    /* add the info to the nukelog */
    add_nukelog(dirname, message);

    /* output the result */
    output_result(dirname);
}

unsigned long long get_total_dir_size(char *dirname) {
    DIR *dirp;
    struct dirent *dn;
    struct stat st;
    char filebuf[MAXPATHLEN];
    unsigned long long total=0;

    dirp = opendir(dirname);
    if (dirp == NULL)
	return 0;
    while ((dn = readdir(dirp))) {
	if (strcmp(dn->d_name, ".") != 0 && strcmp(dn->d_name, "..") != 0) {
            snprintf(filebuf, MAXPATHLEN, "%s/%s", dirname, dn->d_name);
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
    while ((dn = readdir(dirp))) {
	if (strcmp(dn->d_name, ".")!=0 && strcmp(dn->d_name, "..")!=0) {
            snprintf(filebuf, MAXPATHLEN, "%s/%s", dirname, dn->d_name);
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

int output_result(char *dirname) {
    struct  aclmember *entry = NULL;
    struct stat st;
    int ct;

    stringreply(msgcode, 268, 1);
    /*lreply(msgcode, "!CNuke Completed.!0"); */
    stringreply(msgcode, 265, 1);
/*    lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
    commafmt(bytesbuf, 25, nukebytes);
    stringreply(msgcode, 269, 1, numnames, nuked, bytesbuf);
/*    lreply(msgcode, "!gNukee(s): !G%-3d       !gFiles: !G%-5d       !gTotal bytes: !G%-s!0", numnames, nuked, bytesbuf); */
    stringreply(msgcode, 265, 1);
    /*lreply(msgcode, "!e-------------------------------------------------------------------------!0"); */
    for (ct = 0; ct < numnames; ct++) {
   	if (names[ct]) {
	    float cred=0;
	    if (ratio[ct] && multiplier)
	      cred = (nukedbyt[ct] / 1048576.0) * (ratio[ct] + multiplier - 1);
	      stringreply(msgcode, 270, 1, names[ct], (float)(nukedbyt[ct]/1048576.0), cred);
/*
	      lreply(msgcode,"!gNukee: !G%-12.12s !gBytes: !G%5.1fMB     !gCredit Lost: !G%5.1fMB!0",
	          names[ct], (float)(nukedbyt[ct] / 1048576.0), cred);
*/
	} else break;
    }
    stringreply(msgcode, 265, 1);
    /*lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
    entry = NULL;
    if (stat(botscript_path, &st) == 0) {
	snprintf(filebuf, MAXPATHLEN, "\'%s\' NUKE \'%s\'", botscript_path, dirname);
	system(filebuf);
    }
    return 0;
}

int add_nukelog(char *dirname, char *message) {
    int ct;
    float bytes;

    /* Add line(s) to nukelog */
    for (ct = 0; ct < numnames; ct++) {
      if (names[ct]) {
		if (!lockload_userfile(names[ct])) {
    	    ug.statsection[section].last_nuked = time(NULL);
	    	ug.statsection[section].times_nuked++;
	    	ug.statsection[section].bytes_nuked += (unsigned long long)(nukedbyt[ct] / 1048576U);
	    	update_user(ug);
		}
  		trim( message );
  		bytes = (float)(nukedbyt[ct] / 1048576.0);
		nukelog_update(uf.name, names[ct], multiplier, (float)bytes, dirname, message);
		if (logging)
			log_wtmp("NUKE: \"%s\" \"%s\" \"%s\" \"%d %3.1f\" \"%s\"",
				dirname, uf.name, names[ct], multiplier, (float)bytes, message);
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

int isnum(char *s) {
	int len=strlen(s);
	int i=0;

	while(i<len) {
		if (!isdigit(s[i])) {
			return 0;
		}
		i++;
	}
	return 1;
}

int nuke(int msg, char *args) {
  	char nukedir[MAXPATHLEN], message[BUFSIZ], *tokptr;
  	DIR *dirf;
  	struct stat st;
  	int ct, style;
        unsigned long long size_limit = 0;
  	uid_t oldid = geteuid();
	struct  aclmember *entry = NULL;
    struct stat linkcheck;

	/* Initialize variables */
	nuked = 0;
	nukebytes = 0L;
	msgcode = msg;
 	nuke_credits = 0L;
	numnames = 0;
/*	filesindir = 0; */
	aratio = 1;
	section = 0;
  	for (ct = 0; ct < 10; ct++)
    		names[ct][0] = '\0';

   	/* Get dir to nuke & count bytes */
     	if ((tokptr = strchr(args, '{' )) != NULL) { /* get dir out of {} */
		tokptr++;
  		for (ct = 0; ct < MAXPATHLEN; ct++) {
    			if (tokptr[ct] == '}' )
				break;
			args++;
			nukedir[ct] = tokptr[ct];
	 	}
		nukedir[ct] = '\0';
		tokptr = strtok(args, " ");
	} else {
	    tokptr = strtok(args, " ");
            if (!tokptr) {
	      stringreply(msgcode, 271, 0);
              /*reply(msgcode, "!GDirectory not specified!0"); */
              return 1;
            }
	    strncpy (nukedir, tokptr, sizeof(nukedir));
	}

	/* Get nuke multiplier */
	tokptr = strtok( '\0', " " );
	if (tokptr) {
		if (!isnum(tokptr)) {
		     reply(msgcode,"nuke multiplier must be a number");
		     return 1;
		}
      		multiplier = atoi(tokptr);
	      	entry = NULL;
	      	if (getaclentry("multiplier_max", &entry) && ARG0) {
		      	if ( multiplier > atoi(ARG0) || multiplier < 0 ) {
			    stringreply(msgcode, 272, 0);
			    /*reply(msgcode, "!HInvalid Nuke Factor.!0"); */
			    return 1;
		      	}
		}
	} else {
		stringreply(msgcode, 273, 0);
	   	/*reply(msgcode, "!HFactor required.  Type !DSITE NUKE !Hfor help.!0" ); */
	        return 1;
	}

	/* Get message */
	memset(message, '\0', sizeof(message));
	do {
		tokptr = strtok ('\0', " ");
		if (tokptr) {
			strncat(message, tokptr, sizeof(message) - strlen(message) - 1);
			strncat(message, " ", sizeof(message) - strlen(message) - 1);
		}
	} while (tokptr);

	trim(message);
	if (message[0] == '\0') {
		stringreply(msgcode, 274, 0);
		/*reply(msgcode, "!HPlease include a message describing why you nuked this release!!!0"); */
		return 1;
	}
	if (strlen(message) > 60) {
		stringreply(msgcode, 275, 0);
		/*reply(msgcode, "!HMessage cannot be longer than 60 characters.  Type !DSITE NUKE!H for help.!0"); */
		return 1;
	}

    /* New since 1.31:
     * Check whether 'nukedir' is actually a symlink. If so, abort the nuke. */
#ifdef S_ISLNK 
    if (lstat(nukedir, &linkcheck)==0) {      
        if (S_ISLNK(linkcheck.st_mode)) { /* it's a symlink, so don't allow to nuke */
    		stringreply(msgcode, 278, 0, nukedir);
	    	/*reply(msgcode, "!C%s!H: Invalid directory.!0", nukedir); */
            /* you might want to put a new message here ... */
            return 1;
        }       
    }
#endif
    
	/* Traverse directory, nuking files and other directories and accumulating
		number of credits to remove from user...  */
	/* wu_real_path(nukedir, nukepath); */
	gl_real_path(nukedir, nukepath, 1);

	if (!rights_check("nuke", nukepath, 2)) {
		stringreply(msgcode, 276, 0, nukedir);
		/*reply(msgcode, "%s: You are not allowed to nuke in this path.", nukedir); */
		return 1;
	}
	if (!check_gpath(nukepath) || !check_home(nukepath)) {
		stringreply(msgcode, 512, 0, nukedir);
		/*reply (msgcode, "%s: Restricted Path - Permission Denied.", nukedir); */
		return 1;
	}

	if (stat(nukepath, &st) != 0) {
		stringreply(msgcode, 278, 0, nukedir);
		/*reply(msgcode, "!C%s!H: Invalid directory.!0", nukedir); */
		return 1;
	}

    	entry = NULL;
    	if (getaclentry("nukedir_style", &entry) && ARG1) {
        	style = atoi(ARG1);
        	if (ARG2) size_limit = atol(ARG2);
    	} else {
		style = 2;
		size_limit = 50000;
    	}

       	delay_signaling();
	seteuid(0);

	dirf = opendir (nukepath);
	if (!dirf) {
		stringreply(msgcode, 279, 0, nukedir);
		/*reply(msgcode, "!C%s!H: failed to open directory.!0", nukedir); */
		enable_signaling();
		seteuid( oldid );
		return 1;
	}

        if (get_total_dir_size(nukepath) <= size_limit) {
        	nuke_empty_dir(nukepath, message);
                enable_signaling();
                seteuid( oldid );
		stringreply(msgcode, 7, 0);
                /*reply(msgcode, "Command successful."); */
		return 0;
	}

    	if (style == 0)
		nuke_style0(nukepath, message);
    	if (style == 1)
		nuke_style1(nukepath, message);
    	if (style == 2)
		nuke_style2(nukepath, message);

	enable_signaling();
   	seteuid(oldid);
   	connection_nuked = 1;
	stringreply(msgcode, 7, 0);
   	/*reply(msgcode, "Command successful."); */
	return 0;
}

static void isreg(struct stat st) { /* nukes a file */
     struct aclmember *entry = NULL;
     int ct, ct2;
     struct passwd *p;
     time_t avg_sec;
     struct UF uftemp;

	nukebytes += (unsigned long long)st.st_size;
	nuked++;
        p = (struct passwd *)get_pw_uid(st.st_uid);

        if (p == NULL) {          /* If the user was not found, nuke UNKNOWN */
		for (ct = 0; ct < 20; ct++) {
			if (strcmp(names[ct], "UNKNOWN") == 0) {
				nukedbyt[ct] += (unsigned long long) st.st_size;
				break;
			} else if (names[ct][0] == '\0') {
				nukedbyt[ct] = (unsigned long long) st.st_size;
				strcpy(names[ct], "UNKNOWN");
				numnames++;
				break;
			}
		}
		goto end; /* can't modify userfile for UNKNOWN */
	}

	if (st.st_size == 0)	/* zero-byte file - those are most likely */
	  goto end;  /* some kind of accidents that weren't counted in 'files
		    uploaded' stats, so we don't want to decrease file count */

	for (ct = 0; ct < 20; ct++) {
	  if (strcmp (names[ct], p->pw_name) == 0) {
	    nukedbyt[ct] += (unsigned long long) st.st_size;
	    break;
	  } else if (names[ct][0] == '\0') {
	    nukedbyt[ct] = (unsigned long long) st.st_size;
	    strncpy (names[ct], p->pw_name, 24);
	    numnames++;
	    break;
	  }
	}
	if (ct == 20)	 /*more than 20 uploaders. */
	  goto end;

	if (lockload_userfile(p->pw_name) || has_type(ug.flags, _ANONYMOUS_)) {
	  unlock_userfile(p->pw_name);
	  goto end;
	}
                      
	ct2 = get_section(nukepath);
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
		if (comparedir(ARG0, nukepath, 1)) {
			ratio[ct] = atoi(ARG1);
			break;
		}
	}
/*
	while (getaclentry("creditcheck", &entry) && ARG0) {
	  if (compare(ARG0, nukepath, 0)) 
	  ratio[ct] = atoi(ARG1);
	}
*/
	if (multiplier && ratio[ct] != 0 && aratio != 0) {
	  nuke_credits = (long)(((long)st.st_size / 1024U) *
			 (ratio[ct] + multiplier - 1));
	  ct2 = get_credit_section(nukepath);
	  ug.statsection[ct2].credits -= (long)( nuke_credits );
	}

    ct2 = rights_check("nostats", nukepath, 1);

    uf = uftemp;

	/* now modifying stats */
	if (ct2 == 0) {
	  ct2 = get_section(nukepath);
	  section = ct2; /* Nuke stats */
		/* alltime mod */
	  if (ug.statsection[ct2].files_up > 0) {
	    avg_sec = (time_t) (ug.statsection[ct2].seconds_up / ug.statsection[ct2].files_up);
	    if (avg_sec < 0)
		avg_sec = 0;
	    if (ug.statsection[ct2].files_up > 1)
		ug.statsection[ct2].files_up--;
	    else
		ug.statsection[ct2].files_up = 0;
	    if (ug.statsection[ct2].bytes_up > ((long) st.st_size / 1024U))
		ug.statsection[ct2].bytes_up -= ((long) st.st_size / 1024U);
	    else
		ug.statsection[ct2].bytes_up = 0L;
	    if (ug.statsection[ct2].seconds_up > avg_sec) {
		if (avg_sec)
		  ug.statsection[ct2].seconds_up -= avg_sec;
	    } else
		ug.statsection[ct2].seconds_up = 0L;
	  }
	        /* week mod */
	  if (st.st_mtime >= weekstart () && (ug.statsection[ct2].files_up_wk
		> 0 && ug.statsection[ct2].bytes_up_wk > 0 )) {
	    avg_sec = (time_t) (ug.statsection[ct2].seconds_up_wk /
			ug.statsection[ct2].files_up_wk);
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
	  if (st.st_mtime >= daystart() && (ug.statsection[ct2].files_up_day
		 > 0 && ug.statsection[ct2].bytes_up_day > 0 )) {
	    avg_sec = (time_t) (ug.statsection[ct2].seconds_up_day /
		ug.statsection[ct2].files_up_day);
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
	  if (st.st_mtime >= monthstart() && (ug.statsection[ct2].files_up_month
		> 0 && ug.statsection[ct2].bytes_up_month > 0)) {
	    avg_sec = (time_t) (ug.statsection[ct2].seconds_up_month
		/ ug.statsection[ct2].files_up_month);
	    if (avg_sec < 0)
		avg_sec = 0;
	    if (ug.statsection[ct2].files_up_month > 1 )
		ug.statsection[ct2].files_up_month--;
	    else
		ug.statsection[ct2].files_up_month = 0;
	    if (ug.statsection[ct2].bytes_up_month > ((long) st.st_size/1024U))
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
	update_user(ug);
end:

	return;
}

void nuke_cookie_fmt(char *inbuf, char *outbuf) {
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
}
/*
char * unnuke_cookie_fmt(char *inbuf, char *outbuf) {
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
	snprintf(output, sizeof(output), "%s/%s", basename, actname+x );
	x = (strlen(ARG0) - x);
	x -= 2;
	output[strlen(output)-x] = '\0';
	strncpy(outbuf, output, sizeof(outbuf));
	return (outbuf);
     }
}
*/

void free_nuke_queue(void) {
	struct nuke_queue *nuke_queue;

	nuke_queue = first_queue;
	for (; nuke_queue; nuke_queue--)
		free(nuke_queue);
	free(nuke_queue);

	first_queue = NULL;
}

