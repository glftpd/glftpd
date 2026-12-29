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
#include <sys/wait.h>
#include <ctype.h>

static void run_botscript(const char *script, const char *action, const char *target)
{
    pid_t pid = fork();
    if (pid == 0) {
	char *argv[4];
	argv[0] = (char *) script;
	argv[1] = (char *) action;
	argv[2] = (char *) target;
	argv[3] = NULL;
	execv(script, argv);
	_exit(127);
    } else if (pid > 0) {
	int status = 0;
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
	    ;
    }
}

extern struct passwd *getpwuid(uid_t uid);
extern time_t weekstart(void);
extern time_t monthstart(void);
extern time_t daystart(void);
extern int load_userfile(char *username);
extern int lockload_userfile(char *username);
extern char *strrev(char *str);
extern void log_wtmp(char *line, ...);
extern char *real_path(char *pathname, char *result);
extern char botscript[MAXPATHLEN];


struct nuke_queue {
    char nukee[24];
    unsigned long long bytes;
    unsigned int files;		/* number of all files uploaded     */
    unsigned int day_files;	/* number of daily uploaded files   */
    unsigned int week_files;	/* number of weekly uploaded files  */
    unsigned int month_files;	/* number lf monthly uploaded files */
    int ratio;
    struct nuke_queue *next;
};
static struct nuke_queue *nuke_queue, *nuke_queue_head = NULL;

void free_nuke_queue(void);
char *nuke_cookie_fmt(char *inbuf, char *outbuf);
char *nukesubdir_cookie_fmt(char *outbuf, char *username, char *message);

int delete_files(char *dirname);

void add_file_info(struct stat *st);
void update_nukees(void);
int add_nukelog(char *message);
int output_result(void);

extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern void dirlog_edit(char *dirpath, char *newpath, int update);
extern void nukelog_update(char *nuker, char *nukee, int mult, float bytes, char *nukedir, char *reason);
extern void nukelog_edit(char *dirpath, char *unnuker, char *reason);
extern int get_credit_section(char *cwd);
extern int get_ratio(struct UF user, char *path, int section);
extern int rights_check(char *right, char *name, int strip);
extern int rights_check_ug(char *right, char *name, int strip);
extern int has_type(char *flags, int type);
extern void unlock_userfile(char *username);
extern int get_section(char *cwd);
extern int imatch(char *s, char *p);

static int multiplier = 1;
static int numnames;
static int nukefiles;
static long nukebytes;

int nuke_flag = 0;		/* 1=nuke -1=unnuke */
static int section = 0;
static char namebuf[MAXPATHLEN];
static char filebuf[MAXPATHLEN * 2 + 32];
/***************************************************************************
  NUKE
  Nuke command...
  USAGE: SITE NUKE <directory> <#times> <message>
***************************************************************************/

void nuke_empty_dir(char *dirname, char *message, int del)
{
    struct aclmember *entry = NULL;
    unsigned long long amnt = 0;
    unsigned long long nuke_credits = 0;
    int ct;
    float bytes;
    struct passwd *p;
    struct stat st;
    char nukee[24];
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN * 2 + 32], workbuf3[MAXPATHLEN];

    if (!del) {
     /* check if there already is a NUKED dir like this one  */
     nuke_cookie_fmt(dirname, workbuf);
     /* check if to-nuke-dir is same as nuked-dirname (ie when nukedir_style = %N) */
     if (strcmp(dirname, workbuf)) {
         DIR *dirp;
         if ((dirp = opendir(workbuf))) {
             /* directory already exists */
             int n = 0;
             closedir(dirp);
             for (ct = 2; ct < 30000; ct++) {    /* find a different dirname */
                 n = snprintf(workbuf2, sizeof(workbuf2), "%s.%d", workbuf, ct);
                 if (n < 0 || (size_t)n >= sizeof(workbuf)) {
                     ct = 30000;
                     break;
                 }
                 if (mkdir(workbuf2, (mode_t) 0444) == 0)
                     break;
             }
             if (ct == 30000) {
                 printf("There already is a dir called %s, ABORTING\n", workbuf);
                 return;
             }
             rmdir(workbuf2);
	     memcpy(workbuf, workbuf2, (size_t)n + 1);
         }
     }
    }

    /* get the name of the nukee */
    stat(namebuf, &st);
    if ((p = getpwuid(st.st_uid)) == NULL)
	snprintf(nukee, sizeof(nukee), ":UNKNOWN:");
    else
	snprintf(nukee, sizeof(nukee), "%s", p->pw_name);

   if (del || rename(dirname, workbuf) != 0) {
    /*delete the dir an all in it */
    if (delete_files(dirname) != 0) {
	printf("FAILED DELETING FILES\n");
	return;
    }
    if (rmdir(dirname) != 0) {	/* delete the nuked dir  */
	printf("FAILED DELETING DIR\n");
	return;
    }
   } else {
        for (ct = 0; message[ct]; ct++) {
            if (iscntrl(message[ct]))
                message[ct] = '_';
            else
                switch (message[ct]) {
                case '*':
                case ';':
                case '>':
                case '<':
                case ']':
                case '[':
                case '/':
                case '}':
                case '{':
                    message[ct] = '_';
                default:
                    break;
                }
        }

        nukesubdir_cookie_fmt(workbuf3, uf.name, message);

        snprintf(workbuf2, sizeof(workbuf2), "%s/NUKED %dx %s", workbuf, multiplier, workbuf3);
        mkdir(workbuf2, (mode_t) 0555);
        chmod(workbuf, S_IROTH | S_IXOTH | S_IRGRP | S_IXGRP | S_IRUSR | S_IXUSR);
    }

    dirlog_edit(dirname, NULL, 1);	/* change the dirlog */

    /* update the user_nuke stats */
    if (p && !lockload_userfile(nukee)) {
	/* get the empty_dir nuke penalty */
	entry = NULL;
	if (getaclentry("empty_nuke", &entry) && ARG0) {
	    amnt = atol(ARG0);
	    if (get_ratio(ug, namebuf, section)) {
		/* remove credits from the nukee */
		nuke_credits = amnt * multiplier;
		ct = get_credit_section(dirname);
		ug.statsection[ct].credits -= nuke_credits;
	    }
	}

	/* update stats */
	ug.statsection[section].last_nuked = time(NULL);
	ug.statsection[section].times_nuked++;
	ug.statsection[section].bytes_nuked += (unsigned long long) (amnt / 1024U);
	update_user(ug);
    } else
        unlock_userfile(nukee);


    /* add the info to the nukelog  */
    trim(message);
    bytes = (float) (amnt / 1024.0);
    nukelog_update(uf.name, nukee, multiplier, bytes, dirname, message);
    log_wtmp("NUKE: \"%s\" \"%s\" \"%d\" \"%s\" \"%s %3.1f\"", namebuf, uf.name, multiplier, message, nukee, (float) (amnt));

    /*ouput the result of the nuke and remove the credits from the nukee */
    printf("Empty DIR Nuke\n");
    printf("-------------------------------------------------------------------------\n");
    printf("Nukee: %-12.12s     Penalty: %5.1fMB      Credit Lost: %5.1fMB\n", nukee, bytes, (float) (nuke_credits / 1024.0));
    printf("-------------------------------------------------------------------------\n");
    entry = NULL;
    if (stat(botscript, &st) == 0) {
	run_botscript(botscript, "NUKE", dirname);
    }
}

/******************************
fucntion: nuke_style0
delete all nuked directories
*******************************/

void nuke_style0(char *dirname, char *message)
{

    /* get nuke info's
       update the user_nuke stats and credits */

    update_nukees();

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0) {
	printf("FAILED DELETING FILES\n");
	return;
    }
    if (rmdir(dirname) != 0) {	/* delete the nuked dir  */
	printf("FAILED DELETING DIR\n");
	return;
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

/*******************************
function: nuke_style1
delete files, keep directories
********************************/

void nuke_style1(char *dirname, char *message)
{
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN * 2 + 32], workbuf3[MAXPATHLEN];
    mode_t oldmask;
    int ct;
    DIR *dirp;

    /* check if there already is a NUKED dir like this one  */
    nuke_cookie_fmt(dirname, workbuf);
    /* check if to-nuke-dir is same as nuked-dirname (ie when nukedir_style = %N) */
    if (strcmp(dirname, workbuf)) {
	if ((dirp = opendir(workbuf))) {
	    /* directory already exists */
	    int n = 0;
	    closedir(dirp);
	    for (ct = 2; ct < 30000; ct++) {	/* find a different dirname */
		n = snprintf(workbuf2, sizeof(workbuf2), "%s.%d", workbuf, ct);
		if (n < 0 || (size_t)n >= sizeof(workbuf)) {
		    ct = 30000;
		    break;
		}
		if (mkdir(workbuf2, (mode_t) 0444) == 0)
		    break;
	    }
	    if (ct == 30000) {
		printf("There already is a dir called %s, ABORTING\n", workbuf);
		return;
	    }
	    rmdir(workbuf2);
	    memcpy(workbuf, workbuf2, (size_t)n + 1);
	}
    }

    /* get nuke info's
       update the user_nuke stats and credits  */
    update_nukees();

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0) {
	printf("FAILED DELETING FILES\n");
	return;
    }

    if (rename(dirname, workbuf) != 0) {
	if (rmdir(dirname) != 0) {	/* delete the nuked dir because we could not rename */
	    printf("FAILED DELETING DIR\n");
	    return;
	}
    } else {
	for (ct = 0; message[ct]; ct++) {
	    if (iscntrl(message[ct]))
		message[ct] = '_';
	    else
		switch (message[ct]) {
		case '*':
		case ';':
		case '>':
		case '<':
		case ']':
		case '[':
		case '/':
		case '}':
		case '{':
		    message[ct] = '_';
		default:
		    break;
		}
	}
	nukesubdir_cookie_fmt(workbuf3, uf.name, message);
	snprintf(workbuf2, sizeof(workbuf2), "%s/NUKED %dx %s", workbuf, multiplier, workbuf3);
	oldmask = umask(0000);
	mkdir(workbuf2, (mode_t) 0555);
	chmod(workbuf, S_IROTH | S_IXOTH | S_IRGRP | S_IXGRP | S_IRUSR | S_IXUSR);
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
void nuke_style2(char *dirname, char *message)
{
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN * 2 + 32], workbuf3[MAXPATHLEN];
    mode_t oldmask;
    int ct;
    DIR *dirp;

    /* check if there already is a NUKED dir like this one  */
    nuke_cookie_fmt(dirname, workbuf);
    /* check if to-nuke-dir is same as nuked-dirname (ie when nukedir_style = %N) */
    if (strcmp(dirname, workbuf)) {
	if ((dirp = opendir(workbuf))) {
	    /* directory already exists */
	    int n = 0;
	    closedir(dirp);
	    for (ct = 2; ct < 30000; ct++) {	/* find a different dirname */
		n = snprintf(workbuf2, sizeof(workbuf2), "%s.%d", workbuf, ct);
		if (n < 0 || (size_t)n >= sizeof(workbuf)) {
		    ct = 30000;
		    break;
		}
		if (mkdir(workbuf2, (mode_t) 0444) == 0)
		    break;
	    }
	    if (ct == 30000) {
		printf("There already is a dir called %s, ABORTING\n", workbuf);
		return;
	    }
	    rmdir(workbuf2);
	    memcpy(workbuf, workbuf2, (size_t)n + 1);
	}
    }

    /* get nuke info's update the user_nuke stats and credits */
    update_nukees();

    if (rename(dirname, workbuf) != 0) {
	/*delete the dir an all in it because we could not rename */
	if (delete_files(dirname) != 0) {
	    printf("FAILED DELETING FILES\n");
	    return;
	}
	if (rmdir(dirname) != 0) {
	    printf("FAILED DELETING DIR\n");
	    return;
	}
    } else {
	for (ct = 0; message[ct]; ct++) {
	    if (iscntrl(message[ct]))
		message[ct] = '_';
	    else
		switch (message[ct]) {
		case '*':
		case ';':
		case '>':
		case '<':
		case ']':
		case '[':
		case '/':
		case '}':
		case '{':
		    message[ct] = '_';
		default:
		    break;
		}
	}
	nukesubdir_cookie_fmt(workbuf3, uf.name, message);
	snprintf(workbuf2, sizeof(workbuf2), "%s/NUKED %dx %s", workbuf, multiplier, workbuf3);
	oldmask = umask(0000);
	mkdir(workbuf2, (mode_t) 0555);
	chmod(workbuf, S_IROTH | S_IXOTH | S_IRGRP | S_IXGRP | S_IRUSR | S_IXUSR);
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
unsigned long long get_total_dir_size(char *dirname)
{
    DIR *dirp;
    struct dirent *dn;
    struct stat *st;
    char filebuf[MAXPATHLEN];
    unsigned long long total = 0;

    st = (struct stat *) malloc(sizeof(struct stat));
    dirp = opendir(dirname);
    if (dirp == NULL)
	return 0;
    while ((dn = readdir(dirp))) {
	if (strcmp(dn->d_name, ".") != 0 && strcmp(dn->d_name, "..") != 0) {
	    snprintf(filebuf, MAXPATHLEN, "%s/%s", dirname, dn->d_name);	/* we dont need \0 ? */
	    if (stat(filebuf, st) != 0) {
		closedir(dirp);	/* this should never happen */
		return total;
	    }
	    if (!S_ISLNK(st->st_mode)) {
		if (S_ISDIR(st->st_mode))	/* recurse subdirectories */
		    total += get_total_dir_size(filebuf);
		else {		/* files */
		    int discount_file = 0;
		    struct aclmember *entry = NULL;
		    while (getaclentry("ignore_type", &entry) && !discount_file) {
			for (int ct = 0; ct < MAXARGS && entry->arg[ct] && !discount_file; ++ct) {
			    if (imatch(dn->d_name, entry->arg[ct]))
				discount_file = 1;
			}
		    }
		    if (!discount_file) {
			total += st->st_size;
			add_file_info(st);
		    }
		}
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
void add_file_info(struct stat *st)
{
    char temp_name[24];
    struct nuke_queue *q_ptr;
    struct passwd *p;

    if ((p = (struct passwd *) getpwuid(st->st_uid)) == NULL)
	strcpy(temp_name, ":UNKNOWN:");
    else
	strncpy(temp_name, p->pw_name, sizeof(temp_name));

    /* Update the number of files we nuke */
    nukefiles++;

    /* Look for the user, if exist add the file size to the bytes var */
    for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
	if (strcmp(q_ptr->nukee, temp_name) == 0) {
	    q_ptr->bytes += (unsigned long long) st->st_size;
	    q_ptr->files++;
	    /* If current file modify time is greater than the till now greatest
	       then set greatest modify time to this file's modity time */
	    if (st->st_mtime >= daystart())
		q_ptr->day_files++;
	    if (st->st_mtime >= weekstart())
		q_ptr->week_files++;
	    if (st->st_mtime >= monthstart())
		q_ptr->month_files++;
	    return;
	}
    }
    /* Ok if we here, its a new user, allocate memory, set the new name and
       add that file to the bytes (which is zero) */
    if (nuke_queue_head == NULL) {
	nuke_queue_head = (struct nuke_queue *) malloc(sizeof(struct nuke_queue));
	nuke_queue = nuke_queue_head;
    } else {
	nuke_queue->next = (struct nuke_queue *) malloc(sizeof(struct nuke_queue));
	nuke_queue = nuke_queue->next;
    }
    nuke_queue->next = NULL;
    snprintf(nuke_queue->nukee, sizeof(nuke_queue->nukee), "%s", temp_name);
    nuke_queue->bytes = (unsigned long long) st->st_size;
    nuke_queue->files = 1;
    if (st->st_mtime >= daystart())
	nuke_queue->day_files = 1;
    if (st->st_mtime >= weekstart())
	nuke_queue->week_files = 1;
    if (st->st_mtime >= monthstart())
	nuke_queue->month_files = 1;

    /* Handle ratio, need only one time because it depens on the user ratio on that section */
    if (p && !load_userfile(nuke_queue->nukee)) {	/* Just load user file to ug */
	/* get section by path and then ratio */
	nuke_queue->ratio = get_ratio(ug, namebuf, get_section(namebuf));
    } else
	nuke_queue->ratio = 0;	/* if it cant load userfile, ratio is 0... */

    return;
}

int delete_files(char *dirname)
{
    DIR *dirp;
    struct dirent *dn;
    struct stat st;
    char filebuf[MAXPATHLEN];

    dirp = opendir(dirname);
    if (dirp == NULL)
	return 0;
    while ((dn = readdir(dirp))) {
	if (strcmp(dn->d_name, ".") != 0 && strcmp(dn->d_name, "..") != 0) {
	    snprintf(filebuf, sizeof(filebuf), "%s/%s", dirname, dn->d_name);	/* we dont need \0 ? */
	    if (stat(filebuf, &st) != 0) {
		closedir(dirp);	/* this should never happen */
		return 1;
	    }
	    if (!S_ISLNK(st.st_mode)) {
		if (S_ISDIR(st.st_mode)) {	/* recurse subdirectories */
		    delete_files(filebuf);
		    if (rmdir(filebuf) != 0)
			return 1;
		} else {	/* files */
		    if (unlink(filebuf) != 0)
			return 1;
		}
	    }
	}
    }
    closedir(dirp);
    return 0;
}

int output_result(void)
{
    struct nuke_queue *q_ptr;
    struct stat st;
    char bytesbuf[24];
    float cred = 0;

    if (nuke_flag == 1)
	printf("Nuke Completed.\n");
    else
	printf("UnNuke Completed.\n");

    printf("-------------------------------------------------------------------------\n");
    commafmt(bytesbuf, 24, nukebytes);
    if (nuke_flag == 1)
	printf("Nukee(s): %-3d       Files: %-5d       Total bytes: %-s\n", numnames, nukefiles, bytesbuf);
    else
	printf("User(s): %-4d       Files: %-5d       Total bytes: %-s\n", numnames, nukefiles, bytesbuf);

    printf("-------------------------------------------------------------------------\n");
    for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
	cred = 0;
	if (q_ptr->ratio && multiplier)
	    cred = (q_ptr->bytes / 1048576.0) * (q_ptr->ratio + multiplier - 1);
	if (nuke_flag == 1)
	    printf("Nukee: %-12.12s Bytes: %5.1fMB     Credit Lost: %5.1fMB\n", q_ptr->nukee, (float) (q_ptr->bytes / 1048576.0), cred);
	else
	    printf("User: %-13.13s Bytes: %5.1fMB     Credit Gain: %5.1fMB\n", q_ptr->nukee, (float) (q_ptr->bytes / 1048576.0), cred);
    }
    printf("-------------------------------------------------------------------------\n");
    if (stat(botscript, &st) == 0) {
	run_botscript(botscript, (nuke_flag == 1) ? "NUKE" : "UNNUKE", namebuf);
    }
    return 0;
}

int add_nukelog(char *message)
{
    struct nuke_queue *q_ptr;
    float bytes;
    char msglog[MAXPATHLEN * 2];
    size_t used = 0;
    int written;

    if (nuke_flag == 1) {	/* nuke */
	written = snprintf(msglog, sizeof(msglog), "NUKE: \"%s\" \"%s\" \"%d\" \"%s\"", namebuf, uf.name, multiplier, message);
    } else {			/* unnuke */
	written = snprintf(msglog, sizeof(msglog), "UNNUKE: \"%s\" \"%s\" \"%d\" \"%s\"", namebuf, uf.name, multiplier, message);
    }
    if (written > 0)
	used = ((size_t)written < sizeof(msglog)) ? (size_t)written : (sizeof(msglog) - 1);

    /* Add line(s) to nukelog */
    for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
	trim(message);
	bytes = (float) (q_ptr->bytes / 1048576.0);
	if (nuke_flag == 1) {	/* nuke */
	    nukelog_update(uf.name, q_ptr->nukee, multiplier, (float) bytes, namebuf, message);
	} else {		/* unnuke */
	    nukelog_edit(namebuf, uf.name, message);
	}
	if (used + 1 < sizeof(msglog)) {
	    written = snprintf(msglog + used, sizeof(msglog) - used, " \"%s %3.1f\"", q_ptr->nukee, (float) (bytes * 1024));
	    if (written > 0) {
		if ((size_t)written < sizeof(msglog) - used)
		    used += (size_t)written;
		else
		    used = sizeof(msglog) - 1;
	    }
	}
    }
    log_wtmp("%s", msglog);
    return 0;
}

void nuke(int msg, char *args)
{
    char *tokptr;
    char nukedir[MAXPATHLEN], message[BUFSIZ] = "\0";
    DIR *dirf;
    int ct, style = 2, i;
    unsigned long long size_limit = 50000L;
    struct aclmember *entry = NULL;
    struct stat statbuf, st;

    /* Initialize variables */
    section = 0;
    numnames = 0;
    nukefiles = 0;
    nukebytes = 0L;

    nuke_flag = 1;		/* Nuke */

    /* Get dir to nuke & count bytes */
    if ((tokptr = strchr(args, '{')) != NULL) {
	tokptr++;
	for (ct = 0; ct < MAXPATHLEN - 1; ct++) {
	    if (tokptr[ct] == '}' || tokptr[ct] == '\0')
		break;
	    args++;
	    nukedir[ct] = tokptr[ct];
	}
	nukedir[ct] = '\0';
	if (nukedir[0] == '\0') {
	    printf("Directory not specified.\n");
	    return;
	}
	tokptr = strtok(args, " ");
    } else {
	tokptr = strtok(args, " ");
	if (!tokptr) {
	    printf("Directory not specified.\n");
	    return;
	}
	strncpy(nukedir, tokptr, sizeof(nukedir));
	nukedir[sizeof(nukedir) - 1] = '\0';
    }

    /* Get nuke multiplier */
    tokptr = strtok(NULL, " ");
    if (tokptr) {
	for (i = 0; tokptr[i]; ++i)
	    if (strchr("0123456789", tokptr[i]) == NULL) {
		printf("The nuke multiplier must be a number.\n");
		return;
	    }
	multiplier = atoi(tokptr);
	entry = NULL;
	if (getaclentry("multiplier_max", &entry) && ARG0) {
	    if (multiplier > atoi(ARG0) || multiplier < 0) {
		printf("Invalid Nuke Factor.\n");
		return;
	    }
	}
    } else {
	printf("Factor required.\n");
	return;
    }

    /* Get message */
    do {
	tokptr = strtok(NULL, " ");
	if (tokptr) {
	    strncat(message, tokptr, sizeof(message) - strlen(message) - 1);
	    strncat(message, " ", sizeof(message) - strlen(message) - 1);
	}
    } while (tokptr);

    trim(message);
    if (message[0] == '\0') {
	printf("Please include a message describing why you nuked this directory!!\n");
	return;
    }
    if (strlen(message) > 128) {
	printf("Nuke reason cannot be longer than 128 characters.\n");
	return;
    }
#ifdef S_ISLNK
    if (lstat(nukedir, &statbuf) == 0) {
	if (S_ISLNK(statbuf.st_mode)) {	/* it's a symlink, so don't allow to nuke */
	    printf("%s is a symlink, can't nuke symlinks.\n", nukedir);
	    return;
	}
    }
#endif

    /*
     * Traverse directory, nuking files and other directories and accumulating
     * number of credits to remove from user...
     */
    real_path(nukedir, namebuf);

    if (!rights_check("nuke", namebuf, 0)) {
	printf("%s does not have nuke rights for %s.\n", uf.name, nukedir);
	return;
    }

    if (stat(namebuf, &st)) {
	printf("%s: Invalid directory.\n", nukedir);
	return;
    }

    entry = NULL;
    if (getaclentry("nukedir_style", &entry) && ARG1) {
	style = atoi(ARG1);
	if (ARG2)
	    size_limit = atol(ARG2);
    }

    dirf = opendir(namebuf);
    if (!dirf) {
	printf("%s: failed to open directory.\n", nukedir);
	return;
    }
    closedir(dirf);

    /* We will be filling the nukee queue now...  */
    if (get_total_dir_size(namebuf) <= size_limit) {
	nuke_empty_dir(namebuf, message, (style == 3) ? 0 : 1);
	return;
    }

    /* Done, its nuke time ! */
    if (style == 0) {		/* 0 = delete all nuked directories */
	nuke_style0(namebuf, message);
    } else if (style == 1) {	/* 1 = delete files, keep directories */
	nuke_style1(namebuf, message);
    } else if (style == 2 || style == 3) {	/* 2 = keep files and directories */
	nuke_style2(namebuf, message);
    }
}


void unnuke(int msgcode, char *args)
{
    char *tokptr, tempbuf[MAXPATHLEN + 1], nukedir[MAXPATHLEN + 1];
    char message[BUFSIZ] = "\0", workbuf[MAXPATHLEN + 16];
    DIR *dirf;
    struct dirent *dn;
    struct stat st;
    int ct;
    unsigned long long size_limit = 50000;
    struct aclmember *entry = NULL;
    char filebuf[MAXPATHLEN * 2 + 32];

    nukefiles = 0;
    numnames = 0;
    nukebytes = 0L;
    nuke_flag = -1;		/* -1 = unnuke */
    multiplier = 1;

    /* Get dir to unnuke */
    if ((tokptr = strchr(args, '{')) != NULL) {
	tokptr++;
	for (ct = 0; ct < MAXPATHLEN - 1; ct++) {
	    if (tokptr[ct] == '}' || tokptr[ct] == '\0')
		break;
	    args++;
	    nukedir[ct] = tokptr[ct];
	}
	nukedir[ct] = '\0';
	if (nukedir[0] == '\0') {
	    printf("Directory not specified.\n");
	    return;
	}
	tokptr = strtok(args, " ");
    } else {
	tokptr = strtok(args, " ");
	if (!tokptr) {
	    printf("Directory not specified.\n");
	    return;
	}
	strncpy(nukedir, tokptr, sizeof(nukedir));
	nukedir[sizeof(nukedir) - 1] = '\0';
    }

    /* Get message */
    do {
	tokptr = strtok(NULL, " ");
	if (tokptr) {
	    strncat(message, tokptr, sizeof(message) - strlen(message) - 1);
	    strncat(message, " ", sizeof(message) - strlen(message) - 1);
	}
    } while (tokptr);

    trim(message);
    if (message[0] == '\0')
	strcpy(message, "None");

    if (strlen(message) > 128) {
	printf("Message cannot be longer than 128 characters.\n");
	return;
    }

    if (getaclentry("nukedir_style", &entry) && ARG1) {
	if (atoi(ARG1) < 2) {
	    printf("System isn't configured to support the UNNUKE command.\n");
	    return;
	}
	if (ARG2)
	    size_limit = atol(ARG2);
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
    /* if namebuf == tempbuf (nukedir_style = %N) we just continue, otherwise we need
     * to check if namebuf does not exist already and if tempbuf doesn't either,
     * loop over ct=2..30000 possible tempbuf.ct nuked dirs and namebuf.ct dest dirs
     */
    if (strcmp(namebuf, tempbuf)) {
	/* check if we have a nuked dir first */
	if (!(dirf = opendir(tempbuf))) {
	    int n = 0;
	    for (ct = 2; ct < 30000; ct++) {
		n = snprintf(workbuf, sizeof(workbuf), "%s.%d", tempbuf, ct);
		if (n < 0 || (size_t)n >= sizeof(tempbuf)) {
		    ct = 30000;
		    break;
		}
		if ((dirf = opendir(workbuf))) {
		    /* found nuked dir with num after */
		    closedir(dirf);
		    break;
		}
	    }
	    if (ct == 30000) {
		printf("%s: This directory was not nuked.\n", nukedir);
		return;
	    }
	    memcpy(tempbuf, workbuf, (size_t)n + 1);
	} else
	    closedir(dirf);

	/* check if we can rename to an unnuked one */
	if ((dirf = opendir(namebuf))) {
	    int n = 0;
	    closedir(dirf);
	    for (ct = 2; ct < 30000; ct++) {
		n = snprintf(workbuf, sizeof(workbuf), "%s.%d", namebuf, ct);
		if (n < 0 || (size_t)n >= sizeof(namebuf)) {
		    ct = 30000;
		    break;
		}
		if (!(dirf = opendir(workbuf))) {
		    /* found free unnuked dir with num after */
		    break;
		} else
		    closedir(dirf);
	    }
	    if (ct == 30000) {
		printf("%s: This directory was not nuked.\n", nukedir);
		return;
	    }
	    memcpy(namebuf, workbuf, (size_t)n + 1);
	}
    }
    if (rename(tempbuf, namebuf) != 0) {
	printf("%s: This directory was not nuked.\n", nukedir);
	return;
    }

    chmod(namebuf, 0777);
    dirlog_edit(namebuf, NULL, 2);

    dirf = opendir(namebuf);
    while (dirf && (dn = readdir(dirf))) {	/* Get multiplier from nukedir */
	snprintf(filebuf, sizeof(filebuf), "%s/%s", namebuf, dn->d_name);
	stat(filebuf, &st);

	if ((!S_ISLNK(st.st_mode)) && S_ISDIR(st.st_mode) && !strncmp(dn->d_name, "NUKED ", 6)) {
	    ct = 0;
	    while (dn->d_name[ct + 6] != '\0' && dn->d_name[ct + 6] != 'x' && (size_t) ct < sizeof(workbuf) - 1) {
		workbuf[ct] = dn->d_name[ct + 6];
		++ct;
	    }
	    workbuf[ct] = '\0';
	    if (dn->d_name[ct + 6] == 'x' && ct > 0) {
		multiplier = atoi(workbuf);
		if (rmdir(filebuf) == 0 || errno == ENOTEMPTY || errno == EEXIST)
		    break;
		printf("Error %d: %s (%s)\n", errno, strerror(errno), filebuf);
	    }
	}
    }
    if (dirf)
	closedir(dirf);

    if (get_total_dir_size(namebuf) <= size_limit) {
           unsigned long long amnt = 0, nuke_credits = 0;
           struct passwd *p;
           char nukee[24];
            /* get the name of the nukee */
            stat(namebuf, &st);
            if ((p = getpwuid(st.st_uid)) == NULL)
                snprintf(nukee, sizeof(nukee), ":UNKNOWN:");
            else
                snprintf(nukee, sizeof(nukee), "%s", p->pw_name);

            /* update the user_nuke stats */
            if (p && !lockload_userfile(nukee)) {
                /* get the empty_dir nuke penalty */
                entry = NULL;
                if (getaclentry("empty_nuke", &entry) && ARG0) {
                    amnt = atol(ARG0);
                    if (get_ratio(ug, namebuf, section)) {
                        /* remove credits from the nukee */
                        nuke_credits = amnt * multiplier;
                        ct = get_credit_section(namebuf);
                        ug.statsection[ct].credits += nuke_credits;
                    }
                }
                /* update stats */
                ug.statsection[section].times_nuked--;
                if (ug.statsection[section].bytes_nuked <= (unsigned long long) (amnt / 1024U))
                        ug.statsection[section].bytes_nuked = 0;
                else
                        ug.statsection[section].bytes_nuked -= (unsigned long long) (amnt / 1024U);
                update_user(ug);
            } else
                unlock_userfile(nukee);

            /* add the info to the nukelog  */
            trim(message);
            nukelog_edit(namebuf, uf.name, message);
            log_wtmp("UNNUKE: \"%s\" \"%s\" \"%d\" \"%s\" \"%s %3.1f\"", namebuf, uf.name, multiplier, message, nukee, (float) (amnt));

            /* ouput the result of the nuke */
	    printf("Empty DIR Unnuke\n");
	    printf("-------------------------------------------------------------------------\n");
	    printf("User: %-12.12s     Penalty: %5.1fMB      Credit Gained: %5.1fMB\n", nukee, (float) (amnt / 1024.0), (float) (nuke_credits / 1024.0));
	    printf("-------------------------------------------------------------------------\n");
	    entry = NULL;
	    if (stat(botscript, &st) == 0) {
		run_botscript(botscript, "UNNUKE", namebuf);
	    }
    } else {
        update_nukees();

    /* add the info to the nukelog  */
    add_nukelog(message);

    /* output the result */
    output_result();

    /* free the mem. space taken by the nuke_queue struct */
    free_nuke_queue();
  }
}

/***********************************************
Function: update_nukees()
Gets: Nothing
Does: goes over the nukee queue, updates every user stats according to the queue
************************************************/
void update_nukees(void)
{
    struct nuke_queue *q_ptr;
    time_t avg_sec;
    int ct2;

    /* this loops goes over nuke_queue and nukes each and every user. */
    for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
	/* Ok lets nuke the bastard!
	   But first some statistics i guess... */
	numnames++;
	nukebytes += q_ptr->bytes;	/* whats that ? */

	/* If its :UNKNOWN: theres no one to take credits /update stats from. */
	if (strcmp(q_ptr->nukee, ":UNKNOWN:") == 0)
	    continue;

	/* Some sanity checks... */
	if (q_ptr->bytes == 0)
	    continue;

	/* I hope u aint anonymous, eh ? */
	if (lockload_userfile(q_ptr->nukee) || has_type(ug.flags, '8')) {
	    /* shit, u are! */
	    unlock_userfile(q_ptr->nukee);	/* close the userfile */
	    continue;
	}

	ct2 = get_credit_section(namebuf);
	if (multiplier && q_ptr->ratio != 0) {
	    ug.statsection[ct2].credits -= nuke_flag * (unsigned long long) ((q_ptr->bytes / 1024U) * (q_ptr->ratio + multiplier - 1));
	}

	if (nuke_flag == 1)
	    ug.statsection[ct2].last_nuked = time(NULL);
	ug.statsection[ct2].times_nuked += nuke_flag;
	if (nuke_flag == -1 && ug.statsection[ct2].bytes_nuked < (unsigned long long) (q_ptr->bytes / 1048576U))
	    ug.statsection[ct2].bytes_nuked = 0;
	else
	    ug.statsection[ct2].bytes_nuked += nuke_flag * (unsigned long long) (q_ptr->bytes / 1048576U);

	if (!rights_check_ug("nostats", namebuf, 1)) {
	    ct2 = get_section(namebuf);
	    section = ct2;	/* Nuke stats */

	    /**** alltime mod ****/
	    if (ug.statsection[ct2].files_up > 0 || nuke_flag == -1) {
		if (ug.statsection[ct2].files_up > 0)
		    avg_sec = (time_t) (ug.statsection[ct2].seconds_up / ug.statsection[ct2].files_up);
		else
		    avg_sec = 0;
		if (avg_sec < 0)
		    avg_sec = 0;

		/* Handle FILES UP */
		if (ug.statsection[ct2].files_up > q_ptr->files || nuke_flag == -1)	/* or unnuke */
		    ug.statsection[ct2].files_up -= nuke_flag * q_ptr->files;
		else
		    ug.statsection[ct2].files_up = 0;

		/* Handle BYTES UP */
		if (ug.statsection[ct2].bytes_up > (q_ptr->bytes / 1024U) || nuke_flag == -1)
		    ug.statsection[ct2].bytes_up -= nuke_flag * (q_ptr->bytes / 1024U);
		else
		    ug.statsection[ct2].bytes_up = 0U;

		/* Handle SECONDS UP */
		if ((ug.statsection[ct2].seconds_up > avg_sec || nuke_flag == -1) && avg_sec)
		    ug.statsection[ct2].seconds_up -= nuke_flag * avg_sec;
		else
		    ug.statsection[ct2].seconds_up = 0L;
	    }

	    /* alltime if */
 /**** Week mod ****/
	    if ( /*q_ptr->mtime >= weekstart() */ q_ptr->week_files > 0 &&
		((ug.statsection[ct2].files_up_wk > 0 && ug.statsection[ct2].bytes_up_wk > 0) || nuke_flag == -1)) {
		if (ug.statsection[ct2].files_up_wk > 0)
		    avg_sec = (time_t) (ug.statsection[ct2].seconds_up_wk / ug.statsection[ct2].files_up_wk);
		else
		    avg_sec = 0;
		if (avg_sec < 0)
		    avg_sec = 0;

		/* Handle FILES UP (WEEK) */
		if (ug.statsection[ct2].files_up_wk > q_ptr->week_files || nuke_flag == -1)
		    ug.statsection[ct2].files_up_wk -= nuke_flag * q_ptr->week_files;
		else
		    ug.statsection[ct2].files_up_wk = 0;

		/* Handle BYTES UP (WEEK) */
		if (ug.statsection[ct2].bytes_up_wk > (q_ptr->bytes / 1024U) || nuke_flag == -1)
		    ug.statsection[ct2].bytes_up_wk -= nuke_flag * (q_ptr->bytes / 1024U);
		else
		    ug.statsection[ct2].bytes_up_wk = 0U;

		/* Handle SECONDS UP (WEEK) */
		if ((ug.statsection[ct2].seconds_up_wk > avg_sec || nuke_flag == -1) && avg_sec)
		    ug.statsection[ct2].seconds_up_wk -= nuke_flag * avg_sec;
		else
		    ug.statsection[ct2].seconds_up_wk = 0L;
	    }

	    /* Week if */
 /**** Day mod ****/
	    if ( /*q_ptr->mtime >= daystart() */ q_ptr->day_files > 0 &&
		((ug.statsection[ct2].files_up_day > 0 && ug.statsection[ct2].bytes_up_day > 0) || nuke_flag == -1)) {
		if (ug.statsection[ct2].files_up_day > 0)
		    avg_sec = (time_t) (ug.statsection[ct2].seconds_up_day / ug.statsection[ct2].files_up_day);
		else
		    avg_sec = 0;
		if (avg_sec < 0)
		    avg_sec = 0;

		/* Handle FILES UP (DAY) */
		if (ug.statsection[ct2].files_up_day > q_ptr->day_files || nuke_flag == -1)
		    ug.statsection[ct2].files_up_day -= nuke_flag * q_ptr->day_files;
		else
		    ug.statsection[ct2].files_up_day = 0;

		/* Handle BYTES UP (DAY) */
		if (ug.statsection[ct2].bytes_up_day > (q_ptr->bytes / 1024U) || nuke_flag == -1)
		    ug.statsection[ct2].bytes_up_day -= nuke_flag * (q_ptr->bytes / 1024U);
		else
		    ug.statsection[ct2].bytes_up_day = 0U;

		/* Handle SECONDS UP (DAY) */
		if ((ug.statsection[ct2].seconds_up_day > avg_sec || nuke_flag == -1) && avg_sec)
		    ug.statsection[ct2].seconds_up_day -= nuke_flag * avg_sec;
		else
		    ug.statsection[ct2].seconds_up_day = 0L;
	    }

	    /* day if */
 /**** Month mod ****/
	    if ( /* q_ptr->mtime >= monthstart() */ q_ptr->month_files > 0 &&
		((ug.statsection[ct2].files_up_month > 0 && ug.statsection[ct2].bytes_up_month > 0) || nuke_flag == -1)) {
		if (ug.statsection[ct2].files_up_month > 0)
		    avg_sec = (time_t) (ug.statsection[ct2].seconds_up_month / ug.statsection[ct2].files_up_month);
		else
		    avg_sec = 0;
		if (avg_sec < 0)
		    avg_sec = 0;

		/* Handle FILES UP (MONTH) */
		if (ug.statsection[ct2].files_up_month > q_ptr->month_files || nuke_flag == -1)
		    ug.statsection[ct2].files_up_month -= nuke_flag * q_ptr->month_files;
		else
		    ug.statsection[ct2].files_up_month = 0;

		/* Handle BYTES UP (MONTH) */
		if (ug.statsection[ct2].bytes_up_month > (q_ptr->bytes / 1024U) || nuke_flag == -1)
		    ug.statsection[ct2].bytes_up_month -= nuke_flag * (q_ptr->bytes / 1024U);
		else
		    ug.statsection[ct2].bytes_up_month = 0U;

		/* Handle SECONDS UP (MONTH) */
		if ((ug.statsection[ct2].seconds_up_month > avg_sec || nuke_flag == -1) && avg_sec)
		    ug.statsection[ct2].seconds_up_month -= nuke_flag * avg_sec;
		else
		    ug.statsection[ct2].seconds_up_month = 0L;
	    }			/* month if */
	}			/* ct2 if */
	update_user(ug);
    }				/* for loop */
/* End of update_nukees() */
}

/***************************************************************************
	NUKE_COOKIE_FMT
****************************************************************************/
char *nuke_cookie_fmt(char *inbuf, char *outbuf)
{
    char *outptr;
    char *inptr;
    int x = 0;
    struct aclmember *entry = NULL;

    snprintf(outbuf, MAXPATHLEN, "%s", inbuf);
    inptr = strrchr(inbuf, '/');
    outptr = strrchr(outbuf, '/');
    if (!inptr || !outptr)
	return outbuf;
    inptr++;
    outptr++;
    if (getaclentry("nukedir_style", &entry) && ARG0) {
	char *outend = outbuf + MAXPATHLEN - 1;
	while (ARG0[x] != '\0' && outptr < outend) {
	    if (ARG0[x] != '%')
		*outptr++ = ARG0[x];
	    else {
		switch (ARG0[++x]) {
		case 'N':
		    while (*inptr && outptr < outend)
			*outptr++ = *inptr++;
		    break;
		case '%':
		    *outptr++ = '%';
		    break;
		default:
		    *outptr++ = '%';
		    if (outptr < outend)
			*outptr++ = '?';
		    break;
		}
	    }
	    x++;
	}
	*outptr = (char) 0;
    }
    return outbuf;
}

char *nukesubdir_cookie_fmt(char *outbuf, char *username, char *message)
{
    int x = 0;
    struct aclmember *entry = NULL;
    char *outptr = outbuf;

    char *format = "by %U - %M";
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
    return outbuf;
}

/*-------------------------------------------------------------------------*/
/****************************************************************************
	FREE_NUKE_QUEUE()
****************************************************************************/
void free_nuke_queue(void)
{
    nuke_queue = nuke_queue_head;
    while (nuke_queue_head != NULL) {
	nuke_queue_head = nuke_queue->next;
	free(nuke_queue);
	nuke_queue = nuke_queue_head;
    }
    nuke_queue_head = NULL;
}

/*------------------------------------------------------------------------*/
