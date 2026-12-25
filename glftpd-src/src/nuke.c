#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <extensions.h>
#include <flagdefs.h>
#include <dirlog.h>

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <ctype.h>


struct nuke_queue {
    char nukee[24];
    unsigned long long bytes;
    unsigned int files;         /* number of all files uploaded     */
    unsigned int day_files;     /* number of daily uploaded files   */
    unsigned int week_files;    /* number of weekly uploaded files  */
    unsigned int month_files;   /* number lf monthly uploaded files */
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



static int multiplier = 1;
static int numnukees;
static int nukefiles;
static long nukebytes;

int nuke_flag = 0;              /* 1=nuke -1=unnuke */
static int msgcode;
static int section = 0;
static char namebuf[MAXPATHLEN];
//static char filebuf[MAXPATHLEN];
/***************************************************************************
  NUKE
  Nuke command...
  USAGE: SITE NUKE <directory> <#times> <message>
***************************************************************************/

int nuke_empty_dir(char *dirname, char *message, int del)
{
    struct aclmember *entry = NULL;
    unsigned long long amnt = 0;
    unsigned long long nuke_credits = 0;
    int ct;
    float bytes;
    struct passwd *p;
    struct stat st;
    char nukee[24];
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN], workbuf3[MAXPATHLEN];

    if (!del) {
        /* check if there already is a NUKED dir like this one  */
        nuke_cookie_fmt(dirname, workbuf);
        /* check if to-nuke-dir is same as nuked-dirname (ie when nukedir_style = %N) */
        if (strcmp(dirname, workbuf)) {
            DIR *dirp;
            if ((dirp = opendir(workbuf))) {
                /* directory already exists */
                closedir(dirp);
                for (ct = 2; ct < 30000; ct++) {        /* find a different dirname */
                    gl_auto_check_sprintf(workbuf2, sizeof(workbuf2), "%s.%d", workbuf, ct);
                    if (mkdir(workbuf2, (mode_t) 0444) == 0)
                        break;
                }
                if (ct == 30000) {
                    stringreply(msgcode, 267, 1, workbuf);
                    /*lreply(msgcode, "!HThere already is a dir called %s, ABORTING!0", workbuf); */
                    return -1;
                }
                rmdir(workbuf2);
                gl_auto_check_strcpy(workbuf, workbuf2, sizeof(workbuf));
            }
        }
    }

    /* get the name of the nukee */
    stat(namebuf, &st);
    if ((p = get_pw_uid(st.st_uid)) == NULL)
        gl_auto_check_strcpy(nukee, ":UNKNOWN:", sizeof(nukee));
    else
        gl_auto_check_strcpy(nukee, p->pw_name, sizeof(nukee));

    if (del) {
        /*delete the dir and all in it */
        if (delete_files(dirname) != 0) {
            stringreply(msgcode, 262, 1);
            /*lreply(msgcode, "!HFAILED DELETING FILES!0"); */
            return -1;
        }
        if (rmdir(dirname) != 0) {      /* delete the nuked dir  */
            stringreply(msgcode, 263, 1);
            /*lreply(msgcode, "!HFAILED DELETING DIR!0"); */
            return -1;
        }
    } else {
        if (rename(dirname, workbuf) != 0) {
            int saved_errno = errno;
            lreply(msgcode, "!HFAILED RENAMING DIR (%s), ABORTING!0", strerror(saved_errno));
            errorlog("nuke_empty_dir: rename(%s, %s) failed: %s", dirname, workbuf, strerror(saved_errno));
            return -1;
        }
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

        gl_auto_check_sprintf(workbuf2, sizeof(workbuf2), "%s/NUKED %dx %s", workbuf, multiplier, workbuf3);
        mkdir(workbuf2, (mode_t) 0555);
        chmod(workbuf, S_IROTH | S_IXOTH | S_IRGRP | S_IXGRP | S_IRUSR | S_IXUSR);
    }

    dirlog_edit(dirname, NULL, 1);      /* change the dirlog */

    /* update the user_nuke stats */
    if (p && !lockload_userfile(nukee)) {
        /* get the empty_dir nuke penalty */
        entry = NULL;
        if (getaclentry("empty_nuke", &entry) && ARG0) {
            amnt = atol(ARG0);
            if (get_ulratio(&ug, namebuf, section)) {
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
        update_user(&ug);
    } else
        unlock_userfile(nukee);

    /* add the info to the nukelog  */
    trim(message);
    bytes = (float) (amnt / 1024.0);
    nukelog_update(uf.name, nukee, multiplier, bytes, namebuf, message);
    if (logging)
        log_wtmp("NUKE: \"%s\" \"%s\" \"%d\" \"%s\" \"%s %3.1f\"", namebuf, uf.name, multiplier, message, nukee, (float) (amnt));

    /* ouput the result of the nuke */
    stringreply(msgcode, 264, 1);
    /*lreply(msgcode, "!CEmpty DIR Nuke!0"); */
    stringreply(msgcode, 265, 1);
    /*lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
    stringreply(msgcode, 266, 1, nukee, bytes, (float) (nuke_credits / 1024.0));
    /*lreply(msgcode,"!gNukee: !G%-12.12s     !gPenalty: !G%5.1fMB      !gCredit Lost: !G%5.1fMB!0", nukee, bytes, (float) (nuke_credits / 1024.0)); */
    stringreply(msgcode, 265, 1);
    /*lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
    entry = NULL;
    botscript_exec("NUKE", dirname);
    return 0;
}

/******************************
fucntion: nuke_style0
delete all nuked directories
*******************************/

void nuke_style0(char *dirname, char *message)
{

    /* get nuke info's 
     * update the user_nuke stats and credits */
    update_nukees();

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0) {
        stringreply(msgcode, 262, 1);
        /*lreply(msgcode, "!HFAILED DELETING FILES!0"); */
        free_nuke_queue();
        return;
    }
    if (rmdir(dirname) != 0) {  /* delete the nuked dir  */
        stringreply(msgcode, 263, 1);
        /*lreply(msgcode, "!HFAILED DELETING DIR!0"); */
        free_nuke_queue();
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
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN], workbuf3[MAXPATHLEN];
    int ct;
    DIR *dirp;

    /* check if there already is a NUKED dir like this one */
    nuke_cookie_fmt(dirname, workbuf);
    /* check if to-nuke-dir is same as nuked-dirname (ie when nukedir_style = %N) */
    if (strcmp(dirname, workbuf)) {
        if ((dirp = opendir(workbuf))) {
            /* directory already exists */
            closedir(dirp);
            for (ct = 2; ct < 30000; ct++) {    /* find a different dirname */
                gl_auto_check_sprintf(workbuf2, sizeof(workbuf2), "%s.%d", workbuf, ct);
                if (mkdir(workbuf2, (mode_t) 0444) == 0)
                    break;
            }
            if (ct == 30000) {
                stringreply(msgcode, 267, 1, workbuf);
                /*lreply(msgcode, "!HThere already is a dir called %s, ABORTING!0", workbuf); */
                free_nuke_queue();
                return;
            }
            rmdir(workbuf2);
            gl_auto_check_strcpy(workbuf, workbuf2, sizeof(workbuf));
        }
    }

    /* get nuke info's update the user_nuke stats and credits  */
    update_nukees();

    /*delete the dir an all in it */
    if (delete_files(dirname) != 0) {
        stringreply(msgcode, 262, 1);
        /*lreply(msgcode, "!HFAILED DELETING FILES!0"); */
        free_nuke_queue();
        return;
    }

    if (rename(dirname, workbuf) != 0) {
        if (rmdir(dirname) != 0) {      /* delete the nuked dir because we could not rename */
            stringreply(msgcode, 263, 1);
            /*lreply(msgcode, "!HFAILED DELETING DIR!0"); */
            free_nuke_queue();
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

        gl_auto_check_sprintf(workbuf2, sizeof(workbuf2), "%s/NUKED %dx %s", workbuf, multiplier, workbuf3);
        mkdir(workbuf2, (mode_t) 0555);
        chmod(workbuf, S_IROTH | S_IXOTH | S_IRGRP | S_IXGRP | S_IRUSR | S_IXUSR);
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
int nuke_style2(char *dirname, char *message)
{
    char workbuf[MAXPATHLEN], workbuf2[MAXPATHLEN], workbuf3[MAXPATHLEN];
    int ct;
    DIR *dirp;

    /* check if there already is a NUKED dir like this one  */
    nuke_cookie_fmt(dirname, workbuf);
    /* check if to-nuke-dir is same as nuked-dirname (ie when nukedir_style = %N) */
    if (strcmp(dirname, workbuf)) {
        if ((dirp = opendir(workbuf))) {
            /* directory already exists */
            closedir(dirp);
            for (ct = 2; ct < 30000; ct++) {    /* find a different dirname */
                gl_auto_check_sprintf(workbuf2, sizeof(workbuf2), "%s.%d", workbuf, ct);
                if (mkdir(workbuf2, (mode_t) 0444) == 0)
                    break;
            }
            if (ct == 30000) {
                stringreply(msgcode, 267, 1, workbuf);
                /*lreply(msgcode, "!HThere already is a dir called %s, ABORTING!0", workbuf); */
                free_nuke_queue();
                return -1;
            }
            rmdir(workbuf2);
            gl_auto_check_strcpy(workbuf, workbuf2, sizeof(workbuf));
        }
    }

    if (rename(dirname, workbuf) != 0) {
        /* preserve mode must never delete data when rename fails */
        int saved_errno = errno;
        lreply(msgcode, "!HFAILED RENAMING DIR (%s), ABORTING!0", strerror(saved_errno));
        errorlog("nuke_style2: rename(%s, %s) failed: %s", dirname, workbuf, strerror(saved_errno));
        free_nuke_queue();
        return -1;
    }

    /* get nuke info's update the user_nuke stats and credits */
    update_nukees();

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

    gl_auto_check_sprintf(workbuf2, sizeof(workbuf2), "%s/NUKED %dx %s", workbuf, multiplier, workbuf3);
    mkdir(workbuf2, (mode_t) 0555);
    chmod(workbuf, S_IROTH | S_IXOTH | S_IRGRP | S_IXGRP | S_IRUSR | S_IXUSR);

    /* change the dirlog */
    dirlog_edit(dirname, NULL, 1);

    /* add the info to the nukelog  */
    add_nukelog(message);

    /* output the result */
    output_result();

    /* free the mem. space taken by the nuke_queue struct */
    free_nuke_queue();
    return 0;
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
    if (st == NULL)             /* GL-52: malloc NULL-check */
        return 0;
    dirp = opendir(dirname);
    if (dirp == NULL)
        return 0;
    while ((dn = readdir(dirp))) {
        if (strcmp(dn->d_name, ".") != 0 && strcmp(dn->d_name, "..") != 0) {
            snprintf(filebuf, sizeof(filebuf), "%s/%s", dirname, dn->d_name);   /* we dont need \0 ? */
            if (lstat(filebuf, st) != 0) {  /* lstat: do not follow/recurse into symlinks */
                closedir(dirp); /* this should never happen */
                return total;
            }
            if (!S_ISLNK(st->st_mode)) {
                if (S_ISDIR(st->st_mode))       /* recurse subdirectories */
                    total += get_total_dir_size(filebuf);
                else {          /* files */
                    int discount_file = 0;
                    struct aclmember *entry = NULL;
                    while (getaclentry("ignore_type", &entry) && !discount_file) {
                        for (int ct = 0; ct < MAXARGS && entry->arg[ct] && !discount_file; ++ct) {
                            if (match(dn->d_name, entry->arg[ct]))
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

    if ((p = (struct passwd *) get_pw_uid(st->st_uid)) == NULL)
        strcpy(temp_name, ":UNKNOWN:");
    else
        gl_auto_check_strcpy(temp_name, p->pw_name, sizeof(temp_name));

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
        nuke_queue_head = (struct nuke_queue *) calloc(1, sizeof(struct nuke_queue));
        nuke_queue = nuke_queue_head;
    } else {
        nuke_queue->next = (struct nuke_queue *) calloc(1, sizeof(struct nuke_queue));
        nuke_queue = nuke_queue->next;
    }
    if (nuke_queue == NULL)     /* GL-52: malloc NULL-check (both branches above) */
        return;
    nuke_queue->next = NULL;
    gl_auto_check_strcpy(nuke_queue->nukee, temp_name, sizeof(nuke_queue->nukee));
    nuke_queue->bytes = (unsigned long long) st->st_size;
    nuke_queue->files = 1;
    if (st->st_mtime >= daystart())
        nuke_queue->day_files = 1;
    if (st->st_mtime >= weekstart())
        nuke_queue->week_files = 1;
    if (st->st_mtime >= monthstart())
        nuke_queue->month_files = 1;

    /* Handle ratio, need only one time because it depens on the user ratio on that section */
    if (p && !load_userfile(nuke_queue->nukee)) {       /* Just load user file to ug */
        /* get section by path and then ratio */
        nuke_queue->ratio = get_ulratio(&ug, namebuf, get_section(namebuf));
    } else
        nuke_queue->ratio = 0;  /* if it cant load userfile, ratio is 0... */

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
            snprintf(filebuf, sizeof(filebuf), "%s/%s", dirname, dn->d_name);   /* we dont need \0 ? */
            if (lstat(filebuf, &st) != 0) {
                closedir(dirp); /* this should never happen */
                return 1;
            }
            if (S_ISLNK(st.st_mode)) {  /* symlink: leaf, unlink the link itself, never follow */
                if (unlink(filebuf) != 0) {
                    closedir(dirp);
                    return 1;
                }
            } else if (S_ISDIR(st.st_mode)) {   /* recurse subdirectories */
                delete_files(filebuf);
                if (rmdir(filebuf) != 0) {
                    closedir(dirp);
                    return 1;
                }
            } else {            /* files */
                if (unlink(filebuf) != 0) {
                    closedir(dirp);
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
    char bytesbuf[24];
    float cred = 0;


    if (nuke_flag == 1) {
        stringreply(msgcode, 268, 1);
        /*lreply(msgcode, "!CNuke Completed.!0"); */
    } else {
        stringreply(msgcode, 282, 1);
        /*lreply(msgcode, "!CUnNUKE Completed.!0"); */
    }

    stringreply(msgcode, 265, 1);
    /*lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
    commafmt(bytesbuf, 24, nukebytes);
    if (nuke_flag == 1) {
        stringreply(msgcode, 269, 1, numnukees, nukefiles, bytesbuf);
        /*lreply(msgcode, "!gNukee(s): !G%-3d       !gFiles: !G%-5d       !gTotal bytes: !G%-s!0", numnukees, nuked, bytesbuf); */
    } else {
        stringreply(msgcode, 283, 1, numnukees, nukefiles, bytesbuf);
        /*lreply(msgcode, "!gUser(s): !G%-4d       !gFiles: !G%-5d       !gTotal bytes: !G%-s!0", numnukees, nuked, bytesbuf); */
    }

    stringreply(msgcode, 265, 1);
    /*lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
    for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
        cred = 0;
        if (q_ptr->ratio && multiplier)
            cred = (q_ptr->bytes / 1048576.0) * (q_ptr->ratio + multiplier - 1);
        if (nuke_flag == 1) {
            stringreply(msgcode, 270, 1, q_ptr->nukee, (float) (q_ptr->bytes / 1048576.0), cred);
            /*lreply(msgcode,"!gNukee: !G%-12.12s !gBytes: !G%5.1fMB     !gCredit Lost: !G%5.1fMB!0", q_ptr->nukee, (float) (q_ptr->bytes / 1048576.0), cred); */
        } else {
            stringreply(msgcode, 284, 1, q_ptr->nukee, (float) (q_ptr->bytes / 1048576.0), cred);
            /*lreply(msgcode,"!gUser: !G%-13.13s !gBytes: !G%5.1fMB     !gCredit Gain: !G%5.1fMB!0", q_ptr->nukee, (float) (q_ptr->bytes / 1048576.0), cred); */
        }
    }
    stringreply(msgcode, 265, 1);
    /*lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
    botscript_exec((nuke_flag == 1) ? "NUKE" : "UNNUKE", namebuf);
    return 0;
}

int add_nukelog(char *message)
{
    struct nuke_queue *q_ptr;
    float bytes;
    char msglog[MAXPATHLEN];
    char tmpstring[1024];

    if (logging) {
        if (nuke_flag == 1) {   /* nuke */
            gl_trunc_sprintf(msglog, sizeof(msglog), "NUKE: \"%s\" \"%s\" \"%d\" \"%s\"", namebuf, uf.name, multiplier, message);
        } else {                /* unnuke */
            gl_trunc_sprintf(msglog, sizeof(msglog), "UNNUKE: \"%s\" \"%s\" \"%d\" \"%s\"", namebuf, uf.name, multiplier, message);
        }
    }

    /* Add line(s) to nukelog */
    for (q_ptr = nuke_queue_head; q_ptr != NULL; q_ptr = q_ptr->next) {
        trim(message);
        bytes = (float) (q_ptr->bytes / 1048576.0);
        if (nuke_flag == 1) {   /* nuke */
            nukelog_update(uf.name, q_ptr->nukee, multiplier, (float) bytes, namebuf, message);
        } else {                /* unnuke */
            nukelog_edit(namebuf, uf.name, message);
        }
        if (logging) {
            snprintf(tmpstring, sizeof(tmpstring), " \"%s %3.1f\"", q_ptr->nukee, (float) (bytes * 1024));
            gl_trunc_strcat(msglog, tmpstring, sizeof(msglog));
        }
    }

    if (logging)
        log_wtmp("%s", msglog);
    return 0;
}

int nuke(int msgc, char *args)
{
    char *tokptr;
    char nukedir[MAXPATHLEN], message[BUFSIZ] = "\0";
    DIR *dirf;
    int ct, style = 2, i;
    unsigned long long size_limit = 50000L;
    struct aclmember *entry = NULL;
    struct stat linkcheck, st;
    uid_t oldid = geteuid();

    /* Initialize variables */
    section = 0;
    numnukees = 0;
    nukefiles = 0;
    nukebytes = 0L;
    msgcode = msgc;

    nuke_flag = 1;              /* Nuke */

    /* Get dir to nuke & count bytes */
    if ((tokptr = strchr(args, '{')) != NULL) { /* get dir out of {} */
        tokptr++;
        for (ct = 0; ct < MAXPATHLEN - 1; ct++) {
            if (tokptr[ct] == '}' || tokptr[ct] == '\0')    /* GL-57: stop at end-of-string, not only '}' */
                break;
            args++;
            nukedir[ct] = tokptr[ct];
        }
        nukedir[ct] = '\0';    /* GL-57: terminate at ct (was ct+1: off-by-one / OOB) */
        tokptr = strtok(args, " ");
        if (nukedir[0] == '\0') {
            stringreply(msgcode, 271, 0);
            /*reply(msgcode, "!GDirectory not specified!0"); */
            return 1;
        }
    } else {
        tokptr = strtok(args, " ");
        if (!tokptr) {
            stringreply(msgcode, 271, 0);
            /*reply(msgcode, "!GDirectory not specified!0"); */
            return 1;
        }
        gl_auto_check_strcpy(nukedir, tokptr, sizeof(nukedir));
    }

    /* Get nuke multiplier */
    tokptr = strtok(NULL, " ");
    if (tokptr) {
        for (i = 0; tokptr[i]; ++i)
            if (strchr("0123456789", tokptr[i]) == NULL) {
                stringreply(msgcode, 598, 0);
                /*reply(msgcode, "The nuke multiplier must be a number."); */
                return 1;
            }
        {
            char *endp = NULL;
            unsigned long long ulm;
            errno = 0;
            ulm = strtoull(tokptr, &endp, 10);
            if (errno == ERANGE || endp == tokptr || *endp != '\0' || ulm > (unsigned long long) INT_MAX) {
                stringreply(msgcode, 272, 0);
                /*reply(msgcode, "!HInvalid Nuke Factor.!0"); */
                return 1;
            }
            multiplier = (int) ulm;
        }
        entry = NULL;
        if (getaclentry("multiplier_max", &entry) && ARG0) {
            if (multiplier > atoi(ARG0) || multiplier < 0) {
                stringreply(msgcode, 272, 0);
                /*reply(msgcode, "!HInvalid Nuke Factor.!0"); */
                return 1;
            }
        }
    } else {
        stringreply(msgcode, 273, 0);
        /*reply(msgcode, "!HFactor required.  Type !DSITE NUKE !Hfor help.!0"); */
        return 1;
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
        stringreply(msgcode, 274, 0);
        /*reply(msgcode, "!HPlease include a message describing why you nuked this release!!!0"); */
        return 1;
    }
    if (strlen(message) > 128) {
        stringreply(msgcode, 275, 0);
        /*reply(msgcode, "!HMessage cannot be longer than 128 characters.  Type !DSITE NUKE!H for help.!0"); */
        return 1;
    }
#ifdef S_ISLNK
    if (lstat(nukedir, &linkcheck) == 0) {
        if (S_ISLNK(linkcheck.st_mode)) {       /* it's a symlink, so don't allow to nuke */
            stringreply(msgcode, 277, 0, nukedir);
            /*reply(msgcode, "%s: You are not allowed to nuke symlinks.", nukedir); */
            return 1;
        }
    }
#endif

    /* Traverse directory, nuking files and other directories and accumulating
     * number of credits to remove from user... */
    gl_real_path(nukedir, namebuf, 1);

    if (!strcmp(namebuf, "/") || !strcmp(namebuf, "/site")) {
        stringreply(msgcode, 276, 0, nukedir);
        /*reply(msgcode, "%s: You are not allowed to nuke in this path.", nukedir); */
        return 1;
    }

    if (!rights_check("nuke", namebuf, 2)) {
        stringreply(msgcode, 276, 0, nukedir);
        /*reply(msgcode, "%s: You are not allowed to nuke in this path.", nukedir); */
        return 1;
    }

    if (!check_gpath(namebuf) || !check_home(namebuf)) {
        stringreply(msgcode, 512, 0, nukedir);
        /*reply(msgcode, "%s: Private Path - Permission Denied.", nukedir); */
        return 1;
    }

    if (stat(namebuf, &st) != 0) {
        stringreply(msgcode, 278, 0, nukedir);
        /*reply(msgcode, "!C%s!H: Invalid directory.!0", nukedir); */
        return 1;
    }

    entry = NULL;
    if (getaclentry("nukedir_style", &entry) && ARG1) {
        style = atoi(ARG1);
        if (ARG2)
            size_limit = atol(ARG2);
    }

    delay_signaling();
    seteuid(0);

    dirf = opendir(namebuf);
    if (!dirf) {
        stringreply(msgcode, 279, 0, nukedir);
        /*reply(msgcode, "!C%s!H: failed to open directory.!0", nukedir); */
        seteuid(oldid);
        enable_signaling();
        return 1;
    }
    closedir(dirf);

    /* We will be filling the nukee queue now...  */
    if (get_total_dir_size(namebuf) <= size_limit) {
        /* The total nuke size was less than the min nuke_dir amount 
         * so we will do an empty nuke */
        int nrc = nuke_empty_dir(namebuf, message, (style == 3) ? 0 : 1);
        free_nuke_queue();
        seteuid(oldid);
        enable_signaling();
        if (nrc != 0) {
            reply(msgcode, "!HNuke aborted.!0");
            return 1;
        }
        stringreply(msgcode, 7, 0);
        /*reply(msgcode, "!HCommand Successful.!0"); */
        return 0;
    }

    /* Done, its nuke time ! */
    if (style == 0)             /* 0 = delete all nuked directories */
        nuke_style0(namebuf, message);
    if (style == 1)             /* 1 = delete files, keep directories */
        nuke_style1(namebuf, message);
    if (style == 2 || style == 3) {     /* 2 = keep files and directories */
        if (nuke_style2(namebuf, message) != 0) {
            seteuid(oldid);
            enable_signaling();
            reply(msgcode, "!HNuke aborted.!0");
            return 1;
        }
    }

    seteuid(oldid);
    enable_signaling();
    connection_nuked = 1;
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
    return 0;
}


int unnuke(int msgc, char *args)
{
    char *tokptr, tempbuf[MAXPATHLEN + 1], nukedir[MAXPATHLEN + 1];
    char message[BUFSIZ] = "\0", workbuf[MAXPATHLEN];
    DIR *dirf;
    struct dirent *dn;
    struct stat st;
    int ct;
    unsigned long long size_limit = 50000;
    struct aclmember *entry = NULL;
    uid_t oldid = geteuid();

    numnukees = 0;
    nukefiles = 0;
    nukebytes = 0L;
    nuke_flag = -1;             /* -1 = unnuke */
    msgcode = msgc;
    multiplier = 1;

    /* Get dir to unnuke */
    if ((tokptr = strchr(args, '{')) != NULL) { /* get dir out of {} */
        tokptr++;
        for (ct = 0; ct < MAXPATHLEN - 1; ct++) {
            if (tokptr[ct] == '}' || tokptr[ct] == '\0')    /* GL-57: stop at end-of-string, not only '}' */
                break;
            args++;
            nukedir[ct] = tokptr[ct];
        }
        nukedir[ct] = '\0';    /* GL-57: terminate at ct (was ct+1: off-by-one / OOB) */
        tokptr = strtok(args, " ");
        if (nukedir[0] == '\0') {
            stringreply(msgcode, 271, 0);
            /*reply(msgcode, "!GDirectory not specified!0"); */
            return 1;
        }
    } else {
        tokptr = strtok(args, " ");
        if (!tokptr) {
            stringreply(msgcode, 271, 0);
            /*reply(msgcode, "!GDirectory not specified!0"); */
            return 1;
        }
        gl_auto_check_strcpy(nukedir, tokptr, sizeof(nukedir));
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
        stringreply(msgcode, 599, 0);
        /*reply(msgcode, "!HMessage cannot be longer than 128 characters.  Type !DSITE UNNUKE!H for help.!0"); */
        return 1;
    }

    if (getaclentry("nukedir_style", &entry) && ARG1) {
        if (atoi(ARG1) < 2) {
            stringreply(msgcode, 280, 0);
            /*reply(msgcode, "!HSystem isn't configured to support the UNNUKE command.!0"); */
            return 1;
        }
        if (ARG2)
            size_limit = atol(ARG2);
    }

    /*
     * Traverse directory, unnuking files and other directories and accumulating
     * number of credits to add back to user...
     */
    gl_real_path(nukedir, namebuf, 1);

    if (!strcmp(namebuf, "/") || !strcmp(namebuf, "/site")) {
        stringreply(msgcode, 226, 0, nukedir);
        /*reply(msgcode, "%s: You are not allowed to unnuke in this path.", nukedir); */
        return 1;
    }

    if (!rights_check("unnuke", namebuf, 2)) {
        stringreply(msgcode, 226, 0, nukedir);
        /*reply(msgcode, "%s: You are not allowed to unnuke in this path.", nukedir); */
        return 1;
    }

    /* confine to the caller's authorized tree, mirroring nuke() at nuke.c:756;
     * without this an out-of-home symlink can steer the root-euid unnuke
     * (rename/chmod 0777) outside the caller's home. */
    if (!check_gpath(namebuf) || !check_home(namebuf)) {
        stringreply(msgcode, 512, 0, nukedir);
        return 1;
    }

    delay_signaling();
    seteuid(0);

    nuke_cookie_fmt(namebuf, tempbuf);
    /* if namebuf == tempbuf (nukedir_style = %N) we just continue, otherwise we need
     * to check if namebuf does not exist already and if tempbuf doesn't either,
     * loop over ct=2..30000 possible tempbuf.ct nuked dirs and namebuf.ct dest dirs
     */
    if (strcmp(namebuf, tempbuf)) {
        /* check if we have a nuked dir first */
        if (!(dirf = opendir(tempbuf))) {
            for (ct = 2; ct < 30000; ct++) {
                gl_auto_check_sprintf(workbuf, sizeof(workbuf), "%s.%d", tempbuf, ct);
                if ((dirf = opendir(workbuf))) {
                    /* found nuked dir with num after */
                    closedir(dirf);
                    break;
                }
            }
            if (ct == 30000) {
                stringreply(msgcode, 281, 0, nukedir);
                /*reply(msgcode, "!C%s!H: This directory was not nuked.!0", nukedir); */
                seteuid(oldid);
                enable_signaling();
                return 1;
            }
            gl_auto_check_strcpy(tempbuf, workbuf, sizeof(tempbuf));
        } else
            closedir(dirf);

        /* check if we can rename to an unnuked one */
        if ((dirf = opendir(namebuf))) {
            closedir(dirf);
            for (ct = 2; ct < 30000; ct++) {
                gl_auto_check_sprintf(workbuf, sizeof(workbuf), "%s.%d", namebuf, ct);
                if (!(dirf = opendir(workbuf))) {
                    /* found free unnuked dir with num after */
                    break;
                } else
                    closedir(dirf);
            }
            if (ct == 30000) {
                stringreply(msgcode, 281, 0, nukedir);
                /*reply(msgcode, "!C%s!H: This directory was not nuked.!0", nukedir); */
                seteuid(oldid);
                enable_signaling();
                return 1;
            }
            gl_auto_check_strcpy(namebuf, workbuf, sizeof(namebuf));
        }
    }
    if (rename(tempbuf, namebuf) != 0) {
        stringreply(msgcode, 281, 0, nukedir);
        /*reply(msgcode, "!C%s!H: This directory was not nuked.!0", nukedir); */
        seteuid(oldid);
        enable_signaling();
        return 1;
    }

    chmod(namebuf, 0777);
    dirlog_edit(namebuf, NULL, 2);

    dirf = opendir(namebuf);
    while (dirf && (dn = readdir(dirf))) {      /* GL-52: guard NULL dirf; get multiplier from nukedir */
        if (strncmp(dn->d_name, "NUKED ", 6) != 0)
            continue;
        ct = 0;
        while (dn->d_name[ct + 6] != '\0' && dn->d_name[ct + 6] != 'x' && (size_t) ct < sizeof(workbuf) - 1) {
            workbuf[ct] = dn->d_name[ct + 6];
            ++ct;
        }
        workbuf[ct] = '\0';
        if (dn->d_name[ct + 6] == 'x' && ct > 0) {
            /* unlinkat(AT_REMOVEDIR) never follows symlinks and only acts on
             * directories, eliminating the lstat->rmdir TOCTOU window. */
            if (unlinkat(dirfd(dirf), dn->d_name, AT_REMOVEDIR) == 0 ||
                errno == ENOTEMPTY || errno == EEXIST) {
                multiplier = atoi(workbuf);
                break;
            }
        }
    }
    if (dirf)                   /* GL-52: opendir may have failed */
        closedir(dirf);

    if (get_total_dir_size(namebuf) <= size_limit) {
        unsigned long long amnt = 0, nuke_credits = 0;
        struct passwd *p;
        char nukee[24];
        /* get the name of the nukee */
        stat(namebuf, &st);
        if ((p = get_pw_uid(st.st_uid)) == NULL)
            gl_auto_check_strcpy(nukee, ":UNKNOWN:", sizeof(nukee));
        else
            gl_auto_check_strcpy(nukee, p->pw_name, sizeof(nukee));

        /* update the user_nuke stats */
        if (p && !lockload_userfile(nukee)) {
            /* get the empty_dir nuke penalty */
            entry = NULL;
            if (getaclentry("empty_nuke", &entry) && ARG0) {
                amnt = atol(ARG0);
                if (get_ulratio(&ug, namebuf, section)) {
                    /* remove credits from the nukee */
                    nuke_credits = amnt * multiplier;
                    ct = get_credit_section(namebuf);
                    ug.statsection[ct].credits += nuke_credits;
                }
            }

            /* update stats */
            if (ug.statsection[section].times_nuked > 0)
                ug.statsection[section].times_nuked--;
            if (ug.statsection[section].bytes_nuked <= (unsigned long long) (amnt / 1024U))
                ug.statsection[section].bytes_nuked = 0;
            else
                ug.statsection[section].bytes_nuked -= (unsigned long long) (amnt / 1024U);
            update_user(&ug);
        } else
            unlock_userfile(nukee);

        /* add the info to the nukelog  */
        trim(message);
        nukelog_edit(namebuf, uf.name, message);
        if (logging)
            log_wtmp("UNNUKE: \"%s\" \"%s\" \"%d\" \"%s\" \"%s %3.1f\"", namebuf, uf.name, multiplier, message, nukee, (float) (amnt));

        /* ouput the result of the nuke */
        stringreply(msgcode, 327, 1);
        /*lreply(msgcode, "!CEmpty DIR Unnuke!0"); */
        stringreply(msgcode, 265, 1);
        /*lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
        stringreply(msgcode, 328, 1, nukee, (float) (amnt / 1024.0), (float) (nuke_credits / 1024.0));
        /*lreply(msgcode,"!gUser: !G%-12.12s     !gPenalty: !G%5.1fMB      !gCredit Gained: !G%5.1fMB!0", nukee, bytes, (float) (nuke_credits / 1024.0)); */
        stringreply(msgcode, 265, 1);
        /*lreply(msgcode, "!E-------------------------------------------------------------------------!0"); */
        entry = NULL;
        botscript_exec("UNNUKE", namebuf);

    } else {
        update_nukees();

        /* add the info to the nukelog  */
        add_nukelog(message);

        /* output the result */
        output_result();

        /* free the mem. space taken by the nuke_queue struct */
        free_nuke_queue();
    }

    seteuid(oldid);
    enable_signaling();
    connection_nuked = 1;
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
    return 0;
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
        numnukees++;
        nukebytes += q_ptr->bytes;      /* whats that ? */

        /* If its :UNKNOWN: theres no one to take credits /update stats from. */
        if (strcmp(q_ptr->nukee, ":UNKNOWN:") == 0)
            continue;

        /* Some sanity checks... */
        if (q_ptr->bytes == 0)
            continue;

        /* I hope u aint anonymous, eh ? */
        if (lockload_userfile(q_ptr->nukee) || has_type(ug.flags, _ANONYMOUS_)) {
            /* shit, u are! */
            unlock_userfile(q_ptr->nukee);      /* close the userfile */
            continue;
        }

        ct2 = get_credit_section(namebuf);
        if (multiplier && q_ptr->ratio != 0) {
            ug.statsection[ct2].credits -= nuke_flag * (unsigned long long) ((q_ptr->bytes / 1024U) * (q_ptr->ratio + multiplier - 1));
        }

        if (nuke_flag == 1)
            ug.statsection[ct2].last_nuked = time(NULL);
        if (nuke_flag == -1) {
            if (ug.statsection[ct2].times_nuked > 0)
                ug.statsection[ct2].times_nuked--;
        } else {
            ug.statsection[ct2].times_nuked += (unsigned int) nuke_flag;
        }
        if (nuke_flag == -1 && ug.statsection[ct2].bytes_nuked < (unsigned long long) (q_ptr->bytes / 1048576U))
            ug.statsection[ct2].bytes_nuked = 0;
        else
            ug.statsection[ct2].bytes_nuked += nuke_flag * (unsigned long long) (q_ptr->bytes / 1048576U);

        if (!rights_check_ug("nostats", namebuf, 1)) {
            ct2 = get_section(namebuf);
            section = ct2;      /* Nuke stats */

                        /**** alltime mod ****/
            if (ug.statsection[ct2].files_up > 0 || nuke_flag == -1) {
                if (ug.statsection[ct2].files_up > 0)
                    avg_sec = (time_t) (ug.statsection[ct2].seconds_up / ug.statsection[ct2].files_up);
                else
                    avg_sec = 0;
                if (avg_sec < 0)
                    avg_sec = 0;

                /* Handle FILES UP */
                if (ug.statsection[ct2].files_up > q_ptr->files || nuke_flag == -1)     /* or unnuke */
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
            }                   /* month if */
        }                       /* ct2 if */
        update_user(&ug);
    }                           /* for loop */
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

    gl_trunc_strcpy(outbuf, inbuf, MAXPATHLEN);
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
