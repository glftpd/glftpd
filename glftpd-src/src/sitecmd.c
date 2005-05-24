#include <config.h>
#include <userfile.h>
#include <extensions.h>
#include <pwd.h>
#include <group.h>
#include <flagdefs.h>
#include <dirlog.h>

#include <stdio.h>
#include <errno.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <stdarg.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>

struct Symbol {
    char names[24];
    char group[15];
    unsigned long bytes;
    int files;
};

extern FILE *glftpd_tokenize_popen(const char *command, int count, ...);
extern int ftpd_pclose(FILE * iop);
extern void reply(int n, char *fmt, ...);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern char *getuser(uid_t uid);
extern int match(char *s, char *p);
extern struct aclcookie *getacookie(char *keyword, struct aclcookie **next);
extern void cookiefmt(int msgcode, char *inbuf, char *outbuf, struct stat *st);
extern char *getgroup(gid_t gid);
extern void lreply(int n, char *fmt, ...);
extern int isuser(char *checkname);
extern size_t commafmt(char *buf, int bufsize, unsigned long N);
extern int load_userfile(char *username);
extern int lockload_userfile(char *username);
extern void unlock_userfile(char *username);
extern char *trim(char *str);
extern int has_type(char *flags, int type);
extern void sysoplog(char *fmt, ...);
extern int show_text(int msgcode, char *fmt, ...);
extern int delay_signaling();
extern int enable_signaling();
extern void perror_reply(int code, char *string);
extern char *gl_real_path(char *pathname, char *result, int sresolv);
extern int rights_check(char *right, char *name, int strip);
extern void log_wtmp(char *line, ...);
extern int show_file(int msgcode, char *showname);
extern struct gl_group *getgroupid(int gid);
extern int flag_type(char x);
extern int has_access(char *, int, int, struct aclmember *);
extern int isingroup(char *whichgrp);
extern int load_groupfile(char *groupname);
extern int isgroup(char *whichgrp, char check_private, char check_priv_restrict, int check_case);
extern void show_help(int msgcode, char *fmt, ...);

extern struct gr_file_entry *__grf_head;
extern struct cookie_struct cc;
extern char datapath[MAXPATHLEN];
extern uid_t userid;
extern int logged_in;
extern struct cookie_struct cc;
extern int logging;
extern int SECTION, CSECTION;

int send_msg(int msgcode, char *msgstr, int send_reply);
int wipedir(int recurse, char *dirname);

void display_flags(char *username)
{
    int isme = 0;
    struct UF user;

    init_user(&user);

    if (strcmp(username, uf.name) != 0) {
	if (!isuser(username)) {
	    stringreply(200, 251, 0);
	    /*reply(200, "!GInvalid User.!0"); */
	    return;
	}
    }
    if (load_userfile(username)) {
	stringreply(200, 370, 0, username);
	/*reply(200, "Unable to load user file"); */
	return;
    }
    if (is_gadmin_of(&uf, &ug, 0) == 0) {	/* uf is a gadmin, but not of ug */
	stringreply(200, 252, 0, uf.group_user[0]);
	/*reply(200, "User is not in group %s", uf.group_user[0]); */
	return;
    }


    copy_user(&user, &uf);
    if (strcmp(username, uf.name) == 0)
	isme = 1;
    copy_user(&uf, &ug);

    show_text(200, "flags.txt");
    stringreply(200, 7, 0);
    /*reply(200, "!HCommand successful.!0"); */

    if (!isme)
	copy_user(&uf, &user);

    clear_user_struct(&user);
}

/*char *strrev (char *str)
{
  char *p1, *p2;

  if (!str || !*str)
    return str;

  for (p1 = str, p2 = str + strlen (str) - 1; p2 > p1; ++p1, --p2)
    {
      *p1 ^= *p2;
      *p2 ^= *p1;
      *p1 ^= *p2;
    }
  return str;
}
*/

static int Compare(struct Symbol *left, struct Symbol *right)
{
    if (left->bytes < right->bytes)
	return 1;
    if (left->bytes > right->bytes)
	return -1;
    if (left->bytes == right->bytes) {
	if (left->files > right->files)
	    return -1;
	else
	    return 1;
    }
    return 0;
}

void show_bytes(int msgcode, int maxlines)
{
    DIR *dirf;
    struct aclmember *entry = NULL;
    struct aclcookie *cookie = NULL;
    struct dirent *dn;
    struct stat st;
    char numbuf[64], line[255], user[24];
    unsigned long tot_percent = 0L;
    float tot_bytes = 0;
    int tot_files = 0, numnames = 0, ct, count, discount_file;
    struct Symbol uploader[maxlines];
    /*
     * Clear names!
     */
    for (ct = 0; ct < maxlines; ct++)
	uploader[ct].names[0] = '\0';

    dirf = opendir(".");
    if (!dirf)
	return;

    while (1) {
	discount_file = 0;
	dn = readdir(dirf);
	if (!dn)
	    break;

	stat(dn->d_name, &st);

	if (S_ISREG(st.st_mode)) {
	    entry = NULL;
	    while (getaclentry("ignore_type", &entry)) {
		for (ct = 0; ct < MAXARGS; ct++) {
		    if (entry->arg[ct] == NULL)
			break;
		    if (match(dn->d_name, entry->arg[ct]))
			discount_file++;
		}
	    }
	    if (discount_file)
		continue;
	    tot_files++;
	    tot_bytes += (float) st.st_size;

	    strncpy(user, (char *) getuser(st.st_uid), sizeof(user));
	    if (!isuser(user))
		continue;
	    else {
		for (ct = 0; ct < maxlines; ct++) {
		    if (strcmp(uploader[ct].names, user) == 0) {
			uploader[ct].bytes += (unsigned long) st.st_size;
			tot_percent += (unsigned long) st.st_size;
			uploader[ct].files++;
			ct = maxlines;
		    } else if (uploader[ct].names[0] == '\0') {
			uploader[ct].bytes = (unsigned long) st.st_size;
			tot_percent += (unsigned long) st.st_size;
			strcpy(uploader[ct].names, user);
			count = st.st_gid % 100;
			count = st.st_gid - count;
			strncpy(uploader[ct].group, (char *) getgroup(count), 15);
			uploader[ct].files = 1;
			numnames++;
			ct = maxlines;
		    }
		}
	    }
	}
    }
    (void) closedir(dirf);

    if (numnames == 0)
	return;
    if (!getacookie("show_totals.body", &cookie) && COOKIE)
	return;
    qsort(uploader, maxlines, sizeof(struct Symbol), (void *) Compare);
    cc.cookie_count = 0;
    sprintf(cc.cookie_temp9, "%lu", tot_percent);
    sprintf(cc.cookie_temp5, "%f", tot_bytes);
    commafmt(numbuf, 64, tot_bytes);
    strcpy(cc.cookie_temp1, numbuf);
    sprintf(cc.cookie_temp2, "%d", tot_files);
    show_text(msgcode, "show_totals.head");
    for (ct = 0; ct < maxlines; ct++) {
	if (uploader[ct].names[0] != '\0') {
	    cc.cookie_count++;
	    commafmt(numbuf, 64, uploader[ct].bytes);
	    sprintf(cc.cookie_temp3, "%lu", uploader[ct].bytes);
	    strcpy(cc.cookie_temp4, uploader[ct].names);
	    strcpy(cc.cookie_temp8, uploader[ct].group);
	    strcpy(cc.cookie_temp6, numbuf);
	    sprintf(cc.cookie_temp7, "%d", uploader[ct].files);
	    cookiefmt(msgcode, COOKIE, line, NULL);
	    lreply(msgcode, "%s", line);
	}
    }
    show_text(msgcode, "show_totals.foot");
    return;
}

int list_deleted_users(int msgcode)
{
    struct dirent *dn;
    DIR *dirf;
    char sendstr[80] = "!B!5 \0";
    char userpath[MAXPATHLEN], tempbuf[BUFSIZ];
    int on_item = 1, numusers = 0;

    snprintf(userpath, sizeof(userpath), "%s/users", datapath);
    dirf = opendir(userpath);
    if (!dirf)
	return numusers;

    while ((dn = readdir(dirf))) {
	if (load_userfile(dn->d_name))
	    continue;

	if (!has_type(ug.flags, _DELETED_))
	    continue;

	if (is_gadmin_of(&uf, &ug, 0) == 0)	/* uf is a gadmin, but not of ug */
	    continue;

	numusers++;
	sprintf(tempbuf, "%-11.11s ", ug.name);

	if (on_item < 6) {
	    strcat(sendstr, tempbuf);
	    on_item++;
	} else {
	    strcat(sendstr, tempbuf);
	    lreply(msgcode, "%s", sendstr);
	    memset(sendstr, '\0', sizeof(sendstr));
	    strcpy(sendstr, "!B!5 ");
	    on_item = 1;
	}
    }
    if (sendstr[6] != '\0') {
	while (strlen(sendstr) < 77)
	    strcat(sendstr, " ");
    }
    lreply(msgcode, "%s", sendstr);
    closedir(dirf);
    return (numusers);
}


void list_detail(int msgcode, char *args)
{
    struct stat st;
    struct dirent *dn;
    DIR *dirg;
    //sendstr can get easily over 80
    char sendstr[500], tempbuf[100], tempbuf2[100], userpath[MAXPATHLEN];
    char *tokptr, *groupname = NULL, args2[128];
    int numusers = 0, leech = 0, siteops = 0, gadmin = 0;
    int deleted = 0, namematch = 0, gp, found = 0, hidden;
    unsigned int files_up = 0;
    unsigned int files_down = 0;
    unsigned long uploaded = 0L, downloaded = 0L;
    struct UF uftemp;

    init_user(&uftemp);

    memset(sendstr, '\0', sizeof(sendstr));
    strncpy(args2, args, sizeof(args2));
    if ((tokptr = strtok(args2, " ")) != NULL) {
	if (tokptr[0] == '=') {
	    groupname = tokptr + 1;
	    if (!isgroup(groupname, 1, 1, 0)) {
		stringreply(msgcode, 323, 0, groupname);
		/*reply(msgcode, "Unable to find group: %s", groupname); */
		return;
	    }
	} else if (strcasecmp(tokptr, "help") == 0) {
	    show_help(msgcode, "site.users");
	    stringreply(msgcode, 7, 0);
	    return;
	}
    }

    if (tokptr[strlen(tokptr) - 1] == '*')
	namematch = strlen(tokptr) - 1;	/* how many characters to compare */
    stringreply(msgcode, 578, 1);
/*  lreply(msgcode, "!GD!getailed !GU!gser !GL!gisting...!0");  */
    snprintf(userpath, sizeof(userpath), "%s/users", datapath);
    dirg = opendir(userpath);
    if (!dirg) {
	stringreply(msgcode, 299, 0, userpath);
	/*reply(msgcode, "Error opening :%s", userpath); */
	return;
    }
    while ((dn = readdir(dirg))) {
	snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
	if (stat(userpath, &st) != 0)
	    continue;
	if (!S_ISREG(st.st_mode))
	    continue;
	if (st.st_uid == 99 && st.st_gid == 99)
	    continue;
	if (strncasecmp("default.", dn->d_name, 8) == 0)
	    continue;
	if (load_userfile(dn->d_name))
	    continue;

	gp = 0, found = 0, hidden = 0;
	copy_user(&uftemp, &uf);
	copy_user(&uf, &ug);	/* this is to trick has_access, which looks at uf, not ug */
	if (has_access("hideuser", 1, 0, NULL))
	    hidden++;
	copy_user(&uf, &uftemp);
	clear_user_struct(&uftemp);	//deallocate memory !!!
	if (hidden && !has_type(uf.flags, _SITEOP_))
	    continue;
	if (groupname) {
	    if (!isingroup(groupname))
		continue;
	    found++;
	}
	if (!found && (strcasecmp(tokptr, "all") == 0 || strcmp(tokptr, "*") == 0))
	    found++;
	if (!found && namematch) {
	    if (strncasecmp(tokptr, ug.name, namematch) != 0)
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "leech") == 0) {
	    if (ug.statsection[SECTION].ratio > 0 || (ug.statsection[SECTION].ratio == -1 && ug.statsection[0].ratio != 0))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "gadmin") == 0) {
	    if (!has_type(ug.flags, _GADMIN_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "siteop") == 0) {
	    if (!has_type(ug.flags, _SITEOP_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "deleted") == 0) {
	    if (!has_type(ug.flags, _DELETED_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "anonymous") == 0) {
	    if (!has_type(ug.flags, _ANONYMOUS_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "glock") == 0) {
	    if (!has_type(ug.flags, _GLOCK_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "exempt") == 0) {
	    if (!has_type(ug.flags, _EXEMPT_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "useredit") == 0) {
	    if (!has_type(ug.flags, _USEREDIT_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "nuke") == 0) {
	    if (!has_type(ug.flags, _NUKE_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "unnuke") == 0) {
	    if (!has_type(ug.flags, _UNNUKE_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "undupe") == 0) {
	    if (!has_type(ug.flags, _UNDUPE_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "kick") == 0) {
	    if (!has_type(ug.flags, _KICK_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "kill") == 0) {
	    if (!has_type(ug.flags, _KILL_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "take") == 0) {
	    if (!has_type(ug.flags, _TAKE_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "give") == 0) {
	    if (!has_type(ug.flags, _GIVE_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "users") == 0) {
	    if (!has_type(ug.flags, _USERS_))
		continue;
	    found++;
	}
	if (!found && strcasecmp(tokptr, "idler") == 0) {
	    if (!has_type(ug.flags, _IDLER_))
		continue;
	    found++;
	}
	if (!found && strlen(tokptr) == 1) {
	    if (strchr(ug.flags, toupper(*tokptr)) == NULL)
		continue;
	    found++;
	}
	if (!found) {
	    stringreply(msgcode, 582, 0);
	    /*reply(msgcode, "Incorrect keyword. Try 'site users help'."); */
	    if (dirg)
		closedir(dirg);
	    return;
	}
	if (has_type(ug.flags, _DELETED_) && strcasecmp(tokptr, "deleted") != 0 && strcmp(tokptr, "6") != 0) {
	    deleted++;
	    continue;
	}

	numusers++;
	files_up += ug.statsection[SECTION].files_up;
	files_down += ug.statsection[SECTION].files_down;
	snprintf(tempbuf, sizeof(tempbuf), "!E%-15s ", ug.name);
	if (has_type(ug.flags, _GADMIN_)) {
	    gadmin++;
	    snprintf(tempbuf, sizeof(tempbuf), "!h%-15s ", ug.name);
	}
	if (has_type(ug.flags, _SITEOP_)) {
	    siteops++;
	    snprintf(tempbuf, sizeof(tempbuf), "!H%-15s ", ug.name);
	}
	if (has_type(ug.flags, _DELETED_)) {
	    deleted++;
	    snprintf(tempbuf, sizeof(tempbuf), "!A%-15s ", ug.name);
	}
	gl_strncpy(sendstr, tempbuf, sizeof(sendstr));
	snprintf(tempbuf, sizeof(tempbuf), "!e%-9.9s  ", ug.group_user[0]);
	gl_strncat(sendstr, tempbuf, sizeof(sendstr));

	if (ug.statsection[SECTION].bytes_up < 1)
	    snprintf(tempbuf, sizeof(tempbuf), "0MB");
	else
	    snprintf(tempbuf, sizeof(tempbuf), "%5lluMB", (ug.statsection[SECTION].bytes_up / 1024U));
	snprintf(tempbuf2, sizeof(tempbuf), "!gUL!G:!g%7.7s      ", tempbuf);
	gl_strncat(sendstr, tempbuf2, sizeof(sendstr));
	uploaded += ug.statsection[SECTION].bytes_up / 1024;

	if (ug.statsection[SECTION].bytes_down < 1)
	    snprintf(tempbuf, sizeof(tempbuf), "0MB");
	else
	    snprintf(tempbuf, sizeof(tempbuf), "%5lluMB", (ug.statsection[SECTION].bytes_down / 1024U));
	snprintf(tempbuf2, sizeof(tempbuf), "!gDL!G:!g%7.7s      ", tempbuf);
	gl_strncat(sendstr, tempbuf2, sizeof(sendstr));
	downloaded += ug.statsection[SECTION].bytes_down / 1024;

	if (ug.statsection[SECTION].ratio == 0 || (ug.statsection[SECTION].ratio == -1 && ug.statsection[0].ratio == 0)) {
	    leech++;
	    snprintf(tempbuf, sizeof(tempbuf), "!gCredit!G:!g !G%5.0fMB", (float) (ug.statsection[CSECTION].credits / 1024.0));
	} else
	    snprintf(tempbuf, sizeof(tempbuf), "!gCredit!G:!g %5.0fMB", (float) (ug.statsection[CSECTION].credits / 1024.0));
	gl_strncat(sendstr, tempbuf, sizeof(sendstr));
//    lreply (msgcode, "%d", strlen(sendstr)); 
	lreply(msgcode, "%s", sendstr);
	memset(sendstr, '\0', sizeof(sendstr));
    }				/* while */

    stringreply(msgcode, 579, 1, uploaded, downloaded, files_up, files_down);
    stringreply(msgcode, 580, 1, siteops, gadmin, leech, deleted);
    stringreply(msgcode, 581, 0, numusers);
/*
  lreply (msgcode, "!gUploaded:!G%8dMB !gDownloaded:!G%8dMB !gFiles Up:!G%6d !gFiles Down:!G%6d!0",
    uploaded, downloaded, files_up, files_down ); 
  lreply (msgcode, "!HSITEOPS=%d, !hGADMINS=%d, !GLEECH=%d, !ADELETED=%d!0",siteops, gadmin, leech, deleted);
  reply (msgcode, "!g%d Total members.!0", numusers);
*/
    if (dirg)
	closedir(dirg);
}

int userlist(int msgcode)
{
    struct dirent *dn;
    struct stat st;
    DIR *dirf;
    char userpath[MAXPATHLEN];
    char sendstr[80];
    /*char sendstr[80] = "!H!5 \0"; */
    char tempbuf[30];
    int hidden, on_item = 1, numusers = 0;
    struct aclmember *entry = NULL;
    struct UF uftemp;

    init_user(&uftemp);
    getaclentry("sitename_short", &entry);
    stringreply(msgcode, 436, 1, (entry && ARG0) ? ARG0 : "");
    stringreply(msgcode, 437, 1);
/*
	sprintf(tempbuf, "!5!H                      -=[ %s User Listing ]=-", ARG0 ? ARG0 : "");
	while (strlen(tempbuf) < 77)
		strcat(tempbuf, " ");
	strcat(tempbuf, "!0");
	lreply(msgcode, "%s", tempbuf);
	lreply(msgcode,  "!5!H                                                                         !0");
*/
    memset(sendstr, '\0', sizeof(sendstr));
    snprintf(userpath, sizeof(userpath), "%s/users", datapath);
    dirf = opendir(userpath);
    while ((dn = readdir(dirf))) {
	snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
	if (stat(userpath, &st) != 0)
	    continue;
	if (!S_ISREG(st.st_mode))
	    continue;
	if (st.st_uid == 99 && st.st_gid == 99)
	    continue;
	if (strncasecmp("default.", dn->d_name, 8) == 0)
	    continue;
	if (load_userfile(dn->d_name))
	    continue;
	if (has_type(ug.flags, _DELETED_))
	    continue;
	hidden = 0;
	copy_user(&uftemp, &uf);
	copy_user(&uf, &ug);
	if (has_access("hideuser", 1, 0, NULL))
	    hidden++;
	copy_user(&uf, &uftemp);
	clear_user_struct(&uftemp);
	if (!hidden || (hidden && has_type(uf.flags, _SITEOP_))) {
	    numusers++;
	    sprintf(tempbuf, "%-11.11s ", ug.name);
	    if (on_item < 6) {
		strcat(sendstr, tempbuf);
		on_item++;
	    } else {
		strcat(sendstr, tempbuf);
		stringreply(msgcode, 438, 1, sendstr);
		/*lreply (msgcode, "%s", sendstr); */
		memset(sendstr, '\0', sizeof(sendstr));
		/*strcpy(sendstr, "!H!5 "); */
		on_item = 1;
	    }
	}
    }
    if (sendstr[6] != '\0') {
	while (strlen(sendstr) < 77)
	    strcat(sendstr, " ");
	stringreply(msgcode, 438, 1, sendstr);
	/*lreply (msgcode, "%s", sendstr); */
    }
    stringreply(msgcode, 437, 1);
    /*lreply(msgcode, "!5!H                                                                         !0"); */
    stringreply(msgcode, 439, 1);
    /*lreply(msgcode, "!5!H      - Use SITE USER <username> for a more informative listing. -       !0");  */
    lreply(msgcode, "");
    (void) closedir(dirf);
    return (numusers);
}


void show_xferstats(int msgcode, char *args)
{
    struct UF user;
    struct aclmember *entry = NULL;
    char *tokptr;
    int count = 0, show = 0;
    int oldsection = SECTION;
    int oldcsection = CSECTION;

    init_user(&user);

    tokptr = strtok(args, " ");
    if (tokptr == NULL) {
	stringreply(msgcode, 251, 0);
	/*reply(msgcode, "!GInvalid User.!0"); */
	return;
    }
    if (!isuser(tokptr)) {
	stringreply(msgcode, 251, 0);
	/*reply(msgcode, "!GInvalid User.!0"); */
	return;
    }
    copy_user(&user, &uf);
    if (load_userfile(tokptr)) {
	clear_user_struct(&user);
	stringreply(msgcode, 370, 0, tokptr);
	/*reply(msgcode, "!GUnable to load user data.!0"); */
	return;
    }

    if (strcmp(tokptr, uf.name) == 0) {
	show = 1;
    }
    if (has_access("-userothers", 1, 0, NULL)) {
	show = 1;
    }

    if (is_gadmin_of(&uf, &ug, 0) == 1)
	show = 1;

    if (show == 0) {
	clear_user_struct(&user);
	stringreply(msgcode, 251, 0);
	/*reply(msgcode, "!GInvalid User.!0"); */
	return;
    }

    copy_user(&uf, &ug);
    while (count < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
	SECTION = count;
	if (ARG2 && strcasecmp(ARG2, "yes") == 0)
	    CSECTION = count;
	else
	    CSECTION = 0;
	show_text(msgcode, "%suser.stats", (strcmp(ARG0, "DEFAULT")) ? ARG0 : "");
	count++;
    }
    SECTION = oldsection;
    CSECTION = oldcsection;
    copy_user(&uf, &user);

    clear_user_struct(&user);

    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand successful.!0"); */
}


void showuser(int msgcode, char *args)
{
    struct UF user;
    char queryuser[24];
    char *tokptr;
    int gadmin, show = 0, showcomment = 0, showextra = 0;

    init_user(&user);
    tokptr = strtok(args, " ");
    if (tokptr)
	strncpy(queryuser, tokptr, 23);
    else
	strcpy(queryuser, "unknown.lock");

    if (!isuser(queryuser)) {
	stringreply(msgcode, 311, 0, queryuser);
	/*reply(msgcode, "!GUser %s does not exist.!0", queryuser); */
	return;
    }

    if (load_userfile(queryuser)) {
	stringreply(msgcode, 370, 0, queryuser);
	/*reply(msgcode, "!GUnable to load user data.!0"); */
	return;
    }

    if (strcmp(queryuser, uf.name) == 0) {
	show = 1;
	showextra = 1;
    } else {
	if (has_access("-userothers", 1, 0, NULL))
	    show = 1;
    }

    if (has_access("-usercomment", 1, 0, NULL))
	showcomment = 1;
    if (has_access("-userextra", 1, 0, NULL))
	showextra = 1;

    gadmin = is_gadmin_of(&uf, &ug, 0);
    if (gadmin == 0) {		/* uf is a gadmin, but not of ug */
	showextra = 0;
	showcomment = 0;
    } else if (gadmin == 1) {
	/* gadmin of ug */
	show = 1;
    }

    if (show == 0) {
	stringreply(msgcode, 311, 0, queryuser);
	/*reply(msgcode, "!GUser %s does not exist.!0", queryuser); */
	return;
    }

    copy_user(&user, &uf);	/* Save current User data  */
    copy_user(&uf, &ug);	/* load user data */

    if (showcomment)
	show_text(msgcode, "user.comment");
    if (!show_text(msgcode, "user.txt"))
	stringreply(msgcode, 440, 1);
    /*lreply(msgcode, "Couldn't find user.txt!"); */
    if (showextra)
	show_text(msgcode, "user.extra");
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand successful.!0"); */

    copy_user(&uf, &user);	/* reload our own data */

    clear_user_struct(&user);
    return;
}

void showgroup(int msgcode, char *args)
{
    char querygroup[24];
    char *tokptr;

    tokptr = strtok(args, " ");
    if (tokptr)
	strncpy(querygroup, tokptr, 23);
    else
	strcpy(querygroup, "unknown");

    if (!isgroup(querygroup, 0, 0, 0)) {
	stringreply(msgcode, 323, 0, querygroup);
	/*reply(msgcode, "!HGroup %s does not exist.!0", groupname); */
	return;
    }

    if (has_type(uf.flags, _GADMIN_) && !isgadmin(&uf, querygroup)) {
	stringreply(msgcode, 22, 0);
	/* reply(msgcode, "!GYou do not have access to this command.!0"); */
	return;
    }

    if (load_groupfile(querygroup)) {
	stringreply(msgcode, 494, 0);
	/* reply(msgcode, "!GUnable to load group data.!0"); */
	return;
    }

    if (has_access("-groupcomment", 1, 0, NULL))
	show_text(msgcode, "group.comment");
    if (!show_text(msgcode, "group.txt"))
	lreply(msgcode, "Couldn't find group.txt!");

    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand successful.!0"); */
    return;
}

int msg_waiting(int inbox)
{
    char msgfile[MAXPATHLEN];
    struct stat st;

    if (inbox)
	snprintf(msgfile, sizeof(msgfile), "%s/msgs/%s", datapath, uf.name);
    else
	snprintf(msgfile, sizeof(msgfile), "%s/msgs/%s.purge", datapath, uf.name);

    /* 
     * If "msgfile" exists, the user has messages...
     */
    if (stat(msgfile, &st) == 0) {
	/*
	 * We reload the userfile in case the message is about some credits
	 * given, so that if the user is online the credit give will take
	 * effect immediately...
	 */
	load_userfile(uf.name);
	return 1;
    }
    return 0;
}

void give_credits(int msgcode, char *args)
{
    char *tokptr;
    long long givecreds, tmp;
    char numcredits[15];
    char touser[24];
    char message[BUFSIZ];
    char message2[BUFSIZ];
    int ct, i, multiplier = 1;

    bzero(message, BUFSIZ);
    bzero(message2, BUFSIZ);
    tokptr = strtok(args, " ");
    if (!tokptr) {
	stringreply(msgcode, 202, 0);
	/*reply (200, "!BYou must specify a username to give credits!!!0"); */
	return;
    }
    if (!isuser(tokptr)) {
	stringreply(msgcode, 311, 0, tokptr);
	/*reply (200, "!BNo such user!0"); */
	return;
    }
    gl_strncpy(touser, tokptr, sizeof(touser));

    /*
     * Get # of credits to xfer
     */
    tokptr = strtok('\0', " ");
    if (!tokptr) {
	stringreply(msgcode, 442, 0);
	return;
    }

    if (!tokptr) {
	stringreply(msgcode, 442, 0);
	/*reply( 200, "!BYou must specify the amount of credits to give!!!0"); */
	return;
    }
    strncpy(numcredits, tokptr, sizeof(numcredits));

    i = strlen(numcredits) - 1;
    if (numcredits[i] == 'g' || numcredits[i] == 'G') {
	multiplier = 1024 * 1024;
	numcredits[i] = '\0';
    } else if (numcredits[i] == 'm' || numcredits[i] == 'M') {
	multiplier = 1024;
	numcredits[i] = '\0';
    }

    for (ct = 0; ct < (int) strlen(numcredits); ct++)
	if (!isdigit(numcredits[ct])) {
	    stringreply(msgcode, 443, 0);
	    /*reply (200, "!BCredits must be numeric.!0"); */
	    return;
	}

    /* Get message */
/*  sprintf(message, "%s ", touser); */
    do {
	tokptr = strtok(NULL, " ");
	if (!tokptr)
	    break;
	strncat(message, tokptr, sizeof(message) - strlen(message) - 1);
	strcat(message, " ");
    } while (1);

    lockload_userfile(uf.name);
    /* copy_user(&uf, &ug); */
    givecreds = strtoll(numcredits, (char **) NULL, 0) * multiplier;
    if (errno == ERANGE) {
	stringreply(msgcode, 444, 0);
	/*reply (200, "!BNumber too big!0"); */
	unlock_userfile(uf.name);
	return;
    }
    if (uf.statsection[CSECTION].credits < givecreds && !has_type(uf.flags, _SITEOP_)) {
	stringreply(msgcode, 445, 0);
	/*reply (200, "!BYou don't have enough credits to do that!!!0"); */
	unlock_userfile(uf.name);
	return;
    }

    /*
     * Perform the GIVE!
     */
    if (lockload_userfile(touser)) {
	stringreply(msgcode, 370, 0, touser);
	/*reply( 200, "!BUnable to load user data.!0"); */
	unlock_userfile(touser);
	unlock_userfile(uf.name);
	return;
    }
    tmp = ug.statsection[CSECTION].credits;
    if (tmp > 0) {
	tmp += givecreds;
	if (tmp < 0) {		/* overflow */
	    stringreply(msgcode, 446, 0, ug.name);
	    /*reply(200, "Error: giving %s this many credits results in overflow.", ug.name); */
	    unlock_userfile(touser);
	    unlock_userfile(uf.name);
	    return;
	}
    }
    ug.statsection[CSECTION].credits += givecreds;
    update_user(&ug);
    if (!has_type(uf.flags, _SITEOP_)) {
	uf.statsection[CSECTION].credits -= givecreds;
	update_user(&uf);
    }
    unlock_userfile(uf.name);

    sysoplog("'%.23s' %s transferred %lldK to %.23s", uf.name, (has_type(uf.flags, _SITEOP_)) ? "(siteop)" : "(non-siteop)", givecreds, touser);

/*  send_msg (200, message, 0); */

    message[sizeof(message) - 85] = '\0';	/* making sure we can strcat it safely */
    sprintf(message2, "%.23s %.23s gave you %lldK of credits", touser, uf.name, givecreds);
    if (*message) {
	strcat(message2, " saying: ");
	strcat(message2, message);
    }
    strcat(message2, ".");
    send_msg(200, message2, 2);

    stringreply(msgcode, 447, 0, givecreds, touser);
    /*reply (200, "!HSuccessfully transferred !C%u!HK to !C%.23s!H.!0",
       givecreds, touser); */
}

void take_credits(int msgcode, char *args)
{
    char *tokptr;
    long long takecreds, tmp;
    char numcredits[10];
    char touser[24];
    char message[BUFSIZ];
    char message2[BUFSIZ];
    int ct, i, multiplier = 1;

    bzero(message, BUFSIZ);
    bzero(message2, BUFSIZ);
    /*
     *    Parse 'touser'...
     */
    tokptr = strtok(args, " ");
    if (!tokptr) {
	stringreply(msgcode, 202, 0);
	/*reply (200, "!BYou must specify a username to take credits from!!!0"); */
	return;
    }
    if (!isuser(tokptr)) {
	stringreply(msgcode, 311, 0, tokptr);
	/*reply (200, "!BNo such user.!0"); */
	return;
    }
    strncpy(touser, tokptr, 23);

    /*
     * Get # of credits to xfer
     */
    tokptr = strtok('\0', " ");
    if (!tokptr) {
	stringreply(msgcode, 442, 0);
	return;
    }

    if (!tokptr) {
	stringreply(msgcode, 441, 0);
	/*reply( 200, "!BYou must specify the amount of credits to take!!!0"); */
	return;
    }
    strncpy(numcredits, tokptr, sizeof(numcredits));

    i = strlen(numcredits) - 1;
    if (numcredits[i] == 'g' || numcredits[i] == 'G') {
	multiplier = 1024 * 1024;
	numcredits[i] = '\0';
    } else if (numcredits[i] == 'm' || numcredits[i] == 'M') {
	multiplier = 1024;
	numcredits[i] = '\0';
    }

    for (ct = 0; ct < (int) strlen(numcredits); ct++) {
	if (!isdigit(numcredits[ct])) {
	    stringreply(msgcode, 443, 0);
	    /*reply (200, "!BCredits must be numeric.!0"); */
	    return;
	}
    }
    takecreds = strtoll(numcredits, (char **) NULL, 0) * multiplier;
    if (errno == ERANGE) {
	stringreply(msgcode, 444, 0);
	/*reply (200, "!BNumber too big!0"); */
	return;
    }

    /* Get message */
    do {
	tokptr = strtok(NULL, " ");
	if (!tokptr)
	    break;
	strncat(message, tokptr, sizeof(message) - strlen(message) - 1);
	strcat(message, " ");
    } while (1);

    /*
     * Perform the TAKE!
     */
    if (lockload_userfile(touser)) {
	stringreply(msgcode, 370, 0, touser);
	/*reply(200, "!BUnable to load user data.!0"); */
	unlock_userfile(touser);
	return;
    }
    tmp = ug.statsection[CSECTION].credits;
    if (tmp < 0) {
	tmp -= takecreds;
	if (tmp > 0) {		/* overflow */
	    stringreply(msgcode, 591, 0, ug.name);
	    /*reply(200, "Error: taking this many credits from %s results in overflow.", ug.name); */
	    unlock_userfile(touser);
	    return;
	}
    }

    ug.statsection[CSECTION].credits -= takecreds;
    update_user(&ug);
    sysoplog("'%.23s' %s took %lldK from %.23s", uf.name, (has_type(uf.flags, _SITEOP_)) ? "(sysop)" : "(non-sysop)", takecreds, touser);

    message[sizeof(message) - 85] = '\0';	/* making sure we can strcat it safely */
    sprintf(message2, "%.23s %.23s took %lldK of credits away from you", touser, uf.name, takecreds);
    if (*message) {
	strcat(message2, " saying: ");
	strcat(message2, message);
    }
    strcat(message2, ".");
    send_msg(200, message2, 2);

    stringreply(msgcode, 448, 0, takecreds, touser);
    /*reply(200, "!HSuccessfully took !C%luK !Hfrom !C%.23s!H.!0",
       takecreds, touser); */
}

void send_glob_msg(char *incoming)
{
    struct dirent *dn;
    struct stat st;
    DIR *dirg;
    char userpath[MAXPATHLEN];
    char sendmsg[1024];
    int usercount = 0;

    if (!has_access("-msg*", 0, 0, NULL))
	return;
    snprintf(userpath, sizeof(userpath), "%s/users", datapath);
    dirg = opendir(userpath);
    if (!dirg) {
	stringreply(200, 299, 0, userpath);
	/*reply(200, "Error opening :%s", userpath); */
	return;
    }
    while ((dn = readdir(dirg))) {
	snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
	if (stat(userpath, &st) != 0)
	    continue;
	if (!S_ISREG(st.st_mode))
	    continue;
	if (strncasecmp("default.", dn->d_name, 8) == 0)
	    continue;
	if (load_userfile(dn->d_name))
	    continue;
	snprintf(sendmsg, sizeof(sendmsg), "%s %s", dn->d_name, incoming);
	send_msg(200, sendmsg, 0);
	usercount++;
    }
    if (dirg)
	closedir(dirg);
    stringreply(200, 449, 0, usercount);
    /*reply(200, "Message sent to %d users.",usercount); */
}

void send_grp_msg(char *incoming)
{
    struct dirent *dn;
    struct stat st;
    DIR *dirg;
    char userpath[MAXPATHLEN];
    char sendmsg[1024];
    char *msgtext;
    char *gname;
    int usercount = 0, ingroup = 0, i;

    gname = strtok(incoming, " ");
    if (gname == NULL) {
	stringreply(200, 450, 0);
	/*reply(200, "Error: group name not specified"); */
	return;
    }
    msgtext = strtok(NULL, "\0");
    if (msgtext == NULL) {
	stringreply(200, 451, 0);
	/*reply(200, "Error: no message specified"); */
	return;
    }
    if (!has_access("-msg=", 1, 0, NULL)) {	/* if no access to send to any group,
						   send to user's own group */
	if (!has_access("-msg", 0, 0, NULL))	/* unless no access to send msgs at all */
	    return;
	for (i = 0; i < 10; i++)
	    if (!strcmp(uf.group_user[i], gname) || !strcmp(uf.group_priv[i], gname)) {
		ingroup++;
		break;
	    }
	if (!ingroup) {		/* or unless the user isn't in destination group */
	    stringreply(200, 452, 0);
	    /*reply(200,"You can't send a message to this group because you're not in it."); */
	    return;
	}
    }
    snprintf(userpath, sizeof(userpath), "%s/users", datapath);
    dirg = opendir(userpath);
    if (!dirg) {
	stringreply(200, 299, 0, userpath);
	/*reply(200, "Error opening :%s", userpath); */
	return;
    }
    while ((dn = readdir(dirg))) {
	snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
	if (stat(userpath, &st) != 0)
	    continue;
	if (!S_ISREG(st.st_mode))
	    continue;
	if (strncasecmp("default.", dn->d_name, 8) == 0)
	    continue;
	if (load_userfile(dn->d_name))
	    continue;
	for (i = 0; i < 10; i++) {
	    if ((ug.group_user[i] != NULL && !strcasecmp(ug.group_user[i], gname)) || (ug.group_priv[i] != NULL && !strcasecmp(ug.group_priv[i], gname)))
		break;
	}
	if (i == 10)
	    continue;
	usercount++;
	snprintf(sendmsg, sizeof(sendmsg), "%s %s", dn->d_name, msgtext);
	send_msg(200, sendmsg, 0);
    }
    if (dirg)
	closedir(dirg);
    stringreply(200, 449, 0, usercount);
    /*reply(200, "Message sent to %d users.", usercount); */
}

void send_mult_msg(char *incoming)
{
    char *nameptr;
    char *names[30];
    int i = 0;
    char sendstring[1024];

    if (!has_access("-msg{", 0, 0, NULL))
	return;
    nameptr = strtok(&incoming[2], " ");
    while (nameptr && nameptr[0] != '}' && i < 30) {
	names[i++] = nameptr;
	nameptr = strtok(NULL, " ");
    }
    if (nameptr == NULL || nameptr[0] != '}') {
	stringreply(530, 410, 0);
	/*reply(530, "} not found in list of usernames."); */
	return;
    }
    if (nameptr[2] == '\0') {
	stringreply(530, 451, 0);
	/*reply(530, "No message specified"); */
	return;
    }
    for (; --i >= 0;) {
	snprintf(sendstring, sizeof(sendstring), "%s %s", names[i], &nameptr[2]);
	if (send_msg(200, sendstring, 0))
	    stringreply(200, 453, 1, names[i]);
	/*lreply(200, "Error sending message to %s", names[i]); */
	else
	    stringreply(200, 454, 1, names[i]);
	/*lreply(200, "Successfully sent message to %s", names[i]); */
    }
    stringreply(200, 406, 0);
    /* reply(200, "Done"); */
}

int send_msg(int msgcode, char *msgstr, int send_reply)
{
    int empty_file = 0;
    static char lastname[24] = "\0";
    int append = 0;
    int fdes = -1;		/* File descriptor */
    register int ct;		/* Generic counter */
    char work_buff[MAXPATHLEN];	/* Work buffer */
    char send_to[1024];
    char msg_text[1024];
    time_t curtime = time(NULL);
    struct stat st;
    uid_t oldid = geteuid();
#ifndef HAVE_FLOCK
    struct flock arg;
#endif


    /* Parse out name, message */
    gl_strncpy(send_to, msgstr, 1024);

    for (ct = 0; ct < 1024; ct++)
	if (send_to[ct] == ' ')
	    send_to[ct] = '\0';

    if (strchr(msgstr, ' ') == NULL) {
	stringreply(200, 451, 0);
	/*reply (200, "!BEmpty message text, nothing sent.!0"); */
	return 1;
    }

    gl_strncpy(msg_text, strchr(msgstr, ' ') + 1, 1024);

    for (ct = 0; ct < 1024; ct++)
	if (msg_text[ct] == '\n')
	    msg_text[ct] = '\0';
    trim(send_to);

    if ((strchr(send_to, '/')) || (strchr(send_to, ':'))) {
	stringreply(msgcode, 377, 0);
	/*reply(msgcode, "!GIllegal characters in username!0"); */
	return 1;
    }

    if (!isuser(send_to)) {
	if (send_reply == 1)
	    stringreply(msgcode, 311, 0, send_to);
	/*reply (msgcode, "!H'!C%.23s!H' is not a valid user on this site!!!0", send_to); */
	return 1;
    }

    /* (Attempt to) open the file */

    snprintf(work_buff, sizeof(work_buff), "%s/msgs/%s", datapath, send_to);

    if (stat(work_buff, &st))
	empty_file = 1;
    delay_signaling();
    seteuid(0);
    fdes = open(work_buff, O_CREAT | O_WRONLY | O_APPEND, 0666);
    if (fdes < 0) {
	if (send_reply == 1)
	    stringreply(msgcode, 455, 0, strerror(errno));
	/*reply (msgcode, "Couldn't open msg file: %s", strerror (errno)); */
	seteuid(oldid);
	enable_signaling();
	return 1;
    }

    /* Lock the file */
#ifdef HAVE_FLOCK
    while (flock(fdes, LOCK_EX))
#else
    arg.l_type = F_WRLCK;
    arg.l_whence = arg.l_start = arg.l_len = 0;
    while (-1 == fcntl(fdes, F_SETLK, &arg))
#endif
    {
	sleep(1);
    }

    /*
     * Write out message...
     */

    if (lastname[0] == '\0' || !empty_file)
	write(fdes, "\n", 1);

    if (empty_file || lastname[0] == '\0') {
	strncpy(lastname, send_to, sizeof(lastname));
    } else {
	if (strcmp(lastname, send_to) != 0) {
	    bzero(lastname, sizeof(lastname));
	    write(fdes, "\n", 1);
	} else
	    append = 1;
    }

    if (!append) {
	snprintf(work_buff, sizeof(work_buff), "!HFrom: !C%.23s !H(!C%.24s!H)!0\n", (send_reply == 2) ? "glFtpD" : uf.name, ctime(&curtime));
	write(fdes, work_buff, strlen(work_buff));

	bzero(work_buff, sizeof(work_buff));
	memset(work_buff, '-', sizeof(work_buff));
	work_buff[74] = '\n';
	work_buff[75] = '\0';
	write(fdes, work_buff, strlen(work_buff));
    }

    snprintf(work_buff, sizeof(work_buff), "!H%s!0\n", msg_text);
    write(fdes, work_buff, strlen(work_buff));

    /*
     * Unlock & close
     */
#ifdef HAVE_FLOCK
    flock(fdes, LOCK_UN);
#else
    arg.l_type = F_UNLCK;
    arg.l_whence = arg.l_start = arg.l_len = 0;
    fcntl(fdes, F_SETLK, &arg);
#endif
    close(fdes);

    if (send_reply == 1) {
	if (empty_file && append)
	    stringreply(msgcode, 456, 0, send_to);
	/*reply (msgcode, "!HMessage sent to !C%.23s!H. (Not appended, user had purged inbox)!0", send_to); */
	else if (append)
	    stringreply(msgcode, 457, 0, send_to);
	/*reply (msgcode, "!HMessage to !C%.23s !Happended to last.!0", send_to); */
	else
	    stringreply(msgcode, 458, 0, send_to);
	/*reply (msgcode, "!HMessage sent successfully to !C%.23s!H.!0", send_to); */
    }
    seteuid(oldid);
    enable_signaling();
    return 0;
}

void read_msgs(int msgcode, int inbox)
{
    char showname[MAXPATHLEN];
    char purgename[MAXPATHLEN];
    uid_t oldid = geteuid();
    FILE *infile;
    char *crptr;
    char linebuf[1024];
    struct stat st;

    if (!msg_waiting(inbox)) {
	stringreply(msgcode, 459, 0);
	/*    reply (msgcode, "!HYou do not have any messages waiting to be read.!0"); */
	return;
    }
    lreply(msgcode, "");

    if (inbox)
	snprintf(showname, sizeof(showname), "%s/msgs/%s", datapath, uf.name);
    else
	snprintf(showname, sizeof(showname), "%s/msgs/%s.purge", datapath, uf.name);
    infile = fopen(showname, "r");
    if (!infile)
	return;
    while (fgets(linebuf, 255, infile) != NULL) {
	/* Strip trailing newline, if any */
	if ((crptr = strchr(linebuf, '\n')) != NULL)
	    *crptr = '\0';
	lreply(msgcode, "%s", linebuf);
    }
    fclose(infile);
    if (!inbox) {
	stringreply(msgcode, 460, 0);
	/*lreply(msgcode, "");
	   reply(msgcode, "Type SITE MSG PURGE to delete these messages now."); */
	return;
    }
    snprintf(purgename, sizeof(purgename), "%s/msgs/%s.purge", datapath, uf.name);
    if (!stat(purgename, &st)) {
	stringreply(msgcode, 461, 0);
	/*lreply(msgcode, "");
	   lreply(msgcode, "You have messages in TRASH.");
	   lreply(msgcode, "Use SITE MSG PURGE to delete them or SITE MSG TREAD to read them.");
	   reply(msgcode, "Your messages have NOT been removed from INBOX."); */
	return;
    }
    delay_signaling();
    seteuid(0);
    rename(showname, purgename);
    seteuid(oldid);
    enable_signaling();
    stringreply(msgcode, 462, 0);
    /*lreply(msgcode, "");
       reply(msgcode, "Messages moved to TRASH.  Type SITE MSG SAVE to keep them."); */
}

void save_msgs(int msgcode)
{
    char keepname[MAXPATHLEN];
    char purgename[MAXPATHLEN];
    uid_t oldid = geteuid();
    struct stat st;

    if (msg_waiting(1)) {
	stringreply(msgcode, 463, 0);
	/*reply(msgcode, "You have new messages, read them first!"); */
	return;
    }
    snprintf(purgename, sizeof(purgename), "%s/msgs/%s.purge", datapath, uf.name);
    if (stat(purgename, &st)) {
	stringreply(msgcode, 464, 0);
	/*reply(msgcode, "Your TRASH is empty, aborting...."); */
	return;
    }
    snprintf(keepname, sizeof(keepname), "%s/msgs/%s", datapath, uf.name);
    delay_signaling();
    seteuid(0);
    rename(purgename, keepname);
    seteuid(oldid);
    enable_signaling();
    stringreply(msgcode, 465, 0);
    /*reply(msgcode, "Your messages have been moved to the INBOX."); */
}

void del_msgs()
{
    char purgename[MAXPATHLEN];
    uid_t oldid = geteuid();
    snprintf(purgename, sizeof(purgename), "%s/msgs/%s.purge", datapath, uf.name);
    delay_signaling();
    seteuid(0);
    unlink(purgename);
    seteuid(oldid);
    enable_signaling();
}

void seen_user(int msgcode, char *user)
{
    char tempbuf[255];
    int isme = 0;

    if (!isuser(user)) {
	stringreply(msgcode, 311, 0, user);
	/*reply (msgcode, "!H'!C%.23s!H': !BUnknown user!H.!0", user); */
	return;
    }
    if (!strcmp(user, uf.name)) {
	copy_user(&ug, &uf);
	isme = 1;
    } else {
	if (load_userfile(user)) {
	    stringreply(msgcode, 370, 0, user);
	    /*reply(msgcode, "!BUnable to load user data.!0"); */
	    return;
	}
    }
    snprintf(tempbuf, 255, "%s", ctime(&ug.last_on));
    trim(tempbuf);
    stringreply(msgcode, 466, 0, user, tempbuf);
    /*reply(msgcode, "I last saw %.23s on %s", user, tempbuf); */
    return;
}

void custom_cmd(int msgcode, char *cbuf, struct aclmember *entry)
{
    char buf[BUFSIZ];
    FILE *cmdf;
    int i;

    for (i = 0; ARG0[i] != '\0'; i++)
	ARG0[i] = tolower(ARG0[i]);
    snprintf(buf, sizeof(buf), "custom-%s", ARG0);
    if (!has_access(buf, 0, 0, NULL))
	return;

    if (strcasecmp("TEXT", ARG1) == 0) {
	show_file(msgcode, ARG2);
	stringreply(msgcode, 7, 0);
	/*reply(msgcode, "Command sucessful."); */
	return;
    }
    if (strcasecmp("EXEC", ARG1) == 0) {
	trim(cbuf);
	cmdf = glftpd_tokenize_popen(ARG2, 2, ARG3 != NULL ? ARG3 : "", cbuf != NULL ? cbuf : "");
	if (!cmdf)
	    perror_reply(550, ARG0);
	else {
	    int lines = 0, retval;
	    entry = NULL;
	    if (getaclentry("max_sitecmd_lines", &entry) && ARG0)
		i = atoi(ARG0);
	    else
		i = 9999;
	    while (fgets(buf, sizeof buf, cmdf)) {
		int len = strlen(buf);
		if (len > 0 && buf[len - 1] == '\n')
		    buf[--len] = '\0';
		lreply(msgcode, "%s", buf);
		if (++lines >= i) {
		    lreply(msgcode, "*** Truncated ***");
		    break;
		}
	    }
	    retval = ftpd_pclose(cmdf);
	    if (retval == 0)
		stringreply(msgcode, 7, 0);
	    /*reply(msgcode, "!HCommand successful.!0"); */
	    else
		stringreply(lines ? msgcode : 530, 467, 0);
	    /*reply(530, "Error executing command."); */
	    load_userfile(uf.name);
	}
	return;
    } else if (logged_in)
	stringreply(msgcode, 22, 0);
    /*reply(msgcode, "You do not have access to this command."); */
    else
	stringreply(530, 8, 0);
    /*reply(530, "Please Login First."); */
}

int sitewipe(int msgcode, char *name)
{
    struct stat st, st2;
    int recurse = 0;
    int rightsnum = 1;
    char namebuff[MAXPATHLEN], tempbuff[MAXPATHLEN], *tmpptr;
    uid_t myuid = geteuid();
    DIR *dirg;
    struct dirent *dp;

    if (strncasecmp(name, "-r ", 3) == 0) {
	recurse++;
	name += 3;
	while (*name == ' ' && *name != '\0')
	    name++;		/* apparently wu_real_path assumes ' ' == '.'    */
	if (*name == '\0') {
	    stringreply(msgcode, 469, 0, name);
	    return 1;
	}
    }
    gl_real_path("/", tempbuff, 1);
    gl_real_path(name, namebuff, 1);
/*	wu_real_path("/", tempbuff);
	wu_real_path(name, namebuff); */
    if (strcmp(tempbuff, namebuff) == 0) {
	stringreply(msgcode, 468, 0);
	/*reply(msgcode, "Sorry, you can't wipe the whole site!"); */
	return 1;
    }
    if (stat(namebuff, &st) != 0 || (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))) {
	stringreply(msgcode, 469, 0, name);
	/*reply(msgcode, "Can't wipe: %s does not exist or it's not a plain file/directory", name); */
	return 1;
    }
    if (S_ISDIR(st.st_mode))
	rightsnum = 2;
    if (!rights_check("delete", namebuff, rightsnum)) {
	stringreply(msgcode, 102, 0);
	/*reply(msgcode, "Not allowed to delete here."); */
	return 1;
    }
    strcpy(tempbuff, namebuff);	/* tempbuff will become parent directory */
    tmpptr = strrchr(tempbuff, '/');
    if (tmpptr == NULL) {	/* no parent directory?? */
	stringreply(msgcode, 470, 0);
	/*reply(msgcode, "Parent directory not found!"); */
	return 1;
    }
    *tmpptr = '\0';
    if (stat(tempbuff, &st2) != 0 || (st2.st_mode & S_IWUSR) == 0) {
	stringreply(msgcode, 471, 0);
	/*reply(msgcode, "Parent directory's permissions do not allow deleting."); */
	return 1;
    }
    delay_signaling();
    seteuid(0);
    if (S_ISREG(st.st_mode)) {	/* plain file */
	if (unlink(namebuff) != 0) {
	    stringreply(msgcode, 472, 0, name);
	    /*reply(msgcode, "Error: couldn't remove file %s", name); */
	    seteuid(myuid);
	    enable_signaling();
	    return 1;
	} else {
	    stringreply(msgcode, 473, 0, name);
	    /*reply(msgcode, "%s successfully removed.", name); */
	    dirlog_update(tempbuff, st.st_size, 1);	/* substract size from parent */
	    goto end;		/* don't return yet - we need to log this */
	}
    }
    dirg = opendir(namebuff);	/* it must be a directory */
    if (!dirg) {
	stringreply(msgcode, 474, 0);
	/*reply(msgcode, "Error: couldn't open directory"); */
	seteuid(myuid);
	enable_signaling();
	return 1;
    }
    while (1) {
	dp = readdir(dirg);
	if (!dp) {		/* namebuff is an empty dir */
	    closedir(dirg);
	    if (rmdir(namebuff) == 0) {
		dirlog_edit(namebuff, NULL, 3);
		stringreply(msgcode, 475, 0);
		/*reply(msgcode, "Wipe successfully finished."); */
		goto end;
	    }
	    stringreply(msgcode, 476, 0, name, errno);
	    /*reply(msgcode, "Error: couldn't remove directory %s, error %d", name, errno); */
	    seteuid(myuid);
	    enable_signaling();
	    return 1;
	}
	if (!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, ".."))
	    continue;
	snprintf(tempbuff, MAXPATHLEN, "%s/%s", namebuff, dp->d_name);
	lstat(tempbuff, &st);
	if (!S_ISDIR(st.st_mode)) {	/* try to delete the file */
	    if (unlink(tempbuff) != 0) {
		stringreply(msgcode, 472, 0, dp->d_name);
		/*reply(msgcode, "Error: couldn't remove file %s", dp->d_name); */
		closedir(dirg);
		seteuid(myuid);
		enable_signaling();
		return 1;
	    }
	} else {		/* it's a directory, check for recursive */
	    if (!recurse) {
		stringreply(msgcode, 478, 0);
		/*reply(msgcode, "Error: subdirectories found, can't wipe."); */
		closedir(dirg);
		seteuid(myuid);
		enable_signaling();
		return 1;
	    }
	    if (wipedir(recurse, tempbuff) == 0)
		dirlog_edit(tempbuff, NULL, 3);
	    else {
		stringreply(msgcode, 477, 0, dp->d_name);
		/*reply(msgcode, "Error: can't wipe directory %s", dp->d_name); */
		closedir(dirg);
		seteuid(myuid);
		enable_signaling();
		return 1;
	    }
	}			/* else */
    }				/* while */
    closedir(dirg);
  end:
    if (logging) {
/*	  wu_real_path(name, namebuff); */
	gl_real_path(name, namebuff, 1);
	log_wtmp("WIPE%s: \"%s\" \"%.23s\" \"%s\" \"%s\"", recurse ? "-r" : "", namebuff, uf.name, uf.group_user[0], uf.tagline);
/*
	  if (recurse)
	    log_wtmp("WIPE-r: \"%s\" \"%.23s\" \"%s\" \"%s\"", namebuff, uf.name,
	    uf.group_user[0], uf.tagline);
	  else
	    log_wtmp("WIPE: \"%s\" \"%.23s\" \"%s\" \"%s\"", namebuff, uf.name,
	    uf.group_user[0], uf.tagline);
*/
    }
    seteuid(myuid);
    enable_signaling();
    return 0;
}

/**
 * wipe dir
 * return 0 on success, 1 on failure
 */
int wipedir(int recurse, char *path)
{
    DIR *d;
    struct dirent *entry;
    char tempbuff[MAXPATHLEN];

    d = opendir(path);
    if (d == NULL)
	return 1;
    for (entry = readdir(d); entry != NULL; entry = readdir(d)) {
	struct stat st;
	if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
	    continue;

	snprintf(tempbuff, MAXPATHLEN, "%s/%s", path, entry->d_name);
	lstat(tempbuff, &st);

	if (S_ISDIR(st.st_mode)) {
	    if (recurse) {
		if (wipedir(recurse, tempbuff) != 0)	// recurse into dir
		{
		    closedir(d);
		    return 1;
		}
	    } else if (rmdir(tempbuff) != 0)	// no recurse, might be empty dir
	    {
		closedir(d);
		return 1;
	    }
	} else {
	    // regular file, symlink, character device, block device, fifo, socket
	    if (unlink(tempbuff) != 0) {
		closedir(d);
		return 1;
	    }
	}
    }
    closedir(d);
    return (rmdir(path) == 0) ? 0 : 1;
}
