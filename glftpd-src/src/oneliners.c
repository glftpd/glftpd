#include <config.h>
#include <userfile.h>
#include <extensions.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <oneliners.h>

extern void reply(int n, char *fmt, ...);
extern void lreply(int n, char *fmt, ...);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);
extern char *trim(char *str);
extern int show_message(int msgcode, char *msgname);
extern int delay_signaling();
extern int enable_signaling();
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern void cookiefmt(int msgcode, char *inbuf, char *outbuf, struct stat *st);
extern struct aclcookie *getacookie(char *keyword, struct aclcookie **next);
extern int readcookies(char *aclpath);

extern uid_t userid;
extern struct UF uf;
extern char datapath[MAXPATHLEN];
extern struct cookie_struct cc;

int show_oneliners(int msgcode)
{
    FILE *file;
    struct aclmember *entry = NULL;
    struct aclcookie *cookie = NULL;
    struct oneliner onel;
    struct tm *tmptr;
    char onelinerpath[MAXPATHLEN], tempbuf[BUFSIZ];
    long startpos;

    /* No oneliners entry in the conf */
    if (!getaclentry("oneliners", &entry) || !ARG0) {
	stringreply(200, 573, 0);
	/*reply(200, "Oneliners are turned off, sorry."); */
	return 0;
    }

    snprintf(onelinerpath, sizeof(onelinerpath), "%s/logs/oneliners.log", datapath);

    if ((file = fopen(onelinerpath, "rb")) == NULL)
	return (0);

    fseek(file, 0L, SEEK_END);
    startpos = ftell(file);
    startpos -= (sizeof(struct oneliner) * atoi(ARG0));
    if (startpos < 0) {
	/* There arent enough entries to go back that far */
	rewind(file);
    } else
	fseek(file, startpos, SEEK_SET);

    /* Check if we have the cookie in the mem, if not read it */
    if (!getacookie("onel.body", &cookie) && COOKIE) {
	readcookies("onel.body");
	getacookie("onel.body", &cookie);
    }

    cc.cookie_count = 0;
    while (!feof(file)) {
	if (fread(&onel, sizeof(struct oneliner), 1, file) < 1)
	    break;
	tmptr = localtime(&onel.timestamp);
	cc.cookie_count++;

	/* Fill the cookie_temp's for the output */
	strncpy(cc.cookie_temp1, onel.uname, sizeof(cc.cookie_temp1));
	strncpy(cc.cookie_temp2, onel.gname, sizeof(cc.cookie_temp2));
	strncpy(cc.cookie_temp3, onel.tagline, sizeof(cc.cookie_temp3));
	snprintf(cc.cookie_temp4, sizeof(cc.cookie_temp4), "%02d", tmptr->tm_mday);
	snprintf(cc.cookie_temp5, sizeof(cc.cookie_temp5), "%02d", tmptr->tm_mon + 1);
	snprintf(cc.cookie_temp6, sizeof(cc.cookie_temp6), "%04d", tmptr->tm_year + 1900);
	strncpy(cc.cookie_temp7, onel.message, sizeof(cc.cookie_temp7));

	/* Read/parse the cookie and output it */
	cookiefmt(msgcode, COOKIE, tempbuf, NULL);
	lreply(msgcode, "%s", tempbuf);
    }
    fclose(file);
    return (cc.cookie_count);
}

int add_oneliner(char *oneliner)
{
    FILE *file;
    struct aclmember *entry = NULL;
    struct oneliner onel;
    char onelinerpath[MAXPATHLEN];
    uid_t oldid = geteuid();

    /* No oneliners entry in the conf */
    if (!getaclentry("oneliners", &entry) || !ARG0) {
	stringreply(200, 573, 0);
	/*reply(200, "Oneliners are turned off, sorry."); */
	return 1;
    }

    snprintf(onelinerpath, sizeof(onelinerpath), "%s/logs/oneliners.log", datapath);

    /* fill the onel struct */
    strncpy(onel.uname, uf.name, sizeof(onel.uname));
    strncpy(onel.gname, uf.group_user[0], sizeof(onel.gname));
    strncpy(onel.tagline, uf.tagline, sizeof(onel.tagline));
    onel.timestamp = time(NULL);
    strncpy(onel.message, oneliner, sizeof(onel.message));

    /* go to root, write the new info's to the file */
    delay_signaling();
    seteuid(0);
    if ((file = fopen(onelinerpath, "ab")) == NULL)
	goto end;
    fwrite(&onel, sizeof(struct oneliner), 1, file);
    fflush(file);
    fclose(file);

    if (strlen(oneliner) > sizeof(onel.message)) {
	stringreply(200, 576, 0);
	/*reply(200, "!HYour oneliner was too long! Only the first 57 characters were added.!0"); */
    } else {
	stringreply(200, 577, 0);
	/*reply (200, "!HYour oneliner has been added.!0"); */
    }

  end:
    seteuid(oldid);
    enable_signaling();
    return 0;
}
