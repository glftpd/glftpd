#include <config.h>
#include <pwd.h>
#include <group.h>
#include <userfile.h>
#include <groupfile.h>
#include <extensions.h>
#include <flagdefs.h>

#include <sys/types.h>
#include <stdio.h>
#include <ctype.h>
#include <fcntl.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>

static char group_name[20];
static char group_passwd[40];
static gid_t group_id;
static int group_slots = 0;
static char tempbuf[BUFSIZ];

extern struct gl_group *gr_locate(char *name);
extern struct gl_group *gr_next();
extern int gr_lock();
extern int gr_unlock();
extern int gr_rewind();
extern int gr_open(int mode);
extern int has_type(char *flags, int type);
extern void sysoplog(char *fmt, ...);
extern int gr_update(struct gl_group *grent);
extern int gr_close();
extern int gr_remove(char *name);
extern int setpwent();
extern struct passwd *getpwent();
extern int endpwent();
extern int enable_signaling();
extern int delay_signaling();
extern int update_user(struct UF user);
extern void unlock_userfile(char *username);
extern int lockload_userfile(char *username);
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);
extern void lreply(int n, char *fmt, ...);
extern void reply(int n, char *fmt, ...);
extern void load_groups(void);
extern int isgroup(char *whichgrp, char check_private, char check_priv_restrict, int check_case);
extern void errorlog(char *fmt, ...);
extern int load_groupfile(char *groupname);
extern int update_groupfile(struct GF group);
extern void unlock_groupfile(char *groupname);
extern int lockload_groupfile(char *groupname);

extern char datapath[MAXPATHLEN];
extern struct UF uf;
extern struct UF ug;
extern struct GF gf;

int grp_update()
{
    struct gl_group grp;
    grp.gr_name = group_name;
    grp.gr_passwd = group_passwd;
    grp.gr_gid = group_id;
    grp.gr_slots = group_slots;
    if (!gr_update(&grp)) {
	(void) gr_unlock();
	return (1);
    }
    return (0);
}

int find_new_gid()
{
    struct gl_group *grp;
    gid_t gid_min, gid_max;

    gid_min = 100;
    gid_max = 60000;

    group_id = gid_min;

    for (gr_rewind(), grp = gr_next(); grp; grp = gr_next()) {
	if (strcmp(group_name, grp->gr_name) == 0) {
	    return (1);
	}
	if (grp->gr_gid >= group_id) {
	    if (grp->gr_gid > gid_max)
		continue;
	    group_id = grp->gr_gid + 100;
	}
    }
    if (group_id == gid_max + 100) {
	group_id = gid_min;
	gr_rewind();
	while ((grp = gr_next())) {
	    if (grp->gr_gid != group_id)
		continue;
	    if (group_id == gid_max) {
		return (1);
	    }
	    group_id += 100;
	    gr_rewind();
	}
    }
    return 0;
}

int check_new_name()
{
    int i;

    if (strlen(group_name) > 15)
	return 2;

    if (strlen(group_name) >= 1) {
	for (i = 1; group_name[i] && isprint(group_name[i]); i++)
	    if (group_name[i] == ':' || group_name[i] == ' ' || group_name[i] == '\n')
		return 1;
	if (group_name[i])
	    return 1;

	return 0;		/* success */
    }
    return 2;
}

int close_files()
{
    if (!gr_close()) {
	errorlog("Unable to close group file");
	return (1);
    }
    (void) gr_unlock();
    return (0);
}

int open_files()
{
    if (!gr_lock()) {
	errorlog("Unable to lock group file");
	return (1);
    }
    if (!gr_open(O_RDWR)) {
	errorlog("Unable to open group file");
	return (1);
    }

    return (0);
}

int group_busy(gid_t gid)
{
    struct passwd *pwd;
    setpwent();

    while ((pwd = (struct passwd *) getpwent()) && pwd->pw_gid != gid);
    endpwent();
    if (pwd != NULL)
	return (1);
    return (0);
}

int groupadd(int msgcode, char *args)
{
    uid_t oldid = geteuid();
    /*char tempbuf[BUFSIZ]; */
    char *endptr;
    int x;

    bzero(tempbuf, sizeof(tempbuf));
    endptr = args + strlen(args);
    for (x = 0; args < endptr && *args != ' '; args++)
	if (isprint(*args) && *args != ':')
	    tempbuf[x++] = *args;
    strncpy(group_name, tempbuf, sizeof(group_name));

    args++;
    bzero(tempbuf, sizeof(tempbuf));
    for (x = 0; args < endptr && *args; args++)
	if (isprint(*args) && *args != ':')
	    tempbuf[x++] = *args;
    if (!strlen(tempbuf))
	strncpy(group_passwd, group_name, sizeof(group_passwd));
    else
	strncpy(group_passwd, tempbuf, sizeof(group_passwd));

    if (check_new_name() > 0) {
	if (check_new_name() == 2)
	    stringreply(msgcode, 333, 0);
	else
	    stringreply(msgcode, 317, 0, group_name);
	/*reply (msgcode, "!H(!B%.15s!H) is not a valid group name.!0", group_name);  */
	return (1);
    }
    delay_signaling();
    seteuid(0);
    close_files();
    if (open_files() != 0) {
	stringreply(msgcode, 318, 0);
	/*reply (msgcode, "!HUnable to open group file.!0"); */
	goto bad;
    }
    if (isgroup(group_name, 1, 0, 0)) {
	stringreply(msgcode, 319, 0, group_name);
	/*reply(msgcode, "!HGroup (!B%.15s!H) exists.!0", group_name); */
	goto bad;
    }

    if (load_groupfile("default.group")) {
	stringreply(msgcode, 380, 0, group_name);
	/*reply( msgcode, "!HThe %s file couldn't be loaded.!0", tempbuf); */
	goto bad;
    }

    find_new_gid();
    if (grp_update() != 0) {
	stringreply(msgcode, 320, 0);
	/*reply(msgcode, "!HError updating group file.!0");  */
	goto bad;
    }
    if (close_files() != 0) {
	stringreply(msgcode, 321, 0);
	/*reply (msgcode, "!HCannot rewrite group file.!0"); */
	goto bad;
    }

    /* fill the value's for the new group that are missing and create the groupfile */
    strncpy(gf.name, group_name, 24);
    snprintf(gf.custom, sizeof(gf.custom), "Added by %s", uf.name);
    strncpy(gf.groupinfo, group_passwd, sizeof(gf.groupinfo));
    update_groupfile(gf);

    stringreply(msgcode, 322, 0, group_name);
    /*reply(msgcode, "!HGroup (!B%.15s!H) successfully added.!0", group_name); */
    sysoplog("'%.23s' added group (%.15s)", uf.name, group_name);
    seteuid(oldid);
    enable_signaling();
    load_groups();
    return 0;
  bad:
    close_files();
    seteuid(oldid);
    enable_signaling();
    load_groups();
    return 1;
}

int groupdel(int msgcode, char *args)
{
    uid_t oldid = geteuid();
    struct gl_group *grp;
    char tempbuf[MAXPATHLEN];

    bzero(group_name, sizeof(group_name));
    strncpy(group_name, args, sizeof(group_name));

    delay_signaling();
    seteuid(0);
    close_files();
    if (open_files() != 0) {
	stringreply(msgcode, 318, 0);
	/*reply(msgcode, "!HUnable to open group file.!0"); */
	goto bad;
    }
    if (!(grp = gr_locate(group_name))) {
	stringreply(msgcode, 323, 0, group_name);
	/*reply (msgcode, "!HGroup (!B%.15s!H) does not exists.!0", group_name); */
	goto bad;
    }
    if (group_busy(grp->gr_gid)) {
	stringreply(msgcode, 324, 0, group_name);
	/*reply(msgcode, "!HGroup delete failed. (!B%.15s!H) linked to one or more users.!0", group_name); */
	goto bad;
    }
    if (!gr_remove(group_name)) {
	stringreply(msgcode, 325, 0);
	/*reply(msgcode, "!HFailed to delete group entry.!0"); */
	goto bad;
    }
    if (close_files() != 0) {
	stringreply(msgcode, 321, 0);
	/*reply (msgcode, "!HCannot rewrite group file.!0"); */
	goto bad;
    }

    snprintf(tempbuf, sizeof(tempbuf), "%s/groups/%s", datapath, group_name);
    if (unlink(tempbuf))
	/* some stringreply */
	lreply(msgcode, "!HUnable to remove the groupfile for %s.!0", group_name);

    stringreply(msgcode, 326, 0, group_name);
    /*reply(msgcode, "!HGroup (!B%.15s!H) successfully deleted.!0", group_name); */
    sysoplog("'%.23s' deleted group (%.15s)", uf.name, group_name);
    seteuid(oldid);
    enable_signaling();
    load_groups();
    return 0;
  bad:
    close_files();
    seteuid(oldid);
    enable_signaling();
    load_groups();
    return 1;
}

int groupdesc(int msgcode, char *args)
{
    struct gl_group *grp;
    uid_t oldid = geteuid();
/*  char tempbuf[BUFSIZ]; */
    int x, y;

    bzero(tempbuf, sizeof(tempbuf));
    bzero(group_name, sizeof(group_name));
    bzero(group_passwd, sizeof(group_passwd));
    y = 0;
    for (x = 0; x < (int) strlen(args) && args[x] != ' '; x++)
	if (isprint(args[x]) && args[x] != ':')
	    tempbuf[y++] = args[x];
	else
	    y++;
    strncpy(group_name, tempbuf, sizeof(group_name));
    if (has_type(uf.flags, _GADMIN_) && strcmp(uf.group_user[0], group_name)) {
	stringreply(msgcode, 330, 0);
	/*reply(msgcode, "Gadmins can only use this command on their own group"); */
	return 1;
    }

    bzero(tempbuf, sizeof(tempbuf));
    y = 0;
    x++;
    for (; x < (int) strlen(args) && args[x] != '\0'; x++)
	if (isprint(args[x]) && args[x] != ':')
	    tempbuf[y++] = args[x];
    if (tempbuf[0] != '\0')
	strncpy(group_passwd, tempbuf, sizeof(group_passwd));
    else {
	stringreply(msgcode, 331, 0);
	/*reply(msgcode, "!HMissing group description.!0"); */
	return (1);
    }
    delay_signaling();
    seteuid(0);
    close_files();
    if (open_files() != 0) {
	stringreply(msgcode, 318, 0);
	/*reply(msgcode, "!HUnable to open group file.!0"); */
	goto bad;
    }
    if (!(grp = gr_locate(group_name))) {
	stringreply(msgcode, 323, 0, group_name);
	/*reply (msgcode, "!HGroup (!B%.15s!H) does not exists.!0", group_name); */
	goto bad;
    }
    strncpy(group_name, grp->gr_name, sizeof(group_name));
    group_slots = grp->gr_slots;
    group_id = grp->gr_gid;
    if (grp_update() != 0) {
	(void) gr_unlock();
	stringreply(msgcode, 320, 0);
	/* reply(msgcode, "!HError updating group entry.!0"); */
	goto bad;
    }
    if (close_files() != 0) {
	stringreply(msgcode, 321, 0);
	/*reply (msgcode, "!HCannot rewrite group file.!0"); */
	goto bad;
    }
    stringreply(msgcode, 329, 0, group_name);
    /*reply(msgcode, "!HGroup (!B%.15s!H) successfully changed.!0", group_name); */

    if (lockload_groupfile(group_name)) {
	stringreply(msgcode, 488, 0);
	/* reply(msgcode, "!HUnable to load the groupfile for %s.!0", oldname); */
	goto bad;
    }
    strncpy(gf.groupinfo, group_passwd, sizeof(gf.groupinfo));
    update_groupfile(gf);

    sysoplog("'%.23s' changed groupnfo of (%.15s) to (%.40s)", uf.name, group_name, group_passwd);
    seteuid(oldid);
    enable_signaling();
    load_groups();
    return (0);
  bad:
    close_files();
    seteuid(oldid);
    enable_signaling();
    load_groups();
    return (1);
}

int group_rename(int msgcode, char *args)
{
    DIR *dirf;
    struct gl_group *grp;
    struct dirent *dn;
    struct stat st;
    char oldname[BUFSIZ];
    char tmpargs[MAXPATHLEN], *tmpptr = NULL;
    char temppath[MAXPATHLEN];
    uid_t oldid = geteuid();
    int i, y, x;

    strncpy(tmpargs, args, MAXPATHLEN);
    tmpptr = strtok(tmpargs, " ");
    if (tmpptr == NULL)
	return 1;
    strncpy(oldname, tmpptr, sizeof(oldname));
    tmpptr = strtok(NULL, " ");
    if (tmpptr != NULL)
	strncpy(group_name, tmpptr, sizeof(group_name));
    else {
	stringreply(msgcode, 332, 0);
	/*reply(msgcode, "!HMissing New Group Name.!0"); */
	return 1;
    }

    /* Check if the new name is okay */
    i = check_new_name();
    if (i == 2) {
	stringreply(msgcode, 333, 0);
	return 1;
    } else if (i > 0) {
	stringreply(msgcode, 317, 0, group_name);
	return 1;
    }

    delay_signaling();
    seteuid(0);
    close_files();

    /* Some checks to assure we can rename the group */
    if (open_files() != 0) {
	stringreply(msgcode, 318, 0);
	/*reply(msgcode, "!HUnable to open group file.!0"); */
	goto bad;
    }
    if (!(grp = gr_locate(oldname))) {
	stringreply(msgcode, 323, 0, oldname);
	/*reply (msgcode, "!HGroup (!B%.15s!H) does not exists.!0", oldname); */
	close_files();
	goto bad;
    }
    /* If we are only changing case we should check for the new groupname with case sensitivity */
    if (strcasecmp(oldname, group_name) == 0)
	i = 1;
    else
	i = 0;
    if (isgroup(group_name, 1, 0, i)) {
	stringreply(msgcode, 319, 0, group_name);
	/*reply(msgcode, "!HGroup (!B%.15s!H) exists.!0", group_name); */
	close_files();
	goto bad;
    }
    if (lockload_groupfile(oldname)) {
	stringreply(msgcode, 488, 0);
	/* reply(msgcode, "!HUnable to load the groupfile for %s.!0", oldname); */
	close_files();
	goto bad;
    }


    /* Replace the groupname in the group file struct and update/check all stuff */
    free(grp->gr_name);
    grp->gr_name = strdup(group_name);
    if (!grp->gr_name) {
	errorlog("Out of memory during strdup() in group_rename");
	(void) gr_unlock();
	stringreply(msgcode, 320, 0);
	close_files();
	goto bad;
    }
    if (!gr_update(grp)) {
	(void) gr_unlock();
	stringreply(msgcode, 320, 0);
	/*reply(msgcode, "!HError updating group entry.!0"); */
	close_files();
	goto bad;
    }
    if (close_files() != 0) {
	stringreply(msgcode, 321, 0);
	/*reply (msgcode, "!HCannot rewrite group file.!0"); */
	goto bad;
    }

    /* Make the new groupfile and remove the old one */
    strncpy(gf.name, group_name, sizeof(gf.name));
    update_groupfile(gf);
    snprintf(temppath, MAXPATHLEN, "%s/groups/%s", datapath, oldname);
    unlink(temppath);
    unlock_groupfile(oldname);

    /* Modify all group member userfiles. */
    snprintf(temppath, sizeof(temppath), "%s/users", datapath);
    dirf = opendir(temppath);
    if (!dirf)
	goto bad;
    while (1) {
	dn = readdir(dirf);
	if (!dn)
	    break;
	snprintf(temppath, MAXPATHLEN, "%s/users/%s", datapath, dn->d_name);
	stat(temppath, &st);
	if (S_ISREG(st.st_mode)) {
	    if (lockload_userfile(dn->d_name))
		continue;
	    y = 0;
	    for (x = 0; x < 10; x++) {
		if (strcmp(ug.group_user[x], oldname) == 0) {
		    if (!strncmp(dn->d_name, "default.", 8)) {
			lreply(msgcode, "WARNING : The file '%s' won't be changed since its a template file!", dn->d_name);
			continue;
		    }
		    strncpy(ug.group_user[x], group_name, sizeof(ug.group_user[x]));
		    y = 1;
		}
	    }

	    if (y)
		update_user(ug);
	    else
		unlock_userfile(ug.name);
	}
    }
    (void) closedir(dirf);

    stringreply(msgcode, 335, 0, oldname, group_name);
    /*reply(msgcode, "!HGroup (!B%.15s!H) successfully renamed to (!B%.15s!H).!0",
       oldname, group_name); */
    sysoplog("'%s' changed group name of (%s) to (%s)", uf.name, oldname, group_name);
    seteuid(oldid);
    enable_signaling();
    load_groups();
    return 0;
  bad:
    seteuid(oldid);
    enable_signaling();
    load_groups();
    return 1;
}
