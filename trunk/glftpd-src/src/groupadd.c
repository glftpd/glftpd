#include <config.h>
#include <pwd.h>
#include <group.h>
#include <userfile.h>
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
extern struct gl_group  *gr_next();
extern int gr_lock();
extern int gr_unlock();
extern int gr_rewind();
extern int gr_open(int mode);
extern int has_type(char *flags, int type);
extern void sysoplog( char *fmt, ... );
extern int gr_update (struct gl_group *grent);
extern int gr_close();
extern int gr_remove (char *name);
extern int setpwent ();
extern struct passwd *getpwent();
extern int endpwent ();
extern int enable_signaling();
extern int delay_signaling();
extern int update_user(struct UF user);
extern void unlock_userfile (char *username );
extern int lockload_userfile( char *username );
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);
extern void lreply( int n, char *fmt, ... );
extern void reply (int n, char *fmt,...);
extern void load_groups( void );
extern int isgroup( char *whichgrp, char check_private, char check_priv_restrict);

extern char datapath[MAXPATHLEN];
extern struct UF uf;
extern struct UF ug;

int grp_update () {
	struct	gl_group grp;
   	grp.gr_name = group_name;
	grp.gr_passwd = group_passwd;  
	grp.gr_gid = group_id;
	grp.gr_slots = group_slots;
	if (! gr_update (&grp)) {
		(void) gr_unlock ();
		return (1);
	}
	return (0);
}

int find_new_gid () {
	struct	gl_group *grp;
	gid_t	gid_min, gid_max;

       gid_min = 100;
       gid_max = 60000;

	group_id = gid_min;

	for (gr_rewind (), grp = gr_next ();grp;grp = gr_next ()) {
		if (strcmp (group_name, grp->gr_name) == 0) {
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

int check_new_name () {
	int	i;

	if (strlen (group_name) > 15)
		return 2;

	if (strlen (group_name) >= 1) {
		for (i = 1;group_name[i] && isprint (group_name[i]);i++)
			if (group_name[i] == ':' || group_name[i] == ' ' ||
					group_name[i] == '\n')
				return 1;
		if (group_name[i])
			return 1;

		return 0; /* success */
	}
	return 2;
}

int close_files () {
	if (! gr_close ()) {
		errorlog("Unable to close group file");
		return (1);
	}
	(void) gr_unlock ();
	return (0);
}

int open_files () {
	if (! gr_lock ()) {
		errorlog("Unable to lock group file");
		return (1);
	}
	if (! gr_open (O_RDWR)) {
		errorlog("Unable to open group file");
		return (1);
	}

	return (0);
}

int group_busy(gid_t gid) {
	struct passwd *pwd;
	setpwent();
	
	while ((pwd = (struct passwd *)getpwent() ) && pwd->pw_gid != gid)
		;
	endpwent();
	if (pwd != NULL)
		return (1);
	return (0);
}

int groupadd (int msgcode, char *args) {
	uid_t oldid = geteuid();
	/*char tempbuf[BUFSIZ]; */
	char *endptr;
	int x;

	bzero(tempbuf, sizeof(tempbuf));
	endptr = args + strlen(args);
	for(x=0; args < endptr && *args != ' '; args++) 
		if (isprint(*args) && *args != ':')
			tempbuf[x++] = *args;
	strncpy(group_name, tempbuf, sizeof(group_name));

	args++;
	bzero(tempbuf, sizeof(tempbuf));
	for (x=0; args < endptr && *args; args++) 
		if (isprint(*args) && *args != ':')
			tempbuf[x++] = *args;   
       	strncpy(group_passwd, tempbuf, sizeof(group_passwd));

	if (check_new_name () > 0) {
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
	if (open_files () != 0) {
		stringreply(msgcode, 318, 0);
		/*reply (msgcode, "!HUnable to open group file.!0"); */
		goto bad;
	}
	if (isgroup(group_name, 1, 0)) {
		stringreply(msgcode, 319, 0, group_name);
		/*reply(msgcode, "!HGroup (!B%.15s!H) exists.!0", group_name); */
		goto bad;
	} 
	find_new_gid();
	if (grp_update() != 0) {
		stringreply(msgcode, 320, 0);
		/*reply(msgcode, "!HError updating group file.!0");   */
 		goto bad;
 	} 
	if (close_files() != 0) {
		stringreply(msgcode, 321, 0);
		/*reply (msgcode, "!HCannot rewrite group file.!0"); */
		goto bad;
	}
	stringreply(msgcode, 322, 0, group_name);
	/*reply(msgcode, "!HGroup (!B%.15s!H) successfully added.!0", group_name); */
	sysoplog("'%.23s' added group (%.15s)",uf.name, group_name);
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

int groupdel (int msgcode, char *args) {
	uid_t oldid = geteuid();
	struct gl_group *grp;

	bzero(group_name, sizeof(group_name));
        strncpy (group_name, args, sizeof(group_name));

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
        if (!gr_remove (group_name)) {
		stringreply(msgcode, 325, 0);
		/*reply(msgcode, "!HFailed to delete group entry.!0"); */
		goto bad;
        }
        if (close_files () != 0) {
		stringreply(msgcode, 321, 0);
	    	/*reply (msgcode, "!HCannot rewrite group file.!0"); */
		goto bad;
        }
	stringreply(msgcode, 326, 0, group_name);
        /*reply(msgcode, "!HGroup (!B%.15s!H) successfully deleted.!0", group_name); */
        sysoplog("'%.23s' deleted group (%.15s)",uf.name, group_name);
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

int grouplogins (int msgcode, char *args) {
	struct gl_group *grp;
	char *tokptr;
	uid_t oldid = geteuid();

	bzero(group_name, sizeof(group_name));
	tokptr = strtok(args, " ");
	if (!tokptr) {
		stringreply(msgcode, 327, 0);
		/*reply(msgcode, "!HMissing group name.!0"); */
		return(1);
	}
	strncpy(group_name, tokptr, sizeof(group_name));
	tokptr = strtok(NULL, " ");
	if (!tokptr) {
		stringreply(msgcode, 328, 0);
	        /*reply(msgcode, "!HMissing group login restriction.!0"); */
                return (1);
        }
	group_slots = atoi(tokptr);
	delay_signaling();
        seteuid(0);
 	close_files(); /* Make sure group file is closed first */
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
	grp->gr_slots = group_slots;
	if (!gr_update (grp)) {          
		(void) gr_unlock ();    
		stringreply(msgcode, 320, 0);
	  	/*reply(msgcode, "!HError updating group entry.!0"); */
                goto bad;
        }
        if (close_files() != 0) {
		stringreply(msgcode, 321, 0);
                /*reply (msgcode, "!HCannot rewrite group file.!0"); */
                goto bad;
        }
	stringreply(msgcode, 329, 0, group_name);
        /*reply(msgcode, "!HGroup (!B%.15s!H) successfully changed.!0", group_name); */
        sysoplog("'%.23s' changed group logins of (%.15s) to (%d)",uf.name, group_name, group_slots);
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

int groupdesc (int msgcode, char *args) {
  struct gl_group *grp;
  uid_t oldid = geteuid();
/*  char tempbuf[BUFSIZ]; */
  int x,y;

  bzero(tempbuf, sizeof(tempbuf));
  bzero(group_name, sizeof(group_name));
  bzero(group_passwd, sizeof(group_passwd));
  y = 0;
  for (x = 0; x < strlen(args) && args[x] != ' '; x++)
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
 	for (; x < strlen(args) && args[x] != '\0'; x++)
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
		(void)gr_unlock();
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
 	sysoplog("'%.23s' changed groupnfo of (%.15s) to (%.40s)",uf.name, group_name, group_passwd);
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

int group_rename(int msgcode, char *args) {
	struct gl_group *grp;
	struct dirent *dn;
	struct stat st;
	DIR *dirf;
	uid_t oldid = geteuid();
/*	char tempbuf[BUFSIZ]; */
	char temppath[MAXPATHLEN];
	char oldname[BUFSIZ];
	int x,y;

	bzero(oldname, sizeof(oldname));
	bzero(tempbuf, sizeof(tempbuf));
	y = 0;
	for (x = 0; x < BUFSIZ && args[x] != ' '; x++)
		if (isprint(args[x]) && args[x] != ':')
			tempbuf[y++] = args[x];
	strncpy(oldname, tempbuf, sizeof(oldname));
 	bzero(tempbuf, sizeof(tempbuf));
	y = 0;
	x++;
	for (; x < BUFSIZ && args[x] != '\0'; x++)
		if (isprint(args[x]) && args[x] != ':' && args[x] != ' ')
			tempbuf[y++] = args[x];
	if (tempbuf[0] != '\0') 
		strncpy(group_name, tempbuf, sizeof(group_name));
	else {
		stringreply(msgcode, 332, 0);
		/*reply(msgcode, "!HMissing New Group Name.!0"); */
		return 1;
	}
/*	if (strlen(group_name) > 11) {
	  stringreply(msgcode, 333, 0); */
	  /*reply(msgcode, "!HNew name must be 11 characters or less.!0"); */
/*	  return 1; 
	} */
	if (check_new_name() > 0) {
		if (check_new_name() == 2)
			stringreply(msgcode, 333, 0);
		else
			stringreply(msgcode, 317, 0, group_name);
		/*reply (msgcode, "!H(!B%.15s!H) is a not a valid group name.!0", group_name); */
		return 1;
	}
		
	/* Rename Group entry */
	delay_signaling();
        seteuid(0);
	close_files();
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
	if (isgroup(group_name, 1, 0)) {
		stringreply(msgcode, 319, 0, group_name);
		/*reply(msgcode, "!HGroup (!B%.15s!H) exists.!0", group_name); */
        	close_files();
		goto bad;
	} 
/*  	strcpy(grp->gr_name, group_name); */
	free(grp->gr_name);
	grp->gr_name = strdup(group_name);
	if (!grp->gr_name) {
		errorlog("Out of memory during strdup() in group_rename");
                (void)gr_unlock();
		stringreply(msgcode, 320, 0);
                close_files();
        	goto bad;
	}
        if (!gr_update(grp) ) {
                (void)gr_unlock();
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
 
	/* Modify all group member userfiles. */
 	snprintf(temppath, sizeof(temppath), "%s/users", datapath);
	dirf = opendir(temppath);
	if (!dirf)
		goto bad;
	while (1)
	{
		dn = readdir(dirf);
		if (!dn)
			break;
		snprintf(temppath, MAXPATHLEN, "%s/users/%s", datapath, dn->d_name);
		stat(temppath, &st);
		if (S_ISREG(st.st_mode))
		{
		  if (lockload_userfile(dn->d_name))
		  	continue;
		  y = 0;
		  for (x = 0; x < 10; x++) {
			if (strcmp(ug.group_user[x], oldname) == 0) {
				strncpy(ug.group_user[x], group_name, sizeof(ug.group_user[x]));
				y = 1;
			}
		  }
		  if (y)
			update_user(ug);
		}
		unlock_userfile(ug.name);
	}
 	(void)closedir(dirf);
	stringreply(msgcode, 335, 0, oldname, group_name);
        /*reply(msgcode, "!HGroup (!B%.15s!H) successfully renamed to (!B%.15s!H).!0",
		oldname, group_name); */
	sysoplog("'%s' changed group name of (%s) to (%s)",uf.name, oldname, group_name);
        seteuid(oldid);
	enable_signaling();
        return 0;
bad:
	seteuid(oldid);
	enable_signaling();
	return 1;
}
