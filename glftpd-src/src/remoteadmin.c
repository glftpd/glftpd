#include <config.h>
#include <pwd.h>
#include <group.h>
#include <userfile.h>
#include <extensions.h>
#include <flagdefs.h>
#include <online.h>
#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <stdarg.h>
#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>

void addip( int msgcode, char *args);
int ufchange(int msgcode, char *args, int quiet);

extern void reply( int n, char *fmt, ... );
extern void lreply( int n, char *fmt, ... );
extern int isuser( char *checkname );
extern int isgroup( char *whichgrp, char check_private, char check_priv_restrict);
extern int load_userfile( char *username );
extern int homedir(int msgcode, int quiet, char *user, char *value);
extern int lockload_userfile( char *username );
extern void unlock_userfile (char *username);
extern int lock_userfile (char *username);
extern int update_user(struct UF user);
extern char *trim( char *str );
extern int check_ip( char *testip );
extern int enable_signaling();
extern int delay_signaling();
extern int pw_lock();
extern int pw_unlock();
extern int pw_open(int mode);
extern int pw_close();
extern int pw_update(struct passwd *pwent);
extern void load_groups( void );
extern int has_type(char *flags, int type);
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern int total_users(void);
extern void show_help( int msgcode, char *fmt, ... );
extern int pw_adduser (int msgcode, char *username, char *pass);
extern int change_flags(char *flags, char *new_flags);
extern int ch_usergrp( int msgcode, gid_t groupid, struct UF user);
//extern void showuser (int msgcode, char *args);
extern struct gl_group *gr_locate(char *name); 
extern int open_files(void);
extern int close_files(void);
extern struct passwd *pw_locate();
extern int has_access(char *, int, int, struct aclmember *);
extern char *secure_pass(char *, struct aclmember *);
extern void sysoplog( char *fmt, ... );
extern void dologout( int status );
extern int is_gadmin_of(struct UF gadmin, struct UF user);

extern char datapath[MAXPATHLEN];
extern int zonecorr;
extern uid_t userid; 
extern struct passwd *pw;
extern int connection_adduser;
extern int max_users;
extern struct UF uf;
extern struct UF ug;
struct ONLINE *online;
extern int CSECTION;

char newusername[24];

int renuser( int msgcode, char *args ) {
   struct  passwd *pw;
   char *tokptr, sysbuff[ BUFSIZ ];
   char oldusername[24];
   uid_t oldid = geteuid();
   int i;

   tokptr = strtok( args, " " );
   if (!tokptr) { /* impossible? */
      stringreply(msgcode, 251, 0);
      /*reply(msgcode, "!GInvalid username!0"); */
      return 0;
   }
   strncpy(oldusername, tokptr, sizeof(oldusername));
   oldusername[sizeof(oldusername)-1] = '\0';
   if (!isuser(oldusername)) {
      stringreply(msgcode, 311, 0, oldusername);
      /*reply(msgcode, "!GUser %s does not exist!0",oldusername); */
      return 0;
   }
   for (i=0; i<max_users; i++)
     if (!strcmp(oldusername, online[i].username)) {
       stringreply(msgcode, 366, 0, oldusername);
       /*reply(msgcode, "!GUser %s is currently online, can't rename!0", oldusername); */
       return 0;
     }
   tokptr = strtok( '\0', " " );
   if (tokptr == NULL) {
     stringreply(msgcode, 367, 0);
     /*reply(msgcode, "!GNew username not provided!0"); */
     return 0;
   }

   strncpy(newusername, tokptr, sizeof(newusername));
   newusername[sizeof(newusername)-1] = '\0';
   if ((strchr(newusername,'/')) || (strchr(newusername,':'))) {
     stringreply(msgcode, 377, 0);
     /*reply(msgcode, "!GIllegal characters in username!0");*/
     return 0;
   }
   if (isuser(newusername)) {
     stringreply(msgcode, 368, 0, newusername);
     /*reply(msgcode, "!GUser %s already exists!0",newusername); */
     return 0;
   }
   if (strlen(newusername) > 23) {
     stringreply(msgcode, 52, 0);
     /*reply(msgcode, "!GUsername too long, must be at most 23 characters!0");*/
     return 0;
   }
   if (lockload_userfile(oldusername)) {
     stringreply(msgcode, 370, 0, oldusername);
     /*reply( msgcode, "!HError loading userfile for %s!0",oldusername);*/
     unlock_userfile(oldusername);
     return 0;
   }
   strncpy(ug.name, newusername, sizeof(ug.name));
   delay_signaling();
   seteuid(0);
   if (!pw_lock()) {
      stringreply(msgcode, 93, 0);
      /*reply(msgcode, "!HLock on password file failed.!0"); */
      goto failure;
   }
   if (!pw_open(O_RDWR)) {
      stringreply(msgcode, 94, 0);
      /*reply(msgcode, "!HFailed to open password file.!0"); */
      pw_unlock();
      goto failure;
   }
   if ((pw = pw_locate(oldusername)) == NULL) {
      stringreply(msgcode, 371, 0, oldusername);
      /*reply(msgcode, "!HUser %s not found in the password file.!0",oldusername); */
      pw_close();
      pw_unlock();
      goto failure;
   }
/*   strcpy(pw->pw_name, newusername); */
   free(pw->pw_name);  /* this is the 11 character bug, now fixed */
   pw->pw_name = strdup(newusername);
   if (!pw_update(pw)) {
      stringreply(msgcode, 96, 0);
      /*reply(msgcode, "!HFailed to change password entry.!0"); */
      pw_close();
      pw_unlock();
      goto failure;
   }
   pw_close();
   pw_unlock();
   close_files();
   update_user(ug);
   load_groups();
   snprintf(sysbuff, sizeof(sysbuff), "%s/users/%s", datapath, oldusername);
   unlink(sysbuff);
   unlock_userfile(oldusername);   
   seteuid(oldid);
   enable_signaling();
   sysoplog("'%.23s' renamed user '%.23s' to '%.23s'.", uf.name, oldusername, newusername);
   stringreply(msgcode, 372, 0, oldusername);
   /*reply(msgcode, "!GUser (!H%.23s!G) successfully renamed!0.", oldusername); */
   return 1;
failure:
   seteuid(oldid);
   enable_signaling();
   unlock_userfile(oldusername);      
   return 0;
}
                
int adduser( int msgcode, char *groupname, char *args ) {
   struct gl_group *grp;
   struct aclmember *entry = NULL;
   struct stat st;
   char *tokptr, *password;
   char sysbuff[ BUFSIZ ], tempbuf[ BUFSIZ ];
   char userpath[MAXPATHLEN], adduserip[5][40];
   int cnt, GADMIN = 0, i;
   uid_t oldid = geteuid();
   extern char *errmsgs[];
   
   if (lockload_userfile(uf.name)) {
	stringreply(msgcode, 373, 0);
	/*reply(msgcode, "!HUnable to load your own user file!.!0"); */
	unlock_userfile(uf.name);
	return 1;
   }
	
   if (has_type(uf.flags, _GADMIN_))
	GADMIN = 1;
	
   /* check for gadmin max adduser limits */
   if (GADMIN) {
   	if (uf.gadmin_max == 0) {
		stringreply(msgcode, 374, 0);
		/*reply(msgcode, "!HSorry, no more open slots available.!0"); */
                unlock_userfile(uf.name);
		return 1;
	}
   }
   if (groupname && !isgroup(groupname, 0, 0)) {
		stringreply(msgcode, 323, 0, groupname);
		/*reply(msgcode, "!HGroup %s does not exist.!0", groupname); */
                unlock_userfile(uf.name);
		return 1;
	}
   if (getaclentry("total_users", &entry) && ARG0) {
	if (total_users() >= atoi(ARG0)) {
		stringreply(msgcode, 375, 0);
		/*reply(msgcode, "!HSorry, no more users allowed on site.!0"); */
                unlock_userfile(uf.name);
		return 1;
	}
   }
    for (cnt = 0; cnt < 5; cnt++) 
	adduserip[cnt][0] = '\0';

   /*
    * Get username to add
    */   
   tokptr = strtok( args, " " );    
   strncpy( newusername, tokptr, sizeof( newusername ) );

   entry = NULL;
   while (getaclentry("banned_users", &entry) && ARG0) {
     int i;
     for(i = 0; entry->arg[i] != NULL; i++) {
       if (strcasecmp(entry->arg[i], newusername) == 0) {
         show_help(200, "site.adduser.banned");
         stringreply(msgcode, 376, 0);
         /*reply(msgcode, "!GAdduser attempt denied!0"); */
         unlock_userfile(uf.name);
         return 1;
       } /* if */
     } /* for */
   } /* while */
   if ( isuser( newusername ) ) {
      stringreply(msgcode, 368, 0, newusername);
      /*reply(msgcode, "!GUser already exists!0"); */
      unlock_userfile(uf.name);
      return 1;
   }
    if ((strchr(newusername,'/')) || (strchr(newusername,':'))) {
       stringreply(msgcode, 377, 0);
       /*reply(msgcode, "!GIllegal characters in username!0");*/
       unlock_userfile(uf.name);
       return 1;
    }
   
   /*
    * Get password
    */
   tokptr = strtok( '\0', " " );
   if ( tokptr == NULL ) {
        stringreply(msgcode, 378, 0);
   	/*reply( msgcode, "!GYou forgot a password!0");*/
        unlock_userfile(uf.name);
	return 1;
   } else 
	password = tokptr;

   if (strlen(password) > 8) {
      stringreply(msgcode, 100, 1);
      /*lreply(msgcode, "Be advised only the first 8 characters of that password matter"); */
      password[8] = '\0';
   }

   entry = NULL;
   cnt = 0;
   for (i=0; i<20; i++)
     errmsgs[i] = 0;

   while (getaclentry("secure_pass", &entry) && ARG1) {
     if (has_access("secure_pass", 1, 1, entry)) {
       if ((tokptr = secure_pass(password, entry)) != NULL) {
	  cnt = 1;
          for (i=0; i<20; i++)
            if (errmsgs[i] == 0) {
              errmsgs[i] = tokptr;
              i = 20;
            }
       } else {
	  cnt = 0;
	  break;
       }
     }
   } /* while */
   if (cnt) {
	stringreply(msgcode, 101, 1);
	/*lreply(msgcode, "Password not secure enough. It has to have at least:"); */
	lreply(msgcode, "%s", errmsgs[0]);
	free((char *)errmsgs[0]);
	for (i=1; i<20; i++)
	  if (errmsgs[i]) {
	    lreply(msgcode, "OR %s", errmsgs[i]);
	    free((char *)errmsgs[i]);
	  }
	stringreply(msgcode, 379, 0);
	/*reply(msgcode, "User not added."); */
	unlock_userfile(uf.name);
	return 1;
   }
   for (cnt = 0; cnt < 5; cnt++) {
 	tokptr = strtok( '\0', " ");
	if ( tokptr == NULL )
		break;
	strncpy(adduserip[cnt], tokptr, sizeof(adduserip[cnt]) );
   }

   if (GADMIN) {
        snprintf(userpath, MAXPATHLEN, "%s/users/default.%s", datapath, uf.group_user[0]);
	groupname = uf.group_user[0];
   } else if (groupname)
        snprintf(userpath, MAXPATHLEN, "%s/users/default.%s", datapath, groupname);

   if (groupname && stat(userpath, &st) > -1)
	snprintf(tempbuf, sizeof(tempbuf),"default.%s", groupname);
   else
/*	if (groupname && !GADMIN)
	  lreply(msgcode, "Warning: %s not found, using default.user instead.", userpath);
*/
   	strcpy(tempbuf, "default.user");

   if ( load_userfile(tempbuf) ) {  
        stringreply(msgcode, 380, 0, tempbuf);
        /*reply( msgcode, "!HThe %s file couldn't be loaded.!0", tempbuf); */
        unlock_userfile(uf.name);
        return 1;
   }

   if (pw_adduser(msgcode, newusername, password)) {
	stringreply(msgcode, 381, 0);
	/*reply(msgcode, "!HUnable to add user to passwd file.!0"); */
        unlock_userfile(uf.name);
	return 1;
   }
   strncpy( ug.name, newusername, 24 );
   ug.last_on = time(NULL);
   /* gadmin stuff */
   if (groupname || GADMIN)
	strncpy(ug.group_user[0], groupname, sizeof(ug.group_user[0]));
   if (GADMIN)
	change_flags(ug.flags, "+3"); 
   snprintf(ug.custom, sizeof(ug.custom), "Added by %s", uf.name);
   delay_signaling();
   seteuid(0);
   close_files();
   open_files();  
   if ((grp = gr_locate(ug.group_user[0])))
   	ch_usergrp(msgcode, (gid_t)grp->gr_gid, ug);
   else
   	ch_usergrp(msgcode, (gid_t)100, ug); 
   close_files();
   seteuid(oldid);
   enable_signaling();
   load_groups();

   update_user(ug); /* create new user, no lock needed */

   snprintf( sysbuff, sizeof(sysbuff), "%s/users/%s", datapath, newusername );
   chmod( sysbuff, S_IROTH|S_IWOTH|S_IRGRP|S_IWGRP|S_IRUSR|S_IWUSR );

   if (adduserip[0][0] != '\0') {
    stringreply(msgcode, 382, 1);
    /*lreply(msgcode, "!GUser created, now adding IPs...!0"); */
       for (cnt = 0; cnt < 5; cnt++) {
	 if (adduserip[cnt][0] != '\0') {
	  snprintf(tempbuf, sizeof(tempbuf),"%s %s", newusername, adduserip[cnt]);
	  addip(msgcode, tempbuf);
	 }
       }
    lreply (msgcode, "");
   }
   if (groupname) {
	stringreply(msgcode, 383, 0, newusername, groupname);
	/*reply( msgcode, "!GUser (!H%.23s!G) successfully added to group %s!0.",
	newusername, groupname); */
   	sysoplog("'%s' added user '%s' to group '%s'.", uf.name,
	newusername, groupname);
   } else {
	stringreply(msgcode, 384, 0, newusername);
	/*reply(msgcode, "!GUser (!H%.23s!G) successfully added!0.", newusername);  */
   	sysoplog( "'%.23s' added user '%.23s'.", uf.name, newusername );
   }
   if (uf.gadmin_max > 0)
     uf.gadmin_max--;
   update_user(uf); /* update gadmin himself */
   connection_adduser = 1;
   return 0;
}

int deluser( int msgcode, char *args ) {
   char *tokptr, username[24], sysbuff[ BUFSIZ ];
   int noaccess = 0;
   FILE *byefile;
   struct aclmember *entry = NULL;
   uid_t oldid = geteuid();
   	   
   if (lockload_userfile(uf.name)) {
	stringreply(msgcode, 373, 0);
	/*reply(msgcode, "!HUnable to load your own user file!.!0"); */
	unlock_userfile(uf.name);
	return 1;
   }

   /* Get username to add */   

   tokptr = strtok( args, " " );    
   if (!tokptr) {  /* impossible? */
      stringreply(msgcode, 251, 0);
      /*reply(msgcode, "!GInvalid username!0"); */
      unlock_userfile(uf.name);
      return 1;
   }
   strncpy( username, tokptr, sizeof( username ) );
   username[sizeof(username)-1] = '\0';
   if ( !isuser( username ) ) {                       /* Does user exist? */
      stringreply(msgcode, 311, 0, username);
      /*reply( msgcode, "!GUser %s does not exist!0", username ); */
      unlock_userfile(uf.name);      
      return 1;
   }

   if (load_userfile( username )) {
	stringreply(msgcode, 370, 0, username);
	/*reply(msgcode, "!BUnable to load user data.!0"); */
        unlock_userfile(uf.name);	
	return 1;
   }
   if (has_type(ug.flags, _DELETED_)) {
     stringreply(msgcode, 312, 0, ug.name);
     /*reply(msgcode, "User %s is already deleted.", ug.name); */
     unlock_userfile(uf.name);
     return 1;
   }
                
   if (has_type(ug.flags, _SITEOP_)) {
     if (strcmp(username, uf.name) != 0) {
       if (!has_type(uf.flags, _SITEOP_))
         noaccess++;
       else {
	 if (getaclentry("master", &entry) && ARG0 != NULL) {
	   if (strcmp(ARG0, uf.name) != 0)
	      noaccess++;
	 } else
	   noaccess++;
       }
     }
   }
   if (noaccess) {
      stringreply(msgcode, 385, 0);
      /*reply( msgcode, "!DInvalid Access. !GYou cannot delete a SITEOP.!0" ); */
      unlock_userfile(uf.name);      
      return 1;
   }
   /* gadmin check */
   if (is_gadmin_of(uf, ug) == 0) {
      stringreply(msgcode, 386, 0, uf.group_user[0]);
      /*reply( msgcode, "!DInvalid Access. !GUser is not in group (!D%.15s!G).!0", uf.group_user[0]); */
      unlock_userfile(uf.name);
      return 1;
   }

   /* now that the user is gonna be deleted it´s enough to lock the userfile here 
      and not above. */
   
   lock_userfile (ug.name);
   change_flags(ug.flags, "+6");
   if (update_user(ug) == 1) { /* couldn't update the user */
      stringreply(550, 59, 0, ug.name);
      unlock_userfile(ug.name);
      unlock_userfile(uf.name);
      return 1;
   }
   
   snprintf( sysbuff, sizeof(sysbuff), "%s/users/%s", datapath, username );
   delay_signaling();
   seteuid(0);
/*   chown( sysbuff, (uid_t)99, (gid_t)99 ); */
                      
   snprintf( sysbuff, sizeof(sysbuff), "%s/byefiles/%s.bye", datapath, username );
   byefile = fopen( sysbuff, "w" );
   if ( byefile ) {               
      snprintf( sysbuff, sizeof(sysbuff), "%%!%s/byefiles/default.bye\n", datapath );
      fputs( sysbuff, byefile );
      fclose( byefile );
   }
   seteuid(oldid);
   enable_signaling();
   sysoplog( "'%.23s' deleted user '%.23s'.", uf.name, username );

   if (strcmp(username, uf.name) == 0) {
     stringreply(msgcode, 387, 0);
     /*reply(msgcode, "!GThank you for deleting yourself.!0"); */
     update_user(uf);
     dologout(1);
   }
   stringreply(msgcode, 388, 0, username);
   /*reply( msgcode, "!GUser (!H%.23s!G) deleted.!0", username ); */

   /* if user is a gadmin with max slots, increase by one. */
  if (uf.gadmin_leech >= 0 && ug.statsection[0].ratio == 0) {
	//we give gadmin leech slot but forget to set it to usefile
	//if he is readded the gadmin still has one slot
    	ug.statsection[0].ratio = 0;
        if (update_user(ug) == 1) { /* couldn't update the user */
           stringreply(550, 59, 0, ug.name);
           unlock_userfile(ug.name);
           unlock_userfile(uf.name);
           return 1;
        }

	uf.gadmin_leech++;
	update_user(uf);
  }

  if (uf.gadmin_max >= 0) {
	uf.gadmin_max++;   
	update_user(uf);
  }
  /* in case we didn´t update the gadmin, we have to unlock his userfile */
  unlock_userfile(uf.name);
  return 0;
}

void readd( int msgcode, char *args ) {
   char *tokptr;
   char username[24];
   char workbuf[ BUFSIZ ];
   uid_t oldid = geteuid();
   
   if (lockload_userfile(uf.name)) {
	stringreply(msgcode, 373, 0);
	/*reply(msgcode, "!HUnable to load your own user file!.!0"); */
	unlock_userfile(uf.name);
	return;
   }

   if (has_type(uf.flags, _GADMIN_)) {
   	if (uf.gadmin_max == 0) {
	  stringreply(msgcode, 374, 0);
	  /*reply(msgcode, "!HSorry, no more open slots available.!0"); */
          unlock_userfile(uf.name);
	  return;
	}
   }

   tokptr = strtok( args, " " );	 
   if (!tokptr) {
      stringreply(msgcode, 251, 0);
      /*reply(msgcode, "!GInvalid username!0"); */
      unlock_userfile(uf.name);
      return;
   }
   strncpy( username, tokptr, 23 );
  
   if (strcmp(uf.name, username) == 0) {
	stringreply(msgcode, 389, 0);
	/*reply(msgcode, "!BCan't readd yourself.!0"); */
	unlock_userfile(uf.name);
	return;
   }

   if (lockload_userfile( username )) {
	stringreply(msgcode, 370, 0, username);
	/*reply(msgcode, "!BUnable to load user data.!0"); */
        unlock_userfile(uf.name);
	unlock_userfile(username);
	return;
   }
   if (!has_type(ug.flags, _DELETED_)) {
	stringreply(msgcode, 390, 0, username);
   	/*reply(msgcode, "!BUser %.23s has not been deleted.!0", username); */
        unlock_userfile(uf.name);   	
	unlock_userfile(username);
	return;
   }

   if (is_gadmin_of(uf, ug) == 0) {
	stringreply(msgcode, 391, 0, uf.group_user[0]);
   	/*reply( msgcode, "!DInvalid Access. !GUser was not in group %.15s.", uf.group_user[0]); */
        unlock_userfile(uf.name);
	unlock_userfile(username);
   	return;
   } 
   /* if user has leech but gadmin doesn't have enough leech slots */
   if (uf.gadmin_leech == 0 && ug.statsection[0].ratio == 0) {
	stringreply(msgcode, 392, 0);
	/*reply(msgcode, "!DCan't readd user: ratio is 0 and you don't have enough leech slots.!0"); */
        unlock_userfile(uf.name);
	unlock_userfile(username);
	return;
   }

   change_flags(ug.flags, "-6");
   if (uf.gadmin_max > 0)
     uf.gadmin_max--;
   if (uf.gadmin_leech > 0 && ug.statsection[0].ratio == 0)
     uf.gadmin_leech--;
   update_user(uf);
   update_user(ug);
   delay_signaling();			
   seteuid(0);					  
   snprintf( workbuf, sizeof(workbuf), "%s/byefiles/%s.bye", datapath, ug.name );
   unlink( workbuf );
	
   snprintf( workbuf, sizeof(workbuf), "%s/users/%s", datapath, ug.name );
   chown( workbuf, (uid_t)0, (gid_t)0 );
   seteuid(oldid);
   enable_signaling();
   sysoplog( "'%.23s' readded '%.23s'.", uf.name, username );
   stringreply(msgcode, 393, 0, username);
   /*reply( msgcode, "!GUser (!H%.23s!G) readded.!0",username); */
}


int ip_warning(int msgcode, int ipcheck, char *username, char *ip_to_add) {
   switch (ipcheck) {
        case 1:  /* IP OK */
                break;
        case 2: /* Needs a Usermask */
		stringreply(msgcode, 394, 1);
/*		lreply(msgcode,
		"!BIP not added: it must contain an ident. !HType !DSITE ADDIP !Hfor help.!0");
*/
		return 1; 
        case 3: /* Needs a Hostmask */
		stringreply(msgcode, 395, 1);
		/*lreply(msgcode,
		"!BIP not added: it must contain a hostname. !HType !DSITE ADDIP !Hfor help.!0");
*/
		return 1;
        case 4: /*Risky Usermask */
		stringreply(msgcode, 396, 1);
                /*lreply(msgcode, "!BIP not added: that ident is invalid.!0"); */
                return 1;
        case 5: /* Non-numeric IP */
		stringreply(msgcode, 397, 1);
		/*lreply(msgcode, "!BIP not added: you can't add non-numeric IPs.!0"); */
		return 1;
	case 6: /* IP too vague */
		stringreply(msgcode, 398, 1);
                /*lreply(msgcode, "!Bsecure_ip: IP mask not added: it is not specific enough.!0"); */
		return 1;
   } /* switch */
  return 0;
}

void addip( int msgcode, char *args ) {
   char *tokptr, username[24], *ip_to_add[10], notaddedyet = 1;
   int  ct, ct2, ct3, numips;
   										
    /* Get username to change */	
   tokptr = strtok( args, " " );	 
   if (!tokptr) {
      stringreply(msgcode, 251, 1);
      /*lreply(msgcode, "!GInvalid username!0"); */
      return;
   }
   strncpy( username, tokptr, 23 );
   if ( !isuser(username) ) {
      stringreply(msgcode, 311, 1, username);
      /*lreply( msgcode, "!GUnknown User.!0"); */
      return;
   }

   for (ct = 0; ct < 10; ct++) {	
     if ((tokptr = strtok(NULL, " ")) == NULL)
       break; 
     ip_to_add[ct] = tokptr;
   }
   numips = ct;
   if (numips == 0) {
     stringreply(msgcode, 399, 1);
     /*lreply(msgcode, "!BYou need to specify a username@IP to add.!0"); */
     return;
   }
   if (lockload_userfile( username )) {
	stringreply(msgcode, 370, 1, username);
        /*lreply(msgcode, "!BUnable to load user data.!0"); */
        unlock_userfile(username);
        return;
   }
   if (is_gadmin_of(uf, ug) == 0) {        
     stringreply(msgcode, 386, 1, uf.group_user[0]);
   /*lreply( msgcode, "!DInvalid Access. !GUser is not in group (!D%.15s!G).", uf.group_user[0]); */
     unlock_userfile(username);
     return;
   }
 
   for (ct2 = 0; ct2 < numips; ct2++) {
     if (ip_warning(msgcode, check_ip(ip_to_add[ct2]), username, ip_to_add[ct2]))
       continue;
     for ( ct = 0; ct < 10; ct++ )  {
       if ( ug.ip[ ct ][ 0 ] == '\0' ) {
         if (notaddedyet)
           strncpy( ug.ip[ ct ], ip_to_add[ct2], sizeof( ug.ip[ ct ] ) );
         break; 
       } else if (match(ip_to_add[ct2], ug.ip[ct])) {
         stringreply(msgcode, 103, 1, ip_to_add[ct2]);
         /*lreply(msgcode, "IP '%s' not added: an equal or broader mask already exists.",
         ip_to_add[ct2]); */
         ct = 99;  /* works better than break in this case */
       } else if (match(ug.ip[ct], ip_to_add[ct2])) {
         stringreply(msgcode, 334, 1, ug.ip[ct]);
         /*lreply(msgcode, "auto-removing %s", ug.ip[ct]); */
         sysoplog( "'%.23s' auto-removed ip '%s' from '%.23s'", uf.name, ug.ip[ct], username );
         ug.ip[ct][0] = '\0';
         if (notaddedyet) {
           strncpy( ug.ip[ ct ], ip_to_add[ct2], sizeof( ug.ip[ ct ] ) );
           notaddedyet = 0;
         }
       }
     }
     if (ct == 100) continue; /* special case above, see ct = 99 */

     if (ct == 10 && notaddedyet) {
       stringreply(msgcode, 400, 1);
       /*lreply( msgcode, "!GUser has maximum number of IPS currently (!g10!G)!0"); */
       break;
     }
     notaddedyet = 1;
     sysoplog( "'%.23s' added ip '%s' to '%.23s'", uf.name, ip_to_add[ct2], username );
     stringreply(msgcode, 401, 1, ip_to_add[ct2], username);
     /*lreply( msgcode, "!GIP (!H%s!G) successfully added to !H%.23s.!0", ip_to_add[ct2], username);*/

     for (ct = 0; ct < 9; ct++) { /* get rid empty slots in the middle */
       if (ug.ip[ct][0] != '\0')
         continue;
       for(ct3=ct+1; ct3<10; ct3++) {
         if (ug.ip[ct3][0] != '\0') {
           strncpy(ug.ip[ct], ug.ip[ct3], sizeof(ug.ip[ct]));
           ug.ip[ct3][0] = '\0';
           break;
         }
       } /* inner for */
     } /* for */

   } /* for */
   update_user(ug);
}
                                                                
int findip(char *iptofind, int *whichip) {
  int i;

  for(i=0; i<10; i++)
    if (strcmp(ug.ip[i],iptofind) == 0) {
      *whichip = i;
      return 1;
    }
  return 0;
}

void delip( int msgcode, char *args ) {
   char *tokptr;
   char username[24];
   char *ip_to_del[10];
   int  whichip = 999;
   char old_ip[BUFSIZ];
   int  numips=1;
   int  ct, cnt,i;

   tokptr = strtok( args, " " );	 
   if (!tokptr) {
      stringreply(msgcode, 251, 0);
      /*reply(msgcode, "!GInvalid username!0"); */
      return;
   }
   strncpy( username, tokptr, 23 );
   if ( !isuser( username ) ) {
      stringreply(msgcode, 311, 0, username);
      /*reply( msgcode, "!GInvalid User.!0"); */
      return;
   }
   
   tokptr = strtok( '\0', " " );
   if ( tokptr == NULL ) {
      stringreply(msgcode, 402, 0);
      /*reply( msgcode, "!GSpecify which IP(s) to delete (!g0-9 or user@host!G)!0"); */
      return;
   }
   ip_to_del[0] = tokptr;
   for(i=1; i<10; i++) {
     if ((ip_to_del[i] = strtok(NULL," ")))
       numips++;
     else
       break;
   }
   if (lockload_userfile( username )) {
	stringreply(msgcode, 370, 0, username);
	/*reply(msgcode, "!BUnable to load user data.!0"); */
	unlock_userfile(username);
	return;
   }
   if (is_gadmin_of(uf, ug) == 0) {      
	stringreply(msgcode, 386, 0, uf.group_user[0]);
/*	lreply( msgcode, "!DInvalid Access. !GUser is not in group (!D%.15s!G).!0", uf.group_user[0]); */
	unlock_userfile(username);
	return;
   }
      
  for(i=0; i<numips; i++) {   /* main loop starts here */
   if (strlen(ip_to_del[i])>1 || !isdigit(ip_to_del[i][0])) /* if it's not an ip number */
     if (!findip(ip_to_del[i],&whichip)) {
       stringreply(msgcode, 403, 1, ip_to_del[i]);
       /*lreply(msgcode, "!GIP %s not found.!0",ip_to_del[i]);  */
       continue;
     }
   if (whichip == 999)  /* if the ip was not found by findip() */
     whichip = atoi( ip_to_del[i] );
   
   strncpy( old_ip, ug.ip[whichip], sizeof( old_ip ) );
   
   ug.ip[whichip][0] = '\0';
   if ( old_ip[ 0 ] == '\0' ) {
      stringreply(msgcode, 404, 1, whichip);
      /*lreply( msgcode, "!GUser does not have that IP (%i)!0",whichip); */
      unlock_userfile(username);
      break;
   } else {
      sysoplog( "'%.23s' removed ip '%s' from '%.23s'", uf.name, old_ip, username );
      stringreply(msgcode, 405, 1, old_ip, username);
      /*lreply( msgcode, "!GIP (!H%s!G) removed from !H%.23s!G.!0", old_ip, username); */
   }
   whichip = 999;
  } /* end of main loop (for)  */
   for (ct = 0; ct < 9; ct++) {
     if (ug.ip[ct][0] != '\0') /* skip anything that's not an empty slot */
       continue;
     for(cnt=ct+1; cnt<10; cnt++) {
       if (ug.ip[cnt][0] != '\0') { /* found a used slot, so we swap them */
         strncpy(ug.ip[ct], ug.ip[cnt], sizeof(ug.ip[ct]));
         ug.ip[cnt][0] = '\0';
         break;
       }
     } /* for */
   } /* for */
   update_user(ug);
   stringreply(msgcode, 406, 0);
   /*reply(msgcode,"!GDone!0"); */
}

#define NUM_FIELDS 18

char *fields[ NUM_FIELDS ] =
   { "ratio",
     "sratio",
     "max_dlspeed",
     "max_ulspeed",
     "max_sim_down",
     "max_sim_up",
     "wkly_allotment",
     "idle_time",
     "tagline",
     "comment",
     "num_logins",
     "time_limit",
     "timeframe",
     "credits",
     "flags",
     "homedir",
     "startup_dir",
     "group_slots" };
          
char *field_help[ NUM_FIELDS ] =
   { "[0-9] The user's ratio",
     "[Str] [0-9] User's section ratio",
     "[Str] User's max download speed in KiloBytes/sec",
     "[Str] User's max upload speed in KiloBytes/sec",
     "[Num] User's max simultaneous downloads",
     "[Num] User's max simultaneous uploads",
     "[Num,Num] Section,Weekly credit allotment",
     "[Str] The user's default idle time",
     "[Str] The user's tagline",
     "[Str] The user's comment",
     "[Num] [Num] Max concurrent connections [ from same IP ] (0=unlimited)",
     "[Str] User's time limit",
     "[0-23 0-23] The hours between which the user can log in",
     "[Kb]  User's Credits (use SITE GIVE to ADD)",
     "[Str] User's Flags",
     "[Str] User's Home Directory",
     "[Str] User's Start-up Directory",
     "[Num Num] Num of slots (-1 = Unlimited)" };


int ufchange_grp (char *incoming) {
   struct dirent *dn;
   struct stat st;
   DIR *dirg;
   char userpath[MAXPATHLEN];
   char ufchangetext[1024];
   char *changetext, *gname;
   int usercount = 0, i;

  gname = strtok(incoming, " ");
  if (gname == NULL) {
    stringreply(200, 407, 0);
    /*reply(200, "Error: group name not specified"); */
    return 1;
  }
  changetext = strtok(NULL, "\0");
  if (changetext == NULL) {
    stringreply(200, 408, 0);
    /*reply(200, "Error: no change text specified"); */
    return 1;
  }
  snprintf(userpath, sizeof(userpath), "%s/users", datapath);
  dirg = opendir(userpath);
  if (!dirg) {
	stringreply(200, 299, 0, userpath);
	/*reply(200, "Error opening :%s", userpath); */
	return 1;
  }
  while ((dn = readdir(dirg))) {
    snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
    if (stat(userpath, &st) != 0) continue;
    if (!S_ISREG(st.st_mode)) continue;
    if (strncasecmp("default.", dn->d_name, 8) == 0) continue;
    if (load_userfile(dn->d_name)) continue;
    for (i=0; i<10; i++) {
      if ((ug.group_user[i] != NULL && !strcmp(ug.group_user[i], gname)) ||
          (ug.group_priv[i] != NULL && !strcmp(ug.group_priv[i], gname)))
            break;
    }
    if (i == 10) continue;
    snprintf(ufchangetext, sizeof(ufchangetext), "%s %s",dn->d_name, changetext);
    if (ufchange(200, ufchangetext, 1) == 0)
      usercount++;
  }
  if (dirg) closedir(dirg);
  stringreply(200, 409, 0, usercount);
  /*reply(200, "Change command applied to %d users.", usercount); */
  if (usercount)
    return 0;
  return 1;
}

int ufchange_all (char *incoming) {
   struct dirent *dn;
   struct stat st;
   DIR *dirg;
   char userpath[MAXPATHLEN];
   char ufchangetext[1024];
   int usercount = 0;

  snprintf(userpath, sizeof(userpath), "%s/users", datapath);
  dirg = opendir(userpath);
  if (!dirg) {
	stringreply(200, 299, 0, userpath);
        /*reply(200, "Error opening :%s", userpath); */
        return 1;
  }
  while ((dn = readdir(dirg))) {
    snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
    if (stat(userpath, &st) != 0) continue;
    if (!S_ISREG(st.st_mode)) continue;
    if (strncasecmp("default.", dn->d_name, 8) == 0) continue;
    if (load_userfile(dn->d_name)) continue;
    snprintf(ufchangetext, sizeof(ufchangetext), "%s %s",dn->d_name, incoming);
    if (ufchange(200, ufchangetext, 1) == 0)
      usercount++;
  }
  if (dirg) closedir(dirg);
  stringreply(200, 409, 0, usercount);
  /*reply(200, "Change command applied to %d users.", usercount); */
  if (usercount)
    return 0;
  return 1;
}

int ufchange_mult (char *incoming) {
    char *nameptr;
    char *names[30];
    int i = 0, exitcode = 1;
    char changetext[1024];

    nameptr = strtok(&incoming[2], " ");
    while( nameptr && nameptr[0] != '}' && i < 30 ) {
      names[i++] = nameptr;
      nameptr = strtok(NULL, " ");
    }
    if (nameptr == NULL || nameptr[0] != '}') {
      stringreply(530, 410, 0);
      /*reply(530, "} not found in list of usernames."); */
      return 1;
    }
    
    for (; --i >= 0; ) {
      snprintf(changetext, sizeof(changetext), "%s %s", names[i], &nameptr[2]);
      if (ufchange( 200, changetext, 1))
        stringreply(200, 411, 1, names[i]);
        /*lreply(200, "Error modifying %s", names[i]); */
      else {
        stringreply(200, 412, 1, names[i]);
        /*lreply(200, "Successfully modified %s", names[i]); */
	exitcode = 0; /* if at least one was successful, we return success */
      }
    }
    stringreply(200, 406, 0);
    /*reply(200, "Done"); */
    return exitcode;
}

int ufchange(int msgcode, char *args, int quiet) {
	char *tokptr, user_name[24];
	char field[BUFSIZ], value[BUFSIZ];
	int ct, okay = 0;

	/* Get/check user_name */
	tokptr = strtok(args, " ");
        if (!tokptr) {
	  stringreply(msgcode, 251, 0);
          /*reply(msgcode, "!GInvalid username!0"); */
          return 1;
        }
	strncpy(user_name, tokptr, 23);

	if (strncasecmp(user_name, "HELP", 4) == 0) {
		if (!quiet) {
		  stringreply(msgcode, 413, 1);
		  /*lreply(msgcode, "Valid fields & descriptions:");
		  lreply(msgcode, ""); */
		  for (ct = 0; ct < NUM_FIELDS; ct++)
			stringreply(msgcode, 414, 1, fields[ct], field_help[ct]);
			/*lreply(msgcode, "!G%-17.17s !g%s!0", fields[ct], field_help[ct]); 
		  lreply(msgcode, ""); */
		  stringreply(msgcode, 7, 0);
		  /*reply(msgcode, "Command successful."); */
		}
		return 1;
	}

    /* check if user exists, may not need to continue */
	if (!isuser(user_name)) {
		if (!quiet)
		  stringreply(msgcode, 311, 0, user_name);
		  /*reply(msgcode, "!GInvalid User!0"); */
		return 1;
	}
	if (strncmp(user_name, "default.", 8) == 0) {
		if (!quiet)
		  stringreply(msgcode, 415, 0);
		  /*reply(msgcode, "Modifying default.* files this way is bad. Use vi."); */
		return 1;
	}

	/* Get <field> value or show user info */
	if ((tokptr = strtok(NULL, " ")) == NULL) {
		  reply(msgcode, "Disabled feature..."); 
		/* No <field>, show user information */
//		if (!quiet)
//		  showuser(msgcode, user_name);
		return 1;
	}
	strncpy(field, tokptr, sizeof(field));
	if (strcmp(field, "flags") != 0 && strcmp(field, "ratio") != 0 &&
            strcmp(field, "sratio") != 0 && strcmp(field, "homedir") != 0) {
          if (!has_access("-change", quiet, 0, NULL))
            return 1;
	}

	/* Get <value> or show field help */
	value[0] = '\0';
	do {
		if ((tokptr = strtok(NULL, " "))) {
			strncat(value, tokptr, sizeof(value) - strlen(value) -1);
			strcat(value, " ");
		}
	} while (tokptr); 

	trim(value);

	if (value[0] == '\0' && strcmp(field, "homedir") != 0) {
		/* No <value>, show help on field */
		for (ct = 0; ct < NUM_FIELDS; ct++) {
			if (strcmp(field, fields[ct]) == 0) {
				if (!quiet)
				  stringreply(msgcode, 416, 0, fields[ct], field_help[ct]);
				  /*reply(msgcode, "!G%s  !g%s!0", fields[ct], field_help[ct]); */
				return 1;
			}
		}
		if (!quiet) {
		  stringreply(msgcode, 413, 1);
		  /*lreply(msgcode, "!GValid fields:!0");
		  lreply(msgcode, ""); */
		  for (ct = 0; ct < NUM_FIELDS; ct++)
			stringreply(msgcode, 414, 1, fields[ct], field_help[ct]);
			/*lreply(msgcode, "!E%-17.17s !g%s!0", fields[ct], field_help[ct]); */
		  reply(msgcode, "");
		}
		return 1;
	}

	/* check for valid field */
	for (ct = 0; ct < NUM_FIELDS; ct++)
		if (strcmp(field, fields[ct]) == 0)
		  okay = 1;

	/* field not valid */
	if (okay == 0) {
		if (!quiet) {
		  stringreply(msgcode, 417, 1);
		  /*reply(msgcode, "!GInvalid Field!0"); */
		  stringreply(msgcode, 413, 1);
		  /*lreply(msgcode, "!GValid fields:!0"); */
		  lreply(msgcode, "");
		  for (ct = 0; ct < NUM_FIELDS; ct++)
			stringreply(msgcode, 414, 1, fields[ct], field_help[ct]);
			/*lreply(msgcode, "!E%-17.17s !g%s!0", fields[ct], field_help[ct]); */
		  reply(msgcode, "");
		}
		return 1;
	}

	/* save old values and load in values for the user we're modding */
	if (lockload_userfile(uf.name)) {
		if (!quiet)
		  stringreply(msgcode, 373, 0);
		  /*reply(msgcode, "!BUnable to load user data.!0"); */
		unlock_userfile(uf.name);        
		return 1;
	}

	if (lockload_userfile(user_name)) {
		if (!quiet)
		  stringreply(msgcode, 370, 0, user_name);
		  /*reply(msgcode, "!BUnable to load user data.!0"); */
		unlock_userfile(user_name);        
		return 1;
	}

	if (strcmp(field, "flags") == 0) {
		int noaccess = 0;
		char oldflags[sizeof(uf.flags)];
   		struct aclmember *entry = NULL;
		if (!has_access("-changeflags", quiet, 0, NULL)) {
			unlock_userfile(user_name);
			unlock_userfile(uf.name);
			return 1;
		}
		if (strcmp(uf.name, ug.name) != 0 && has_type(ug.flags, _SITEOP_)) {
		  if (getaclentry("master", &entry) && ARG0 != NULL) {
		    if (strcmp(ARG0, uf.name) != 0)
		      noaccess++;
		  } else
		    noaccess++;
		} 
		if (noaccess) {
		  if (!quiet)
		    stringreply(msgcode, 418, 0);
		    /*reply(msgcode, "!DInvalid Access. !GCannot change flags for other SITEOPS.!0"); */
                  unlock_userfile(user_name);
		  unlock_userfile(uf.name);
		  return 1;
		}
		if (strchr(value, '6')) {
		  if (!quiet)
		    stringreply(msgcode, 419, 0);
		    /*reply(msgcode, "!DFlag '6' : Use !HSITE DELUSER !Dor !HSITE READD !Dto change.!0"); */
                  unlock_userfile(user_name);
		  unlock_userfile(uf.name);
		  return 1;
		}
		if (value[0] != '-' && value[0] != '+') {
		  if (!quiet)
		    stringreply(msgcode, 420, 0);
		    /*reply(msgcode, "!DError: you need to use + or - in front of flags.!0"); */
		  unlock_userfile(uf.name);
		  unlock_userfile(user_name);
		  return 1;
		}
/*		if (!quiet && strchr(value, '2') && strchr(value, '+') &&
		   (strchr(value, '1') || has_type(ug.flags, _SITEOP_)))
		  lreply(msgcode, "!DWARNING: looks like %s is a SiteOp. Flag 2 will cripple a SiteOp!!0", ug.name);
*/
		strcpy(oldflags, ug.flags);
		if (!change_flags(ug.flags, value)) {
		  if (!quiet)
		    stringreply(msgcode, 421, 1);
		    /*lreply(msgcode, "!DNo flags were changed.!0"); */
		} else
		  sysoplog("'%.23s' changed flags for '%.23s' from '%s' to '%s'",
			   uf.name, user_name, oldflags, ug.flags );
		if (!quiet && has_type(ug.flags, _SITEOP_) && has_type(ug.flags, _GADMIN_))
		  stringreply(msgcode, 422, 1, ug.name);
		  /*lreply(msgcode, "!DWARNING: %s is a SiteOp. Flag 2 will cripple a SiteOp, better remove it!!0", ug.name); */
	}
	else if (strcmp(field, "sratio") == 0) {
		int rat = -2;
		int sect = 0, found = 0;
		char *secname, *rati;
		struct aclmember *entry;

		if (!has_access("-changesratio", quiet, 0, NULL)) { 
		  unlock_userfile(user_name);
		  unlock_userfile(uf.name);
		  return 1; 
		}
		secname = strtok(value, " ");
		if (!strcmp(secname, "DEFAULT")) {
		  if (!quiet)
		    stringreply(msgcode, 423, 0);
		    /*reply(msgcode, "Use 'site change user ratio' to change the default ratio"); */
                  unlock_userfile(user_name);
		  unlock_userfile(uf.name);
		  return 1;
		}
		entry = NULL;
		while (!found && getaclentry("stat_section", &entry) && ARG0)
		  if (!strcmp(ARG0, secname))
		    found++;
		  else
		    sect++;
		if (!found) {
		  if (!quiet)
		    stringreply(msgcode, 424, 0);
		    /*reply(msgcode, "Invalid section name"); */
		    unlock_userfile(user_name);
		    unlock_userfile(uf.name);
		  return 1;
		}
		rati = strtok(NULL, " ");
		if (rati == NULL) {
		  if (!quiet)
		    stringreply(msgcode, 425, 0);
		    /*reply(msgcode, "You forgot to supply the new ratio"); */
		  unlock_userfile(user_name);  
		  unlock_userfile(uf.name);
		  return 1;
		}
		rat = atoi(rati);
		if (rat < -1 || rat > 9) {
		  if (!quiet)
		    stringreply(msgcode, 426, 0, -1);
		    /*reply(msgcode, "Ratio out of range (range is -1 to 9)"); */
		  unlock_userfile(user_name);  
		  unlock_userfile(uf.name);
		  return 1;
		}
                sysoplog("'%.23s' changed %s ratio for '%.23s' from '%d' to '%d'",
                        uf.name, secname, user_name, ug.statsection[sect].ratio, rat);
		ug.statsection[sect].ratio = rat;
	}
		
	else if (strcmp(field, "ratio") == 0) {
		int itmp = atoi(value);
	  	if (!has_access("-changeratio", quiet, 0, NULL)) { 
		    unlock_userfile(user_name);
		    unlock_userfile(uf.name);
		    return 1; 
		}
		if ((itmp < 0) || (itmp > 9)) {
			if (!quiet)
			  stringreply(msgcode, 426, 0, 0);
			  /*reply(msgcode, "!GInvalid Ratio.!0"); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		}

                if (has_type(uf.flags, _GADMIN_)) {
		  if (has_type(ug.flags, _SITEOP_) || has_type(ug.flags, _USEREDIT_)) {
		    if (!quiet)
		      stringreply(msgcode, 479, 0);
		      /*reply(msgcode, "!GError: You can't do this to a siteop or user editor.!0"); */
		    unlock_userfile(user_name);  
		    unlock_userfile(uf.name);
		    return 1;
		  }
		  if (uf.gadmin_leech < 0) {
		    if (!quiet)
		      stringreply(msgcode, 427, 0);
		      /*reply(msgcode, "!GError: Your leech slots setting is not enabled.!0"); */
		    unlock_userfile(user_name);  
		    unlock_userfile(uf.name);
		    return 1;
		  }
                  if (is_gadmin_of(uf, ug) == 0) {
		    if (!quiet)
		      stringreply(msgcode, 308, 0, user_name);
                      /*reply(msgcode, "!GError: user not in your group.!0"); */
                    unlock_userfile(user_name);  
		    unlock_userfile(uf.name);
                    return 1;
                  }
                  if (itmp != 0 && itmp != 3) {
		    if (!quiet)
		      stringreply(msgcode, 428, 0);
                      /*reply(msgcode, "!GError: you can only change ratio to 0 or 3.!0"); */
                    unlock_userfile(user_name);  
		    unlock_userfile(uf.name);
                    return 1;
                  }
                  if (itmp == 0 && ug.statsection[0].ratio != 0 && uf.gadmin_leech < 1) {
		    if (!quiet)
		      stringreply(msgcode, 429, 0);
                      /*reply(msgcode, "!GError: you can't add any more leech accounts.!0"); */
                    unlock_userfile(user_name);  
		    unlock_userfile(uf.name);
                    return 1;
                    }
		} /* gadmin block */
	  	if (itmp == 0 && ug.statsection[0].ratio != 0 && uf.gadmin_leech > 0) {
                  uf.gadmin_leech--;
		  update_user(uf);
		} else if (itmp != 0 && ug.statsection[0].ratio == 0 && uf.gadmin_leech >= 0) {
		  uf.gadmin_leech++;
		  update_user(uf);
                }
		if (!strcmp(ug.name, uf.name))
		  ug = uf;
		sysoplog("'%.23s' changed ratio for '%.23s' from '%d' to '%d'",
			uf.name, user_name, ug.statsection[0].ratio, itmp);
		ug.statsection[0].ratio = itmp;
	}
	else if (strcmp(field, "max_dlspeed") == 0) {
		long ultmp = strtoul(value, NULL, 0);  
		if (errno == ERANGE) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "!GInvalid Value. Resize.!0"); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		}
		if (!quiet)
		  stringreply(msgcode, 431, 1, "download", ug.name, ultmp);
		  /*lreply(msgcode, "Changed max download speed for %s to %lu KB/s", ug.name, ultmp); */
		ultmp = ultmp * 1024;
		sysoplog("'%.23s' changed max_dlspeed for '%.23s' from '%lu' to '%lu'",
			uf.name, user_name, ug.traffic_down, ultmp);
		ug.traffic_down = ultmp;
	}
	else if (strcmp(field, "max_ulspeed") == 0) {
		long ultmp = strtoul(value, NULL, 0);
		if (errno == ERANGE) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "!GInvalid Value. Resize.!0"); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		}
		if (!quiet)
		  stringreply(msgcode, 431, 1, "upload", ug.name, ultmp);
		  /*lreply(msgcode, "Changed max upload speed for %s to %lu KB/s", ug.name, ultmp); */
		ultmp = ultmp * 1024;
		sysoplog("'%.23s' changed max_ulspeed for '%.23s' from '%lu' to '%lu'",
			uf.name, user_name, ug.traffic_up, ultmp);
		ug.traffic_up = ultmp;
	}
	else if (strcmp(field, "max_sim_up") == 0) {
		int num = atoi(value);
		if (num < -1 || num > 30000) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "Invalid value."); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		}
		if (!quiet)
		  stringreply(msgcode, 432, 1, "upload", ug.name, num);
		  /*lreply(msgcode, "Changed max simultaneous uploads for %s to %d.", ug.name, num); */
		sysoplog("'%.23s' changed max_sim_up for '%.23s' from '%d' to '%d'",
			uf.name, user_name, ug.max_uploads, num);
		ug.max_uploads = num;
	}
	else if (strcmp(field, "max_sim_down") == 0) {
		int num = atoi(value);
		if (num < -1 || num > 30000) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "Invalid value."); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		}
		if (!quiet)
		  stringreply(msgcode, 432, 1, "download", ug.name, num);
		  /*lreply(msgcode, "Changed max simultaneous downloads for %s to %d.", ug.name, num); */
		sysoplog("'%.23s' changed max_sim_down for '%.23s' from '%d' to '%d'",
			uf.name, user_name, ug.max_downloads, num);
		ug.max_downloads = num;
	}
	else if (strcmp(field, "homedir") == 0) {
		if (!has_access("-changehomedir", quiet, 0, NULL)) { 
		  unlock_userfile(user_name);
		  unlock_userfile(uf.name);
		  return 1; 
		}
		if (homedir(msgcode, quiet, user_name, value)) {
        	  if (!quiet)
		    stringreply(msgcode, 433, 1, user_name, value);
		    /*lreply(msgcode, "!HHomedir for %s changed to %s!0",user_name,value); */
        	  sysoplog("'%s' changed homedir for '%s' to %s", uf.name, user_name, value);
		} else { 
		  unlock_userfile(user_name);
		  unlock_userfile(uf.name);
		  return 1; 
		}
	}
	else if (strcmp(field, "startup_dir") == 0) {
		sysoplog("'%s' changed startup_dir for '%s' from '%.64s' to '%.64s'",
			uf.name, user_name, ug.tagline, value);
		strncpy(ug.startup_dir, value, sizeof(ug.startup_dir));
	}
	else if (strcmp(field, "tagline") == 0) {
		sysoplog("'%.23s' changed tagline for '%.23s' from '%.64s' to '%.64s'",
			uf.name, user_name, ug.tagline, value);
		strncpy(ug.tagline, value, sizeof(ug.tagline));
	}                    
        else if (strcmp(field, "comment") == 0) {
                sysoplog("'%.23s' changed comment for '%.23s' from '%.50s' to '%.50s'",
                        uf.name, user_name, ug.custom, value);
                strncpy(ug.custom, value, sizeof(ug.custom));
        }
	else if (strcmp(field, "timeframe") == 0) {
		char *val;
		int t1, t2;
		int val1, val2;
		t1 = ug.inhour;
		t2 = ug.outhour;
		val = strtok(value, " ");
		val1 = atoi(val);
		if (val1 < 0 || val1 > 23) {
		  if (!quiet)
		    stringreply(msgcode, 434, 0);
		    /*reply(msgcode, "Invalid hour"); */
		  unlock_userfile(user_name);  
		  unlock_userfile(uf.name);
		  return 1;
		}
		ug.inhour = atoi(val);
		if ((val = strtok(NULL, " "))) {
		  val2 = atoi(val);
                  if (val2 < 0 || val2 > 23) {
                    if (!quiet)
		      stringreply(msgcode, 434, 0);
                      /*reply(msgcode, "Invalid hour"); */
                    unlock_userfile(user_name);  
		    unlock_userfile(uf.name);
                    return 1;
                  }
		  ug.outhour = atoi(val);
		}
		sysoplog("%s changed timeframe for %s from '%d %d' to '%d %d'",
                        uf.name, user_name, t1, t2, ug.inhour, ug.outhour);
	}	
	else if (strcmp(field, "num_logins") == 0) {
		int itmp, itmp2;
		tokptr = strtok(value, " ");
		itmp = atoi(tokptr);
		if ((itmp < 0) || (itmp > 30000)) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "!GInvalid first number.!0"); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		}
		if ((tokptr = strtok(NULL, " "))) {
		  itmp2 = atoi(tokptr);
		  if ((itmp2 < 0) || (itmp2 > 30000)) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "!GInvalid second number.!0"); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		  }
		} else itmp2 = ug.num_logins_ip; /* not changed */
		sysoplog("'%s' changed num_logins for '%s' from '%d %d' to '%d %d'",
		  uf.name, user_name, ug.num_logins, ug.num_logins_ip, itmp, itmp2);
		ug.num_logins = itmp;
		ug.num_logins_ip = itmp2;
	}
	else if (strcmp(field, "time_limit") == 0) {
		int itmp = atoi(value);
		if (itmp < 0) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "!GInvalid Value."); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
		  	return 1;
		}
		sysoplog("'%.23s' changed time_limit for '%.23s' from '%d' to '%d'",
			uf.name, user_name, ug.time_limit, itmp);
		ug.time_limit = itmp;
	}
	else if (strcmp(field, "wkly_allotment") == 0) {
		int sec = 0;
		char *val = value;
		long ultmp;

		if (val[1] == ',') {
		  if (isdigit(val[0]))
		    sec = val[0]-48;
		  val += 2;
		}
 		ultmp = strtoul(val, NULL, 0);
		if (errno == ERANGE) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "!GInvalid Value. Resize.!0"); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
		  	return 1;
		}
		sysoplog("'%.23s' changed wkly_allotment for '%.23s' from '%d,%lu' to '%d,%lu'",
			uf.name, user_name, ug.wkly_sec, ug.weekly_allotment, sec, ultmp);
		ug.wkly_sec = sec;
		ug.weekly_allotment = ultmp;
		if (ug.statsection[sec].credits < ultmp)
		    ug.statsection[sec].credits = ultmp;
	}
	else if (strcmp(field, "idle_time") == 0) {
		signed int newidletime;

 		newidletime = atoi(value);
		sysoplog("'%.23s' changed idle_time for '%.23s' from '%d' to '%d'",
			uf.name, user_name, ug.idle_time, newidletime);
		ug.idle_time = newidletime;
	}
	else if (strcmp(field, "credits") == 0) {
		long ultmp = strtol(value, NULL, 0);
		if (errno == ERANGE) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "!GInvalid Value. Resize.!0"); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		}
		sysoplog("'%.23s' changed credits for '%.23s' from '%lu' to '%lu'",
			uf.name, user_name, ug.statsection[CSECTION].credits, ultmp);
		ug.statsection[CSECTION].credits = ultmp;
	}
        else if (strcmp(field, "group_slots") == 0) {
        	char value1[10];   /* max_slots */
        	char value2[10];   /* max leech slots (optional) */
		int itmp;
		value1[0] = '\0';
		value2[0] = '\0';
		tokptr = strtok(value, " ");
		strncpy(value1, tokptr, sizeof(value1));
		if ((tokptr = strtok(NULL, " ")))
		  strncpy(value2, tokptr, sizeof(value2));
        	itmp = strtol(value, NULL, 0);
		if (errno == ERANGE) {
			if (!quiet)
			  stringreply(msgcode, 430, 0);
			  /*reply(msgcode, "!GInvalid Value. Resize.!0"); */
			unlock_userfile(user_name);  
		  	unlock_userfile(uf.name);
			return 1;
		}
		ug.gadmin_max = itmp;
	   	sysoplog("'%.23s' changed grp slots for '%.23s' to '%.15s %d'",
                        uf.name, user_name, ug.group_user[0], ug.gadmin_max);       
		if (value2[0] != '\0') {
		  itmp = strtol(value2, NULL, 0);
		  if (errno != ERANGE) {
		    ug.gadmin_leech = itmp;
		    sysoplog("'%.23s' changed grp leech slots for '%.23s' to '%.15s %d'",
			uf.name, user_name, ug.group_user[0], ug.gadmin_leech);
		  } else
		    if (!quiet)
		      stringreply(msgcode, 435, 1);
		      /*lreply(msgcode, "!GInvalid value for leech slots. Ignored.!0"); */
		}
        }
	/* save the updates */
	update_user(ug);
	unlock_userfile(uf.name);
	if (!quiet)
	  stringreply(msgcode, 7, 0);
	  /*reply(msgcode, "!GCommand Successful.!0"); */
	return 0;
}
