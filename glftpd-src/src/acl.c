#include "config.h"
#include <sys/param.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <syslog.h>
#include <sys/types.h>
#include <regex.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <extensions.h>
#include <userfile.h>

static struct aclmember *aclmembers = NULL;
static struct aclmember *acltail = NULL;
int readacl(char *aclpath);

extern struct UF uf;
extern struct UF ug;
extern char remoteip[];

/*extern char *real_path(const char *pathname, char *result); */
extern void perror_reply( int code, char *string );
extern void reply(int n, char *fmt, ...);
extern int show_message( int msgcode, char *msgname );
extern int compare(char* wildcard, char* filename, int csens);
extern int has_access(char *command, int quiet, int argstart, struct aclmember *altentry);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);
extern int statsection_match(char* wildcard, char* path);


struct aclmember *getaclentry(char *keyword, struct aclmember **next) {
    do {
        if (!*next) {
                *next = aclmembers;
        } else
            *next = (*next)->next;
    } while ((*next && strcmp((*next)->keyword, keyword)));
    return (*next);
}

static struct aclmember * parseline(char *keyword) {
    struct aclmember *member;
    int cnt;
    char *ptr;
    char *findspc;

    member = (struct aclmember *) calloc(1, sizeof(struct aclmember));
    (void) strncpy(member->keyword, keyword, sizeof(member->keyword));
    cnt = 0;
    while ((ptr = strtok(NULL, " \t")) != NULL) {
        if (cnt >= MAXARGS) {
            syslog(LOG_ERR,
                "Too many args (>%d) in config file: %s %s %s %s %s ...",
                MAXARGS - 1, member->keyword, member->arg[0],
                member->arg[1], member->arg[2], member->arg[3]);
            break;
        }
        member->arg[cnt] = ptr;
	while ((findspc = strstr(member->arg[cnt], "[:space:]"))) {
		*findspc = ' ';
		*++findspc = '\0';
		strncat(member->arg[cnt], findspc+8, (sizeof(member->arg) - strlen(member->arg[cnt])));
	}
	while ((findspc = strstr(member->arg[cnt], "[:hash:]"))) {
		*findspc = '#';
		*++findspc = '\0';
		strncat(member->arg[cnt], findspc+7, (sizeof(member->arg) - strlen(member->arg[cnt])));
	}
	cnt++;
    }
    return member;
}

static int parseacl(char *aclbuf) {
    char *ptr, *aclptr = aclbuf, *line, skiplines = 0, inifip = 0;
    struct aclmember *member;

    if (!aclbuf || !(*aclbuf))
        return (0);

    while (*aclptr != '\0') {
        line = aclptr;
        while (*aclptr && *aclptr != '\n')
            aclptr++;
        *aclptr++ = (char) NULL;

        /* deal with comments */
        if ((ptr = strchr(line, '#')) != NULL)
            /* allowed escaped '#' chars for path-filter (DiB) */
            if (*(ptr-1) != '\\')
                *ptr = '\0';
        ptr = strtok(line, " \t");
        if (ptr) {
            if (strcasecmp(ptr, "include") == 0) {
                ptr = strtok(NULL, " \t");
                if (ptr) {
                    if (!readacl(ptr))
                        syslog(LOG_ERR,
                            "Error including file %s in config file", ptr);
                } else {
                    syslog(LOG_ERR,
                        "Missing filename for `include' in config file");
                }
            } else if (strcasecmp(ptr, "ifip") == 0
		&& skiplines == 0) { /* don't consider another if when we're skipping else */
	        skiplines = 1;
		inifip = 1;
		while ((ptr = strtok(NULL, " \t")) && skiplines) {
		  if (match(remoteip, ptr))
		    skiplines = 0; /* do the if true part, don't skip lines now */
		}
	    } else if (strcasecmp(ptr, "elseip") == 0) {
	      if (skiplines == 0) /* we did the if true part, so we skip else part */
	        skiplines = 1;
	      else  /* skiplines is 1 */
		if (inifip == 1) /* if we aren't in another else, do this one  */
	          skiplines = 0; /* we skipped the if true part, so we do else part */
	      inifip = 2;
	    } else if (strcasecmp(ptr, "endifip") == 0) {
	      skiplines = 0;
	      inifip = 0;
	    } else if (skiplines) { /* do nothing */
            } else {
                member = parseline(ptr);
                if (acltail)
                    acltail->next = member;
                acltail = member;
                if (!aclmembers)
                    aclmembers = member;
            }
        }
    }
    return (1);
}

int readacl(char *aclpath) {
    FILE *aclfile;
    struct stat finfo;
    char *aclbuf;

    if ((aclfile = fopen(aclpath, "r")) == NULL) {
        syslog(LOG_ERR, "cannot open config file: %s", strerror(errno));
        return (0);
    }
    if (fstat(fileno(aclfile), &finfo) != 0) {
        syslog(LOG_ERR, "cannot fstat config file: %s", strerror(errno));
        (void) fclose(aclfile);
        return (0);
    }
    if (finfo.st_size == 0) {
        aclbuf = (char *) calloc(1, 1);
    } else {
        if (!(aclbuf = (char *)malloc((unsigned) finfo.st_size + 1))) {
            syslog(LOG_ERR, "could not malloc aclbuf (%d bytes)", finfo.st_size + 1);
            (void) fclose(aclfile);
            return (0);
        }
        if (!fread(aclbuf, (size_t) finfo.st_size, 1, aclfile)) {
            syslog(LOG_ERR, "error reading config file: %s", strerror(errno));
            aclbuf = NULL;
            (void) fclose(aclfile);
            return (0);
        }
        *(aclbuf + finfo.st_size) = '\0';
    }
    (void) fclose(aclfile);
    return (parseacl(aclbuf));
}
/*#define lbasename(x) (strrchr(x,'/')?1+strrchr(x,'/'):x) */

int check_noretrieve(char *name) {
        struct aclmember *entry = NULL;
/*        char namebuf[MAXPATHLEN]; */
        int i;

/*        real_path(name, namebuf); */
        while (getaclentry("noretrieve", &entry) && ARG0) {
        for (i = 0; i< MAXARGS &&
        (entry->arg[i] != (char *)NULL) && (*(entry->arg[i]) !='\0'); i++)
/*                if (strcmp (((*(entry->arg[i]) == '/') ? namebuf :
                        lbasename (namebuf)), entry->arg[i]) == 0) */
		if (strcmp(name, entry->arg[i]) == 0)
                        return 0;
        }
return 1;
}


int fn_check( char *name ) {
	struct aclmember *entry = NULL;
	int j;
	char *sp, *path;

	ug = uf; /* so isingroup works */
	while (getaclentry("path-filter", &entry) && ARG0 != NULL ) {
/*	    if (compare(ARG0, uf.group_user[i], 0) && ARG1 && ARG2) { */
	    if (ARG1 && ARG2 && (strcmp(ARG0, "*") == 0 || isingroup(ARG0))) {
		if ((path = strrchr(name, '/')))
			++path;
		else
			path = name;
#ifndef CYGWIN
		if ((sp = (char *)re_comp(ARG2)) != 0) {
			perror_reply(553, sp); 
			return 0;
		}
		if ((re_exec(path)) != 1) {
 			show_message(553, ARG1);
			stringreply(553, 50, 0, name);
			/* reply(553, "%s: path-filter denied permission. (Filename accept)", name);   */
    			return 0;
		}
		
		for (j = 3; j < MAXARGS && entry->arg[j]; ++j) {
			if ((sp = (char *)re_comp(entry->arg[j])) != 0) { 
				perror_reply(553, sp);
				return 0;
			}
			if ((re_exec(path)) == 1) {
				show_message(553, ARG1);
				stringreply(553, 51, 0, name);
    				/*reply(553, "%s: path-filter denied permission. (Filename deny)", name); */
				return 0;
			}
		}
#else
                regex_t reg;
                if ((regcomp(&reg,ARG2,REG_NOSUB)) != 0) {
                        perror_reply(553, sp); 
                        return 0;
                }
                if ((regexec(&reg,path,0,NULL,0)) != 0) {
                        show_message(553, ARG1);
                        stringreply(553, 50, 0, name);
                        /* reply(553, "%s: path-filter denied permission. (Filename accept)", name);   */
                        return 0;
                }
                regfree(&reg);

                for (j = 3; j < MAXARGS && entry->arg[j]; ++j) {
                        if ((regcomp(&reg,entry->arg[j],REG_NOSUB)) != 0) { 
                                perror_reply(553, sp);
                                return 0;
                        }
                        if ((regexec(&reg,path,0,NULL,0)) == 0) {
                                show_message(553, ARG1);
                                stringreply(553, 51, 0, name);
                                /*reply(553, "%s: path-filter denied permission. (Filename deny)", name); */
                                return 0;
                        }
                        regfree(&reg);
                }


#endif

		return 1; /* allow */
	    } /* if compare */
	} /* while path-filter */
return 1; /* allow if no group match */
}

/* strip == 2 means we add a / to the end; if 1, we remove everything
   that follows the last / */
int rights_check(char *right, char *name, int strip) {
	struct aclmember *entry = NULL;
	char fullname[MAXPATHLEN], tempbuf[MAXPATHLEN], tempbuf2[MAXPATHLEN];
	char *ptr, *ptr2;

	/* compare() needs the trailing '/' */
	if (strip == 2)             /* add a / at the end */
        	snprintf(fullname, sizeof(fullname), "%s/", name);
	else
		strncpy(fullname, name, sizeof(fullname));
	if (strip == 1) {           /* remove anything after the last / */
 	 	if ((ptr = strrchr(fullname, '/')) != NULL)
			*++ptr = '\0';
	}
	while (getaclentry(right, &entry) && ARG0 && ARG1) {

	  strncpy(tempbuf, ARG0, sizeof(tempbuf));
	  memset(tempbuf2, 0, sizeof(tempbuf2));
	  ptr = tempbuf;
	  while ((ptr2 = strstr(ptr, "[:username:]"))) {
	    *ptr2 = '\0';
	    strncat(tempbuf2, ptr, sizeof(tempbuf2) - strlen(tempbuf2));
	    strncat(tempbuf2, uf.name, sizeof(tempbuf2) - strlen(tempbuf2));
	    ptr = ptr2 + 12;
	  }
	  strncat(tempbuf2, ptr, sizeof(tempbuf2) - strlen(tempbuf2));

	  memset(tempbuf, 0, sizeof(tempbuf));
	  ptr = tempbuf2;
	  while ((ptr2 = strstr(ptr, "[:groupname:]"))) {
            *ptr2 = '\0';
            strncat(tempbuf, ptr, sizeof(tempbuf) - strlen(tempbuf));
            strncat(tempbuf, uf.group_user[0], sizeof(tempbuf) - strlen(tempbuf));
	    ptr = ptr2 + 13;
          }
	  strncat(tempbuf, ptr, sizeof(tempbuf) - strlen(tempbuf));

	  if (ARG1 && compare(tempbuf, fullname, 1)) { /* only compare valid lines */
	    return has_access(right, 1, 1, entry);
	  }
        }
	return 0; /* access denied by default */
}

int get_section(char *cwd) {
	struct aclmember *entry = NULL;
	int cnt = 0, section = 0;
	char path[MAXPATHLEN];
  
	snprintf(path, sizeof(path), "%s/", cwd);
	while (getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
/*    		if (compare(ARG1, path, 0)) */
		if (statsection_match(ARG1, path))
	             section = cnt;
		cnt++;
	}
	if (section > 9) section = 0;
	return (section);
}

int get_credit_section(char *cwd) {
	struct aclmember *entry = NULL;
	int cnt = 0, section = 0, ct = 0;
	char path[MAXPATHLEN];
  
	snprintf(path, sizeof(path), "%s/", cwd);
	while (getaclentry("stat_section", &entry) && ARG1 && ARG2) {
/*		if (compare(ARG1, path, 0)) { */
		if (statsection_match(ARG1, path)) {
			section = cnt;
			if (strcasecmp("yes", ARG2) == 0)
				ct = 1;
			else
				ct = 0; /* use default. */
		}
		cnt++;
	}
	if (ct == 0 || section > 9)
		return 0;
	return (section);
}

int get_sect_name(char *cwd,char *name) {
 struct aclmember *entry = NULL;
 int cnt = 0, section = 0;
 char path[MAXPATHLEN];
  
 snprintf(path, sizeof(path), "%s/", cwd);
 strcpy(name,"DEFAULT");
 while (getaclentry("stat_section", &entry) && ARG1) {
  if (statsection_match(ARG1, path)) {
/*  if (compare(ARG1, path, 0)) { */
    strcpy(name,ARG0);
    section = cnt;
  }
  cnt++;
 }
 if (section > 9) section = 0;
 return section;
}
