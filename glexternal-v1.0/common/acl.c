#include <sys/param.h>
#include <unistd.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <errno.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>

#include <extensions.h>
#include <userfile.h>
#include <compare.h>
#include <acl.h>
#include <flagdefs.h>

static struct aclmember *aclmembers = NULL;
static struct aclmember *acltail = NULL;

void errorlog(char *fmt,...);

/* PURPOSE   : Retrieve a named entry from the ACL                       */
/* ARGUMENTS : pointer to the keyword and a handle to the acl members    */
/* RETURNS   : pointer to the acl member containing the keyword or NULL  */
/*************************************************************************/

struct aclmember *
getaclentry(char *keyword, struct aclmember **next)
{
    do {
        if (!*next) {
                *next = aclmembers;
        } else
            *next = (*next)->next;
    } while ((*next && strcmp((*next)->keyword, keyword))
            );

    return (*next);
}

/*************************************************************************/
/* FUNCTION  : parseline (static)                                        */
/* PURPOSE   : Parse a single line into an ACL entry                     */
/* ARGUMENTS : Keyword for the entry                                     */
/*             strtok(NULL, "\t ") should return the first argument      */
/* RETURNS   : The struct aclmember * created (via malloc)               */
/*************************************************************************/

static struct aclmember *
parseline(char *keyword)
{
    struct aclmember *member;
    int cnt;
    char *ptr;
    char *findspc;

    member = (struct aclmember *) calloc(1, sizeof(struct aclmember));
    strncpy(member->keyword, keyword, MAXKWLEN);
    cnt = 0;
    while ((ptr = strtok(NULL, " \t")) != NULL) {
        if (cnt >= MAXARGS) {
            errorlog(
                "Too many args (>%d) in config file: %s %s %s %s %s ...",
                MAXARGS - 1, member->keyword, member->arg[0],
                member->arg[1], member->arg[2], member->arg[3]);
            break;
        }
        member->arg[cnt] = ptr;
	while ((findspc = strstr(member->arg[cnt], "[:space:]"))!=NULL) {
		*findspc = ' ';
		*++findspc = '\0';
		memmove(findspc, findspc + 8, strlen(findspc + 8) + 1);
	}
	while ((findspc = strstr(member->arg[cnt], "[:hash:]"))!=NULL) {
		*findspc = '#';
		*++findspc = '\0';
		memmove(findspc, findspc + 7, strlen(findspc + 7) + 1);
	}
	cnt++;
    }
    return member;
}

/*************************************************************************/
/* FUNCTION  : parseacl (static)                                         */
/* PURPOSE   : Parse the acl buffer into its components                  */
/* ARGUMENTS : A pointer to the acl buffer                               */
/* RETURNS   : nothing                                                   */
/*************************************************************************/

static int
parseacl(char *aclbuf)
{
    char *ptr,
     *aclptr = aclbuf,
     *line;
    struct aclmember *member;

    if (!aclbuf || !(*aclbuf))
        return (0);

    while (*aclptr != '\0') {
        line = aclptr;
        while (*aclptr && *aclptr != '\n')
            aclptr++;
        *aclptr++ = (char)0;

        /* deal with comments */
        if ((ptr = strchr(line, '#')) != NULL) {
            if (ptr == line) {
                *ptr = '\0';
            } else
            /* allowed escaped '#' chars for path-filter (DiB) */
            if (*(ptr-1) != '\\') {
                *ptr = '\0';
            }
        }
        ptr = strtok(line, " \t");
        if (ptr) {
            if (strcasecmp(ptr, "include") == 0) {
                ptr = strtok(NULL, " \t");
                if (ptr) {
                    if (!readacl(ptr)) {
                        errorlog(
                            "Error including file %s in config file", ptr);
                        return 0;
                    }
                } else {
                    errorlog(
                        "Missing filename for `include' in config file");
                    return 0;
                }
            } else {
                if (strlen(ptr)+1>MAXKWLEN) {
                      errorlog("Too long keyword : %s", ptr);
                      return 0;                
                }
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

/*************************************************************************/
/* FUNCTION  : readacl                                                   */
/* PURPOSE   : Read the acl into memory                                  */
/* ARGUMENTS : The pathname of the acl                                   */
/* RETURNS   : 0 if error, 1 if no error                                 */
/*************************************************************************/

int
readacl(char *aclpath)
{
    FILE *aclfile;
    struct stat finfo;
    char *aclbuf;

    if ((aclfile = fopen(aclpath, "r")) == NULL) {
        fprintf(stderr, "cannot open config file: %s\n", strerror(errno));
        _exit(0);
    }
    if (fstat(fileno(aclfile), &finfo) != 0) {
        fprintf(stderr, "cannot fstat config file: %s\n", strerror(errno));
        (void) fclose(aclfile);
        _exit(0);
    }
    if (finfo.st_size == 0) {
        aclbuf = (char *) calloc(1, 1);
    } else {
        if (!(aclbuf = (char *)malloc((unsigned) finfo.st_size + 1))) {
	    fprintf(stderr, "could not malloc aclbuf (%"PRIdMAX" bytes)", (intmax_t)finfo.st_size + 1);
            (void) fclose(aclfile);
            _exit(0);
        }
        if (!fread(aclbuf, (size_t) finfo.st_size, 1, aclfile)) {
            fprintf(stderr, "error reading config file: %s\n", strerror(errno));
            aclbuf = NULL;
            (void) fclose(aclfile);
            _exit(0);
        }
        *(aclbuf + finfo.st_size) = '\0';
    }
    (void) fclose(aclfile);
    return (parseacl(aclbuf));
}
/*-------------------------------------------------------------------------*/
/*---------------------------------------------------------------------------
        GET_SECTION()
---------------------------------------------------------------------------*/
int get_section(char *cwd)
{
        struct aclmember *entry = NULL;
        int cnt = 0;
        int section = 0;

        while (getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
                if (compare(ARG1, cwd, 0))
                     section = cnt;
                cnt++;
        }
        return (section);
}
/***************************************************************************
        GET_CREDIT_SECTION()
***************************************************************************/
int get_credit_section(char *cwd)
{
        struct aclmember *entry = NULL;
        int cnt = 0;
        int section = 0;
        int ct = 0;

        while (getaclentry("stat_section", &entry) && ARG1 && ARG2) {
                if (compare(ARG1, cwd, 0)) {
                        section = cnt;
                        if (strcasecmp("yes", ARG2) == 0)
                                ct = 1;
                        else
                                ct = 0; /* use default. */
                }
                cnt++;
        }
        if (ct == 0)
                return 0;
        return (section);
}

/*------------------------------------------------------------------------*/
int rights_check(char *right, char *name, int strip) {
        struct aclmember *entry = NULL;
        char fullname[MAXPATHLEN];
        char *ptr;

        strncpy(fullname, name, MAXPATHLEN);
        if (strip) {
                if ((ptr = strrchr(fullname, '/')) != NULL)
                        *++ptr = '\0';   /*compare() needs the trailing '/' */
        }
	while (getaclentry(right, &entry) && ARG1) {
	  if (compare(ARG0, fullname, 0)) {
	    return has_access(right, 1, 1, entry);
	  }
        }
	return 0; /* access denied by default */
}

/* rights_check for the ug-user
   strip == 2 means we add a / to the end; if 1, we remove everything
   that follows the last /
 */
int rights_check_ug(char *right, char *name, int strip)
{
    struct UF uftemp;
    int result;

    init_user(&uftemp);
    copy_user(&uftemp, &uf); /* rights_check only works on yourself */
    copy_user(&uf, &ug); /* so we become that user for a second */
    result = rights_check(right, name, strip);
    copy_user(&uf, &uftemp); /* now we become ourself again */
    clear_user_struct(&uftemp);

    return result;
}
