#include "config.h"
#include <sys/param.h>
#include <sys/types.h>
#include <regex.h>
#include <stdio.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <extensions.h>
#include <userfile.h>
#include "headers.h"

struct aclbuf_node {
    char *buf;
    struct aclbuf_node *next;
};

#define MAX_ACL_INCLUDE_DEPTH 16
#define ACL_HASH_BUCKETS 256
_Static_assert((ACL_HASH_BUCKETS & (ACL_HASH_BUCKETS - 1)) == 0,
               "ACL_HASH_BUCKETS must be a power of two");

static struct aclmember *aclmembers = NULL;
static struct aclmember *acltail = NULL;
static struct aclmember *acl_buckets[ACL_HASH_BUCKETS];
static struct aclmember *acl_bucket_tails[ACL_HASH_BUCKETS];
static struct aclbuf_node *aclbufs = NULL;
static int acl_include_depth = 0;
int readacl(char *aclpath);
void cleanup_acl(void);
int check_one_right(const char *thisargptr, int *access);

/* Case-insensitive 32-bit FNV-1a hash for ACL keywords (ASCII folding). */
static uint32_t acl_hash_keyword(const char *s)
{
    uint32_t h = 2166136261u;
    unsigned char c;

    while ((c = (unsigned char) *s++) != '\0') {
        if (c >= 'A' && c <= 'Z')
            c = (unsigned char) (c + ('a' - 'A'));
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

struct aclmember *getaclentry(const char *keyword, struct aclmember **next)
{
    uint32_t h = acl_hash_keyword(keyword);
    struct aclmember *cur;

    if (!*next || (*next)->kw_hash != h || strcasecmp((*next)->keyword, keyword) != 0) {
        cur = acl_buckets[h & (ACL_HASH_BUCKETS - 1)];
    } else {
        cur = (*next)->hnext;
    }

    while (cur != NULL) {
        if (cur->kw_hash == h && strcasecmp(cur->keyword, keyword) == 0) {
            *next = cur;
            return cur;
        }
        cur = cur->hnext;
    }

    *next = NULL;
    return NULL;
}

static struct aclmember *parseline(char *keyword)
{
    struct aclmember *member;
    int cnt;
    char *ptr;
    char *findspc;

    member = (struct aclmember *) calloc(1, sizeof(struct aclmember));
    if (member == NULL)
        return NULL;
    ASSERT(sizeof(member->keyword) == MAXKWLEN);
    ASSERT(strlen(keyword) + 1 <= MAXKWLEN);
    gl_auto_check_strcpy(member->keyword, keyword, sizeof(member->keyword));
    cnt = 0;
    while ((ptr = strtok(NULL, " \t")) != NULL) {
        if (cnt >= MAXARGS - 1) {
            errorlog("Too many args (>%d) in config file: %s %s %s %s %s ...",
                     MAXARGS - 1, member->keyword, member->arg[0], member->arg[1], member->arg[2], member->arg[3]);
            ASSERT(0);
            break;
        }
        member->arg[cnt] = ptr;
        while ((findspc = strstr(member->arg[cnt], "[:space:]"))) {
            *findspc = ' ';
            *++findspc = '\0';
            memmove(findspc, findspc + 8, strlen(findspc + 8) + 1);
        }
        while ((findspc = strstr(member->arg[cnt], "[:hash:]"))) {
            *findspc = '#';
            *++findspc = '\0';
            memmove(findspc, findspc + 7, strlen(findspc + 7) + 1);
        }
        cnt++;
    }
    return member;
}

static int parseacl(char *aclbuf)
{
    char *ptr, *aclptr = aclbuf, *line, skiplines = 0, inifip = 0;
    struct aclmember *member;

    if (!aclbuf || !(*aclbuf))
        return (0);

    while (*aclptr != '\0') {
        line = aclptr;
        while (*aclptr && *aclptr != '\n') {
            aclptr++;
        }

        //support for \r\n
        if (*aclptr == '\n' && aclptr > line && *(aclptr - 1) == '\r') {
            *(aclptr - 1) = 0;
        }
        //replace \n with \0 and skip to next line in if not end of file
        if (*aclptr != '\0') {
            *aclptr++ = (char) 0;
        }

        /* deal with comments */
        if ((ptr = strchr(line, '#')) != NULL) {
            if (ptr == line) {
                *ptr = '\0';
            } else
                /* allowed escaped '#' chars for path-filter (DiB) */
                // this is pretty wrong since there could be some comment after but oh well who cares :)
            if (*(ptr - 1) != '\\') {
                *ptr = '\0';
            }
        }
        ptr = strtok(line, " \t");
        if (ptr) {
            if (strcasecmp(ptr, "include") == 0) {
                ptr = strtok(NULL, " \t");
                if (ptr) {
                    if (!readacl(ptr)) {
                        errorlog("Error including file %s in config file", ptr);
                        return 0;
                    }
                } else {
                    errorlog("Missing filename for `include' in config file");
                    return 0;
                }

            } else if (strcasecmp(ptr, "ifip") == 0 && skiplines == 0) {        /* don't consider another if when we're skipping else */
                skiplines = 1;
                inifip = 1;
                while ((ptr = strtok(NULL, " \t")) && skiplines) {
                    unsigned int ressize = strlen(ptr) + 38;
                    char *normptr = malloc(ressize);
                    if (match(remoteip, normalize_addr(ptr, normptr, ressize)))
                        skiplines = 0;  /* do the if true part, don't skip lines now */
                    if (normptr && free(normptr))
                        normptr = NULL;
                }
            } else if (strcasecmp(ptr, "if") == 0 && skiplines == 0) {  /* don't consider another if when we're skipping else */
                skiplines = 1;
                inifip = 1;
                if (logged_in) {
                    while ((ptr = strtok(NULL, " \t")) && skiplines) {
                        int access = 1;
                        if (check_one_right(ptr, &access)) {
                            if (access) {
                                skiplines = 0;
                            }
                        }
                    }
                }
            } else if ((strcasecmp(ptr, "elseip") == 0) || (strcasecmp(ptr, "else") == 0)) {
                if (skiplines == 0)     /* we did the if true part, so we skip else part */
                    skiplines = 1;
                else /* skiplines is 1 */ if (inifip == 1)      /* if we aren't in another else, do this one  */
                    skiplines = 0;      /* we skipped the if true part, so we do else part */
                inifip = 2;
            } else if ((strcasecmp(ptr, "endifip") == 0) || (strcasecmp(ptr, "endif") == 0)) {
                skiplines = 0;
                inifip = 0;
            } else if (skiplines) {     /* do nothing */
            } else {
                if (strlen(ptr) + 1 > MAXKWLEN) {
                    errorlog("Keyword too long : %s", ptr);
                    return 0;
                }
                member = parseline(ptr);
                if (member == NULL) {
                    errorlog("could not allocate aclmember");
                    return 0;
                }
                member->kw_hash = acl_hash_keyword(member->keyword);
                if (acltail)
                    acltail->next = member;
                acltail = member;
                if (!aclmembers)
                    aclmembers = member;

                {
                    uint32_t bucket = member->kw_hash & (ACL_HASH_BUCKETS - 1);

                    if (acl_bucket_tails[bucket])
                        acl_bucket_tails[bucket]->hnext = member;
                    else
                        acl_buckets[bucket] = member;
                    acl_bucket_tails[bucket] = member;
                }
            }
        }
    }

    return (1);
}

int readacl(char *aclpath)
{
    FILE *aclfile;
    struct stat finfo;
    char *aclbuf;
    struct aclbuf_node *bnode;
    int rc;

    if (acl_include_depth >= MAX_ACL_INCLUDE_DEPTH) {
        errorlog("config include depth limit (%d) exceeded at %s", MAX_ACL_INCLUDE_DEPTH, aclpath);
        return (0);
    }

    if ((aclfile = fopen(aclpath, "r")) == NULL) {
        errorlog("cannot open config file (%s) : %s", aclpath, strerror(errno));
        return (0);
    }
    if (fstat(fileno(aclfile), &finfo) != 0) {
        errorlog("cannot fstat config file: %s", strerror(errno));
        (void) fclose(aclfile);
        return (0);
    }
    if (finfo.st_size < 0 || (uintmax_t) finfo.st_size >= (uintmax_t) (SIZE_MAX - 1)) {
        errorlog("config file size invalid (%s)", aclpath);
        (void) fclose(aclfile);
        return (0);
    }
    if (finfo.st_size == 0) {
        aclbuf = (char *) calloc(1, 1);
    } else {
        if (!(aclbuf = (char *) malloc((size_t) finfo.st_size + 1))) {
            errorlog("could not malloc aclbuf (%lu bytes)", (unsigned long) finfo.st_size + 1);
            (void) fclose(aclfile);
            return (0);
        }
        if (!fread(aclbuf, (size_t) finfo.st_size, 1, aclfile)) {
            errorlog("error reading config file: %s", strerror(errno));
            free(aclbuf);
            aclbuf = NULL;
            (void) fclose(aclfile);
            return (0);
        }
        *(aclbuf + finfo.st_size) = '\0';
    }
    (void) fclose(aclfile);

    bnode = (struct aclbuf_node *) malloc(sizeof(*bnode));
    if (bnode == NULL) {
        free(aclbuf);
        return (0);
    }
    bnode->buf = aclbuf;
    bnode->next = aclbufs;
    aclbufs = bnode;

    acl_include_depth++;
    rc = parseacl(aclbuf);
    acl_include_depth--;
    return rc;
}

void cleanup_acl(void)
{
    struct aclmember *member;
    struct aclbuf_node *bnode;
    member = aclmembers;
    while (member != NULL) {
        aclmembers = member->next;
        free(member);
        member = aclmembers;
    }
    member = NULL;
    aclmembers = NULL;
    acltail = NULL;
    memset(acl_buckets, 0, sizeof(acl_buckets));
    memset(acl_bucket_tails, 0, sizeof(acl_bucket_tails));

    bnode = aclbufs;
    while (bnode != NULL) {
        aclbufs = bnode->next;
        free(bnode->buf);
        free(bnode);
        bnode = aclbufs;
    }
}

int check_noretrieve(char *name)
{
    struct aclmember *entry = NULL;
    int i;

    while (getaclentry("noretrieve", &entry) && ARG0) {
        for (i = 0; i < MAXARGS && (entry->arg[i] != (char *) NULL) && (*(entry->arg[i]) != '\0'); i++)
            if (match(name, entry->arg[i]))
                return 0;
    }
    return 1;
}


int fn_check(char *name)
{
    struct aclmember *entry = NULL;

    copy_user(&ug, &uf);        /* so isingroup works */
    while (getaclentry("path-filter", &entry) && ARG0 != NULL) {
/*	    if (compare(ARG0, uf.group_user[i], 0) && ARG1 && ARG2) { */
        if (ARG1 && ARG2 && (strcmp(ARG0, "*") == 0 || isingroup(ARG0))) {
            int j;
            char *path;

#ifdef HAVE_RE_EXEC
            char *sp;
#else
#define ERRBUFSIZE 256
            int sp;
            char errbuf[ERRBUFSIZE];
            regex_t reg;
#endif

            if ((path = strrchr(name, '/')))
                ++path;
            else
                path = name;

#ifdef HAVE_RE_EXEC
            if ((sp = (char *) re_comp(ARG2)) != 0) {
                perror_reply(553, sp);
                return 0;
            }
            if ((re_exec(path) != 1)) {
                show_message(553, ARG1);
                stringreply(553, 50, 0, name);
                /*reply(553, "%s: path-filter denied permission. (Filename accept)", name); */
                return 0;
            }
            for (j = 3; j < MAXARGS && entry->arg[j]; ++j) {
                if ((sp = (char *) re_comp(entry->arg[j])) != 0) {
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
            if ((sp = regcomp(&reg, ARG2, REG_NOSUB | REG_EXTENDED)) != 0) {
                regerror(sp, &reg, errbuf, ERRBUFSIZE);
                reply(553, "%s", errbuf);
                return 0;
            }
            if ((regexec(&reg, path, 0, NULL, 0)) != 0) {
                regfree(&reg);
                show_message(553, ARG1);
                stringreply(553, 50, 0, name);
                /*reply(553, "%s: path-filter denied permission. (Filename accept)", name); */
                return 0;
            }
            regfree(&reg);

            for (j = 3; j < MAXARGS && entry->arg[j]; ++j) {
                if ((sp = regcomp(&reg, entry->arg[j], REG_NOSUB | REG_EXTENDED)) != 0) {
                    regerror(sp, &reg, errbuf, ERRBUFSIZE);
                    reply(553, "%s", errbuf);
                    return 0;
                }
                if ((regexec(&reg, path, 0, NULL, 0)) == 0) {
                    regfree(&reg);
                    show_message(553, ARG1);
                    stringreply(553, 51, 0, name);
                    /*reply(553, "%s: path-filter denied permission. (Filename deny)", name); */
                    return 0;
                }
                regfree(&reg);
            }
#endif
            return 1;           /* allow */
        }                       /* if compare */
    }                           /* while path-filter */
    return 1;                   /* allow if no group match */
}

/* strip == 2 means we add a / to the end; if 1, we remove everything
   that follows the last / */
int rights_check(char *right, char *name, int strip)
{
    struct aclmember *entry = NULL;
    /* fullname can have sizeof(name)==MAXPATHLEN + 1 extra for extra / */
    char fullname[MAXPATHLEN + 1], tempbuf[MAXPATHLEN], tempbuf2[MAXPATHLEN];
    char *ptr, *ptr2;

    /* compare() needs the trailing '/' */
    if (strip == 2)             /* add a / at the end */
        gl_auto_check_sprintf(fullname, sizeof(fullname), "%s/", name);
    else
        gl_auto_check_strcpy(fullname, name, sizeof(fullname));
    if (strip == 1) {           /* remove anything after the last / */
        if ((ptr = strrchr(fullname, '/')) != NULL)
            *++ptr = '\0';
    }
    while (getaclentry(right, &entry) && ARG0 && ARG1) {

        gl_auto_check_strcpy(tempbuf, ARG0, sizeof(tempbuf));
        memset(tempbuf2, 0, sizeof(tempbuf2));
        ptr = tempbuf;
        while ((ptr2 = strstr(ptr, "[:username:]"))) {
            *ptr2 = '\0';
            strncat(tempbuf2, ptr, sizeof(tempbuf2) - strlen(tempbuf2) - 1);
            strncat(tempbuf2, uf.name, sizeof(tempbuf2) - strlen(tempbuf2) - 1);
            ptr = ptr2 + 12;
        }
        strncat(tempbuf2, ptr, sizeof(tempbuf2) - strlen(tempbuf2) - 1);

        memset(tempbuf, 0, sizeof(tempbuf));
        ptr = tempbuf2;
        while ((ptr2 = strstr(ptr, "[:groupname:]"))) {
            *ptr2 = '\0';
            strncat(tempbuf, ptr, sizeof(tempbuf) - strlen(tempbuf) - 1);
            strncat(tempbuf, uf.group_user[0], sizeof(tempbuf) - strlen(tempbuf) - 1);
            ptr = ptr2 + 13;
        }
        strncat(tempbuf, ptr, sizeof(tempbuf) - strlen(tempbuf) - 1);

        if (ARG1 && compare(tempbuf, fullname, 1)) {    /* only compare valid lines */
            return has_access(right, 1, 1, entry);
        }
    }
    return 0;                   /* access denied by default */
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
    copy_user(&uftemp, &uf);    /* rights_check only works on yourself */
    copy_user(&uf, &ug);        /* so we become that user for a second */
    result = rights_check(right, name, strip);
    copy_user(&uf, &uftemp);    /* now we become ourself again */
    clear_user_struct(&uftemp);

    return result;
}

int get_section(char *cwd)
{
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
    if (section > 9)
        section = 0;
    return (section);
}

int get_credit_section(char *cwd)
{
    struct aclmember *entry = NULL;
    int cnt = 0, section = 0, ct = 0;
    char path[MAXPATHLEN];

    snprintf(path, sizeof(path), "%s/", cwd);
    while (getaclentry("stat_section", &entry) && ARG1) {
/*		if (compare(ARG1, path, 0)) { */
        if (statsection_match(ARG1, path)) {
            section = cnt;
            if (ARG2 && strcasecmp("yes", ARG2) == 0)
                ct = 1;
            else
                ct = 0;         /* use default. */
        }
        cnt++;
    }
    if (ct == 0 || section > 9)
        return 0;
    return (section);
}

int get_sect_name(char *cwd, char *name)
{
    struct aclmember *entry = NULL;
    int cnt = 0, section = 0;
    char path[MAXPATHLEN];

    snprintf(path, sizeof(path), "%s/", cwd);
    strcpy(name, "DEFAULT");
    while (getaclentry("stat_section", &entry) && ARG1) {
        if (statsection_match(ARG1, path)) {
            strcpy(name, ARG0);
            section = cnt;
        }
        cnt++;
    }
    if (section > 9)
        section = 0;
    return section;
}

void get_sect_name_from_num(int section, char *name)
{
    struct aclmember *entry = NULL;
    int cnt = 0;

    if (section > 9 || section < 0) {
        strcpy(name, "DEFAULT");
        return;
    }

    while (getaclentry("stat_section", &entry) && ARG1 && cnt != section)
        ++cnt;
    strcpy(name, ARG0);
}

int has_access_user(char *command, char *name)
{
    struct aclmember *entry;
    char argname[25], thisarg[30], *thisargptr;
    int argct, access = 1;

    entry = NULL;
    if (!getaclentry(command, &entry)) {
        return 0;
    }
    for (argct = 0; entry->arg[argct] != NULL; argct++) {
        thisargptr = thisarg;
        gl_auto_check_strcpy(thisarg, entry->arg[argct], sizeof(thisarg));
        access = 1;
        if (thisargptr[0] == '!') {     /* negate the result */
            access = 0;
            thisargptr++;       /* skip the '!' */
        }

        if (thisargptr[0] == '-') {     /* if it's a user name */
            memset(argname, '\0', sizeof(argname));
            gl_auto_check_strcpy(argname, thisargptr + 1, sizeof(argname));
            if (!strcmp(name, argname)) {
                return access;
            }
        } else {
            if (thisargptr[0] == '*') {
                return access;
            }
        }                       /* else */
    }                           /* for */
    return 0;
}


/* returns 1 if user loaded as ug has access, 0 if not */
int has_access_ug(char *command, int quiet, int argstart, struct aclmember *altentry)
{
    struct UF uftemp;
    int result;

    init_user(&uftemp);
    copy_user(&uftemp, &uf);    /* has_access only works on yourself */
    copy_user(&uf, &ug);        /* so we become that user for a second */
    result = has_access(command, quiet, argstart, altentry);
    copy_user(&uf, &uftemp);    /* now we become ourself again */
    clear_user_struct(&uftemp);

    return result;
}

int check_one_right(const char *thisargptr, int *access)
{
    char argname[25];
    int i;

    *access = 1;
    if (thisargptr[0] == '!') { /* negate the result */
        *access = 0;
        thisargptr++;           /* skip the '!' */
    }

    if (thisargptr[0] == '=') { /* if it's a group name */
        memset(argname, '\0', sizeof(argname));
        gl_auto_check_strcpy(argname, thisargptr + 1, sizeof(argname));
        for (i = 0; i < 10; i++) {
            if (!strcmp(uf.group_user[i], argname) || !strcmp(uf.group_priv[i], argname)) {
                return 1;
            }
        }
    } else if (thisargptr[0] == '-') {  /* if it's a user name */
        memset(argname, '\0', sizeof(argname));
        gl_auto_check_strcpy(argname, thisargptr + 1, sizeof(argname));
        if (!strcmp(uf.name, argname)) {
            return 1;
        }
    } else {
        if (thisargptr[0] == '*' || has_type(uf.flags, flag_type(thisargptr[0]))) {
            return 1;
        }
    }
    return 0;
}

/* returns 1 if user has access, 0 if not */
int has_access(char *command, int quiet, int argstart, struct aclmember *altentry)
{
    struct aclmember *entry;
    int argct;

    entry = altentry;
    if (entry == NULL && (getaclentry(command, &entry) == NULL || entry->arg[argstart] == NULL)) {
        if (!quiet)
            nareply(command);
        return 0;
    }
    for (argct = argstart; entry->arg[argct] != NULL; argct++) {
        const char *thisarg = entry->arg[argct];
        int access = 1;
        int validated = check_one_right(thisarg, &access);
        if (validated != 0) {
            if (!access && !quiet) {
                nareply(command);
            }
            return access;
        }
    }                           /* for */
    if (!quiet)
        nareply(command);
    return 0;
}
