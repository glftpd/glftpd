#include <config.h>
#include "headers.h"
#include <sys/param.h>
#include <extensions.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>


static struct aclcookie *aclmembers = NULL;
static struct aclcookie *acltail = NULL;

static char acl_keyword[MAXKWLEN];

/*************************************************************************/
/* FUNCTION  : getaclentry                                               */
/* PURPOSE   : Retrieve a named entry from the ACL                       */
/* ARGUMENTS : pointer to the keyword and a handle to the acl entry      */
/* RETURNS   : pointer to the acl entry containing the keyword or NULL   */
/*************************************************************************/

struct aclcookie *getacookie(char *keyword, struct aclcookie **next)
{
    do {
        if (!*next)
            *next = aclmembers;
        else
            *next = (*next)->next;
    } while (*next && strcmp((*next)->keyword, keyword));
    return (*next);
}

/*************************************************************************/
/* FUNCTION  : parsecookie (static)                                         */
/* PURPOSE   : Parse the acl buffer into its components                  */
/* ARGUMENTS : A pointer to the acl buffer                               */
/* RETURNS   : nothing                                                   */
/*************************************************************************/

static int parsecookie(char *aclbuf)
{
    char *aclptr = aclbuf, *line;
    struct aclcookie *member;

    if (!aclbuf || !(*aclbuf))
        return (0);

    while (*aclptr != '\0') {
        line = aclptr;
        while (*aclptr && *aclptr != '\n')
            aclptr++;
        if (*aclptr != '\0')    /* only increment if we're not at the end */
            *aclptr++ = (char) 0;

        if (line[0] != '\0') {
            member = (struct aclcookie *) calloc(1, sizeof(struct aclcookie));
            if (!member)
                return (0);
            gl_auto_check_strcpy(member->keyword, acl_keyword, sizeof(member->keyword));
            gl_auto_check_strcpy(member->arg, line, sizeof(member->arg));
            if (acltail)
                acltail->next = member;
            acltail = member;
            if (!aclmembers)
                aclmembers = member;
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

int readcookies(char *aclpath)
{
    FILE *aclfile;
    struct stat finfo;
    char *aclbuf = NULL;
    char buf[MAXPATHLEN];
    char *cantr = "Can't read ";

    gl_auto_check_strcpy(acl_keyword, aclpath, sizeof(acl_keyword));
    gl_auto_check_sprintf(buf, sizeof(buf), "%s/text/%s", datapath, aclpath);   /* keyword = filename */
    if ((aclfile = fopen(buf, "r")) != NULL) {
        if (fstat(fileno(aclfile), &finfo) == 0) {
            if (finfo.st_size > 0) {
                if (!(aclbuf = (char *) malloc((size_t) finfo.st_size + 1))) {
                    (void) fclose(aclfile);
                    return (0);
                }
                if (!fread(aclbuf, (size_t) finfo.st_size, 1, aclfile)) {
                    free(aclbuf);
                    aclbuf = NULL;
                    (void) fclose(aclfile);
                    return (0);
                }
                *(aclbuf + finfo.st_size) = '\0';
            }
        }
        (void) fclose(aclfile);
    }
    if (aclbuf == NULL) {
        aclbuf = malloc(strlen(cantr) + strlen(aclpath) + 1);
        if (aclbuf == NULL)
            return 0;
        sprintf(aclbuf, "%s%s", cantr, aclpath);
    }
    if (parsecookie(aclbuf)) {
        free(aclbuf);
        return (1);
    } else {
        free(aclbuf);
        return (0);
    }
}
