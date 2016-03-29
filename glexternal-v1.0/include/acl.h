#ifndef ACL_H_INCLUDED
#define ACL_H_INCLUDED

/* PURPOSE   : Retrieve a named entry from the ACL                       */
/* ARGUMENTS : pointer to the keyword and a handle to the acl members    */
/* RETURNS   : pointer to the acl member containing the keyword or NULL  */
/*************************************************************************/
struct aclmember *
getaclentry(char *keyword, struct aclmember **next);

/*************************************************************************/
/* FUNCTION  : readacl                                                   */
/* PURPOSE   : Read the acl into memory                                  */
/* ARGUMENTS : The pathname of the acl                                   */
/* RETURNS   : 0 if error, 1 if no error                                 */
/*************************************************************************/
int
readacl(char *aclpath);
int get_section(char *cwd);
int get_credit_section(char *cwd);
int rights_check(char *right, char *name, int strip);
int rights_check_ug(char *right, char *name, int strip);

#endif // ACL_H_INCLUDED
