
#ifndef _PWD_H
#define _PWD_H

#include "config.h"
//#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rand.h>

//so we dont have to include evp.h  
int PKCS5_PBKDF2_HMAC_SHA1(const char *pass, int passlen,
                           unsigned char *salt, int saltlen, int iter,
                           int keylen, unsigned char *out);
 
#include <pbe.h>
#ifndef BSD             /* bsd apparently doesn't need it */
 #ifndef OSX            /* neither does osx */
  #include <crypt.h>
 #endif
#endif

#define SHA_HEX_DIGEST SHA_DIGEST_LENGTH*2+SHA_SALT_LEN*2+2+1
#define SHA_SALT_LEN 4
#define MAX_PASS_SIZ 20

/* The passwd structure.  */
struct passwd
{
  char *pw_name;		/* Username.  */
  char *pw_passwd;		/* Password.  */
  ushort pw_uid;		/* User ID.  */
  ushort pw_gid;		/* Group ID.  */
  char *pw_gecos;		/* Real name.  */
  char *pw_dir;			/* Home directory.  */
  char *pw_shell;		/* Shell program.  */
};


int pw_encrypt(const unsigned char *pwd, char *digest, unsigned char *salt);
int pw_encrypt_oldsha(const unsigned char *pwd, char *digest, char *seed);
int pw_check(char *uname, char *clear, char *encryp, char *seed);

int seed_PRNG(void);
#endif
