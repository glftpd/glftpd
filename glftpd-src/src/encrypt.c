#include <config.h>
#include <pwd.h>
#include <stdio.h>
#include <sys/param.h>
#include <fcntl.h>
#include <string.h>
#include <utmp.h>
#include <time.h>

#ifndef BSD			/* bsd apparently doesn't need it */
#ifndef OSX			/* neither does osx */
#include <crypt.h>
#endif
#endif

extern int pw_lock();
extern int pw_unlock();
extern int pw_close();
extern int endpwent();
extern int pw_update(struct passwd *pwent);
extern int pw_open(int mode);
extern void reply(int n, char *fmt, ...);
extern struct passwd *pw_locate();
extern void errorlog(char *fmt, ...);
int pw_check(char *uname, char *clear, char *encryp, char *seed);
void pw_autoconvert(char *uname, char *sha_digest);

/* Return 0 on OK, 1 on BAD */
int pw_check(char *uname, char *clear, char *encryp, char *oldseed)
{
    char sha_digest[SHA_HEX_DIGEST];
    char sha_digest_old[SHA_HEX_DIGEST];
    char *salt;
    char real_salt[SHA_SALT_LEN];
    char hexconvert[3];
    int i;

    bzero(hexconvert, sizeof(hexconvert));
    if (strlen(encryp) == SHA_HEX_DIGEST - 1) {
	salt = encryp;
	salt++;
	for (i = 0; i < SHA_SALT_LEN; i++) {
	    hexconvert[0] = *salt;
	    salt++;
	    hexconvert[1] = *salt;
	    salt++;
	    real_salt[i] = strtol(hexconvert, NULL, 16);
	}

	pw_encrypt(clear, sha_digest, real_salt);	//generate using old salt
	if (strcmp(encryp, sha_digest) != 0)
	    return 1;
    } else if (strlen(encryp) == (SHA_DIGEST_LENGTH * 2)) {	/* SHA1 old */
	pw_encrypt_oldsha(clear, sha_digest_old, oldseed);
	if (strcmp(encryp, sha_digest_old) != 0)
	    return 1;


	pw_encrypt(clear, sha_digest, NULL);	//generate
	/* We can remove this after some time */
	pw_autoconvert(uname, sha_digest);

    } else {			/* CRYPT */
	char *digest;
	digest = crypt(clear, encryp);
	if (strcmp(encryp, digest) != 0)
	    return 1;

	pw_encrypt(clear, sha_digest, NULL);	//generate
	/* We can remove this after some time */
	pw_autoconvert(uname, sha_digest);

    }
    return 0;
}

int pw_encrypt_oldsha(const unsigned char *pwd, char *digest, char *seed)
{
    unsigned char md[SHA_DIGEST_LENGTH];
    int mdlen = SHA_DIGEST_LENGTH, i;

    //see pbe.c for info, 100x multihash
    pbkdf2(pwd, strlen(pwd), seed, strlen(seed), 100, md, SHA_DIGEST_LENGTH);

    for (i = 0; i < mdlen; i++) {
	sprintf(digest, "%02x", md[i]);
	digest += 2;
    }
    //fix the last /0 !!!
    *digest = '\0';
    return 1;
}

int pw_encrypt(const unsigned char *pwd, char *digest, unsigned char *salt)
{
    unsigned char md[SHA_DIGEST_LENGTH];
    int mdlen = SHA_DIGEST_LENGTH, i;
    unsigned char newsalt[SHA_SALT_LEN + 1];

    if (salt == NULL) {
	salt = newsalt;
	if (RAND_bytes(salt, SHA_SALT_LEN) != 1) {
	    reply(503, "error getting rand bytes");
	}
    }

    PKCS5_PBKDF2_HMAC_SHA1(pwd, strlen(pwd), salt, SHA_SALT_LEN, 100, mdlen, md);

    *digest = '$';
    digest++;
    for (i = 0; i < SHA_SALT_LEN; i++) {
	sprintf(digest, "%02x", salt[i]);
	digest += 2;
    }
    *digest = '$';
    digest++;
    for (i = 0; i < mdlen; i++) {
	sprintf(digest, "%02x", md[i]);
	digest += 2;
    }
    //fix the last /0 !!!
    *digest = '\0';
    return 1;
}

void pw_autoconvert(char *uname, char *sha_digest)
{
    struct passwd *p;
    uid_t oldid = geteuid();

    seteuid(0);
    if (!pw_lock()) {
	errorlog("AutoPassConverter: Lock on password file failed.");
	pw_unlock();
	goto bad;
    }
    if (!pw_open(O_RDWR)) {
	errorlog("AutoPassConverter: Failed to open password file.");
	pw_unlock();
	goto bad;
    }
    if ((p = pw_locate(uname)) == NULL) {
	errorlog("AutoPassConverter: User Unknown.");
	pw_close();
	pw_unlock();
	goto bad;
    }
    p->pw_passwd = strdup(sha_digest);
    if (!pw_update(p)) {
	errorlog("AutoPassConverter: Failed to update password entry.");
	pw_close();
	pw_unlock();
	goto bad;
    }
    endpwent();
    pw_close();
    pw_unlock();
    seteuid(oldid);
    return;
  bad:
    seteuid(oldid);
    return;
}

int seed_PRNG(void)
{
    char stackdata[1024];
    unsigned int c;

    if (RAND_status())
	return 0;		/* PRNG already good seeded */

    /* no .rnd file found, create new seed */
    c = time(NULL);
    RAND_seed(&c, sizeof(c));
    c = getpid();
    RAND_seed(&c, sizeof(c));
    RAND_seed(stackdata, sizeof(stackdata));

    if (!RAND_status())
	return 2;		/* PRNG still badly seeded */

    return 0;
}
