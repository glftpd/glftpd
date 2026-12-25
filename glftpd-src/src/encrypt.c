#include "config.h"
#include "headers.h"
#include <stdio.h>
#include <sys/param.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>

#include <openssl/ssl.h>

void pw_autoconvert(char *uname, char *sha_digest);

/* Return 0 on OK, 1 on BAD */
int pw_check(char *uname, char *clear, char *encryp)
{
    char sha_digest[SHA_HEX_DIGEST];
    char *salt;
    unsigned char real_salt[SHA_SALT_LEN];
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

        if (!pw_encrypt(clear, sha_digest, real_salt))  //generate using old salt
            return 1;
        if (strcmp(encryp, sha_digest) != 0)
            return 1;
    } else {                    /* CRYPT */
        errorlog("Not supported password hash size for use %s!", uname);
        return 1;
    }
    return 0;
}

int pw_encrypt(const char *pwd, char *digest, unsigned char *salt)
{
    unsigned char md[SHA_DIGEST_LENGTH];
    int mdlen = SHA_DIGEST_LENGTH, i;
    unsigned char newsalt[SHA_SALT_LEN + 1];

    if (salt == NULL) {
        salt = newsalt;
        if (RAND_bytes(salt, SHA_SALT_LEN) != 1) {
            stringreply(503, 602, 0);
            /*reply(503, "Error getting rand bytes while encrypting password."); */
            return 0;
        }
    }

    if (PKCS5_PBKDF2_HMAC_SHA1(pwd, strlen(pwd), salt, SHA_SALT_LEN, 100, mdlen, md) != 1) {
        errorlog("PKCS5_PBKDF2_HMAC_SHA1 failed while encrypting password.");
        return 0;
    }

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
        return 0;               /* PRNG already good seeded */

    /* no .rnd file found, create new seed */
    c = time(NULL);
    RAND_seed(&c, sizeof(c));
    c = getpid();
    RAND_seed(&c, sizeof(c));
    RAND_seed(stackdata, sizeof(stackdata));

    if (!RAND_status())
        return 2;               /* PRNG still badly seeded */

    return 0;
}
