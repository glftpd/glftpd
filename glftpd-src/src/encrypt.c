#include <config.h>
#include <pwd.h>
#include <stdio.h>
#include <sys/param.h>
#include <string.h>
#include <utmp.h>
#include <time.h>
#include <openssl/sha.h>

#ifndef BSD		/* bsd apparently doesn't need it */
 #ifndef OSX		/* neither does osx */
  #include <crypt.h>
 #endif
#endif

int pw_check(char *clear, char *encryp);
int pw_encrypt(const unsigned char *string, char *digest);

/* Return 0 on OK, 1 on BAD */
int pw_check(char *clear, char *encryp) {
	
	if (strlen(encryp) == (SHA_DIGEST_LENGTH * 2)) { /* SHA1 */
		char digest[SHA_HEX_DIGEST];
		pw_encrypt(clear, digest);
		if (strcmp(encryp, digest) != 0) return 1;
	} else { /* CRYPT */
		char *digest;
		digest = crypt(clear, encryp);
		if (strcmp(encryp, digest) != 0) return 1;
	}
	return 0;
}

int pw_encrypt(const unsigned char *string, char *digest) {
	unsigned char md[SHA_DIGEST_LENGTH];
	int mdlen, i, len;

	SHA1(string, strlen(string), md);
	mdlen = strlen(md);

	for(i = 0; i < mdlen; i++) {
		len = sprintf(digest, "%02x", md[i]);
		digest += len;
	}
	return 1;
}

