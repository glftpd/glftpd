#include <openssl/evp.h>
#include <openssl/hmac.h>
#include "pbe.h"
//OBSOLETE

//see http://lists.jammed.com/secprog/2002/11/0008.html for info

#define HLEN (20)		/*Using SHA-1 */

int pbkdf2(const unsigned char *pw, unsigned int pwlen, char *salt, unsigned long long saltlen, unsigned int ic, unsigned char *dk, unsigned long long dklen)
{
    unsigned long l, r, i, j;
    unsigned char txt[4], hash[HLEN * 2], tmp[HLEN], *p = dk, *lhix, *hix, *swap;
    short k;
    int outlen;

    if (dklen > ((((unsigned long long) 1) << 32) - 1) * HLEN) {
	/* TODO: Call an error handler. */
	return 1;
    }
    l = dklen / HLEN;
    r = dklen % HLEN;

    for (i = 1; i <= l; i++) {
	sprintf(txt, "%04u", (unsigned int) i);
	HMAC(EVP_sha1(), pw, pwlen, txt, 4, hash, &outlen);
	lhix = hash;
	hix = hash + HLEN;
	for (k = 0; k < HLEN; k++) {
	    tmp[k] = hash[k];
	}
	for (j = 1; j < ic; j++) {
	    HMAC(EVP_sha1(), pw, pwlen, lhix, HLEN, hix, &outlen);
	    for (k = 0; k < HLEN; k++) {
		tmp[k] ^= hix[k];
	    }
	    swap = hix;
	    hix = lhix;
	    lhix = swap;
	}
	for (k = 0; k < HLEN; k++) {
	    *p++ = tmp[k];
	}
    }
    if (r) {
	sprintf(txt, "%04u", (unsigned int) i);
	HMAC(EVP_sha1(), pw, pwlen, txt, 4, hash, &outlen);
	lhix = hash;
	hix = hash + HLEN;
	for (k = 0; k < HLEN; k++) {
	    tmp[k] = hash[k];
	}
	for (j = 1; j < ic; j++) {
	    HMAC(EVP_sha1(), pw, pwlen, lhix, HLEN, hix, &outlen);
	    for (k = 0; k < HLEN; k++) {
		tmp[k] ^= hix[k];
	    }
	    swap = hix;
	    hix = lhix;
	    lhix = swap;
	}
	for (k = 0; k < (short) r; k++) {
	    *p++ = tmp[k];
	}
    }
    return 0;
}
