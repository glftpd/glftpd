#include <sys/param.h>
#include <string.h>
#include <utmp.h>
#include <unistd.h>
#include <config.h>
#include <time.h>

#ifndef FREEBSD		/* fbsd apparently doesn't need it */
 #ifndef OSX		/* neither does osx */
  #include <crypt.h>
 #endif
#endif

/*extern	char	*crypt(); */
  
int i64c (int i);

char * pw_encrypt (char *clear, char *salt) {
	static	char	cipher[128];
	static	int	count;
	char	newsalt[2], *cp;
	long	now;

	if (salt == (char *) 0) {
		now = time ((long *) 0) + count++;
		now ^= clock ();
		now ^= getpid ();
		now = ((now >> 12) ^ (now)) & 07777;
		newsalt[0] = i64c ((now >> 6) & 077);
		newsalt[1] = i64c (now & 077);
		salt = newsalt;
	}
	cp = crypt (clear, salt);

	strcpy (cipher, cp);

	return cipher;
}

/* c64i - convert a radix 64 character to an integer */
int	c64i(char c) {
	if (c == '.') return (0);

	if (c == '/') return (1);

	if (c >= '0' && c <= '9') return (c - '0' + 2);

	if (c >= 'A' && c <= 'Z') return (c - 'A' + 12);

	if (c >= 'a' && c <= 'z')
		return (c - 'a' + 38);
	else
		return (-1);
}

/* i64c - convert an integer to a radix 64 character */
int	i64c (int i) {
	if (i < 0)
		return ('.');
	else if (i > 63)
		return ('z');

	if (i == 0) return ('.');

	if (i == 1) return ('/');

	if (i >= 2 && i <= 11) return ('0' - 2 + i);

	if (i >= 12 && i <= 37) return ('A' - 12 + i);

	if (i >= 38 && i <= 63) return ('a' - 38 + i);

	return ('\0');
}
