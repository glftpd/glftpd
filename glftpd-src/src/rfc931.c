 /*
  * rfc931() speaks a common subset of the RFC 931, AUTH, TAP and IDENT
  * protocols. The code queries an RFC 931 etc. compatible daemon on a remote
  * host to look up the owner of a connection. The information should not be
  * used for authentication purposes. This routine intercepts alarm signals.
  * 
  * 
  * Author: Wietse Venema, Eindhoven University of Technology, The Netherlands.
  */

/* System libraries. */
#include <config.h>

#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <setjmp.h>
#include <signal.h>

//extern char *strchr();
//extern char *inet_ntoa();
extern int timeout;

/* Local stuff. */

#define RFC931_TIMEOUT	5	/* Timeout in secs. to wait for response from server */
#define	RFC931_PORT	113	/* Semi-well-known port */
#define	ANY_PORT	0	/* Any old port will do */

int rfc931_timeout = RFC931_TIMEOUT;	/* Global so it can be changed */

static jmp_buf timebuf;

/* fsocket - open stdio stream on top of socket */

static FILE *fsocket(int domain, int type, int protocol)
{
    int s;
    FILE *fp;

    if ((s = socket(domain, type, protocol)) < 0) {
	return (0);
    } else {
	if ((fp = fdopen(s, "r+")) == 0) {
	    close(s);
	}
	return (fp);
    }
}

/* bind_connect - bind both ends of a socket */

int bind_connect(int s, struct sockaddr *local, struct sockaddr *remote, int length)
{
    if (bind(s, local, length) < 0)
	return (-1);
    else
	return (connect(s, remote, length));
}

/* timeout - handle timeouts */

static void timeoutf(int sig)
{
    longjmp(timebuf, sig);
}

/* rfc931 - return remote user name, given socket structures */

char *rfc931(struct sockaddr_in *rmt_sin, struct sockaddr_in *our_sin)
{
    unsigned rmt_port;
    unsigned our_port;
    struct sockaddr_in rmt_query_sin;
    struct sockaddr_in our_query_sin;
    static char user[256];	/* XXX */
    char buffer[512];		/* XXX */
    char *cp;
    char *result = "UNKNOWN";	/* XXX */
    FILE *fp;

#ifdef __GNUC__
    /* Avoid vfork clobbering */
    (void) &result;
#endif

    /*
     * Use one unbuffered stdio stream for writing to and for reading from
     * the RFC931 etc. server. This is done because of a bug in the SunOS
     * 4.1.x stdio library. The bug may live in other stdio implementations,
     * too. When we use a single, buffered, bidirectional stdio stream ("r+"
     * or "w+" mode) we read our own output. Such behaviour would make sense
     * with resources that support random-access operations, but not with
     * sockets.
     */

    if ((fp = fsocket(AF_INET, SOCK_STREAM, 0)) != 0) {
/*	setbuf(fp, (char *) 0); */

	/*
	 * Set up a timer so we won't get stuck while waiting for the server.
	 */

	if (setjmp(timebuf) == 0) {
	    signal(SIGALRM, timeoutf);
	    alarm(rfc931_timeout);

	    /*
	     * Bind the local and remote ends of the query socket to the same
	     * IP addresses as the connection under investigation. We go
	     * through all this trouble because the local or remote system
	     * might have more than one network address. The RFC931 etc.
	     * client sends only port numbers; the server takes the IP
	     * addresses from the query socket.
	     */

	    our_query_sin = *our_sin;
	    our_query_sin.sin_port = htons(ANY_PORT);
	    rmt_query_sin = *rmt_sin;
	    rmt_query_sin.sin_port = htons(RFC931_PORT);

	    if (bind_connect(fileno(fp), (struct sockaddr *) &our_query_sin, (struct sockaddr *) &rmt_query_sin, sizeof(our_query_sin)) >= 0) {

		/*
		 * Send query to server. Neglect the risk that a 13-byte
		 * write would have to be fragmented by the local system and
		 * cause trouble with buggy System V stdio libraries.
		 */

		fprintf(fp, "%u,%u\r\n", ntohs(rmt_sin->sin_port), ntohs(our_sin->sin_port));
		fflush(fp);

		/*
		 * Read response from server. Use fgets()/sscanf() so we can
		 * work around System V stdio libraries that incorrectly
		 * assume EOF when a read from a socket returns less than
		 * requested.
		 */

		if (fgets(buffer, sizeof(buffer), fp) != 0
		    && ferror(fp) == 0 && feof(fp) == 0
		    && sscanf(buffer, "%u , %u : USERID :%*[^:]:%255s",
			      &rmt_port, &our_port, user) == 3 && ntohs(rmt_sin->sin_port) == rmt_port && ntohs(our_sin->sin_port) == our_port) {

		    /*
		     * Strip trailing carriage return. It is part of the
		     * protocol, not part of the data.
		     */

		    if ((cp = strchr(user, '\r')))
			*cp = 0;
		    result = user;
		}
	    }
	}
	//fix our signals
	sigset_t mask_set;
	sigemptyset(&mask_set);
	sigaddset(&mask_set, SIGALRM);
	sigprocmask(SIG_UNBLOCK,&mask_set,NULL);
	alarm(timeout);
	fclose(fp);
    }
    return (result);
}
