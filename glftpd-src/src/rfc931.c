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
#include <netdb.h>
#include <setjmp.h>
#include <signal.h>

#include "headers.h"

/* Local stuff. */

#define	RFC931_PORT	"113"   /* Semi-well-known port */
#define	ANY_PORT	"0"     /* Any old port will do */

static sigjmp_buf timebuf;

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

int bind_connect(int s, struct sockaddr *local, size_t llen, struct sockaddr *remote, size_t rlen)
{
    if (bind(s, local, llen) < 0)
        return (-1);
    else
        return (connect(s, remote, rlen));
}

/* timeout - handle timeouts */

static void timeoutf(int sig)
{
    //jump out
    siglongjmp(timebuf, sig);
}

/* rfc931 - return remote user name, given socket structures */

char *rfc931(struct sockaddr *rmt_sin, socklen_t rmt_len, struct sockaddr *our_sin, socklen_t our_len, int itimeout)
{
    static char user[256];      /* XXX */
    char *volatile result = "UNKNOWN";  /* XXX */
    char rmt_bindip[INET6_ADDRSTRLEN] = "", our_bindip[INET6_ADDRSTRLEN] = "";
    char rmt_bindport[6], our_bindport[6];
    FILE *volatile fp = NULL;
    struct addrinfo *volatile rmt_result = NULL;


    /*
     * Use one unbuffered stdio stream for writing to and for reading from
     * the RFC931 etc. server. This is done because of a bug in the SunOS
     * 4.1.x stdio library. The bug may live in other stdio implementations,
     * too. When we use a single, buffered, bidirectional stdio stream ("r+"
     * or "w+" mode) we read our own output. Such behaviour would make sense
     * with resources that support random-access operations, but not with
     * sockets.
     */

    if (!getnameinfo(rmt_sin, rmt_len, rmt_bindip, sizeof(rmt_bindip), rmt_bindport, sizeof(rmt_bindport), NI_NUMERICHOST | NI_NUMERICSERV)
        && !getnameinfo(our_sin, our_len, our_bindip, sizeof(our_bindip), our_bindport, sizeof(our_bindport), NI_NUMERICHOST | NI_NUMERICSERV)) {
        struct addrinfo *our_result = NULL, *our_rp;
        if (!(getaddrinfo(our_bindip, ANY_PORT, &hints_num, &our_result))) {
            void (*old_sigalrm)(int) = SIG_DFL;

            /* Set up a timer so we won't get stuck while waiting for the server. */
            old_sigalrm = signal(SIGALRM, timeoutf);
            if (sigsetjmp(timebuf, 1) == 0) {
                alarm(itimeout);

                for (our_rp = our_result; our_rp; our_rp = our_rp->ai_next) {
                    struct addrinfo *rmt_rp;

                    if (!(fp = fsocket(our_rp->ai_family, our_rp->ai_socktype, our_rp->ai_protocol)))
                        continue;

                    rmt_result = NULL;
                    {
                        struct addrinfo *tmp_rmt = NULL;
                        if (!(getaddrinfo(rmt_bindip, RFC931_PORT, &hints_num, &tmp_rmt))) {
                            rmt_result = tmp_rmt;
                            for (rmt_rp = rmt_result; rmt_rp; rmt_rp = rmt_rp->ai_next) {
                            int fd = fileno(fp);

                            /*
                             * Bind the local and remote ends of the query socket to the same
                             * IP addresses as the connection under investigation. We go
                             * through all this trouble because the local or remote system
                             * might have more than one network address. The RFC931 etc.
                             * client sends only port numbers; the server takes the IP
                             * addresses from the query socket.
                             */
                            if (bind_connect(fd, our_rp->ai_addr, our_rp->ai_addrlen, rmt_rp->ai_addr, rmt_rp->ai_addrlen) >= 0) {
                                struct sockaddr_storage our_sock;
                                socklen_t our_sock_len = sizeof(our_sock);

                                /*
                                 * Send query to server. Neglect the risk that a 13-byte
                                 * write would have to be fragmented by the local system and
                                 * cause trouble with buggy System V stdio libraries.
                                 */
                                if (!getsockname(fd, (struct sockaddr *) &our_sock, &our_sock_len)) {
                                    unsigned rmt_repport, our_repport;
                                    char buffer[512];   /* XXX */

                                    fprintf(fp, "%s,%s\r\n", rmt_bindport, our_bindport);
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
                                                  &rmt_repport, &our_repport, user) == 3 && (unsigned) atoi(rmt_bindport) == rmt_repport
                                        && (unsigned) atoi(our_bindport) == our_repport) {
                                        char *cp;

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
                        }
                        if (rmt_result) {
                            freeaddrinfo(rmt_result);
                            rmt_result = NULL;
                        }
                    }

                    fclose(fp);
                    fp = NULL;
                }
            }
            alarm(0);
            signal(SIGALRM, old_sigalrm);

            if (rmt_result) {
                freeaddrinfo(rmt_result);
                rmt_result = NULL;
            }
            if (fp) {
                fclose(fp);
                fp = NULL;
            }
            if (our_result)
                freeaddrinfo(our_result);

            alarm(timeout);
        }
    }

    return (result);
}
