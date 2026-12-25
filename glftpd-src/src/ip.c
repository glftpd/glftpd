#include <config.h>
#include <userfile.h>
#include <extensions.h>

#include <syslog.h>
#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in_systm.h>
#include <netinet/tcp.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/ip.h>

#include "headers.h"

int gl_set_proto_options(int sock, int lowdelay, int throughput, unsigned int fam, int nopush);
int check_user_ip_list(char *host_name, char *host_ip, char *auth_user);
int check_num_ip(char *theip, char *delim, int max);
int matchcidr(char *ipcidrcheck, char *ipcidrbase, long maxcidrbits);

static int split_ip_mask(const char *inputline, char *usermask, size_t usersize, char *hostmask, size_t hostsize)
{
    const char *at = strrchr(inputline, '@');
    const char *host = at ? at + 1 : inputline;
    size_t userlen = at ? (size_t) (at - inputline) : 1;

    if (userlen >= usersize || strlen(host) >= hostsize)
        return 0;
    if (at) {
        memcpy(usermask, inputline, userlen);
        usermask[userlen] = '\0';
    } else {
        strcpy(usermask, "*");
    }
    gl_strcpy(hostmask, host, hostsize);
    return 1;
}

static int append_ip_mask_wildcard(char *hostmask, size_t hostsize)
{
    size_t len = strlen(hostmask);

    if (len == 0)
        return 0;
    if (hostmask[len - 1] == '.' || hostmask[len - 1] == ':') {
        if (len + 1 >= hostsize)
            return 0;
        hostmask[len++] = '*';
        hostmask[len] = '\0';
    }
    return 1;
}

int validip(char *host_name, char *host_ip, char *auth_user)
{
    char userpath[MAXPATHLEN];
    DIR *dirf;
    struct dirent *dn;

    gl_auto_check_sprintf(userpath, MAXPATHLEN, "%s/users", datapath);
    dirf = opendir(userpath);
    if (dirf == NULL)
        return 0;
    while ((dn = readdir(dirf))) {
        gl_auto_check_sprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
        if (invaliduser(dn->d_name, 0))
            continue;
        if (load_userfile(dn->d_name))
            continue;
        /* 0 = no match, -1 = banned, but it's a ban for idividual
           users, not a global ban, so we ignore it */
        if (check_user_ip_list(host_name, host_ip, auth_user) > 0) {
            closedir(dirf);
            return 1;
        }
    }
    closedir(dirf);
    return 0;
}

int check_user_ip_list(char *host_name, char *host_ip, char *auth_user)
{
    struct IPS *ip_ptr;
    char usermask[88], hostmask[168], inputline[261], *ipptr;
    char host_name_ci[FQDN_LEN + 1];
    char hostmask_ci[sizeof(hostmask) + 1];

    ASSERT(strlen(host_name) < sizeof(host_name_ci));

    if (ug.ip && ug.ip->host[0] == '!') {       /* read file with ips in it */
        char filename[MAXPATHLEN];
        int exitcode = 1;       /* 1 means ip is good */
        FILE *ipfile;
        gl_auto_check_strcpy(filename, ug.ip->host + 1, sizeof(filename));
        ipfile = fopen(filename, "r");
        if (!ipfile)
            goto breakout;      /* can't open file */
        bzero(inputline, sizeof(inputline));
        while (fgets(inputline, sizeof(inputline), ipfile) != NULL) {
            unsigned int input_len = strlen(inputline);
            if (input_len == 0) {
                /* embedded NUL as the very first byte of this chunk: nothing to trim */
                bzero(inputline, sizeof(inputline));
                exitcode = 1;
                continue;
            }
            while (input_len > 0 && (inputline[input_len - 1] == '\n' || inputline[input_len - 1] == '\r'))
                inputline[--input_len] = '\0';

            if ((ipptr = strchr(inputline, '#')) != NULL)       /* comment */
                *ipptr = '\0';

            ipptr = inputline + strlen(inputline);      /* end of line, after comment strip */
            while (ipptr > inputline && (ipptr[-1] == ' ' || ipptr[-1] == '\t'))
                *--ipptr = '\0';        /* remove trailing spaces and tabs */

            if (inputline[0] == '!') {  /* banned ip */
                exitcode = -1;  /* a match returns denial */
                memmove(inputline, inputline + 1, strlen(inputline + 1) + 1);
            } else {
                exitcode = 1;
            }

            bzero(usermask, sizeof(usermask));
            bzero(hostmask, sizeof(hostmask));

            if (!split_ip_mask(inputline, usermask, sizeof(usermask), hostmask, sizeof(hostmask))) {
                exitcode = 1;
                continue;
            }

            if (match(auth_user, usermask)) {
                long maxcidrbits = 32L;

                normalize_addr(hostmask, hostmask_ci, sizeof(hostmask_ci));
                if (strchr(hostmask_ci, ':')) {
                    maxcidrbits = 128L;
                } else {
                    for (int i = 0; hostmask_ci[i]; ++i)
                        hostmask_ci[i] = tolower(hostmask_ci[i]);
                }

                /* not used anymore for security breach possibility
                   gl_auto_check_strcpy(host_name_ci, host_name, sizeof(host_name_ci));
                   for (int i = 0; host_name_ci[i]; ++i)
                   host_name_ci[i] = tolower(host_name_ci[i]);
                 */

                /* A trailing delimiter matches the rest of the address. */
                if (!append_ip_mask_wildcard(hostmask_ci, sizeof(hostmask_ci))) {
                    exitcode = 1;
                    continue;
                }

                /* removed for security breach possibilty, can be fixed if requested
                   if (matchcidr(host_ip, hostmask_ci, maxcidrbits) || match(host_name_ci, hostmask_ci) || match(host_ip, hostmask_ci)) {
                 */
                /* check if it's a valid and matching IP/CIDR or matching IPmask */
                if (matchcidr(host_ip, hostmask_ci, maxcidrbits) || match(host_ip, hostmask_ci)) {
                    fclose(ipfile);
                    return exitcode;
                }

            }
            bzero(inputline, sizeof(inputline));
            exitcode = 1;
        }
        fclose(ipfile);
    }
  breakout:
    ip_ptr = ug.ip;
    for (; ip_ptr != NULL; ip_ptr = ip_ptr->next) {
        bzero(usermask, sizeof(usermask));
        bzero(hostmask, sizeof(hostmask));

        gl_auto_check_strcpy(inputline, ip_ptr->host, sizeof(inputline));
        if (!split_ip_mask(inputline, usermask, sizeof(usermask), hostmask, sizeof(hostmask)))
            continue;

        if (match(auth_user, usermask)) {
            long maxcidrbits = 32L;

            normalize_addr(hostmask, hostmask_ci, sizeof(hostmask_ci));
            if (strchr(hostmask_ci, ':')) {
                maxcidrbits = 128L;
            } else {
                for (int i = 0; hostmask_ci[i]; ++i)
                    hostmask_ci[i] = tolower(hostmask_ci[i]);
            }

            /* A trailing delimiter matches the rest of the address. */
            if (!append_ip_mask_wildcard(hostmask_ci, sizeof(hostmask_ci)))
                continue;
            if (ip_ptr->is_dns) {
                if (hostmask_ci[0] == '-') {
                    // forward dns
                    log_debug(DEBUGLEVEL_IP, "forward dns found %s", hostmask_ci);
                    if (!resolve_dns) {
                        errorlog("forward dns '%s' found in userfile '%s' but resolving dns is disabled", hostmask_ci, ug.name);
                        continue;
                    }
                    char *host = &hostmask_ci[1];
                    struct addrinfo *result = NULL, *rp;
                    int tries = 0, ret_ai = 0;
                    char tempbuf[INET6_ADDRSTRLEN] = "";

                    while (((ret_ai = getaddrinfo(host, NULL, &hints, &result)) == EAI_AGAIN) && ++tries <= 1) {
                        sleep(3);
                    }

                    if (ret_ai || result == NULL) {
                        continue;
                    }
                    ASSERT(result != NULL);

                    for (rp = result; rp; rp = rp->ai_next) {
                        int ret_ni = 0;
                        tries = 0;
                        while (((ret_ni = getnameinfo(rp->ai_addr, rp->ai_addrlen, tempbuf, sizeof(tempbuf), NULL, 0, NI_NUMERICHOST)) == EAI_AGAIN)
                               && ++tries <= 1) {
                            sleep(3);
                        }
                        if (ret_ni) {
                            continue;
                        }

                        long maxcidrbits = 32L;
                        char hostmask_ci[168];
                        normalize_addr(tempbuf, hostmask_ci, sizeof(hostmask_ci));
                        log_debug(DEBUGLEVEL_IP, "hostip %s - resolved ip for dns %s - resolved ip %s - normalized %s", host_ip, host, tempbuf, hostmask_ci);

                        if (strchr(hostmask_ci, ':')) {
                            maxcidrbits = 128L;
                        } else {
                            for (int i = 0; hostmask_ci[i]; ++i) {
                                hostmask_ci[i] = tolower(hostmask_ci[i]);
                            }
                        }
                        if (matchcidr(host_ip, hostmask_ci, maxcidrbits) || match(host_ip, hostmask_ci)) {
                            freeaddrinfo(result);
                            return 1;
                        }
                    }
                    freeaddrinfo(result);
                } else {
                    // reverse dns
                    gl_auto_check_strcpy(host_name_ci, host_name, sizeof(host_name_ci));
                    for (int i = 0; host_name_ci[i]; ++i)
                        host_name_ci[i] = tolower(host_name_ci[i]);

                    if (match(host_name_ci, hostmask_ci)) {
                        return 1;
                    }
                }
            } else if (matchcidr(host_ip, hostmask_ci, maxcidrbits) || match(host_ip, hostmask_ci)) {
                return 1;
            }
        }
    }
    return 0;                   /* No matches */
}

/***************************************************************************
	CHECK_IP
	Checks to make sure that this is a decently secure IP.
	Returns:  1 = IP is okay.
	          2 = Need a usermask.
		  3 = Need a hostmask.
		  4 = Risky usermask.
		  5 = Non-numeric hostmask
		  6 = Numeric hostmask too vague
		  7 = Too few bits defined by the given CIDR
		  8 = Bad IP/CIDR format (4 non-vague fields and only 1 /)
***************************************************************************/

int check_ip(char *testip, int *dns_ip, long *maxcidrbits)
{
    struct aclmember *entry = NULL;
    /* usermask - \0 + @ + hostmask = 256 */
    char usermask[88];
    char hostmask[IP_HOSTMASK_SIZE]; /* ipv6 has max 32 meta "[0-f]" + 7 ":" + \0 is 168 */
    char *ptr, *e = NULL;
    int i, maxfields = 4, rcode = 1, cidr = 0;

    *dns_ip = 0;
    *maxcidrbits = 32L;

    /* Parse usermask & hostmask */
    ptr = strrchr(testip, '@');
    if (ptr == NULL || ptr == testip || sizeof(usermask) < (unsigned) (ptr - testip) + 1)
        return 2;               /* Need a usermask */
    if (*(ptr + 1) == '\0')
        return 3;               /* Need a hostmask */
    if (strlen(ptr + 1) >= sizeof(hostmask))
        return 3;               /* Hostmask does not fit */

    /* only copy "ident" */
    gl_custom_trunc_strcpy(usermask, testip, sizeof(usermask), ptr - testip + 1);
    gl_auto_check_strcpy(hostmask, ptr + 1, sizeof(hostmask));

    /* only an ipv6 will have ':', not hostnames or ipv4 */
    if (strchr(hostmask, ':')) {
        i = check_num_ip(hostmask, ":", 8);
        *maxcidrbits = 128L;    /* mark as ipv6 */
        maxfields = 8;
    } else
        i = check_num_ip(hostmask, ".", 4);

    if (i == -2) {
        *dns_ip = 1;
    } else if (i == -3) {
        /* contains an invalid (ipv6) field */
        return 3;
    } else if (i > 100) {
        /* 100 does not exist, steps from 44 to 101 */
        /* i > 100 means there's at least 1 slash */
        ptr = strchr(hostmask, '/') + 1;
        cidr = strtol(ptr, &e, 10);
        if (ptr == e || *e || i >= 200 || cidr < 0 || cidr > *maxcidrbits)
            return 8 + *maxcidrbits;    /* bad cidr format */
    }

    entry = NULL;
    while (getaclentry("secure_ip", &entry) && ARG4)
        if (has_access("secure_ip", 1, 4, entry)) {
            int numfields = atoi(ARG0); /* min number of numeric fields, will stop at ':' */
            int numcidr = atoi(ARG1);   /* min number of cidr bits, will stop at ':' */
            int nnhostmask = atoi(ARG2);        /* non-numeric hostmask (true/false) */
            int needident = atoi(ARG3); /* need an ident (true/false) */

            if (*maxcidrbits == 128) {
                /* ipv6 */
                ptr = strchr(ARG0, ':');
                numfields = ptr ? atoi(ptr + 1) : (numfields * 2);      /* min number of ipv6 numeric fields */
                ptr = strchr(ARG1, ':');
                numcidr = ptr ? atoi(ptr + 1) : (numcidr * 4);  /* min number of ipv6 cidr bits */
            }

            if (*dns_ip) {      /* non-numeric hostmask */
                if (nnhostmask < 1) {
                    rcode = 5;  /* not allowed non-numeric hostmasks */
                    continue;
                }
                int isforward = (hostmask[0] == '-') ? 1 : 0;
                int valid = 1;
                size_t hostlen = strlen(hostmask);
                for (size_t a = 0; a < hostlen; a++) {
                    int c = hostmask[a];

                    if (!isforward) {
                        // support wildcard for reverse hostnames
                        if ((c == '*') || (c == '?') || (c == '[') || (c == ']')) {
                            continue;
                        }
                    }
                    if (!isalnum(c) && c != '-' && c != '.') {
                        valid = 0;
                        break;
                    }
                }
                if (valid == 0) {
                    rcode = 5;  // should probably introduce a new code
                    continue;
                }
                if (isforward) {
                    // forward dns requires 2
                    if (nnhostmask < 2) {
                        rcode = 5;      /* not allowed non-numeric hostmasks */
                        continue;
                    }
                }
            } else if (i < 100 && (i % 10) - (i / 10) < numfields) {
                /* only matches if no slashes */
                rcode = 6;      /* too vague */
                continue;
            } else if (i > 100) {
                /* 100 does not exist, steps from 44 to 101 */
                if ((i % 10) - ((i % 100) / 10) != maxfields) {
                    rcode = 8 + *maxcidrbits;   /* bad cidr format */
                    continue;
                } else if (cidr < numcidr) {
                    rcode = 7;  /* cidr too low */
                    continue;
                }
            }

            /* hoping no one uses this usermask */
            if (needident && match("AbCdEfGhIHgFeDcBa", usermask)) {    //wtf is this ?
                rcode = 4;      // Risky usermask
                continue;
            }

            return 1;           /* IP is good! */
        }
    return rcode;               /* return with the proper return code */
}

int ipatoi(char *str, char *delim)
{
    int i, foundmeta = 0;
    char *e = NULL;

    if (!str || !delim || !(*str) || !(*delim))
        return -3;

    for (i = 0; str[i]; ++i) {
        if (str[i] == '*' || str[i] == '[' || str[i] == ']' || str[i] == '?' || str[i] == '-')
            /* don't return yet, want to test if chars within [] are valid */
            foundmeta = 1;
        else if (delim[0] == '.' && !isdigit(str[i]))
            return -2;
        else if (delim[0] == ':' && !isxdigit(str[i]))
            return -3;
    }

    if (foundmeta)
        return -1;

    if (delim[0] == '.') {
        i = strtol(str, &e, 10);
        if (str == e || *e)
            /* part of the non-NULL string is not numeric */
            return -2;
        if (i < 0 || i > 255)
            return -2;

    } else if (delim[0] == ':') {
        i = strtol(str, &e, 16);
        if (str == e || *e)
            /* part of the non-NULL string is not valid in the given base */
            return -3;
        if (i < 0 || i > 0xffff)
            return -3;
    }

    return (i);
}

/* Returns number of places to move forward, even if not found */
int get_user_ip(char *num, char *result)
{
    struct IPS *ip_ptr;
    int i, find, move = 0;
    char *dns_str = "(DNS)";

    i = find = atoi(num);
    while (i > 10) {
        ++move;
        i /= 10;
    }

    i = 0;
    ip_ptr = uf.ip;
    while (ip_ptr != NULL) {
        if (i == find) {
            if (ip_ptr->is_dns) {
                strcpy(result, dns_str);
                result += strlen(dns_str);
            }
            strcpy(result, ip_ptr->host);
            return (move);
        }
        ip_ptr = ip_ptr->next;
        ++i;
    }
    *result = '\0';
    return (move);
}

/*
 * This function analyzes IPs.
 * It returns a number whose single-digit tells how many fields were present,
 * tenth-digit tells how many fields contain meta-symbols (-[]*?) and whose
 * hundred-digit tells how many / (0, 1 or 2+) indicating IP/CIDR notation.
 * -1 is returned if the IP is not numeric.
 * ex. 24 would represent an IP like *.2.3.? or 1.2.*.*,
 *     33 would represent *.*.* or 25?.[12].*
 *    104 would represent 1.2.3.4/32, etc.
 * The first argument is the IP, the second the delim used in the IP (. or :)
 * and the third argument is the max number of fields in the IP (4 or 8)
 */
int check_num_ip(char *theip, char *delim, int max)
{
    char *ptr, localip[168], *slash;
    int num = 0, metas = 0, cidr = 0, fields = 0;

    gl_auto_check_strcpy(localip, theip, sizeof(localip));

    /* count amount of slashes, stop when more than 1 */
    slash = localip;
    while ((slash = strchr(slash, '/')) && cidr < 2) {
        ++cidr;
        *slash++ = '\0';
    }

    /* if 0 from start, then ip is null or only exists of delim */
    /* check if fields + 1 is below max and use "" if not, so we catch delim at end of IP */
    while ((ptr = strtok(fields ? NULL : localip, (fields + 1 < max) ? delim : ""))) {
        num = ipatoi(ptr, delim);
        if (num == -1)
            ++metas;
        else if (num < -1)
            return num;         /* non-numeric ip or invalid ipv6 */
        ++fields;
    }

    return cidr * 100 + metas * 10 + fields;
}

/* Portable function to set protocol options */
#ifdef TCP_NOPUSH
int gl_set_proto_options(int sock, int lowdelay, int throughput, unsigned int fam, int nopush)
#else
int gl_set_proto_options(int sock, int lowdelay, int throughput, unsigned int fam, int UNUSED(nopush))
#endif
{
    int tos = 0;

#ifdef SOL_TCP
    int tcp_level = SOL_TCP;
#else
    int tcp_level = IPPROTO_TCP;
#endif                          /* SOL_TCP */

    int sock_level = SOL_SOCKET;

    /* IP_TOS is not available on IPV6 */
    if (fam == AF_INET) {
#ifdef SOL_IP
        int ip_level = SOL_IP;
#else
        int ip_level = IPPROTO_IP;
#endif                          /* SOL_IP */

#ifdef IPTOS_LOWDELAY
        if (lowdelay)
            tos = IPTOS_LOWDELAY;
#endif                          /* IPTOS_LOWDELAY */

#ifdef IPTOS_THROUGHPUT
        if (throughput)
            tos = IPTOS_THROUGHPUT;
#endif                          /* IPTOS_THROUGHPUT */

#ifdef IP_TOS
        if (tos) {
            if (setsockopt(sock, ip_level, IP_TOS, (void *) &tos, sizeof(tos)) < 0)
                errorlog("error setting IP_TOS: %s", strerror(errno));
        }
#endif                          /* IP_TOS */
    }

#ifdef TCP_NOPUSH
    /* NOTE: TCP_NOPUSH is a BSDism. */
    if (nopush) {
        if (setsockopt(sock, tcp_level, TCP_NOPUSH, (void *) &nopush, sizeof(nopush)) < 0)
            errorlog("error setting TCP_NOPUSH: %s", strerror(errno));
    }
#endif                          /* TCP_NOPUSH */


#ifdef TCP_NODELAY
    if (lowdelay || throughput) {
        int nodelay = 1;
        if (setsockopt(sock, tcp_level, TCP_NODELAY, (void *) &nodelay, sizeof(nodelay)) < 0)
            errorlog("error setting TCP_NODELAY: %s", strerror(errno));
    }
#endif                          /* TCP_NODELAY */


//turn on KEEPALIVE for all sockets
#ifdef SO_KEEPALIVE
    {
        int keepalive = 1;
        if (setsockopt(sock, sock_level, SO_KEEPALIVE, (void *) &keepalive, sizeof(keepalive)) < 0)
            errorlog("error setting SO_KEEPALIVE: %s", strerror(errno));
    }
#endif

    return 0;
}

/* Checks if a given ip(/cidr) falls within a given ip(/cidr)
 * Returns 1 if yes, 0 otherwise or on error
 * This function can validate an IP/CIDR format too by specifying
 * 0.0.0.0/0 or ::/0 as base
 * The third argument should be 32 or 128 depending on ipv4 or ipv6
 */
int matchcidr(char *ipcidrcheck, char *ipcidrbase, long maxcidrbits)
{
    char bufb[44], bufc[44];    /* ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 + NULL */
    char *cidr, *err;
    long bincidrb, bincidrc;
    struct in_addr binipc, binipb;
    struct in6_addr binipc6, binipb6;

    /* ADDIP also compares DNS masks here. They are not IP/CIDR values and
     * may be longer than the largest IPv6/CIDR string these buffers hold. */
    if (strlen(ipcidrbase) >= sizeof(bufb) || strlen(ipcidrcheck) >= sizeof(bufc))
        return 0;

    /* make copy as we alter by splitting */
    gl_auto_check_strcpy(bufb, ipcidrbase, sizeof(bufb));
    gl_auto_check_strcpy(bufc, ipcidrcheck, sizeof(bufc));

    /* check if there is a /CIDR and convert */
    if (!(cidr = strchr(bufb, '/'))) {
        /* no /CIDR, use /32 or /128 to indicate single IP */
        bincidrb = maxcidrbits;
    } else {
        *cidr++ = '\0';
        bincidrb = strtol(cidr, &err, 10);
        if (*err || bincidrb < 0 || bincidrb > maxcidrbits) {
            /* not a valid CIDR */
            return 0;
        }
    }
    if (!(cidr = strchr(bufc, '/'))) {
        /* no /CIDR, use /32 or /128 to indicate single IP */
        bincidrc = maxcidrbits;
    } else {
        *cidr++ = '\0';
        bincidrc = strtol(cidr, &err, 10);
        if (*err || bincidrc < 0 || bincidrc > maxcidrbits) {
            /* not a valid CIDR */
            return 0;
        }
    }

    /* use correct family and struct */
    if (maxcidrbits == 32) {
        /* convert IP's to binary form and verify */
        if (inet_pton(AF_INET, bufb, &binipb) < 1) {
            /* not a valid IP */
            return 0;
        }
        if (inet_pton(AF_INET, bufc, &binipc) < 1) {
            /* not a valid IP */
            return 0;
        }

    } else if (maxcidrbits == 128) {
        /* convert IP's to binary form and verify */
        if (inet_pton(AF_INET6, bufb, &binipb6) < 1) {
            /* not a valid IP */
            return 0;
        }
        if (inet_pton(AF_INET6, bufc, &binipc6) < 1) {
            /* not a valid IP */
            return 0;
        }
    }

    /* match */
    /* check if not 0, as we do bitshifting and if right operand >= typewidth (or negative)
       we get undefined behaviour */
    if (!bincidrb)              /* /0 in "baseip" matches all */
        return 1;
    if (!bincidrc)              /* /0 in "checkip" would only match /0 which is checked above */
        return 0;

    /* begin and endpoint need to fall within baseip;
     * if checkip cidr is maxcidrbits then begin and endpoint are the same
     * and we don't want to check the endpoint
     * as we do a bitshift there with right operand == typewidth
     */
    if (maxcidrbits == 32) {
        return !(((binipc.s_addr & htonl(0xFFFFFFFFu << (32 - bincidrc))) ^ binipb.s_addr) & htonl(0xFFFFFFFFu << (32 - bincidrb))) &&
            (bincidrc == 32 || !(((binipc.s_addr | htonl(0xFFFFFFFFu >> bincidrc)) ^ binipb.s_addr) & htonl(0xFFFFFFFFu << (32 - bincidrb))));

    } else if (maxcidrbits == 128) {
        unsigned int bincidrc_full, bincidrc_inc, bincidrb_full, bincidrb_inc;

        /* get amount of 32bit blocks fully covered by bitmask (bitmask / 32) */
        bincidrb_full = bincidrb >> 5;
        bincidrc_full = bincidrc >> 5;
        /* get bits in bitmask in not fully covered 32bit block (bitmask - (full * 32)) */
        bincidrb_inc = bincidrb & 0x1F;
        bincidrc_inc = bincidrc & 0x1F;

        /* first for start range of checkip */
        if (bincidrc_inc)
            binipc6.s6_addr32[bincidrc_full] &= htonl(0xFFFFFFFFu << (32 - bincidrc_inc));

        if (bincidrb_full && memcmp(binipc6.s6_addr32, binipb6.s6_addr32, bincidrb_full << 2))
            return 0;
        if (bincidrb_inc && (binipc6.s6_addr32[bincidrb_full] ^ binipb6.s6_addr32[bincidrb_full]) & htonl(0xFFFFFFFFu << (32 - bincidrb_inc)))
            return 0;

        /* then for end range of checkip */
        if (bincidrc != maxcidrbits && bincidrc_full < 4)
            binipc6.s6_addr32[bincidrc_full] |= htonl(0xFFFFFFFFu >> bincidrc_inc);

        if (bincidrb_full && memcmp(binipc6.s6_addr32, binipb6.s6_addr32, bincidrb_full << 2))
            return 0;
        if (bincidrb_inc && (binipc6.s6_addr32[bincidrb_full] ^ binipb6.s6_addr32[bincidrb_full]) & htonl((0xFFFFFFFFu) << (32 - bincidrb_inc)))
            return 0;

        return 1;
    }

    return 0;
}

/* Same as matchcidr but with "ident@" before the IP/CIDR  */
int matchidentcidr(char *check, char *base, long maxcidrbits)
{
    char umaskc[88], umaskb[88];
    char *atc, *atb;

    /* find ident and place pointer past it */
    if ((atc = strrchr(check, '@'))) {
        unsigned int len = 0;
        if ((len = atc - check + 1) > sizeof(umaskc) - 1)
            len = sizeof(umaskc) - 1;
        strncpy(umaskc, check, len);
        umaskc[len] = '\0';      /* GL-53: strncpy leaves no terminator -> OOB read */
        ++atc;
    } else {
        strcpy(umaskc, "*\0");
        atc = check;
    }

    /* find ident and place pointer past it */
    if ((atb = strrchr(base, '@'))) {
        unsigned int len = 0;
        if ((len = atb - base + 1) > sizeof(umaskb) - 1)
            len = sizeof(umaskb) - 1;
        strncpy(umaskb, base, len);
        umaskb[len] = '\0';      /* GL-53 */
        ++atb;
    } else {
        strcpy(umaskb, "*\0");
        atb = base;
    }

    /* if idents match, check IP/CIDR's */
    return (match(umaskc, umaskb) && matchcidr(atc, atb, maxcidrbits));
}

/*
 * Returns the given IPv6 address with full expansion to be able to easily
 * match with the metachars and add extra own rules when a * mask is present:
 * - when also a :: is present, the * only matches one field
 * - otherwise the * can match multiple fields
 * The returned pointer is the same as the second argument,
 * which is used to store the result in.
 * The third argument indicates the available place, this includes \0.
 */
char *normalize_ipv6_addr(char *addr, char *result, unsigned int ressize)
{
    if (result && addr && ressize > 2) {
        unsigned int pos = 0;
        unsigned int delims = 0;
        char *ptr = NULL;

        /* copy over possible usermask@ first */
        if ((ptr = strrchr(addr, '@'))) {
            while (addr != ptr + 1 && pos < ressize) {
                result[pos++] = *addr++;
            }
        }

        while (*addr && pos < ressize) {
            int halfbytes = 0;
            if ((ptr = strchr(addr, ':')))
                ++delims;

            /* copy a field per loop */
            /* ptr == NULL if at last field, so stop when at end */
            while (addr != ptr && *addr && pos < ressize) {
                /* copy meta [] */
                if (*addr == '[') {
                    while (*addr && *addr != ']' && pos < ressize) {
                        result[pos++] = tolower(*addr++);
                    }
                    if (*addr == ']' && pos < ressize) {
                        result[pos++] = *addr;
                    } else {
                        /* unmatched '[': no closing ']' before the token's NUL
                         * (or the buffer filled first). Do NOT fall through to
                         * the shared ++addr below -- addr is already at or past
                         * the terminator, and advancing it further would read
                         * out of bounds. Force the existing safe-fallback path
                         * instead. */
                        pos = ressize;
                        break;
                    }
                    ++halfbytes;

                    /* copy xdigits and ? */
                } else if (isxdigit(*addr) || *addr == '?') {
                    result[pos++] = tolower(*addr);
                    ++halfbytes;

                    /* copy meta * */
                } else if (*addr == '*') {
                    result[pos++] = *addr;
                    halfbytes = 4;

                    /* copy optional /CIDRBITS */
                } else if (*addr == '/') {
                    while (*addr && pos < ressize) {
                        result[pos++] = *addr++;
                    }
                    --addr;

                } else
                    /* something else not belonging in an IPv6 address, return the errorstring */
                    pos = ressize;

                ++addr;
            }

            /* fill leading zeroes */
            if (halfbytes < 4 && pos < ressize && (unsigned int) (4 - halfbytes) < ressize - pos) {
                /* point to return to */
                unsigned int pad = (unsigned int) (4 - halfbytes);
                unsigned int oripos = pos + pad;

                /* move already copied part of field */
                while (pos > 0 && result[pos - 1] != ':' && result[pos - 1] != '@') {
                    if (pos - 1 + pad < ressize)
                        result[pos - 1 + pad] = result[pos - 1];
                    --pos;
                }

                /* add zeroes */
                while (halfbytes < 4 && pos < ressize) {
                    result[pos++] = '0';
                    ++halfbytes;
                }

                pos = oripos;
            }

            /* only if we're not at the end */
            if (*addr && pos < ressize)
                result[pos++] = *addr++;

            /* expand :: */
            if (*addr == ':' && pos < ressize) {
                /* count delims, max 6 (don't count the second : from ::) */
                for (int i = 1; addr[i]; ++i)
                    delims += (addr[i] == ':') ? 1 : 0;

                if (delims <= 7 && ((7 - delims) * 5) < ressize - pos) {
                    /* expand */
                    while (delims < 7 && pos + 5 <= ressize) {
                        halfbytes = 0;
                        while (halfbytes < 4 && pos < ressize) {
                            result[pos++] = '0';
                            ++halfbytes;
                        }
                        if (pos < ressize)
                            result[pos++] = ':';
                        ++delims;
                    }
                } else
                    pos = ressize;
                ++addr;

                /* special case :: at end */
                if (!(*addr) && pos < ressize && 4 < ressize - pos) {
                    halfbytes = 0;
                    while (halfbytes < 4 && pos < ressize) {
                        result[pos++] = '0';
                        ++halfbytes;
                    }
                }
            }
        }

        /* normally result should be big enough for a valid IPv6 string,
         * if not this means it's not a valid IPv6 string and we return
         * "*@", an ident with no hostname, which will fail in later tests
         * with the message that a valid hostname must be supplied
         */
        if (pos >= ressize) {
            result[0] = '*';
            result[1] = '@';
            pos = 2;
        }

        result[pos] = 0;
    }

    return result;
}

/*
 * Wrapper function for both ipv4 and ipv6 normalizing,
 * where nothing needs to happen for ipv4 and
 * ipv4-mapped ipv6 is converted to ipv4.
 * See normalize_ipv6_addr for more info regarding ipv6.
 */
char *normalize_addr(char *addr, char *result, unsigned int ressize)
{
    char *attok = NULL;

    if ((attok = strrchr(addr, '@')))
        ++attok;
    else
        attok = addr;

    if (!strncasecmp(attok, "::ffff:", 7)) {
        /* remove ipv6 part from ipv4-mapped ipv6 */
        unsigned int diff = attok - addr;
        /* first copy "ident@" if present and enough place
         * WARNING: size can be 0 here, be sure the function supports this!
         */
        gl_custom_trunc_strcpy(result, addr, ressize, diff);
        /* then if enough place, copy rest without "::ffff:" */
        if (ressize > diff) {
            gl_strcpy(result + diff, attok + 7, ressize - diff);
        }
    } else if (strchr(attok, ':')) {
        /* normalize the ip if ipv6 */
        normalize_ipv6_addr(addr, result, ressize);
    } else {
        gl_strcpy(result, addr, ressize);
    }

    return result;
}

static int is_ipv4_loopback(uint32_t ip)
{
    /* 127.0.0.0/8 (Loopback, RFC 1122) */
    if ((ip >> 24) == 127)
        return 1;
    /* 0.0.0.0/8 ("This host on this network", RFC 1122) */
    if ((ip >> 24) == 0)
        return 1;
    return 0;
}

static int is_ipv4_private(uint32_t ip)
{
    /* 10.0.0.0/8 (RFC 1918) */
    if ((ip >> 24) == 10)
        return 1;
    /* 172.16.0.0/12 (RFC 1918: 172.16.0.0 - 172.31.255.255) */
    if ((ip >> 20) == 0xAC1)
        return 1;
    /* 192.168.0.0/16 (RFC 1918) */
    if ((ip >> 16) == 0xC0A8)
        return 1;
    /* 169.254.0.0/16 (RFC 3927 Link-Local / Cloud Metadata) */
    if ((ip >> 16) == 0xA9FE)
        return 1;
    /* 100.64.0.0/10 (RFC 6598 Carrier-Grade NAT / Shared Address Space) */
    if ((ip & 0xFFC00000u) == 0x64400000u)
        return 1;
    /* 192.0.2.0/24 (RFC 5737 TEST-NET-1) */
    if ((ip >> 8) == 0xC00002)
        return 1;
    /* 198.51.100.0/24 (RFC 5737 TEST-NET-2) */
    if ((ip >> 8) == 0xC63364)
        return 1;
    /* 203.0.113.0/24 (RFC 5737 TEST-NET-3) */
    if ((ip >> 8) == 0xCB0071)
        return 1;
    /* 224.0.0.0/4 (RFC 5771 Multicast: 224.0.0.0 - 239.255.255.255) */
    if ((ip >> 28) == 14)
        return 1;
    /* 240.0.0.0/4 (RFC 1112 Reserved / Broadcast) */
    if ((ip >> 28) == 15)
        return 1;
    return 0;
}

int is_loopback_sockaddr(const struct sockaddr *sa)
{
    if (!sa)
        return 0;

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *) sa;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        return is_ipv4_loopback(ip);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) sa;
        static const unsigned char loopback_bytes[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        static const unsigned char zero_bytes[16] = {0};

        /* ::1 */
        if (!memcmp(sin6->sin6_addr.s6_addr, loopback_bytes, 16))
            return 1;
        /* :: (unspecified) */
        if (!memcmp(sin6->sin6_addr.s6_addr, zero_bytes, 16))
            return 1;
        /* IPv4-mapped IPv6 (::ffff:0:0/96) */
        if (sin6->sin6_addr.s6_addr[0] == 0 && sin6->sin6_addr.s6_addr[1] == 0 &&
            sin6->sin6_addr.s6_addr[2] == 0 && sin6->sin6_addr.s6_addr[3] == 0 &&
            sin6->sin6_addr.s6_addr[4] == 0 && sin6->sin6_addr.s6_addr[5] == 0 &&
            sin6->sin6_addr.s6_addr[6] == 0 && sin6->sin6_addr.s6_addr[7] == 0 &&
            sin6->sin6_addr.s6_addr[8] == 0 && sin6->sin6_addr.s6_addr[9] == 0 &&
            sin6->sin6_addr.s6_addr[10] == 0xff && sin6->sin6_addr.s6_addr[11] == 0xff) {
            uint32_t ip4;
            memcpy(&ip4, &sin6->sin6_addr.s6_addr[12], sizeof(ip4));
            return is_ipv4_loopback(ntohl(ip4));
        }
    }
    return 0;
}

int is_private_sockaddr(const struct sockaddr *sa)
{
    if (!sa)
        return 0;

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *) sa;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        return is_ipv4_private(ip);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) sa;

        /* IPv4-mapped IPv6 (::ffff:0:0/96) */
        if (sin6->sin6_addr.s6_addr[0] == 0 && sin6->sin6_addr.s6_addr[1] == 0 &&
            sin6->sin6_addr.s6_addr[2] == 0 && sin6->sin6_addr.s6_addr[3] == 0 &&
            sin6->sin6_addr.s6_addr[4] == 0 && sin6->sin6_addr.s6_addr[5] == 0 &&
            sin6->sin6_addr.s6_addr[6] == 0 && sin6->sin6_addr.s6_addr[7] == 0 &&
            sin6->sin6_addr.s6_addr[8] == 0 && sin6->sin6_addr.s6_addr[9] == 0 &&
            sin6->sin6_addr.s6_addr[10] == 0xff && sin6->sin6_addr.s6_addr[11] == 0xff) {
            uint32_t ip4;
            memcpy(&ip4, &sin6->sin6_addr.s6_addr[12], sizeof(ip4));
            return is_ipv4_private(ntohl(ip4));
        }

        /* Link-Local: fe80::/10 */
        if (sin6->sin6_addr.s6_addr[0] == 0xfe && (sin6->sin6_addr.s6_addr[1] & 0xc0) == 0x80)
            return 1;

        /* Unique Local (ULA): fc00::/7 (fc00::/8 and fd00::/8) */
        if ((sin6->sin6_addr.s6_addr[0] & 0xfe) == 0xfc)
            return 1;

        /* Multicast: ff00::/8 */
        if (sin6->sin6_addr.s6_addr[0] == 0xff)
            return 1;

        /* Deprecated Site-Local: fec0::/10 */
        if (sin6->sin6_addr.s6_addr[0] == 0xfe && (sin6->sin6_addr.s6_addr[1] & 0xc0) == 0xc0)
            return 1;
    }
    return 0;
}

int get_sockaddr_port(const struct sockaddr *sa)
{
    if (!sa)
        return 0;

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *) sa;
        return ntohs(sin->sin_port);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) sa;
        return ntohs(sin6->sin6_port);
    }
    return 0;
}
