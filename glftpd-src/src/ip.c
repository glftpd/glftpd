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
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <arpa/inet.h>	/* inet_pton, struct in_addr */

#include "headers.h"

int gl_set_proto_options(int sock, int lowdelay, int throughput, int nopush);
int check_user_ip_list(char *host_name, char *host_ip, char *auth_user);
int check_num_ip(char *theip);
int matchcidr(char *ipcidrcheck, char *ipcidrbase);
//int get_user_ip(char *num, char *result);

int validip(char *host_name, char *host_ip, char *auth_user)
{
    char userpath[MAXPATHLEN];
    DIR *dirf;
    struct dirent *dn;

    snprintf(userpath, MAXPATHLEN, "%s/users", datapath);
    dirf = opendir(userpath);
    while ((dn = readdir(dirf))) {
	snprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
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
    char usermask[95], hostmask[95], inputline[100], *ipptr;
    char host_name_ci[MAXHOSTNAMELEN], hostmask_ci[95];

    ASSERT(strlen(host_name) < MAXHOSTNAMELEN);

    if (ug.ip && ug.ip->host[0] == '!') {	/* read file with ips in it */
	char filename[MAXPATHLEN];
	int exitcode = 1;	/* 1 means ip is good */
	FILE *ipfile;
	struct stat st;
	gl_strncpy(filename, ug.ip->host + 1, sizeof(filename));
	if (stat(filename, &st) < 0)	/* bad filename */
	    goto breakout;
	ipfile = fopen(filename, "r");
	if (!ipfile)
	    goto breakout;	/* can't open file */
	bzero(inputline, sizeof(inputline));
	while (fgets(inputline, sizeof(inputline), ipfile) != NULL) {
	    unsigned int input_len = strlen(inputline);
	    inputline[input_len - 1] = '\0';
	    input_len -= 1;

	    if ((ipptr = strchr(inputline, '#')) != NULL)	/* comment */
		*ipptr = '\0';

	    ipptr = inputline + input_len - 1;	/* end of line */
	    while (ipptr && (*ipptr == ' ' || *ipptr == '\t'))
		*ipptr-- = '\0';	/* remove trailing spaces and tabs */

	    if (inputline[0] == '!') {	/* banned ip */
		exitcode = -1;	/* a match returns denial */
		strcpy(inputline, inputline + 1);
	    } else {
		exitcode = 1;
	    }

	    bzero(usermask, sizeof(usermask));
	    bzero(hostmask, sizeof(hostmask));

	    if ((ipptr = strrchr(inputline, '@')) == NULL) {	/* no ident */
		strcpy(usermask, "*\0");
		gl_strncpy(hostmask, inputline, sizeof(hostmask));
	    } else {
		*ipptr = '\0';
		gl_strncpy(usermask, inputline, sizeof(usermask));
		gl_strncpy(hostmask, ipptr + 1, sizeof(hostmask));
	    }

	    if (match(auth_user, usermask)) {
		gl_strncpy(hostmask_ci, hostmask, sizeof(hostmask_ci));
		for (int i = 0; hostmask_ci[i]; ++i)
		    hostmask_ci[i] = tolower(hostmask_ci[i]);

		gl_strncpy(host_name_ci, host_name, sizeof(host_name_ci));
		for (int i = 0; host_name_ci[i]; ++i)
		    host_name_ci[i] = tolower(host_name_ci[i]);

		/* if the last char of the ip is a . we add a '*' */
		{
		    unsigned int hostmask_len = strlen(hostmask_ci);
		    if (hostmask_ci[hostmask_len - 1] == '.' && hostmask_len + 1 < sizeof(hostmask_ci)) {
			hostmask_ci[hostmask_len] = '*';
			hostmask_ci[hostmask_len + 1] = '\0';
			hostmask_len += 1;
		    }
		}

		/* removed for security breach possibilty, can be fixed if requested
		if (matchcidr(host_ip, hostmask_ci) || match(host_name_ci, hostmask_ci) || match(host_ip, hostmask_ci)) {
		*/
		/* check if it's a valid and matching IP/CIDR or matching IPmask */
		if (matchcidr(host_ip, hostmask_ci) || match(host_ip, hostmask_ci)) {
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

	gl_strncpy(inputline, ip_ptr->host, sizeof(inputline));
	if ((ipptr = strrchr(inputline, '@')) == NULL) {	/* no ident */
	    strcpy(usermask, "*");
	    gl_strncpy(hostmask, inputline, sizeof(hostmask));
	} else {
	    *ipptr = '\0';
	    gl_strncpy(usermask, inputline, sizeof(usermask));
	    gl_strncpy(hostmask, ipptr + 1, sizeof(hostmask));
	}

	if (match(auth_user, usermask)) {
	    gl_strncpy(hostmask_ci, hostmask, sizeof(hostmask_ci));
	    for (int i = 0; hostmask_ci[i]; ++i)
		hostmask_ci[i] = tolower(hostmask_ci[i]);

	    gl_strncpy(host_name_ci, host_name, sizeof(host_name_ci));
	    for (int i = 0; host_name_ci[i]; ++i)
		host_name_ci[i] = tolower(host_name_ci[i]);

	    /* if the last char of the ip is a . we add a '*' */
	    {
		unsigned int hostmask_len = strlen(hostmask_ci);
		if (hostmask_ci[hostmask_len - 1] == '.' && hostmask_len + 1 < sizeof(hostmask_ci)) {
		    hostmask_ci[hostmask_len] = '*';
		    hostmask_ci[hostmask_len + 1] = '\0';
		}
	    }
	    if (ip_ptr->is_dns) {
		if (match(host_name_ci, hostmask_ci)) {
		    return 1;
		}
	    } else if (matchcidr(host_ip, hostmask_ci) || match(host_ip, hostmask_ci)) {
		return 1;
	    }

	}
    }
    return 0;			/* No matches */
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

int check_ip(char *testip, int *dns_ip)
{
    struct aclmember *entry = NULL;
    char usermask[95];
    char hostmask[95];
    char *ptr;
    int i, numfields, numcidr, nnhostmask, needident, rcode = 1;

    *dns_ip = 0;

    bzero(usermask, sizeof(usermask));
    bzero(hostmask, sizeof(hostmask));

    /* Parse usermask & hostmask */
    gl_strncpy(usermask, testip, sizeof(usermask));

    ptr = strrchr(usermask, '@');
    if (ptr == NULL || ptr == usermask)
	return 2;		/* Need a usermask */
    if (*(ptr + 1) == '\0')
	return 3;		/* Need a hostmask */

    *ptr = '\0';
    gl_strncpy(hostmask, ptr + 1, sizeof(hostmask));

    /* if this matches, hostmask is probably * or *.*.*.* 
       if ( match( "XXX.XXX.XXX.XXX", hostmask ) )
       return 5;                             Risky hostmask */
    i = check_num_ip(hostmask);

    if (i < 1) {
	*dns_ip = 1;
    }

    entry = NULL;
    while (getaclentry("secure_ip", &entry) && ARG4)
	if (has_access("secure_ip", 1, 4, entry)) {
	    numfields = atoi(ARG0);	/* min number of numeric fields */
	    numcidr = atoi(ARG1);	/* min number of cidr bits */
	    nnhostmask = atoi(ARG2);	/* non-numeric hostmask (true/false) */
	    needident = atoi(ARG3);	/* need an ident (true/false) */

	    if (i < 1) {	/* non-numeric hostmask */
		if (nnhostmask < 1) {
		    rcode = 5;	/* not allowed non-numeric hostmasks */
		    continue;
		}
	    } else if (i < 100 && (i % 10) - (i / 10) < numfields) {
		/* only matches if no slashes */
		rcode = 6;	/* too vague */
		continue;
	    } else if (i > 100) {
		/* 100 does not exist, steps from 44 to 101 */
		int cidr = atoi(strchr(hostmask, '/') + 1); /* i > 100 means there's at least 1 slash */
		if (i >= 200 || cidr < 0 || cidr > 32 || (i % 10) - ((i % 100) / 10) != 4) {
		    rcode = 8;	/* bad cidr format */
		    continue;
		} else if (cidr < numcidr) {
		    rcode = 7;	/* cidr too low */
		    continue;
		}
	    }

	    /* hoping no one uses this usermask */
	    if (needident && match("AbCdEfGhIHgFeDcBa", usermask)) {	//wtf is this ?
		rcode = 4;	/* Risky usermask */
		continue;
	    }

	    return 1;		/* IP is good! */
	}
    return rcode;		/* return with the proper return code */
}

int ipatoi(char *str)
{
    int i, foundmeta = 0;
    for (i = 0; str[i]; ++i) {
	if (str[i] == '*' || str[i] == '[' || str[i] == ']' || str[i] == '?' || str[i] == '-')
	    foundmeta++;
	else if (!isdigit(str[i]))
	    return -1;
    }
    if (foundmeta)
	return -2;
    i = atoi(str);

    /* i=0 can actually be a valid part of an IP address,
     * e.g. 192.168.0.10 ... however, atoi() also returns 0
     * in case of an error. so we need an additional test.
     */
    if (i == 0) {
	/* we give it an extra check here, although it should be
	 * already sure that str[0] is a digit. */
	if (str[0] == '0')
	    return 0;
    }
    if (i < 1)
	return -1;
    if (i > 255)
	return -1;
    return (i);
}

/* Returns number of places to move forward, even if not found */
int get_user_ip(char *num, char *result)
{
    struct IPS *ip_ptr;
    char *tempptr, tempbuf[100];
    int i = 0, find, move;
    char *dns_str = "(DNS)";

    tempptr = num;
    while (isdigit(*tempptr) && i < 999) {
	tempbuf[i] = *tempptr;
	tempptr++;
	i++;
    }
    tempbuf[i] = '\0';

    find = atoi(tempbuf);
    move = strlen(tempbuf);
    move--;

    i = 0;
    ip_ptr = uf.ip;
    while (ip_ptr != NULL) {
	if (i == find) {
	    if (ip_ptr->is_dns) {
		strcpy(result, dns_str);
		strcpy(result + strlen(dns_str), ip_ptr->host);
	    } else {
		strcpy(result, ip_ptr->host);
	    }
	    return (move);
	}
	ip_ptr = ip_ptr->next;
	i++;
    }
    *result = '\0';
    return (move);
}

/*
 * This function analyzes IPs.
 * It returns a number whose single-digit tells how many fields were present,
 * tenth-digit tells how many fields (max 4) contain meta-symbols (-[]*?) and
 * whose hunderd-digit tells if it has a / indicating IP/CIDR notation.
 * -1 is returned if the IP is not numeric.
 * ex. 24 would represent an IP like *.2.3.? or 1.2.*.*,
 *     33 would represent *.*.* or 25?.[12].*
 *    100 would represent 1.2.3.4/32, etc.
 */
int check_num_ip(char *theip)
{
    char *ptr, localip[255], *slash;
    int num = 0, metas = 0, cidr = 0;

    gl_strncpy(localip, theip, sizeof(localip));

    /* count amount of slashes */
    slash = localip;
    while ((slash = strchr(slash, '/'))) {
	++cidr;
	*slash++ = '\0';
    }
    ptr = strtok(localip, ".");
    if (!ptr)
	return 0;	/* ip is null or only exists of . */
    num = ipatoi(ptr);
    if (num == -2)
	metas++;
    else if (num == -1)
	return -1;		/* non-numeric ip */
    ptr = strtok(NULL, ".");
    if (!ptr)
	return cidr * 100 + metas * 10 + 1;
    num = ipatoi(ptr);
    if (num == -2)
	metas++;
    else if (num == -1)
	return -1;		/* non-numeric ip */
    ptr = strtok(NULL, ".");
    if (!ptr)
	return cidr * 100 + metas * 10 + 2;
    num = ipatoi(ptr);
    if (num == -2)
	metas++;
    else if (num == -1)
	return -1;		/* non-numeric ip */
    ptr = strtok(NULL, "\0");
    if (!ptr)
	return cidr * 100 + metas * 10 + 3;
    num = ipatoi(ptr);
    if (num == -2)
	metas++;
    else if (num == -1)
	return -1;		/* non-numeric ip */
    return cidr * 100 + metas * 10 + 4;
}

/* Portable function to set protocol options */
#ifdef TCP_NOPUSH
int gl_set_proto_options(int sock, int lowdelay, int throughput, int nopush)
#else
int gl_set_proto_options(int sock, int lowdelay, int throughput, int UNUSED(nopush))
#endif
{
    int tos = 0;


#ifdef SOL_IP
    int ip_level = SOL_IP;
#else
    int ip_level = IPPROTO_IP;
#endif				/* SOL_IP */

#ifdef TCP_NOPUSH
#ifdef SOL_TCP
    int tcp_level = SOL_TCP;
#else
    int tcp_level = IPPROTO_TCP;
#endif				/* SOL_TCP */
#endif				/* TCP_NOPUSH */

    int sock_level = SOL_SOCKET;

#ifdef IPTOS_LOWDELAY
    if (lowdelay)
	tos = IPTOS_LOWDELAY;
#endif				/* IPTOS_LOWDELAY */

#ifdef IPTOS_THROUGHPUT
    if (throughput)
	tos = IPTOS_THROUGHPUT;
#endif				/* IPTOS_THROUGHPUT */

#ifdef IP_TOS
    if (tos) {
	if (setsockopt(sock, ip_level, IP_TOS, (void *) &tos, sizeof(tos)) < 0)
	    errorlog("error setting IP_TOS: %s", strerror(errno));
    }
#endif				/* IP_TOS */

#ifdef TCP_NOPUSH
    /* NOTE: TCP_NOPUSH is a BSDism. */
    if (nopush) {
	if (setsockopt(sock, tcp_level, TCP_NOPUSH, (void *) &nopush, sizeof(nopush)) < 0)
	    errorlog("error setting TCP_NOPUSH: %s", strerror(errno));
    }
#endif				/* TCP_NOPUSH */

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

/* Checks if a given ip(/cidr) falls within a given ip/cidr
 * Returns 1 if yes, 0 otherwise or on error
 * This function can validate an IP/CIDR format too by specifying 0.0.0.0/0 as base
 */
int matchcidr(char *ipcidrcheck, char *ipcidrbase) {
    char bufb[19], bufc[19]; /* 255.255.255.255/32 + NULL */
    char *cidr, *err;
    long bincidrb, bincidrc;
    struct in_addr binipc, binipb;

    /* make copy as we alter by splitting */
    gl_strncpy(bufb, ipcidrbase, sizeof(bufb));
    gl_strncpy(bufc, ipcidrcheck, sizeof(bufc));

    /* check if there is a /CIDR and convert */
    if (!(cidr = strchr(bufb, '/'))) {
	/* no /CIDR, use /32 to indicate single IP */
	bincidrb = 32L;
    } else {
	*cidr++ = '\0';
	bincidrb = strtol(cidr, &err, 10);
	if (*err || bincidrb < 0 || bincidrb > 32) {
	    /* not a valid CIDR */
	    return 0;
	}
    }
    if (!(cidr = strchr(bufc, '/'))) {
	/* no /CIDR, use /32 to indicate single IP */
	bincidrc = 32L;
    } else {
	*cidr++ = '\0';
	bincidrc = strtol(cidr, &err, 10);
	if (*err || bincidrc < 0 || bincidrc > 32) {
	    /* not a valid CIDR */
	    return 0;
	}
    }

    /* convert IP's to binary form and verify */
    if (inet_pton(AF_INET, bufb, &binipb) < 1) {
	/* not a valid IP */
	return 0;
    }
    if (inet_pton(AF_INET, bufc, &binipc) < 1) {
	/* not a valid IP */
	return 0;
    }

    /* match */
    /* check if not 0, as we do bitshifting and if right operand >= typewidth (or negative)
	 we get undefined behaviour */
    if (!bincidrb) /* /0 in "baseip" matches all */
	return 1;
    if (!bincidrc) /* /0 in "checkip" would only match /0 which is checked above */
	return 0;

    /* begin and endpoint need to fall within baseip */
    /* if checkip cidr is 32 then begin and endpoint are the same and we don't want to check the endpoint
	as we do a bitshift there with right operand == typewidth */
    return !(((binipc.s_addr & htonl(0xFFFFFFFFu << (32 - bincidrc))) ^ binipb.s_addr) & htonl(0xFFFFFFFFu << (32 - bincidrb))) &&
     (bincidrc == 32 || !(((binipc.s_addr | htonl(0xFFFFFFFFu >> bincidrc)) ^ binipb.s_addr) & htonl(0xFFFFFFFFu << (32 - bincidrb))));
}

/* Same as matchcidr but with "ident@" before the IP/CIDR  */
int matchidentcidr(char *check, char* base) {
    char umaskc[95], umaskb[95];
    char *atc, *atb;

    /* find ident and place pointer past it */
    if ((atc = strrchr(check, '@'))) {
	unsigned int len = 0;
	if ((len = atc - check + 1) > sizeof(umaskc))
	    len = sizeof(umaskc);
	gl_strncpy(umaskc, check, len);
	++atc;
    } else {
	strcpy(umaskc, "*\0");
	atc = check;
    }

    /* find ident and place pointer past it */
    if ((atb = strrchr(base, '@'))) {
	unsigned int len = 0;
	if ((len = atb - base + 1) > sizeof(umaskb))
	    len = sizeof(umaskb);
	gl_strncpy(umaskb, base, len);
	++atb;
    } else {
	strcpy(umaskb, "*\0");
	atb = base;
    }

    /* if idents match, check IP/CIDR's */
    return (match(umaskc, umaskb) && matchcidr(atc, atb));
}
