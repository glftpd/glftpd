#ifndef EXTENSIONS_H
#define EXTENSIONS_H

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>

#define LOG_IN  0
#define C_WD    1
#define BANNER  2
#define ASCII_TRANSFER_BUFSIZE 4096*2

#ifndef BUFSIZ
#error BUFSIZ not defined
#endif

#define __STR2__(x) #x
#define __STR1__(x) __STR2__(x)
#define BUFMSG "buffer size used : "__STR1__(BUFSIZ)

#if BUFSIZ<2048
//#pragma message BUFMSG
//#pragma message "too small BUFSIZ, increasing to 2048"
#undef BUFSIZ
#define BUFSIZ 2048
#endif

#ifndef ALIGN
#define ALIGN(x)        ((x) + (sizeof(long) - (x) % sizeof(long)))
#endif

#define MAXARGS         50
#define MAXKWLEN        30

/* lots of mem around now, allow files up to 1000MiB */
#define MAX_MMAP_AMOUNT 1000
#define MAX_UL_BUFFERED_SIZE 1000

#define MODE_ACTIVE 0
#define MODE_PASSIVE 1

#define CMD_MODE_PORT 0
#define CMD_MODE_EPRT 1
#define CMD_MODE_PASV 2
#define CMD_MODE_CPSV 3
#define CMD_MODE_EPSV 4

struct aclmember {
    struct aclmember *next;
    struct aclmember *hnext;
    uint32_t kw_hash;
    char keyword[MAXKWLEN];
    char *arg[MAXARGS];
};

#define ARG0    entry->arg[0]
#define ARG1    entry->arg[1]
#define ARG2    entry->arg[2]
#define ARG3    entry->arg[3]
#define ARG4    entry->arg[4]
#define ARG5    entry->arg[5]
#define ARG6    entry->arg[6]
#define ARG7    entry->arg[7]
#define ARG8    entry->arg[8]
#define ARG9    entry->arg[9]
#define ARG     entry->arg

struct aclcookie {
    struct aclcookie *next;
    char keyword[MAXKWLEN];
    char arg[255];
};

#define COOKIE	cookie->arg

struct cookie_struct {
    int cookie_count;
    char cookie_temp1[255];
    char cookie_temp2[255];
    char cookie_temp3[255];
    char cookie_temp4[255];
    char cookie_temp5[255];
    char cookie_temp6[255];
    char cookie_temp7[255];
    char cookie_temp8[255];
    char cookie_temp9[255];
    char cookie_temp10[255];
};

#if !defined( EOK )
#define EOK 0                   /* no error */
#endif

#endif
