#include <config.h>
#include <userfile.h>
#include <groupfile.h>
#include <online.h>
#include <readme.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/param.h>
#include <arpa/ftp.h>
#include <stdarg.h>
#include <ctype.h>
#ifdef TLS
#include "tlsutil.h"
#endif

#include "headers.h"

struct cookie_struct cc;
char lldhmbuf[40];

int show_message(int msgcode, char *msgname);
void exec_cookie(int msgcode, char *filename);
void cookiefmt(int msgcode, char *inbuf, char *outbuf, size_t outsize, struct stat *st);

void ll_hms_format(time_t dirtime)
{
    time_t timenow = time(NULL) + zonecorr;
    time_t difftime;
    int days = 0;
    int hours = 0;
    int minutes = 0;

    difftime = timenow - dirtime;

    while (difftime >= (time_t) 86400) {
        difftime -= (time_t) 86400;
        days++;
    }

    while (difftime >= (time_t) 3600) {
        difftime -= (time_t) 3600;
        hours++;
    }

    while (difftime >= (time_t) 60) {
        difftime -= (time_t) 60;
        minutes++;
    }

    if (days != 0)
        sprintf(lldhmbuf, "%d day%s, %d hour%s, %d minute%s", days, (days == 1) ? "" : "s", hours % 24, (hours == 1) ? "" : "s", minutes % 60,
                (minutes == 1) ? "" : "s");
    else if (hours != 0)
        sprintf(lldhmbuf, "%d hour%s, %d minute%s", hours, (hours == 1) ? "" : "s", minutes, (minutes == 1) ? "" : "s");
    else
        sprintf(lldhmbuf, "%d minute%s", minutes, (minutes == 1) ? "" : "s");
}

/* Will always return at least KiB */
float calc_display_val(unsigned long long kbytes, unsigned int index)
{
    if (index) {
        unsigned long long subresult = kbytes;
        unsigned int i = 1;
        /* fast bitshift for all but final value, don't need precision for subresults */
        while (i < index) {
            subresult >>= 10;
            ++i;
        }
        return (float) (subresult / 1024.0);
    } else
        return (float) kbytes;
}

/* Will always return at least KiB */
/* Signed version for those who can be negative like credits */
float calc_display_val_signed(signed long long kbytes, unsigned int index)
{
    if (index) {
        signed long long subresult = kbytes;
        unsigned int i = 1;
        /* No float division for subresults */
        while (i < index) {
            subresult /= 1024;
            ++i;
        }
        return (float) (subresult / 1024.0);
    } else
        return (float) kbytes;
}

/* GL-37: sanitize a template-supplied printf format so it cannot be used as a
 * format-string attack. Keep at most ONE conversion, from a safe whitelist, with
 * a bounded field width; drop %n, any extra conversions, unknown/oversized ones.
 * Literal text and %% are preserved. Combined with the snprintf() output bounding
 * below, this removes the arbitrary-write, memory-disclosure and overflow. */
static void cf_sanitize_format(char *fmt)
{
    char safe[255];
    size_t oi = 0;
    int have_conv = 0;
    char *p = fmt;
    while (*p && oi < sizeof(safe) - 1) {
        if (*p != '%') { safe[oi++] = *p++; continue; }
        if (p[1] == '%') {                      /* literal %% */
            if (oi < sizeof(safe) - 2) { safe[oi++] = '%'; safe[oi++] = '%'; }
            p += 2;
            continue;
        }
        char *q = p + 1;                        /* parse %[flags][width][.prec][len]conv */
        while (*q && strchr("-+ #0", *q)) q++;
        long width = 0;
        while (*q >= '0' && *q <= '9') { width = width * 10 + (*q - '0'); q++; }
        if (*q == '.') { q++; while (*q >= '0' && *q <= '9') q++; }
        while (*q && strchr("hlLjztq", *q)) q++;
        char conv = *q;
        if (!have_conv && conv && strchr("diouxXeEfFgGaAcs", conv) && width <= 256) {
            char *r;
            for (r = p; r <= q && oi < sizeof(safe) - 1; r++) safe[oi++] = *r;
            have_conv = 1;
            p = q + 1;
        } else {
            p = conv ? q + 1 : p + 1;           /* drop %n / extra / oversized / junk */
        }
    }
    safe[oi] = '\0';
    memcpy(fmt, safe, oi + 1);
}

/* GL-37 output-bounding helpers (rely on outptr/outend locals in cookiefmt) */
#define OUTREM ((size_t)(outend - outptr))
#define PUTC(ch) do { if (outptr < outend - 1) *outptr++ = (ch); } while (0)

void cookiefmt(int msgcode, char *inbuf, char *outbuf, size_t outsize, struct stat *st)
{
    char *inptr = inbuf;
    char *outptr = outbuf;
    char *outend = outbuf + outsize;
    time_t curtime;
    int ct;
    char format[255];
    char tempbuf[MAXPATHLEN];
    struct aclmember *entry = NULL;
    struct passwd *p;
    int ulratio, dlratio;
    float tmpvar;

    (void) time(&curtime);

    while (*inptr) {
        if (!memcmp(inptr, "%LOGOUT", 7)) {
            if (*outbuf && outptr != outbuf) {  /* there are processed cookies waiting */
                *outptr = '\0';
                lreply_noflush(msgcode, "%s", outbuf);
            }
            stringreply(msgcode, 173, 0);
            /*reply(msgcode, "Goodbye."); */
            dologout(0);
        }
        if (*inptr != '%')
            PUTC(*inptr);
        else {
            if (*++inptr == '%') {      /* the % literal */
                PUTC('%');
                *outptr = '\0';
            } else if (*inptr == '?') { /* condition */
                char allowed = 0, onecookie[256], *ptr;
                onecookie[0] = '\0';
                inptr++;
                while (*inptr && *inptr != ':') {
                    if (isalnum(*inptr)) {
                        if (strchr(uf.flags, *inptr))
                            allowed = 1;
                    } else if (*inptr == '=') { /* group */
                        inptr++;
                        ptr = onecookie;        /* temporarily using onecookie */
                        while (*inptr != ',' && *inptr != ':' && *inptr != '\0') {
                            if (ptr < onecookie + sizeof(onecookie) - 1)
                                *ptr++ = *inptr;
                            inptr++;
                        }
                        *ptr = '\0';
                        copy_user(&ug, &uf);
                        if (isingroup(onecookie) == 1)
                            allowed = 1;
                        onecookie[0] = '\0';
                        --inptr;
                    }
                    inptr++;
                }               /* while */
                if (*inptr == ':') {    /* end of condition field */
                    inptr++;
                    if (allowed) {
                        gl_auto_check_strcpy(onecookie, inptr, sizeof(onecookie));
                        if ((ptr = strchr(onecookie, ':')) != NULL)
                            *ptr = '\0';
                        while (*inptr && (*inptr != ':' || *(inptr + 1) != '?'))
                            inptr++;    /* skip to end of condition cookie */
                    } else {    /* not allowed, get else cookie */
                        while (*inptr && *inptr != ':') /* skip to else part */
                            inptr++;
                        gl_auto_check_strcpy(onecookie, ++inptr, sizeof(onecookie));
                        if ((ptr = strchr(onecookie, ':')) != NULL)
                            *ptr = '\0';
                        while (*inptr && (*inptr != ':' || *(inptr + 1) != '?'))
                            inptr++;    /* skip to end of condition cookie */
                    }
                    if (*inptr == ':')
                        inptr++;
                }
                if (*onecookie) {       /* we got a cookie to print */
                    cookiefmt(msgcode, onecookie, outptr, OUTREM, st);
                    while (*outptr)
                        outptr++;
                }
                /* end of conditional cookie block */
            } else if (*inptr == '[') { /* format */
                memset(format, '\0', sizeof(format));
                ct = 0;
                inptr++;
                while (*inptr && *inptr != ']') {
                    if (ct < (int) sizeof(format) - 1)
                        format[ct++] = *inptr;
                    inptr++;
                }
                cf_sanitize_format(format);     /* GL-37 */

                switch (*++inptr) {
                case 'c':      /* Count */
                    snprintf(outptr, OUTREM, format, cc.cookie_count);
                    break;

                case 'A':      /* Last rate */
                    snprintf(outptr, OUTREM, format, calc_display_val((unsigned long long) calc_time(PID), speedindex));
                    break;

                case 'V':      /* %V: Speed unit to display */
                    snprintf(outptr, OUTREM, format, speedunits[speedindex]);
                    break;

                case 'Y':      /* %Y: Size unit to display */
                    snprintf(outptr, OUTREM, format, sizeunits[sizeindex]);
                    break;

                case 'E':      /* %E: Email address */
                    entry = NULL;
                    if (getaclentry("email", &entry) && ARG0)
                        snprintf(outptr, OUTREM, format, ARG0);
                    break;
                case 'P':      /* %P: SSL status */
#ifdef TLS
                    if (tls_on_data)
                        snprintf(outptr, OUTREM, format, "ctrl&data");
                    else if (tls_on_ctrl)
                        snprintf(outptr, OUTREM, format, "ctrl");
                    else
#endif                          /* !TLS */
                        snprintf(outptr, OUTREM, format, "none");
                    break;

                case 'F':      /* Free Space in CWD in MiB */
                    snprintf(outptr, OUTREM, format, (float) free_space);
                    break;

                case 'X':      /* Free Space in CWD in GiB */
                    snprintf(outptr, OUTREM, format, (float) free_space_gib);
                    break;

                case 'M':      /* %M: Max # of users allowed online */
                    entry = NULL;
                    if (getaclentry("max_users", &entry) && ARG0) {
                        int mu = atoi(ARG0);
                        if (ARG1)
                            mu += atoi(ARG1);
                        snprintf(outptr, OUTREM, format, mu);
                    } else
                        snprintf(outptr, OUTREM, format, max_users);
                    break;

                case 'B':      /* %B: Number of users currently logged in */
                    switch (*++inptr) {
                    case 'o':  /* show total users loggedin (excl. hidden ones) */
                        snprintf(outptr, OUTREM, format, users_online(1));
                        break;
                    default:   /* show total users loggedin (incl. hidden ones) */
                        snprintf(outptr, OUTREM, format, users_online(0));
                        break;
                    }
                    break;

                case 'T':      /* %T: Current time/date */
                    snprintf(outptr, OUTREM, format, trim(ctime(&curtime)));
                    break;

                case 'D':      /* %D: Date/time current file was last modified */
                    if (st)
                        snprintf(outptr, OUTREM, format, trim(ctime(&(st->st_mtime))));
                    else
                        snprintf(outptr, OUTREM, format, "n/a");
                    break;

                case 'R':      /* %R: Remotehost */
                    snprintf(outptr, OUTREM, format, remotehost);
                    break;

                case 'H':      /* %H: Hostname */
                    snprintf(outptr, OUTREM, format, hostname);
                    break;

                case 'S':      /* SiteName long */
                    entry = NULL;
                    if (getaclentry("sitename_long", &entry) && ARG0)
                        snprintf(outptr, OUTREM, format, ARG0);
                    else
                        snprintf(outptr, OUTREM, format, "SITE");
                    break;

                case 's':      /* SiteName short */
                    entry = NULL;
                    if (getaclentry("sitename_short", &entry) && ARG0)
                        snprintf(outptr, OUTREM, format, ARG0);
                    else
                        snprintf(outptr, OUTREM, format, "SITE");
                    break;

                case 'a':      /* section name from SECTION */
                    get_sect_name_from_num(SECTION, tempbuf);
                    snprintf(outptr, OUTREM, format, tempbuf);
                    break;

                case 'b':      /* section name from pwd */
                    get_sect_name(currentdir, tempbuf);
                    snprintf(outptr, OUTREM, format, tempbuf);
                    break;

                case 'd':      /* Current Dir stripped */
                    if (strrchr(currentdir, '/') != NULL) {
                        gl_auto_check_strcpy(tempbuf, strrchr(currentdir, '/') + 1, sizeof(tempbuf));
                        snprintf(outptr, OUTREM, format, tempbuf);
                    } else
                        snprintf(outptr, OUTREM, format, online[PID].currentdir);
                    break;

                case 'o':      /* Oneliners */
                    switch (*++inptr) {
                    case 'u':  /* username */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp1);
                        break;
                    case 'g':  /* Primary groupname */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp2);
                        break;
                    case 't':  /* Tagline */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp3);
                        break;
                    case 'D':  /* day */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp4);
                        break;
                    case 'M':  /* month */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp5);
                        break;
                    case 'Y':  /* year */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp6);
                        break;
                    case 'm':  /* message */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp7);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;

                case 'Z':      /* show_totals */
                    switch (*++inptr) {
                    case 'u':  /* uploader */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp4);
                        break;
                    case 'g':  /* group */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp8);
                        break;
                    case 'b':  /* bytes */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp6);
                        break;
                    case 'f':  /* files */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp7);
                        break;
                    case 'p':  /* percentage */
                        snprintf(outptr, OUTREM, format, (float) (atof(cc.cookie_temp3) / atof(cc.cookie_temp5) * 100));
                        break;
                    case 'P':  /* Total percent */
                        snprintf(outptr, OUTREM, format, (float) (atof(cc.cookie_temp9) / atof(cc.cookie_temp5) * 100));
                        break;
                    case 'B':  /* total bytes */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp1);
                        break;
                    case 'F':  /* total files */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp2);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;

                case 'G':      /* Process STATs cookies */
                    switch (*++inptr) {
                    case 'f':  /* files */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp1);
                        break;
                    case 'b':  /* bytes */
                    case 'N':  /* times nuked */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp6);
                        break;
                    case 's':  /* speed */
                    case 'n':  /* nuketop bytes nuked */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp7);
                        break;
                    case 'd':  /* group description */
                    case 't':  /* tagline */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp3);
                        break;
                    case 'm':  /* group members */
                    case 'u':  /* User */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp4);
                        break;
                    case 'g':  /* Group */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp5);
                        break;
                    case 'p':  /* procental of total */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp8);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;

                case 'K':      /* Process SITE NUKE/UNNUKE cookies */
                    switch (*++inptr) {
                    case 'D':  /*dirname unstripped */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp2);
                        break;
                    case 'd':  /* dirname */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp1);
                        break;
                    case 'a':  /* age */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp6);
                        break;
                    case 'r':  /* reason */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp5);
                        break;
                    case 'n':  /* nukee */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp4);
                        break;
                    case 'N':  /* nuker */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp7);
                        break;
                    case 's':  /* Multiplier and size */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp3);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;


                case 'L':      /* Lastonline cookies */
                    switch (*++inptr) {
                    case 'u':  /* Username */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp1);
                        break;
                    case 'g':  /* Groupname */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp2);
                        break;
                    case 't':  /* Tagline */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp3);
                        break;
                    case 'i':  /* Login time */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp4);
                        break;
                    case 'o':  /* Logout time */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp5);
                        break;
                    case 'U':  /* Bytes uploaded */
                        hrsize(cc.cookie_temp6, 1);
                        snprintf(outptr, OUTREM, format, cc.cookie_temp6);
                        break;
                    case 'D':  /* Bytes downloaded */
                        hrsize(cc.cookie_temp7, 1);
                        snprintf(outptr, OUTREM, format, cc.cookie_temp7);
                        break;
                    case 's':  /* Stats (what the user did) */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp8);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;


                case 'N':      /* Process SITE NEW cookies */
                    switch (*++inptr) {
                    case 'D':  /* dirname unstripped */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp1);
                        break;
                    case 'd':  /* dirname stripped */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp2);
                        break;
                    case 'm':  /* maker */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp4);
                        break;
                    case 'a':  /* age */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp5);
                        break;
                    case 's':  /* files an size */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp3);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;

                case 'W':      /* Process Who Cookies */
                    switch (*++inptr) {
                    case 'a':  /* Action */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp2);
                        break;
                    case 'd':  /* CWD */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp1);
                        break;
                    case 'g':  /* group */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp7);
                        break;
                    case 'h':  /* remote host */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp3);
                        break;
                    case 'i':  /* idle time */
                        hms_format(online_idle);
                        trim(dhmbuf);
                        snprintf(outptr, OUTREM, format, dhmbuf);
                        break;
                    case 'I':  /* time last xfer */
                        hms_format(online_xfer);
                        trim(dhmbuf);
                        snprintf(outptr, OUTREM, format, dhmbuf);
                        break;
                    case 'o':  /* time online */
                        hms_format(online_login);
                        trim(dhmbuf);
                        snprintf(outptr, OUTREM, format, dhmbuf);
                        break;
                    case 'p':  /* Pid */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp6);
                        break;
                    case 's':  /* SSL? */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp10);
                        break;
                    case 't':  /* tagline */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp4);
                        break;
                    case 'u':  /* username */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp5);
                        break;
                    case 'x':  /* total upload speed */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp8);
                        break;
                    case 'y':  /* total download speed */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp9);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;

                case 'I':      /* Process Individual Cookies */
                    switch (*++inptr) {
                    case '!':  /* The users expire date */
                        if (uf.expires_on == 0)
                            snprintf(outptr, OUTREM, format, "Never");
                        else {
                            strftime(tempbuf, MAXPATHLEN, "%Y-%m-%d", localtime(&uf.expires_on));
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;
                    case '@':  /* Individual max idle time */
                        if (uf.idle_time == -1)
                            snprintf(outptr, OUTREM, format, "Disabled");
                        else {
                            sprintf(tempbuf, "%d", uf.idle_time);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;

                    case '#':  /*  Max # of simultaneous logins for user from same IP */
                        if (uf.num_logins_ip == 0)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%d", uf.num_logins_ip);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;

                    case '$':  /* User's comment */
                        snprintf(outptr, OUTREM, format, uf.custom);
                        break;

                    case '-':  /* User who added this user */
                        snprintf(outptr, OUTREM, format, uf.added_by);
                        break;

                    case '^':  /*  Max # of simultaneous uploads for user */
                        if (uf.max_uploads == -1)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%d", uf.max_uploads);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;

                    case '*':  /*  Max # of simultaneous downloads for user */
                        if (uf.max_downloads == -1)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%d", uf.max_downloads);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;
                    case '&':  /* Max upload speed, in bytes so index + 1 */
                        tmpvar = calc_display_val(uf.traffic_up, speedindex + 1);
                        if (uf.traffic_up > 0 && tmpvar < 0.1)
                            tmpvar = 0.1;
                        snprintf(outptr, OUTREM, format, tmpvar);
                        break;
                    case '+':  /* last time we saw the user */
                        snprintf(outptr, OUTREM, format, trim(ctime(&uf.last_on)));
                        break;
                    case '=':  /* List of ratios for all stat_sections, seperated by space, "-" if same as default,
                                 * "1:X" or "Unlimited" if 0 */
                        if (uf.statsection[0].ratio)
                            sprintf(tempbuf, "1:%d", uf.statsection[0].ratio);
                        else
                            sprintf(tempbuf, "Unlimited");
                        ct = 1;
                        /* need to use stat_section from config to check how many stat_sections are in use
                         * as 10 stat_sections are allocated statically without any diff in creds/ratio/...
                         */
                        entry = NULL;
                        getaclentry("stat_section", &entry);
                        while (ct < 10 && getaclentry("stat_section", &entry) && ARG1) {
                            if (uf.statsection[ct].ratio == -1)
                                strcat(tempbuf, " -");
                            else if (uf.statsection[ct].ratio) {
                                char rat[10];   /* max 1:32767 + \n + space == 9 for 16bit short int */
                                sprintf(rat, " 1:%d", uf.statsection[ct].ratio);
                                strcat(tempbuf, rat);
                            } else
                                strcat(tempbuf, " Unlimited");
                            ++ct;
                        }
                        snprintf(outptr, OUTREM, format, tempbuf);
                        break;

                    case '0':
                    case '1':
                    case '2':
                    case '3':
                    case '4':
                    case '5':
                    case '6':
                    case '7':
                    case '8':
                    case '9':
                        ct = get_user_ip(inptr, tempbuf);
                        if (ct > 0)
                            inptr += ct;
                        snprintf(outptr, OUTREM, format, tempbuf);
                        /* snprintf(outptr, OUTREM, format, uf.ip[*inptr - 48]); */
                        break;
                    case 'A':  /* # of files uploaded today */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].files_up_day);
                        break;
                    case 'B':  /* # of bytes uploadd today */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_up_day, sizeindex));
                        break;
                    case 'C':  /* Created Dated */
                        if ((p = (struct passwd *) pw_locate(uf.name)) == NULL)
                            snprintf(outptr, OUTREM, format, "UNKNOWN");
                        else
                            snprintf(outptr, OUTREM, format, p->pw_gecos);
                        break;

                    case 'D':  /* Avg k/sec (downloads only) */
                        if (!uf.statsection[SECTION].seconds_down)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_down, speedindex) / uf.statsection[SECTION].seconds_down);
                        break;

                    case 'E':  /* Timeframe */
                        sprintf(tempbuf, "%02d:00-%02d:00", uf.inhour, uf.outhour);
                        snprintf(outptr, OUTREM, format, tempbuf);
                        break;

                    case 'F':  /* # of files uploaded this call */
                        snprintf(outptr, OUTREM, format, ul_this_call);
                        break;

                    case 'G':  /* # of bytes uploaded */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_up, sizeindex));
                        break;

                    case 'H':  /* # of bytes uploaded this call, in bytes so sizeindex + 1 */
                        snprintf(outptr, OUTREM, format, calc_display_val(ulbytes_this_call, sizeindex + 1));
                        break;

                    case 'I':  /*  # of files downloaded this week */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].files_down_wk);
                        break;

                    case 'J':  /* # of bytes downloaded */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_down, sizeindex));
                        break;

                    case 'K':  /*  # of bytes downloaded this call, in bytes so sizeindex + 1 */
                        snprintf(outptr, OUTREM, format, calc_display_val(dlbytes_this_call, sizeindex + 1));
                        break;

                    case 'L':  /* Total number of times logged in */
                        snprintf(outptr, OUTREM, format, uf.login_times);
                        break;

                    case 'M':  /*  Max # of simultaneous logins for user */
                        if (uf.num_logins == 0)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%d", uf.num_logins);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;

                    case 'N':  /* # of files downloaded today */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].files_down_day);
                        break;

                    case 'O':  /* Times Nuked */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].times_nuked);
                        break;

                    case 'P':  /* # of bytes downloaded today */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_down_day, sizeindex));
                        break;

                    case 'Q':  /* Avg K/sec (uploads month) */
                        if (!uf.statsection[SECTION].seconds_up_month)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format,
                                    calc_display_val(uf.statsection[SECTION].bytes_up_month, speedindex) / uf.statsection[SECTION].seconds_up_month);
                        break;

                    case 'R':  /* Avg k/sec (overall) */
                        if (!uf.statsection[SECTION].seconds_up && !uf.statsection[SECTION].seconds_down)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_up + uf.statsection[SECTION].bytes_down, speedindex)
                                    / (uf.statsection[SECTION].seconds_up + uf.statsection[SECTION].seconds_down));
                        break;

                    case 'S':  /* Avg K/sec (download day ) */
                        if (!uf.statsection[SECTION].seconds_down_day)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format,
                                    calc_display_val(uf.statsection[SECTION].bytes_down_day, speedindex) / uf.statsection[SECTION].seconds_down_day);
                        break;

                    case 'T':  /*  Last time/date online for user */
                        ll_hms_format(uf.last_on);
                        trim(lldhmbuf);
                        snprintf(outptr, OUTREM, format, lldhmbuf);
                        break;

                    case 'U':  /* Avg k/sec (uploads only) */
                        if (!uf.statsection[SECTION].seconds_up)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_up, speedindex) / uf.statsection[SECTION].seconds_up);
                        break;

                    case 'V':  /* Avg K/sec (download week) */
                        if (!uf.statsection[SECTION].seconds_down_wk)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format,
                                    calc_display_val(uf.statsection[SECTION].bytes_down_wk, speedindex) / uf.statsection[SECTION].seconds_down_wk);
                        break;

                    case 'W':  /* Weekly Allotment */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.weekly_allotment, sizeindex));
                        break;

                    case 'X':  /* List of credits for all stat_sections, seperated by space, "-" if same as default */
                        sprintf(tempbuf, "%.1f%s", calc_display_val_signed(uf.statsection[0].credits, sizeindex), sizeunits[sizeindex]);
                        ct = 1;
                        /* need to use stat_section from config to check how many stat_sections are in use
                         * as 10 stat_sections are allocated statically without any diff in creds/ratio/...
                         */
                        entry = NULL;
                        getaclentry("stat_section", &entry);
                        while (ct < 10 && getaclentry("stat_section", &entry) && ARG1) {
                            if (ARG2 && strcasecmp("yes", ARG2)) {
                                strcat(tempbuf, " -");
                            } else {
                                char cred[40];  /* creds are long long, 64bit on those archs supported which gives a number of about 20 digits which is over a zebibyte of credits */
                                sprintf(cred, " %.1f%s", calc_display_val_signed(uf.statsection[ct].credits, sizeindex), sizeunits[sizeindex]);
                                strcat(tempbuf, cred);
                            }
                            ++ct;
                        }
                        snprintf(outptr, OUTREM, format, tempbuf);
                        break;

                    case 'Y':  /* PRIVATE GROUPS */
                        memset(tempbuf, '\0', sizeof(tempbuf));
                        for (ct = 0; ct < 10; ct++)
                            if (uf.group_priv[ct][0] != '\0') {
                                strcat(tempbuf, " ");
                                strcat(tempbuf, uf.group_priv[ct]);
                            }
                        snprintf(outptr, OUTREM, format, tempbuf);
                        break;

                    case 'Z':  /* Current user's FLAGS */
                        snprintf(outptr, OUTREM, format, uf.flags);
                        break;

                    case 'a':  /* # of files uploaded this month */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].files_up_month);
                        break;

                    case 'b':  /* # of bytes uploaded this month */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_up_month, sizeindex));
                        break;

                    case 'c':  /* Amount of credit */
                        snprintf(outptr, OUTREM, format, calc_display_val_signed(uf.statsection[CSECTION].credits, sizeindex));
                        break;

                    case 'd':  /* are messages waiting? */
                        if (msg_waiting(1))
                            snprintf(outptr, OUTREM, format, "Y");
                        else
                            snprintf(outptr, OUTREM, format, "N");
                        break;

                    case 'e':  /* Time online today */
                        pid_hms_format((time_t) (time(NULL) - uf.time_on_today + zonecorr));
                        trim(hmsbuf);
                        snprintf(outptr, OUTREM, format, hmsbuf);
                        break;

                    case 'f':  /* # of files uploaded */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].files_up);
                        break;

                    case 'g':  /* # of files uploaded this week */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].files_up_wk);
                        break;

                    case 'h':  /*  # of bytes uploaded this week */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_up_wk, sizeindex));
                        break;

                    case 'i':  /* # of files downloaded */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].files_down);
                        break;

                    case 'j':  /* # of files downloaded this call */
                        snprintf(outptr, OUTREM, format, dl_this_call);
                        break;

                    case 'k':  /* # of bytes downloaded this week */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_down_wk, sizeindex));
                        break;

                    case 'l':  /* Last nuked */
                        if (!uf.statsection[SECTION].last_nuked)
                            snprintf(outptr, OUTREM, format, "---");
                        else {
                            ll_hms_format(uf.statsection[SECTION].last_nuked);
                            trim(lldhmbuf);
                            snprintf(outptr, OUTREM, format, lldhmbuf);
                        }
                        break;

                    case 'm':  /* Number of times current user is logged in */
                        snprintf(outptr, OUTREM, format, howmanytimes(uf.name));
                        break;

                    case 'n':  /* # of files downloaded this month */
                        snprintf(outptr, OUTREM, format, uf.statsection[SECTION].files_down_month);
                        break;

                    case 'o':  /* Time online this call */
                        pid_hms_format(logintime);
                        trim(hmsbuf);
                        snprintf(outptr, OUTREM, format, hmsbuf);
                        break;

                    case 'p':  /* # of bytes downloaded this month */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_down_month, sizeindex));
                        break;

                    case 'q':  /* Avg k/sec (uploads week) */
                        if (!uf.statsection[SECTION].seconds_up_wk)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_up_wk, speedindex) / uf.statsection[SECTION].seconds_up_wk);
                        break;

                    case 'r':  /* Ratio (in format 1:x or "unlimited") */
                        ulratio = get_ulratio(&uf, currentdir, SECTION);

#ifdef CAN_USE_DIAG
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#endif
                        /* dlratio depends on creditloss-option which takes filepathmask
                           and thus uses compare instead of comparedir.
                           This makes currentdir (= /site/path) not match something like
                           "creditloss 0 no /site/path/* *"
                         */
#ifdef CAN_USE_DIAG
#pragma GCC diagnostic pop
#endif
                        gl_auto_sprintf(tempbuf, "%s/", currentdir);
                        dlratio = get_dlratio(&uf, tempbuf, SECTION);
                        if (ulratio) {
                            /* creditcheck or (s)ratio */
                            if (dlratio > 0) {
                                /* creditcheck or (s)ratio > 0; creditloss or (s)ratio */
                                sprintf(tempbuf, "UL: 1:%d | DL: 1:%d", ulratio, dlratio);
                            } else {    /* -1 or 0 */
                                /* creditcheck, (s)ratio = 0 and creditloss */
                                /* if -1 we still show Unlimited as error msg is same as download-perm and don't want to give a hint to creditloss */
                                sprintf(tempbuf, "UL: 1:%d | DL: Unlimited", ulratio);
                            }
                            snprintf(outptr, OUTREM, format, tempbuf);

                            /* ulratio == 0: (s)ratio = 0 and/or creditcheck = 0 */
                        } else if (dlratio > 0) {
                            /* creditcheck = 0, possibly creditloss */
                            sprintf(tempbuf, "UL: Unlimited | DL: 1:%d", dlratio);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        } else {
                            /* creditcheck = 0 and/or (s)ratio = 0; creditloss = 0 or > 0 with (s)ratio = 0 */
                            snprintf(outptr, OUTREM, format, "UL&DL: Unlimited");
                        }
                        break;

                    case 's':  /* Avg K/sec (uploads today) */
                        if (!uf.statsection[SECTION].seconds_up_day)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format,
                                    calc_display_val(uf.statsection[SECTION].bytes_up_day, speedindex) / uf.statsection[SECTION].seconds_up_day);
                        break;

                    case 't':  /* User's tagline */
                        snprintf(outptr, OUTREM, format, uf.tagline);
                        break;

                    case 'u':  /* Username */
                        snprintf(outptr, OUTREM, format, uf.name);
                        break;

                    case 'v':  /* Avg K/sec (download month) */
                        if (!uf.statsection[SECTION].seconds_down_month)
                            snprintf(outptr, OUTREM, format, 0.0);
                        else
                            snprintf(outptr, OUTREM, format,
                                    calc_display_val(uf.statsection[SECTION].bytes_down_month, speedindex) / uf.statsection[SECTION].seconds_down_month);
                        break;

                    case 'w':  /* Time limit in minutes */
                        snprintf(outptr, OUTREM, format, uf.time_limit);
                        break;

                    case 'x':  /* Bytes nuked, multiply by 1024 as it's stored in MiB */
                        snprintf(outptr, OUTREM, format, calc_display_val(uf.statsection[SECTION].bytes_nuked << 10, sizeindex));
                        break;

                    case 'y':  /* GROUPS */
                        memset(tempbuf, '\0', sizeof(tempbuf));
                        for (ct = 0; ct < 10; ct++)
                            if (uf.group_user[ct][0] != '\0') {
                                strcat(tempbuf, " ");
                                if (uf.group_admin[ct] == 1)
                                    strcat(tempbuf, "*");
                                strcat(tempbuf, uf.group_user[ct]);
                            }
                        snprintf(outptr, OUTREM, format, tempbuf);
                        break;

                    case 'z':  /* Max download speed, in bytes so index + 1 */
                        tmpvar = calc_display_val(uf.traffic_down, speedindex + 1);
                        if (uf.traffic_down > 0 && tmpvar < 0.1)
                            tmpvar = 0.1;
                        snprintf(outptr, OUTREM, format, tmpvar);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;

                case 'f':      /* Processes flags cookies */
                    if (strrchr(uf.flags, *++inptr) != NULL)
                        strcpy(tempbuf, "*");
                    else
                        strcpy(tempbuf, " ");
                    snprintf(outptr, OUTREM, format, tempbuf);
                    break;

                case 'g':      /* Processes ginfo cookies */
                    switch (*++inptr) {
                    case 'a':  /* Users ratio */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp6);
                        break;
                    case 'b':  /* Users bytes up */
                        snprintf(outptr, OUTREM, format, atof(cc.cookie_temp3));
                        break;
                    case 'c':  /* Users bytes down */
                        snprintf(outptr, OUTREM, format, atof(cc.cookie_temp5));
                        break;
                    case 'k':  /* Number of users in the group */
                        snprintf(outptr, OUTREM, format, atoi(cc.cookie_temp5));
                        break;
                    case 'l':  /* Number of leech users in the group */
                        snprintf(outptr, OUTREM, format, atoi(cc.cookie_temp6));
                        break;
                    case 'x':  /* Group files up */
                        snprintf(outptr, OUTREM, format, atoi(cc.cookie_temp3));
                        break;
                    case 'y':  /* Group files down */
                    case 'g':  /* Users files down */
                        snprintf(outptr, OUTREM, format, atoi(cc.cookie_temp4));
                        break;
                    case 'f':  /* Users files up */
                        snprintf(outptr, OUTREM, format, atoi(cc.cookie_temp2));
                        break;
                    case 'm':  /* Group megs up */
                        snprintf(outptr, OUTREM, format, atof(cc.cookie_temp1));
                        break;
                    case 'n':  /* Group megs down */
                        snprintf(outptr, OUTREM, format, atof(cc.cookie_temp2));
                        break;
                    case 'u':  /* Username and denote for gadmin/siteop */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp1);
                        break;
                    case 't':  /* Users tagline */
                        snprintf(outptr, OUTREM, format, cc.cookie_temp7);
                        break;
                    case 'W':  /* Users allotment */
                        snprintf(outptr, OUTREM, format, atof(cc.cookie_temp8));
                        break;
                    case 'h':  /* free slots */
                        if (atoi(cc.cookie_temp8) == -1)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else
                            snprintf(outptr, OUTREM, format, cc.cookie_temp8);
                        break;
                    case 'i':  /* free leech slots */
                        if (atoi(cc.cookie_temp9) == -2)
                            snprintf(outptr, OUTREM, format, "Disabled");
                        else if (atoi(cc.cookie_temp9) == -1)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else
                            snprintf(outptr, OUTREM, format, cc.cookie_temp9);
                        break;
                    case 'j':  /* free allotment slots */
                        if (atoi(cc.cookie_temp10) == -2)
                            snprintf(outptr, OUTREM, format, "Disabled");
                        else if (atoi(cc.cookie_temp10) == -1)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else
                            snprintf(outptr, OUTREM, format, cc.cookie_temp10);
                        break;
                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;

                case 'C':      /* Processes group info cookies */
                    switch (*++inptr) {
                    case 'g':  /* groupname */
                        snprintf(outptr, OUTREM, format, gf.name);
                        break;
                    case 'c':  /* group comments */
                        snprintf(outptr, OUTREM, format, gf.custom);
                        break;
                    case 'S':  /* number of free slots */
                        if (gf.slots == -1)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%d", gf.slots);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;
                    case 'l':  /* number of free leech slots */
                        if (gf.leech_slots == -2)
                            snprintf(outptr, OUTREM, format, "Disabled");
                        else if (gf.leech_slots == -1)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%d", gf.leech_slots);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;
                    case 'a':  /* number of free allot slots */
                        if (gf.allot_slots == -2)
                            snprintf(outptr, OUTREM, format, "Disabled");
                        else if (gf.allot_slots == -1)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%d", gf.allot_slots);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;
                    case 'w':  /* max allot amount */
                        if (gf.allot_amount == 0)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%f", calc_display_val(gf.allot_amount, sizeindex));
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;
                    case 's':  /* max simultaneous logins */
                        if (gf.max_login == 0)
                            snprintf(outptr, OUTREM, format, "Unlimited");
                        else {
                            sprintf(tempbuf, "%d", gf.max_login);
                            snprintf(outptr, OUTREM, format, tempbuf);
                        }
                        break;
                    case 'i':  /* group info */
                        snprintf(outptr, OUTREM, format, gf.groupinfo);
                        break;


                    default:
                        PUTC('%');
                        PUTC('?');
                        *outptr = '\0';
                        break;
                    }
                    break;

                default:
                    PUTC('%');
                    PUTC('?');
                    *outptr = '\0';
                    break;
                }               /* case */
                while (*outptr)
                    outptr++;
            }                   /* else if */
        }                       /* else */
        inptr++;
    }                           /* while */
    *outptr = (char) 0;
}
#undef OUTREM
#undef PUTC

int show_flag_equal(int msgcode, char *fname)
{
    char showname[1024];
    int found = 0, ct;

    for (ct = 0; fname[ct] != '/' && ct <= MAX_FLAGS; ct++) {
        if (strchr(uf.flags, fname[ct]) != NULL)
            found = 1;
    }
    if (!found)
        return 0;
    gl_auto_check_strcpy(showname, fname + ct, sizeof(showname));

    return (show_message(msgcode, showname));
}

int show_group_equal(int msgcode, char *fname)
{
    char group[50];
    char showname[1024];
    int found = 0, ct, cnt;

    memset(group, '\0', sizeof(group));
    for (ct = 0; fname[ct] != ' ' && ct < (int) sizeof(group); ct++) {
        group[ct] = fname[ct];
    }

    for (cnt = 0; cnt < 10; cnt++) {
        if (uf.group_user[cnt][0] != '\0' && !strcmp(uf.group_user[cnt], group)) {
            found++;
            break;
        }
        if (uf.group_priv[cnt][0] != '\0' && !strcmp(uf.group_priv[cnt], group)) {
            found++;
            break;
        }
    }

    if (!found)
        return 0;
    gl_auto_check_strcpy(showname, fname + ct, sizeof(showname));
    trim(showname);

    return (show_message(msgcode, showname));
}


int show_file(int msgcode, char *showname)
{
    return (show_message(msgcode, showname));
}

int display_file(int msgcode, char *showname)
{
    FILE *infile;
    char linebuf[1024];
    char *crptr;

    infile = fopen(showname, "r");
    if (infile) {
        while (fgets(linebuf, sizeof(linebuf), infile) != NULL) {
            if (linebuf[0] == 13)       /* convert ^M to spaces */
                linebuf[0] = ' ';
            if ((crptr = strchr(linebuf, '\n')) != NULL)        /* Strip trailing newline, if any */
                *crptr = '\0';
            if ((crptr = strchr(linebuf, '\r')) != NULL)
                *crptr = '\0';
            lreply_noflush(msgcode, "%s", linebuf);
        }
        reply_flush();
        fclose(infile);
        return 1;
    }
    return 0;
}

int show_log(int msgcode, char *args, char *logname)
{
    FILE *infile;
    char linebuf[1024], tmpbuf[1024], logpath[MAXPATHLEN];
    char *log_day, *log_year, *log_month, *tokptr = NULL;
    int i, daysold = 0;
    time_t nowtime, logtime, difftime;
    struct tm tmptime;
    struct stat st;
    char *months[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

    if (args)
        while (*args == ' ')
            args++;
    if (args && *args) {
        int allnums = 1;
        tokptr = strtok(args, " ");
        for (i = 0; tokptr[i]; ++i)
            if (!isdigit(tokptr[i]))
                allnums = 0;
        if (allnums) {
            daysold = atoi(tokptr);
            tokptr = strtok(NULL, " ");
        }
    }

    nowtime = time(NULL);
    gl_auto_check_sprintf(logpath, sizeof(logpath), "%s/logs/%s", datapath, logname);

    if (stat(logpath, &st) != 0) {
        stringreply(msgcode, 154, 0, logname);
        /*reply(msgcode, "!HSystem error - can't open %s for reading! !0", logname); */
        return 0;
    }

    if (st.st_size == 0) {
        stringreply(msgcode, 310, 0, logname);
        /*reply(msgcode, "%s is an empty file.", logname); */
        return 0;
    }

    infile = fopen(logpath, "r");
    if (!infile) {
        stringreply(msgcode, 154, 0, logname);
        /*reply(msgcode, "!HSystem error - can't open %s for reading! !0", logname); */
        return 0;
    }

    while (fgets(linebuf, sizeof(linebuf), infile) != NULL) {
        linebuf[strlen(linebuf) - 1] = '\0';
        if (daysold == 0) {
            if (tokptr && strstr(linebuf, tokptr) == NULL)
                continue;       /* skip lines that don't match string */
            lreply_noflush(msgcode, "%s", linebuf);
            continue;
        }
        strcpy(tmpbuf, linebuf);
        log_month = strtok(tmpbuf, " ");
        log_month = strtok(NULL, " ");
        log_day = strtok(NULL, " ");
        log_year = strtok(NULL, " ");
        log_year = strtok(NULL, " ");
        memset(&tmptime, 0, sizeof(tmptime));
        if (log_day && log_month && log_year) {
            tmptime.tm_mday = atoi(log_day);
            for (i = 0; i < 12; i++)
                if (strcmp(log_month, months[i]) == 0) {
                    tmptime.tm_mon = i;
                    break;
                }
            tmptime.tm_year = atoi(log_year) - 1900;
        } else {
            stringreply(msgcode, 309, 1, logname);
            /*lreply(msgcode, "Error: log %s is corrupted.", logname); */
            reply(msgcode, "%s", linebuf);
            fclose(infile);
            errorlog("Error: %s log is corrupted: %s", logname, linebuf);
            return 0;
        }
        logtime = mktime(&tmptime);
        if (logtime < 0) {
            fclose(infile);
            stringreply(msgcode, 309, 0, logname);
            /*reply(msgcode, "Error: log %s is corrupted.", logname); */
            errorlog("Error: %s log is corrupted: %s", logname, linebuf);
            return 0;
        }

        difftime = nowtime - logtime;

        if ((difftime / 3600 / 24) < daysold) {
            if (tokptr && strstr(linebuf, tokptr) == NULL)
                continue;       /* skip lines that don't match string */
            lreply_noflush(msgcode, "%s", linebuf);
        }
    }
    /*reply_flush(); not needed, stringreply after */
    fclose(infile);
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
    return 1;
}

int show_message(int msgcode, char *msgname)
{
    FILE *infile;
    char linebuf[1024], outbuf[1024];
    char numbuff[3], *crptr, seekmsg[MAXPATHLEN];
    struct stat st;
    int lines_disp = 0, msgct = 0, rnum;

    if (stat(msgname, &st) < 0)
        return 0;
    do {
        snprintf(seekmsg, MAXPATHLEN, "%s.%d", msgname, msgct + 1);
        msgct++;
    } while (!stat(seekmsg, &st));

    if (msgct) {
        rnum = (time(NULL) + zonecorr) % msgct;
        if (rnum == 0)
            gl_auto_check_strcpy(seekmsg, msgname, sizeof(seekmsg));
        else
            snprintf(seekmsg, MAXPATHLEN, "%s.%d", msgname, rnum);
    }

    infile = fopen(seekmsg, "r");
    if (infile) {
        while (fgets(linebuf, sizeof(linebuf), infile) != NULL) {
            if (linebuf[0] == 13)       /* convert ^M to spaces */
                linebuf[0] = ' ';
            /*
             * Strip trailing newline, if any
             */
            if ((crptr = strchr(linebuf, '\n')) != NULL)
                *crptr = '\0';
            if ((crptr = strchr(linebuf, '\r')) != NULL)
                *crptr = '\0';

            /*
             * Replace these special cookies with entire files
             */
            if (!memcmp(linebuf, "%REQS", 5))
                lines_disp += show_requests(msgcode);
            else if (!memcmp(linebuf, "%ONEL", 5))
                lines_disp += show_oneliners(msgcode);
            else if (!memcmp(linebuf, "%LASTON", 7))
                lines_disp += show_lastonline(msgcode, "");
            else if (!memcmp(linebuf, "%WEEKUP", 7))
                site_stats(msgcode, 1, linebuf + 7);
            else if (!memcmp(linebuf, "%WEEKDN", 7))
                site_stats(msgcode, 2, linebuf + 7);
            else if (!memcmp(linebuf, "%DAYUP", 6))
                site_stats(msgcode, 5, linebuf + 6);
            else if (!memcmp(linebuf, "%DAYDN", 6))
                site_stats(msgcode, 6, linebuf + 6);
            else if (!memcmp(linebuf, "%MONTHUP", 8))
                site_stats(msgcode, 7, linebuf + 8);
            else if (!memcmp(linebuf, "%MONTHDN", 8))
                site_stats(msgcode, 8, linebuf + 8);
            else if (!memcmp(linebuf, "%ALLUP", 6))
                site_stats(msgcode, 3, linebuf + 6);
            else if (!memcmp(linebuf, "%ALLDN", 6))
                site_stats(msgcode, 4, linebuf + 6);
            else if (!memcmp(linebuf, "%GALLTOP", 8))
                site_stats(msgcode, 9, linebuf + 8);
            else if (!memcmp(linebuf, "%GWKTOP", 7))
                site_stats(msgcode, 10, linebuf + 7);
            else if (!memcmp(linebuf, "%GWKDOWN", 8))
                site_stats(msgcode, 12, linebuf + 8);
            else if (!memcmp(linebuf, "%GALLDOWN", 9))
                site_stats(msgcode, 13, linebuf + 9);
            else if (!memcmp(linebuf, "%GMONTHUP", 9))
                site_stats(msgcode, 14, linebuf + 9);
            else if (!memcmp(linebuf, "%GMONTHDN", 9))
                site_stats(msgcode, 15, linebuf + 9);
            else if (!memcmp(linebuf, "%GDAYUP", 7))
                site_stats(msgcode, 16, linebuf + 7);
            else if (!memcmp(linebuf, "%GDAYDN", 7))
                site_stats(msgcode, 17, linebuf + 7);
            else if (!memcmp(linebuf, "%NUKETOP", 8))
                site_stats(msgcode, 11, linebuf + 8);
            else if (!memcmp(linebuf, "%NUKES", 6)) {
                numbuff[0] = linebuf[6];
                numbuff[1] = linebuf[7];
                numbuff[2] = '\0';
                list_nukes(msgcode, numbuff);
            } else if (!memcmp(linebuf, "%UNNUKES", 8)) {
                numbuff[0] = linebuf[8];
                numbuff[1] = linebuf[9];
                numbuff[2] = '\0';
                list_unnukes(msgcode, numbuff);
            } else if (!memcmp(linebuf, "%EXEC", 5))
                exec_cookie(msgcode, linebuf + 5);
            else if (!memcmp(linebuf, "%WHO", 4))
                who(msgcode, 2);        /* display who without header or footer */
            else if (!memcmp(linebuf, "%NEW", 4)) {
                numbuff[0] = linebuf[4];
                numbuff[1] = linebuf[5];
                numbuff[2] = '\0';
                for (rnum = 0; linebuf[rnum] && linebuf[rnum] != '/' && linebuf[rnum] != '.'; ++rnum);
                show_newx(msgcode, linebuf + rnum, numbuff);
            } else if (!memcmp(linebuf, "%=", 2))
                lines_disp += show_flag_equal(msgcode, linebuf + 2);
            else if (!memcmp(linebuf, "%!", 2))
                lines_disp += show_file(msgcode, linebuf + 2);
            else if (!memcmp(linebuf, "%@", 2))
                lines_disp += show_group_equal(msgcode, linebuf + 2);
            else {
                cookiefmt(msgcode, linebuf, outbuf, sizeof(outbuf), &st);
                lreply_noflush(msgcode, "%s", outbuf);
                lines_disp++;
            }
        }                       /* while */
        reply_flush();
        fclose(infile);
    }
    return (lines_disp + 1);
}

void show_userfile(int msgcode, char *user)
{
    char filename[MAXPATHLEN];

    if (invaliduser(user, 0)) {
        stringreply(msgcode, 311, 0, user);
        /*reply(msgcode, "!GUser '%s' does not exist.!0", user); */
        return;
    }
    gl_auto_check_sprintf(filename, sizeof(filename), "%s/users/%s", datapath, user);
    show_file(msgcode, filename);
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
}


void show_help(int msgcode, const char *fmt, ...)
{
    char namebuf[MAXPATHLEN];
    char outbuf[BUFSIZ];
    va_list argp;

    va_start(argp, fmt);
    vsnprintf(outbuf, sizeof(outbuf), fmt, argp);
    va_end(argp);
    gl_auto_check_sprintf(namebuf, sizeof(namebuf), "%s/help/%s", datapath, outbuf);
    show_message(msgcode, namebuf);

    return;
}

int show_text(int msgcode, char *fmt, ...)
{
    char namebuf[MAXPATHLEN];
    va_list argp;
    char outbuf[BUFSIZ];

    va_start(argp, fmt);
    vsnprintf(outbuf, sizeof(outbuf), fmt, argp);
    va_end(argp);
    gl_auto_check_sprintf(namebuf, sizeof(namebuf), "%s/text/%s", datapath, outbuf);
    return show_message(msgcode, namebuf);
}

void exec_cookie(int msgcode, char *filename)
{
    char buf[BUFSIZ];
    FILE *cmdf;
    int lines = 0, len;

    trim(filename);
    cmdf = glftpd_tokenize_popen(filename, 0);
    if (!cmdf)
        return;
    while (fgets(buf, sizeof buf, cmdf)) {
        len = strlen(buf);
        if (len > 0 && buf[len - 1] == '\n')
            buf[--len] = '\0';
        lreply_noflush(msgcode, "%s", buf);
        if (++lines >= 999)
            break;
    }
    reply_flush();
    ftpd_pclose(cmdf);
    return;
}

void init_cookie(void)
{
    readcookies("statline.txt");
    readcookies("who.body");
    readcookies("swho.body");
    readcookies("new.body");
    readcookies("nukes.body");
    readcookies("unnukes.body");
    readcookies("show_totals.body");
}

/* Convert a size to human readable format */
char *hrsize(char *string, int replacestring)
{
    static char tempbuf[12];
    unsigned long long size;
    float tmpsize;

    size = strtoull(string, NULL, 10);

    if (size > 2199023255552ULL) {      /* More than 2tb */
        tmpsize = size / 1099511627776;
        snprintf(tempbuf, sizeof(tempbuf), "%.1fTiB", tmpsize);
    } else if (size > 2147483648ULL) {  /* More than 2gb */
        tmpsize = size / 1073741824;
        snprintf(tempbuf, sizeof(tempbuf), "%.1fGiB", tmpsize);
    } else if (size > 5242880) {        /* More than 5mb */
        tmpsize = size / 1048576;
        snprintf(tempbuf, sizeof(tempbuf), "%.1fMiB", tmpsize);
    } else if (size > 10240) {  /* More than 10kb */
        tmpsize = size / 1024;
        snprintf(tempbuf, sizeof(tempbuf), "%.1fKiB", tmpsize);
    } else {                    /* Less than 10kb */
        tmpsize = size;
        snprintf(tempbuf, sizeof(tempbuf), "%.1fB", tmpsize);
    }

    if (replacestring)
        strcpy(string, tempbuf);

    return tempbuf;
}
