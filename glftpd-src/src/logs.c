#include "config.h"
#include "headers.h"
#include <sys/types.h>
#include <sys/time.h>
#include <time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <string.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <stdarg.h>
#include <sys/param.h>
#include <syslog.h>
#include <stdio.h>
#include "gl_file.h"

void genlog(const char *logname, const char *logtype, short withpid, int priority, const char *fmt, va_list argp)
{
    struct timespec timenow;
    clock_gettime(CLOCK_REALTIME, &timenow);
    uid_t oldid = geteuid();
    char logpath[MAXPATHLEN];
    char linebuf[BUFSIZ];
    char logbuf[BUFSIZ];
    int fdes = -1;
    int len = 0;
    int llen = sizeof(logbuf);

    struct tm tmtime;
    localtime_r(&timenow.tv_sec + zonecorr, &tmtime);

    char timestr[64];
    strftime(timestr, sizeof(timestr), "%a %b%_3d %H:%M:%S", &tmtime);

    vsnprintf(linebuf, sizeof(linebuf), fmt, argp);

    if (!logging_initialized) {
        syslog(priority, "%s", linebuf);
        return;
    }

    gl_auto_check_sprintf(logpath, sizeof(logpath), "%s/logs/%s", datapath, logname);

    if (logtype) {
        /* use %.24s to cutoff the \n that ctime() returns */
        if (withpid) {
            len = snprintf(logbuf, llen, "%s.%03ld %d [%-8u] [%s] %s\n", timestr, timenow.tv_nsec / 1000000, tmtime.tm_year + 1900, getpid(), logtype, linebuf);
        } else {
            len = snprintf(logbuf, llen, "%s.%03ld %d [%s] %s\n", timestr, timenow.tv_nsec / 1000000, tmtime.tm_year + 1900, logtype, linebuf);
        }
    } else {
        if (withpid) {
            len = snprintf(logbuf, llen, "%s.%03ld %d [%-8u] %s\n", timestr, timenow.tv_nsec / 1000000, tmtime.tm_year + 1900, getpid(), linebuf);
        } else {
            len = snprintf(logbuf, llen, "%s.%03ld %d %s\n", timestr, timenow.tv_nsec / 1000000, tmtime.tm_year + 1900, linebuf);
        }
    }

    /* check if snprintf truncated or gave error */
    if (len > llen || len < 0)
        len = llen;

    /* open, write and close again without intermediate steps */
    delay_signaling();
    seteuid(0);
    if ((fdes = open_and_lock(logpath, O_CREAT | O_WRONLY | O_APPEND, 0666)) >= 0) {
        write(fdes, logbuf, len);
        unlock_and_close(fdes);
    }
    seteuid(oldid);
    enable_signaling();
}

void log_wtmp(char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    genlog("glftpd.log", 0, 0, LOG_NOTICE, fmt, argp);
    va_end(argp);
}

#define SUPPORTDEBUGLOG
#ifdef SUPPORTDEBUGLOG
void log_debug_va(enum DEBUGLEVEL debuglevel, const char *fmt, va_list argp)
{
    if (!logging_initialized) {
        return;
    }

    if (debug_levels[debuglevel] > 0) {
        genlog("debug.log", debug_level_names[debuglevel], 1, LOG_NOTICE, fmt, argp);
    }
}

void log_debug(enum DEBUGLEVEL debuglevel, const char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    log_debug_va(debuglevel, fmt, argp);
    va_end(argp);
}
#else
void log_debug_va(enum DEBUGLEVEL UNUSED(debuglevel), char *UNUSED(fmt), va_list UNUSED(argp))
{

}

void log_debug(enum DEBUGLEVEL UNUSED(debuglevel), char *UNUSED(line), ...)
{
}
#endif

void loginlog(char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    genlog("login.log", 0, 1, LOG_NOTICE, fmt, argp);
    va_end(argp);
}

void sysoplog(char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    genlog("sysop.log", 0, 1, LOG_NOTICE, fmt, argp);
    va_end(argp);
}

void transferlog(char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    genlog("transfer.log", 0, 1, LOG_NOTICE, fmt, argp);
    va_end(argp);
}

void errorlog(const char *fmt, ...)
{
    va_list argp, argp2;
    va_start(argp, fmt);
    va_copy(argp2, argp);
    genlog("error.log", 0, 1, LOG_ERR, fmt, argp);
    va_end(argp);
    log_debug_va(DEBUGLEVEL_ERROR, fmt, argp2);
    va_end(argp2);
}

void xferlog(char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    genlog("xferlog", 0, 0, LOG_NOTICE, fmt, argp);
    va_end(argp);
}

void requestlog(char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    genlog("request.log", 0, 1, LOG_NOTICE, fmt, argp);
    va_end(argp);
}
