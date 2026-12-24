#include <sys/types.h>
#include <sys/time.h>
#include <time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <stdarg.h>
#include <sys/param.h>

#include <util.h>

void log_wtmp(char *line, ...)
{
    va_list argp;
    time_t timenow = time(NULL);
    char frame_buf[64];
    char work_buff[MAXPATHLEN];
    char work_buff2[MAXPATHLEN + sizeof(frame_buf) + 2];
    int fdes = -1;
    mode_t oldmask;

    snprintf(work_buff, MAXPATHLEN, "%s%s/logs/glftpd.log", rootpath, datapath);
    oldmask = umask(0000);
    fdes = open(work_buff, O_CREAT | O_WRONLY | O_APPEND, 0666);
    umask(oldmask);

    if (fdes < 0)
	goto end;

    bzero(work_buff, sizeof(work_buff));
    va_start(argp, line);
    vsnprintf(work_buff, sizeof work_buff, line, argp);
    va_end(argp);
    bzero(frame_buf, sizeof(frame_buf));
    {
	char cbuf[32];
	snprintf(frame_buf, sizeof(frame_buf), "%s", ctime_r(&timenow, cbuf) ? cbuf : "");
    }
    trim(frame_buf);
    snprintf(work_buff2, sizeof(work_buff2), "%s %s\n", frame_buf, work_buff);
    write(fdes, work_buff2, strlen(work_buff2));
  end:
    close(fdes);
    return;
}
