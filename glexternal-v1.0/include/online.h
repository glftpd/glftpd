#include <sys/param.h>
#include <sys/time.h>

struct ONLINE
{
  char   tagline[64];
  char   username[24];
  char   status[256];
  short int ssl_flag;	          /* 0 = no ssl, 1 = ssl on control, 2 = ssl on control and data */
  char   host[256];
  char   currentdir[256];
  long   groupid;
  time_t login_time;	     
  struct timeval tstart;          /* replacement for last_update. */
  struct timeval txfer;
  unsigned long long bytes_xfer;  /* bytes transferred so far. */
  unsigned long long bytes_txfer; /* bytes since the last reset of txfer (speed calc) */
  pid_t	 procid;
};

struct ONLINE *online;
