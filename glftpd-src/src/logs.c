#include <config.h>
#include <sys/types.h>
#include <sys/time.h>
#include <time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <utmp.h> 
#include <string.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <stdarg.h>
#include <sys/param.h>
#include <stdio.h>
#include <unistd.h>

extern char datapath[MAXPATHLEN];
extern int zonecorr;

extern char *trim (char *str);
extern int delay_signaling();
extern int enable_signaling();

void log_wtmp( char *line, ... ) {
	va_list argp;
	time_t timenow = time(NULL);
	uid_t oldid = geteuid();
	char work_buff[MAXPATHLEN];
	char work_buff2[MAXPATHLEN];
	char frame_buf[50];
	int fdes = -1;

	timenow += zonecorr;
	snprintf(work_buff, sizeof(work_buff), "%s/logs/glftpd.log", datapath);
	delay_signaling();
	seteuid(0);
	fdes = open( work_buff, O_CREAT | O_WRONLY | O_APPEND, 0666 ); 

	if (fdes < 0)
		goto end;

	bzero(work_buff, sizeof(work_buff));
	va_start( argp, line );
	vsnprintf(work_buff, sizeof(work_buff), line, argp); 
	va_end( argp ); 
	bzero(frame_buf, sizeof(frame_buf));
	sprintf(frame_buf, "%s", trim(ctime(&timenow)));
	snprintf(work_buff2, sizeof(work_buff2), "%s %s\n", frame_buf, work_buff);
	write(fdes, work_buff2, strlen(work_buff2));
end:
	close (fdes);
	seteuid(oldid);
	enable_signaling();
	return;
}

void loginlog( char *fmt, ... ) {
   char    linebuf[BUFSIZ];
   char    pidbuf[10];
   va_list argp;  
   FILE    *lf;
   char    temppath[ MAXPATHLEN ];
   time_t  curtime = time( NULL ) + zonecorr;
   uid_t   oldid = geteuid();

   va_start( argp, fmt );
   vsnprintf( linebuf, sizeof(linebuf), fmt, argp );
   va_end( argp );
   delay_signaling();
   seteuid( 0 );
   snprintf( temppath, sizeof(temppath),"%s/logs/login.log", datapath );
   lf = fopen( temppath, "a" );
   if ( lf != NULL )
   {						 
      sprintf( pidbuf, "%u", getpid() );
      fprintf( lf, "%.24s [%-6.6s] %s\n", ctime( &curtime ), pidbuf, linebuf );
      fclose( lf );
   }
   seteuid( oldid );
   enable_signaling();
}

void sysoplog( char *fmt, ... ) {
   char    linebuf[BUFSIZ];
   va_list argp;  
   FILE    *lf;
   char    temppath[ MAXPATHLEN ];
   time_t  curtime = time( NULL ) + zonecorr;
   uid_t   oldid = geteuid();

	va_start( argp, fmt );
	vsnprintf( linebuf, sizeof(linebuf), fmt, argp );
	va_end( argp );
   			 
	delay_signaling();
	seteuid(0);
	snprintf( temppath, sizeof(temppath), "%s/logs/sysop.log", datapath );
	lf = fopen( temppath, "a" );
	if ( lf != NULL ) {							
	   fprintf(lf, "%.24s [%-8d] %s\n", ctime(&curtime), getpid(), linebuf);
	   fclose( lf );
	}	
	seteuid(oldid);			 
	enable_signaling();
}

void errorlog( char *fmt, ... ) {
   char    linebuf[BUFSIZ];
   va_list argp;  
   FILE    *lf;
   char    temppath[ MAXPATHLEN ];
   time_t  curtime = time( NULL ) + zonecorr;
   uid_t   oldid = geteuid();

	va_start( argp, fmt );
	vsnprintf( linebuf, sizeof(linebuf), fmt, argp );
	va_end( argp );
   			 
	delay_signaling();
	seteuid(0);
	snprintf( temppath, sizeof(temppath), "%s/logs/error.log", datapath );
	lf = fopen( temppath, "a" );
	if ( lf != NULL ) {							
	   fprintf(lf, "%.24s [%-8d] %s\n", ctime(&curtime), getpid(), linebuf);
	   fclose( lf );
	}	
	seteuid(oldid);			 
	enable_signaling();
}
