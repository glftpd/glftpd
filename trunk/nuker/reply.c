#include <sys/param.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdarg.h>

/****************************************************************************
        REPLY
****************************************************************************/

void reply( int n, char *fmt, ... ) {
        va_list argp;
        char outbuf[ BUFSIZ ];

/*        printf( "%d ", n ); */
        va_start( argp, fmt );
        vsnprintf( outbuf, sizeof outbuf, fmt, argp );
        va_end( argp );

        printf( "%s\n", outbuf );
        (void)fflush( stdout );
}
/*-- end of reply() -------------------------------------------------------*/
