#include <config.h>
#include <userfile.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdarg.h>

#include "headers.h"

#ifdef TLS
#include "tlsutil.h"
#define READ	tls_read
#define WRITE	tls_write
#define GETC	tls_fgetc
#define PUTC	tls_fputc
#define FFLUSH	tls_fflush
#define FCLOSE	tls_fclose
#define PRINTF	tls_printf
#define FPRINTF	tls_fprintf
#define VPRINTF	tls_vprintf
#else                           /*  */
#define READ	read
#define WRITE	write
#define GETC	getc
#define FFLUSH	fflush
#define PUTC	putc
#define FCLOSE	fclose
#define PRINTF	printf
#define FPRINTF	fprintf
#define VPRINTF	vprintf
#endif                          /* !TLS */

/****************************************************************************
	COLORFORMAT
	Formats 'inbuf' into 'outbuf', replacing color cookies:
!a: Black			!A: Dark gray		!1: Black background
!b: Red				!B: Bright red  	!2: Red background
!c: Green			!C: Bright green	!3: Green background
!d: Brown			!D: Yellow		!4: Yellow background
!e: Blue			!E: Bright blue       	!5: Blue background
!f: Magenta			!F: Bright magenta    	!6: Magenta background
!g: Cyan			!G: Bright cyan 	!7: Cyan background
!h: Light Gray			!H: White		!8: White background
		
!0: All attributes off (use at end of each line!)
!k: Black Blink     		!K: Dark gray Blink
!l: Red Blink			!L: Bright red Blink
!m: Green Blink                 !M: Bright green Blink
!n: Brown Blink                 !N: Yellow Blink
!o: Blue Blink			!O: Bright blue Blink
!p: Magenta Blink		!P: Bright magenta Blink
!r: Cyan Blink			!R: Bright cyan Blink
!s: Light Gray Blink		!S: White Blink
****************************************************************************/
void strcatesc(char *dest, const char *scr)
{
    char *pos;
    int dlen = strlen(dest);

    if ((dlen + strlen(scr) + 2) < BUFSIZ) {
        pos = dest + dlen;
        pos[0] = 27;
        pos[1] = '\0';
        gl_strlcat(dest, scr, BUFSIZ);
    }
}

void colorformat(void *buffer, size_t bufsize, off_t * offset, int netfd, char *outbuf)
{
    char buf[BUFSIZ], *pos;
    int ct = 0;
    unsigned int buflen;
    if (nocolorformat) {
        buffered_printf(buffer, bufsize, offset, netfd, "%s", outbuf);
        return;
    }
    buf[0] = '\0';
    while (ct < (int) strlen(outbuf)) {
        if (outbuf[ct] != '!') {
            buflen = strlen(buf);
            if ((buflen + 1) < sizeof(buf)) {
                pos = buf + buflen;
                pos[0] = outbuf[ct++];
                pos[1] = '\0';
            } else
                ct++;
        } else {
            switch (outbuf[++ct]) {
            case '0':          /* All attributes off */
                if (usecolor)
                    strcatesc(buf, "[0m");
                break;
            case 'Z':          /* bold shit */
                if (usecolor)
                    strcatesc(buf, "[1m");
                break;
            case 'a':          /* Black */
                if (usecolor)
                    strcatesc(buf, "[30m");
                break;
            case 'k':          /* Black Blink */
                if (usecolor)
                    strcatesc(buf, "[5;30m");
                break;
            case 'b':          /* Red */
                if (usecolor)
                    strcatesc(buf, "[31m");
                break;
            case 'l':          /* Red Blink */
                if (usecolor)
                    strcatesc(buf, "[5;31m");
                break;
            case 'c':          /* Green */
                if (usecolor)
                    strcatesc(buf, "[32m");
                break;
            case 'm':          /* Green Blink */
                if (usecolor)
                    strcatesc(buf, "[5;32m");
                break;
            case 'd':          /* Brown */
                if (usecolor)
                    strcatesc(buf, "[33m");
                break;
            case 'n':          /* Brown Blink */
                if (usecolor)
                    strcatesc(buf, "[5;33m");
                break;
            case 'e':          /* Blue */
                if (usecolor)
                    strcatesc(buf, "[34m");
                break;
            case 'o':          /* Blue Blink */
                if (usecolor)
                    strcatesc(buf, "[5;34m");
                break;
            case 'f':          /* Magenta */
                if (usecolor)
                    strcatesc(buf, "[35m");
                break;
            case 'p':          /* Magenta Blink */
                if (usecolor)
                    strcatesc(buf, "[5;35m");
                break;
            case 'g':          /* Cyan */
                if (usecolor)
                    strcatesc(buf, "[36m");
                break;
            case 'r':          /* Cyan Blink */
                if (usecolor)
                    strcatesc(buf, "[5;36m");
                break;
            case 'h':          /* Light Gray */
                if (usecolor)
                    strcatesc(buf, "[37m");
                break;
            case 's':          /* Light Gray Blink */
                if (usecolor)
                    strcatesc(buf, "[5;37m");
                break;
            case 'A':          /* Dark gray */
                if (usecolor)
                    strcatesc(buf, "[1;30m");
                break;
            case 'K':          /* Dark gray Blink */
                if (usecolor)
                    strcatesc(buf, "[5;1;30m");
                break;
            case 'B':          /* Light red */
                if (usecolor)
                    strcatesc(buf, "[1;31m");
                break;
            case 'L':          /* Light Red Blink */
                if (usecolor)
                    strcatesc(buf, "[5;1;31m");
                break;
            case 'C':          /* Light green */
                if (usecolor)
                    strcatesc(buf, "[1;32m");
                break;
            case 'M':          /* Lt. green Blink */
                if (usecolor)
                    strcatesc(buf, "[5;1;32m");
                break;
            case 'D':          /* Yellow */
                if (usecolor)
                    strcatesc(buf, "[1;33m");
                break;
            case 'N':          /* Yellow Blink */
                if (usecolor)
                    strcatesc(buf, "[5;1;33m");
                break;
            case 'E':          /* Light blue */
                if (usecolor)
                    strcatesc(buf, "[1;34m");
                break;
            case 'O':          /* Lt. Blue Blink */
                if (usecolor)
                    strcatesc(buf, "[5;1;34m");
                break;
            case 'F':          /* Light magenta */
                if (usecolor)
                    strcatesc(buf, "[1;35m");
                break;
            case 'P':          /* Lt megenta Blink */
                if (usecolor)
                    strcatesc(buf, "[5;1;35m");
                break;
            case 'G':          /* Light cyan */
                if (usecolor)
                    strcatesc(buf, "[1;36m");
                break;
            case 'R':          /* Lt. cyan Blink */
                if (usecolor)
                    strcatesc(buf, "[5;1;36m");
                break;
            case 'H':          /* White */
                if (usecolor)
                    strcatesc(buf, "[1;37m");
                break;
            case 'S':          /* White Blink */
                if (usecolor)
                    strcatesc(buf, "[5;1;37m");
                break;
            case '1':          /* Black background */
                if (usecolor)
                    strcatesc(buf, "[40m");
                break;
            case '2':          /* Red background */
                if (usecolor)
                    strcatesc(buf, "[41m");
                break;
            case '3':          /* Green background */
                if (usecolor)
                    strcatesc(buf, "[42m");
                break;
            case '4':          /* Brown background */
                if (usecolor)
                    strcatesc(buf, "[43m");
                break;
            case '5':          /* Blue background */
                if (usecolor)
                    strcatesc(buf, "[44m");
                break;
            case '6':          /* Magenta background */
                if (usecolor)
                    strcatesc(buf, "[45m");
                break;
            case '7':          /* Cyan background */
                if (usecolor)
                    strcatesc(buf, "[46m");
                break;
            case '8':          /* White background */
                if (usecolor)
                    strcatesc(buf, "[47m");
                break;
            case '!':          /* !! becomes ! */
                strcat(buf, "!");
                break;
            default:
                ct--;
                strcat(buf, "!");
                break;
            }                   /* switch */
            ct++;
        }                       /* endif */
    }                           /* while */
    buffered_printf(buffer, bufsize, offset, netfd, "%s", buf);
}


/*-- end of colorformat() -------------------------------------------------*/
