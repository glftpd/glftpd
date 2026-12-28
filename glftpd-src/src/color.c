#include <config.h>
#include <userfile.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdarg.h>

#include "headers.h"

#include "tlsutil.h"

/****************************************************************************
	COLORFORMAT
	Formats 'outbuf' into ANSI escape sequences, replacing color cookies:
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
static const char *const color_table[256] = {
    ['0'] = "\x1b[0m",          /* All attributes off */
    ['Z'] = "\x1b[1m",          /* Bold */
    ['a'] = "\x1b[30m",         /* Black */
    ['k'] = "\x1b[5;30m",       /* Black Blink */
    ['b'] = "\x1b[31m",         /* Red */
    ['l'] = "\x1b[5;31m",       /* Red Blink */
    ['c'] = "\x1b[32m",         /* Green */
    ['m'] = "\x1b[5;32m",       /* Green Blink */
    ['d'] = "\x1b[33m",         /* Brown */
    ['n'] = "\x1b[5;33m",       /* Brown Blink */
    ['e'] = "\x1b[34m",         /* Blue */
    ['o'] = "\x1b[5;34m",       /* Blue Blink */
    ['f'] = "\x1b[35m",         /* Magenta */
    ['p'] = "\x1b[5;35m",       /* Magenta Blink */
    ['g'] = "\x1b[36m",         /* Cyan */
    ['r'] = "\x1b[5;36m",       /* Cyan Blink */
    ['h'] = "\x1b[37m",         /* Light Gray */
    ['s'] = "\x1b[5;37m",       /* Light Gray Blink */
    ['A'] = "\x1b[1;30m",       /* Dark gray */
    ['K'] = "\x1b[5;1;30m",     /* Dark gray Blink */
    ['B'] = "\x1b[1;31m",       /* Light red */
    ['L'] = "\x1b[5;1;31m",     /* Light Red Blink */
    ['C'] = "\x1b[1;32m",       /* Light green */
    ['M'] = "\x1b[5;1;32m",     /* Lt. green Blink */
    ['D'] = "\x1b[1;33m",       /* Yellow */
    ['N'] = "\x1b[5;1;33m",     /* Yellow Blink */
    ['E'] = "\x1b[1;34m",       /* Light blue */
    ['O'] = "\x1b[5;1;34m",     /* Lt. Blue Blink */
    ['F'] = "\x1b[1;35m",       /* Light magenta */
    ['P'] = "\x1b[5;1;35m",     /* Lt. magenta Blink */
    ['G'] = "\x1b[1;36m",       /* Light cyan */
    ['R'] = "\x1b[5;1;36m",     /* Lt. cyan Blink */
    ['H'] = "\x1b[1;37m",       /* White */
    ['S'] = "\x1b[5;1;37m",     /* White Blink */
    ['1'] = "\x1b[40m",         /* Black background */
    ['2'] = "\x1b[41m",         /* Red background */
    ['3'] = "\x1b[42m",         /* Green background */
    ['4'] = "\x1b[43m",         /* Brown background */
    ['5'] = "\x1b[44m",         /* Blue background */
    ['6'] = "\x1b[45m",         /* Magenta background */
    ['7'] = "\x1b[46m",         /* Cyan background */
    ['8'] = "\x1b[47m",         /* White background */
};

void colorformat(CONN *conn, const char *outbuf)
{
    char buf[BUFSIZ];
    const size_t max_len = sizeof(buf) - 1;
    const char *p, *bang;
    size_t len = 0;

    if (!outbuf)
        return;

    if (nocolorformat || (bang = strchr(outbuf, '!')) == NULL) {
        gl_puts(conn, outbuf);
        return;
    }

    p = outbuf;
    while (bang != NULL && len < max_len) {
        size_t span = (size_t) (bang - p);
        if (span > 0) {
            size_t avail = max_len - len;
            size_t copy_len = span < avail ? span : avail;
            memcpy(buf + len, p, copy_len);
            len += copy_len;
            if (len >= max_len)
                break;
        }

        unsigned char next = (unsigned char) bang[1];
        if (next == '!') {      /* !! becomes ! */
            buf[len++] = '!';
            p = bang + 2;
        } else if (color_table[next] != NULL) {
            if (usecolor) {
                const char *seq = color_table[next];
                size_t seq_len = strlen(seq);
                if (seq_len <= max_len - len) {
                    memcpy(buf + len, seq, seq_len);
                    len += seq_len;
                }
            }
            p = bang + 2;
        } else {
            buf[len++] = '!';
            p = bang + 1;
        }

        bang = strchr(p, '!');
    }

    if (*p != '\0' && len < max_len) {
        size_t tail_len = strlen(p);
        size_t avail = max_len - len;
        size_t copy_len = tail_len < avail ? tail_len : avail;
        memcpy(buf + len, p, copy_len);
        len += copy_len;
    }

    buf[len] = '\0';
    gl_puts(conn, buf);
}


/*-- end of colorformat() -------------------------------------------------*/
