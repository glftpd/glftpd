/* #include "../include/config.h" */
#include <config.h>

 /*
  * delay_signaling(), enable_signaling - delay signal delivery for a while
  * 
  * Original Author: Wietse Venema with small changes by Dave Kinchlea and 
  * Stan Barber
  */

/* 
 * Some folks (notably those who do Linux hacking) say this fix is needed.
 * Others (notably the FreeBSD and BSDI folks) say if isn't.
 * I am making it possible to include or exclude it.
 * Just define NEED_SIGFIX and you get it.
 */
#ifdef NEED_SIGFIX
#include <unistd.h>
#include <sys/types.h>
#include <sys/signal.h>
#include <syslog.h>

#include "headers.h"

static sigset_t saved_sigmask;
sigset_t block_sigmask;         /* used in ftpd.c */
static int in_sigfix_error = 0;
#endif

int delaying = 0;

/* enable_signaling - deliver delayed signals and disable signal delay */
int enable_signaling()
{
#ifdef NEED_SIGFIX
    // if our user has uid 0 in gl passwd anyway, we dont bother
    if (userid == 0 || in_sigfix_error) {
        return 0;
    }

    uid_t oldid = geteuid();
    if (oldid == 0) {
        if (!delaying) {
            //avoid endless loop
            delaying = 1;
            errorlog("enable_signaling was called with euid=0, but delaying wasnt turned on !!!");
            assert(0);
        }
        //can happen if we get a signal while being seuid delaying, in that case we ignore
        //errorlog("enable_signaling was called while we are still with euid=0, we will ignore the enable...");
        return 0;
    }

    if (delaying != 0) {
        delaying = 0;
        if (sigprocmask(SIG_SETMASK, &saved_sigmask, (sigset_t *) 0) < 0) {
            errorlog("sigprocmask: %m");
            // return (-1);
            assert(0);          // failed to enable delaying
        }
    } else {
        in_sigfix_error = 1;
        errorlog("called enable_signaling again without calling delay_signaling");
        print_trace();
        in_sigfix_error = 0;
    }
#endif
    return (0);
}

/* delay_signaling - save signal mask and block all signals */
int delay_signaling()
{
#ifdef NEED_SIGFIX

    // if our user has uid 0 in gl passwd anyway, we dont bother
    if (userid == 0 || in_sigfix_error) {
        return 0;
    }

    uid_t oldid = geteuid();
    if (oldid == 0) {
        if (!delaying) {
            //avoid endless loop
            delaying = 1;
            errorlog("delay_signaling was called with euid=0, but delaying wasnt turned on !!!");
            assert(0);
        }
        //can happen if we get a signal while being seuid delaying, in that case we ignore
        //errorlog("delay_signaling was called while we are still with euid=0 (we are already delaying so ignoring)...");
        return 0;
    }

    if (delaying == 0) {
        delaying = 1;
        if (sigprocmask(SIG_BLOCK, &block_sigmask, &saved_sigmask) < 0) {
            errorlog("sigprocmask: %m");
            //return (-1);
            assert(0);          // failed to enable delaying
        }
    } else {
        in_sigfix_error = 1;
        errorlog("called delay_signaling again without calling enable_signaling");
        print_trace();
        in_sigfix_error = 0;
    }
#endif
    return (0);
}
