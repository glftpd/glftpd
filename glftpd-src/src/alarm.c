#include "config.h"
#include "headers.h"
#include <signal.h>
#include <setjmp.h>
#include <time.h>

void check_sigalrm(void)
{
    //make sure ALRM isnt set
    sigset_t sigset;
    sigset_t sigset_tmp;
    sigemptyset(&sigset_tmp);
    sigprocmask(SIG_BLOCK, &sigset_tmp, &sigset);
    if (sigismember(&sigset, SIGALRM) == 1) {
        errorlog("ALRM is BLOCKED !!! fixing... maybe we should clean all blocks on glftpd start, report this to gl devs");
        sigemptyset(&sigset_tmp);
        sigaddset(&sigset_tmp, SIGALRM);
        sigprocmask(SIG_UNBLOCK, &sigset_tmp, &sigset);
    }
}

//this is signal handler for ALARM
void toolong(int sig)
{
    time_t now;

    if (sig > 0) {
        ASSERT(sig == SIGALRM);
        log_debug("toolong() with timeout of %d", timeout);
        sigset_t mask_set;      /* used to set a signal masking set. */
        sigset_t old_set;       /* used to store the old mask set.   */

        /* mask any further signals while we're inside the handler. */
        sigfillset(&mask_set);
        sigprocmask(SIG_SETMASK, &mask_set, &old_set);
    } else {
        log_debug("toolong() with custom call");
    }

    if (sig > 0) {
        stringreply(421, 185, 0, timeout);
        /*reply(421, "Timeout (%d seconds): closing control connection.", timeout); */
    } else {
        reply(421, "Timeout : closing control connection.");
    }

    time(&now);
    now += zonecorr;

    if (logging) {
        if (loglogins == 0) {
            loginlog("TIMEOUT: %s (%s@%s) timed out after being idle %d seconds.", (pw ? pw->pw_name : "unknown"), authuser, remoteip, timeout);
        } else {
            loginlog("TIMEOUT: %s (disabled@disabled) timed out after being idle %d seconds.", (pw ? pw->pw_name : "unknown"), timeout);
        }
    }
    connection_timeout = 1;
    dologout(10);
}
