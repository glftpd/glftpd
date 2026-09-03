#include "config.h"
#include "headers.h"
#include "alarm.h"
#include <time.h>

//this is signal handler for ALARM
void toolong(int sig)
{
    //time_t now;

    if (sig > 0) {
        ASSERT(sig == SIGALRM);
        log_debug(DEBUGLEVEL_ALARM, "toolong() with timeout of %d", timeout);
        sigset_t mask_set;      /* used to set a signal masking set. */
        sigset_t old_set;       /* used to store the old mask set.   */

        /* mask any further signals while we're inside the handler. */
        sigfillset(&mask_set);
        sigprocmask(SIG_SETMASK, &mask_set, &old_set);
    } else {
        log_debug(DEBUGLEVEL_ALARM, "toolong() with custom call");
    }

    if (sig > 0) {
        stringreply(421, 185, 0, timeout);
        /*reply(421, "Timeout (%d seconds): closing control connection.", timeout); */
    } else {
        reply(421, "Timeout : closing control connection.");
    }

    //time(&now);
    //now += zonecorr;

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

void debug_alarm(const char *function)
{
    //check_sigalrm();
    int oldalarm = alarm(timeout);
    log_debug(DEBUGLEVEL_ALARM, "%s, oldlarm is %d, timeout is %d", function, oldalarm, timeout);
    alarm(oldalarm);
}


sigjmp_buf toolong_jmp;
sighandler_t toolong_oldsig = NULL;
int toolong_old_alarm = -1;
volatile int toolong_timeout_count;
int toolong_timeout_max;
void toolong_handler(int sig)
{
    if (sig > 0) {
        ASSERT(sig == SIGALRM);
        sigset_t mask_set;      /* used to set a signal masking set. */
        sigset_t old_set;       /* used to store the old mask set.   */

        /* mask any further signals while we're inside the handler. */
        sigfillset(&mask_set);
        sigprocmask(SIG_SETMASK, &mask_set, &old_set);
    }

    log_debug(DEBUGLEVEL_ALARM, "toolong_handler %d with max %d", toolong_timeout_count, toolong_timeout_max);
    toolong_timeout_count++;
    if (toolong_timeout_count >= toolong_timeout_max) {
        log_debug(DEBUGLEVEL_ALARM, "toolong_handler timeout... jumping");
        siglongjmp(toolong_jmp, 1);
    }

    check_for_cmd();
    alarm(1);
}

void init_toolong(int timeout_max)
{
    log_debug(DEBUGLEVEL_ALARM, "init_toolong %d", timeout_max);
    toolong_timeout_max = timeout_max;
    toolong_timeout_count = 0;
    toolong_oldsig = signal(SIGALRM, toolong_handler);
    ASSERT(toolong_oldsig == toolong);
    ASSERT(toolong_old_alarm == -1);
    toolong_old_alarm = alarm(1);
}

void clean_toolong(void)
{
    log_debug(DEBUGLEVEL_ALARM, "clean_toolong");
    alarm(toolong_old_alarm);
    toolong_old_alarm = -1;
    ASSERT(toolong_oldsig == toolong);
    toolong_oldsig = signal(SIGALRM, toolong_oldsig);
    ASSERT(toolong_oldsig == toolong_handler);
    toolong_oldsig = NULL;
}


void try_clean_toolong(void)
{
    log_debug(DEBUGLEVEL_ALARM, "try_clean_toolong");
    if (toolong_oldsig != NULL) {
        clean_toolong();
    }
}

void reset_toolong_timer(void)
{
    toolong_timeout_count = 0;
    alarm(1);
}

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
    //make sure we didnt forget to turn off toolong alarm
    ASSERT(toolong_oldsig == NULL);
}
