#include <config.h>
#include <userfile.h>
#include <extensions.h>
#include <online.h>
#include <flagdefs.h>

#include <sys/param.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/time.h>
#include <fcntl.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/sem.h>
#include <ctype.h>
#include <sys/stat.h>

#include "headers.h"


char hmsbuf[32];
time_t online_login;
time_t online_idle;
time_t online_xfer;

//pointer to shm of dirlog cache where we hold the last filesize of dirlog
int64_t *last_dirlog_filesize = NULL;

static int shmid;
static int shmextid;
static int shmid_dirlog;
static int semid;               //id to our semaphore

int non_exempt = 1;             /* Max number of users allowed on - exempt */

dirlog_cache *shm_dirlog_cache = NULL;

#if defined(__GNU_LIBRARY__) && defined(_SEM_SEMUN_UNDEFINED)
union semun {
    int val;                    /* Value for SETVAL */
    struct semid_ds *buf;       /* Buffer for IPC_STAT, IPC_SET */
    unsigned short *array;      /* Array for GETALL, SETALL */
    struct seminfo *__buf;      /* Buffer for IPC_INFO
                                   (Linux specific) */
};
#endif


#if defined(DEBUG) && defined(DEBUG_SEM)
static void print_val_sem()
{
    union semun arg;

    int rv;
    rv = semctl(semid, 0, GETVAL, arg);
    if (rv == -1) {
        log_debug(DEBUGLEVEL_BASIC, "semctl() failed");
        /* can't use stringreply 603 yet as glstrings.bin isn't loaded yet */
        reply(550, "Server Error: (SEMCTL) Failed!");
        dologout(0);
    }
    log_debug(DEBUGLEVEL_BASIC, "semval is %d", rv);
}
#else
static void print_val_sem()
{
}
#endif

static void init_semlock(key_t key)
{
    union semun arg;
    int attempt;

    for (attempt = 0; attempt < 8; attempt++) {
        memset(&arg, 0, sizeof(arg));

        //first see if it already exists
        semid = semget(key, 1, 0);
        if (semid == -1) {
            //create it
            log_debug(DEBUGLEVEL_BASIC, "creating semid");
            semid = semget(key, 1, IPC_CREAT | IPC_EXCL | 0644);
            if (semid == -1) {
                if (errno == EEXIST)
                    continue;   /* lost race with concurrent login; retry lookup */
                errorlog("semget() failed: %s", strerror(errno));
                stringreply(550, 604, 0);
                /*reply(550, "Server Error: (SEMGET) Failed!"); */
                dologout(0);
            }
            //and initialize it
            arg.val = 1;
            log_debug(DEBUGLEVEL_BASIC, "initializing semid");
            if (semctl(semid, 0, SETVAL, arg) == -1) {
                if (errno == EIDRM || errno == EINVAL)
                    continue;   /* removed concurrently by exiting last session */
                errorlog("semctl() failed: %s", strerror(errno));
                stringreply(550, 603, 0);
                /*reply(550, "Server Error: (SEMCTL) Failed!"); */
                dologout(0);
            }
            print_val_sem();
            return;
        } else {
            //reusing existing semaphore
            //to fix 2.01rc2 bug set the val to 1 if its bigger
            int rv;
            rv = semctl(semid, 0, GETVAL, arg);
            if (rv == -1) {
                if (errno == EIDRM || errno == EINVAL)
                    continue;   /* removed concurrently; loop and recreate */
                errorlog("semctl() failed: %s", strerror(errno));
                stringreply(550, 603, 0);
                /*reply(550, "Server Error: (SEMCTL) Failed!"); */
                dologout(0);
            }
            if (rv > 1) {
                errorlog("fixing semop() value for glftpd 2.01rc2 bug, val was %d now is 1", rv);
                arg.val = 1;
                if (semctl(semid, 0, SETVAL, arg) == -1) {
                    if (errno == EIDRM || errno == EINVAL)
                        continue;
                    errorlog("semctl() failed: %s", strerror(errno));
                    stringreply(550, 603, 0);
                    /*reply(550, "Server Error: (SEMCTL) Failed!"); */
                    dologout(0);
                }
            }
            print_val_sem();
            return;
        }
    }

    errorlog("init_semlock() exceeded retry limit");
    stringreply(550, 604, 0);
    dologout(0);
}


//should be done when last instance of glftpd closes
static void destroy_semlock(void)
{
    union semun dummy;
    memset(&dummy, 0, sizeof(dummy));
    if (semid >= 0) {
        (void) semctl(semid, 0, IPC_RMID, dummy);
        semid = -1;
    }
}

static int gl_locked = 0;

int is_glftpd_locked()
{
    return gl_locked;
}

/* Attempt to acquire the global semaphore without logging out on EIDRM/EINVAL.
 * Returns 0 on success, -1 with errno set on failure. */
static int glftpd_lock_try(void)
{
    struct sembuf sb = { 0, -1, SEM_UNDO };

    assert(!is_glftpd_locked());
    if (semid < 0) {
        errno = EINVAL;
        return -1;
    }

    log_debug(DEBUGLEVEL_BASIC, "locking glftpd");
    print_val_sem();

    while (1) {
        int rv = semop(semid, &sb, 1);
        if (rv == -1) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        break;
    }
    gl_locked = 1;
    return 0;
}

//big glftpd lock,can be used to lock section of code where you only want one glftpd
//process to get in the same moment
void glftpd_lock()
{
    if (glftpd_lock_try() != 0) {
        errorlog("semop() failed with errno %d", errno);
        stringreply(550, 605, 0, errno);
        /*reply(550, "Server Error: (SEMOP) Failed: %d!", errno); */
        dologout(0);
    }
}

//unlock when done
void glftpd_unlock()
{
    struct sembuf sb = { 0, 1, SEM_UNDO };
    assert(is_glftpd_locked());

    log_debug(DEBUGLEVEL_BASIC, "unlocking glftpd");
    print_val_sem();

    while (1) {
        int rv;
        rv = semop(semid, &sb, 1);
        if (rv == -1) {
            if (errno == EINTR)
                continue;
            errorlog("semop() failed with errno %d", errno);
            /* can't use stringreply 605 yet as glstrings.bin isn't loaded yet */
            reply(550, "Server Error: (SEMOP) Failed: %d!", errno);
            dologout(0);
        } else {
            break;
        }
    }
    gl_locked = 0;
}

int init_shm(void)
{
#define KEY	0x0000DEAD
    struct aclmember *entry;
    struct ONLINE ptr;
    struct ONLINE_EXT ptr_ext;
    register int i;
    key_t key;
    key_t key_ext;
    key_t dirlog_key;

    entry = NULL;
    if (getaclentry("ipc_key", &entry) && ARG0)
        key = strtoul(ARG0, NULL, 16);
    else
        key = KEY;

    key_ext = key + 2;

    entry = NULL;
    if (getaclentry("ipc_key_dirlog", &entry) && ARG0)
        dirlog_key = strtoul(ARG0, NULL, 16);
    else
        dirlog_key = key + DIRLOG_IPC_KEY_OFFSET;

    entry = NULL;
    if (getaclentry("max_users", &entry) && ARG0) {
        if ((non_exempt = max_users = atoi(ARG0)) < 1)
            dologout(0);
        if (ARG1 != NULL)
            max_users += atoi(ARG1);
    }
    strcpy(ptr.username, "-NEW-");
    strcpy(ptr.status, "Connecting...");
    ptr.ssl_flag = 0;
    gl_trunc_sprintf(ptr.host, sizeof(ptr.host), "%s@%s", authuser, remotehost);
    bzero(ptr.tagline, sizeof(ptr.tagline));
    bzero(ptr.currentdir, sizeof(ptr.currentdir));
    ptr.groupid = 0L;
    ptr.procid = (int32_t) getpid();
    ptr.login_time = time(NULL) + zonecorr;
    ptr.bytes_xfer = 0;
    ptr.bytes_txfer = 0;
    ptr_ext.xfer_type = 0;
    ptr_ext.xfer_addr[0] = 0;
    gl_trunc_strcpy(ptr_ext.remoteip, remoteip, sizeof(ptr_ext.remoteip));

    {
        struct timeval tmp;
        gettimeofday(&tmp, (struct timezone *) 0);
        tmTO32(&ptr.tstart, &tmp);
        gettimeofday(&tmp, (struct timezone *) 0);
        tmTO32(&ptr.txfer, &tmp);
    }

    /* Acquire semaphore and attach SHM with retry if an exiting last session
     * concurrently removed the semaphore/SHM segments (P6). */
    for (int ipc_try = 0; ipc_try < 8; ipc_try++) {
        init_semlock(key);
        if (glftpd_lock_try() != 0) {
            if (errno == EIDRM || errno == EINVAL)
                continue;
            errorlog("semop() failed with errno %d", errno);
            stringreply(550, 605, 0, errno);
            dologout(0);
        }

        if ((shmid = shmget(key, (int) (sizeof(struct ONLINE) * max_users), IPC_CREAT | 0644)) == -1) {
            glftpd_unlock();
            stringreply(550, 285, 0);
            /*reply(550, "Server Error: (SHMGET) Failed (check FAQ in docs for more info)"); */
            assert(0);
            dologout(0);
        }
#ifdef LINUX
        shmctl(shmid, SHM_LOCK, NULL);
#endif
        if ((online = (struct ONLINE *) shmat(shmid, NULL, 0)) == (struct ONLINE *) -1) {
            int err = errno;
            online = NULL;
            glftpd_unlock();
            if (err == EINVAL || err == EIDRM)
                continue;
            stringreply(550, 286, 0);
            /*reply(550, "Server Error: (SHMAT) Failed!"); */
            assert(0);
            dologout(0);
        }

        if ((shmextid = shmget(key_ext, (int) (sizeof(struct ONLINE_EXT) * max_users), IPC_CREAT | 0644)) == -1) {
            shmdt(online);
            online = NULL;
            glftpd_unlock();
            stringreply(550, 285, 0);
            /*reply(550, "Server Error: (SHMGET) Failed (check FAQ in docs for more info)"); */
            assert(0);
            dologout(0);
        }
#ifdef LINUX
        shmctl(shmextid, SHM_LOCK, NULL);
#endif
        if ((online_ext = (struct ONLINE_EXT *) shmat(shmextid, NULL, 0)) == (struct ONLINE_EXT *) -1) {
            int err = errno;
            online_ext = NULL;
            shmdt(online);
            online = NULL;
            glftpd_unlock();
            if (err == EINVAL || err == EIDRM)
                continue;
            stringreply(550, 286, 0);
            /*reply(550, "Server Error: (SHMAT) Failed!"); */
            assert(0);
            dologout(0);
        }
        break;
    }
    if (!is_glftpd_locked() || online == NULL || online_ext == NULL) {
        errorlog("init_shm() failed after IPC retries");
        stringreply(550, 285, 0);
        dologout(0);
    }
    //init shm for dirlog_cache
    //1. see if it exists
    shmid_dirlog = shmget(dirlog_key, sizeof(dirlog_cache), 0);
    if (shmid_dirlog == -1) {
        //doesnt exist, create it
        shmid_dirlog = shmget(dirlog_key, sizeof(dirlog_cache), IPC_CREAT | IPC_EXCL | 0644);
        if (shmid_dirlog == -1) {
            glftpd_unlock();
            stringreply(550, 285, 0);
            /*reply(550, "Server Error: (SHMGET) Failed (check FAQ in docs for more info)"); */
            assert(0);
            dologout(0);
        }

        if ((shm_dirlog_cache = (dirlog_cache *) shmat(shmid_dirlog, NULL, 0)) == (dirlog_cache *) - 1) {
            glftpd_unlock();
            stringreply(550, 286, 0);
            /*reply(550, "Server Error: (SHMAT) Failed!"); */
            assert(0);
            dologout(0);
        }
        last_dirlog_filesize = &shm_dirlog_cache->last_filesize;
        init_dirlog_cache();
    } else {
        if ((shm_dirlog_cache = (dirlog_cache *) shmat(shmid_dirlog, NULL, 0)) == (dirlog_cache *) - 1) {
            glftpd_unlock();
            stringreply(550, 286, 0);
            /*reply(550, "Server Error: (SHMAT) Failed!"); */
            assert(0);
            dologout(0);
        }
        last_dirlog_filesize = &shm_dirlog_cache->last_filesize;
    }

    for (i = 0; i < max_users; i++) {
        if (online[i].procid != 0 && kill(online[i].procid, 0) == 0)
            continue;
        memcpy(&online[i], &ptr, sizeof(struct ONLINE));
        memcpy(&online_ext[i], &ptr_ext, sizeof(struct ONLINE_EXT));
        PID = i;                /* Unique Process ID */
        glftpd_unlock();
        return 0;               /* Success! */
    }

    glftpd_unlock();
    show_text(550, "sitefull");
    reply(550, "%s", "");
    dologout(0);
    return 1;
}

void clear_pid(void)
{
    struct shmid_ds ipcbuf;
    int got_lock;
    int removed_shm = 0;

    if (PID < 0)
        return;

    got_lock = (glftpd_lock_try() == 0);
    if (online != NULL && online[PID].procid == (int32_t) getpid()) {
        memset(&online[PID], 0, sizeof(struct ONLINE));
        if (online_ext != NULL)
            memset(&online_ext[PID], 0, sizeof(struct ONLINE_EXT));
    }

    /* Check shm_nattch and mark segments for removal while still holding
     * the semaphore so concurrent logins/logouts cannot race teardown (P6). */
    if (got_lock) {
        if (shmctl(shmid, IPC_STAT, &ipcbuf) != -1 && ipcbuf.shm_nattch == 1) {
            if (shmctl(shmid, IPC_RMID, 0) != -1)
                removed_shm = 1;
        }
        if (shmctl(shmextid, IPC_STAT, &ipcbuf) != -1 && ipcbuf.shm_nattch == 1) {
            (void) shmctl(shmextid, IPC_RMID, 0);
        }
    }

    if (online != NULL) {
        shmdt(online);
        online = NULL;
    }
    if (online_ext != NULL) {
        shmdt(online_ext);
        online_ext = NULL;
    }
    PID = -1;

    if (got_lock) {
        if (removed_shm) {
            gl_locked = 0;
            destroy_semlock();
        } else {
            glftpd_unlock();
        }
    }
}

int users_online(int hide)
{
    register int i, num, showhidden;

    showhidden = has_access("-showhiddenusers", 1, 0, NULL);

    for (num = 0, i = 0; i < max_users; i++) {
        if (online[i].procid == 0)
            continue;
        if (hide) {
            int me = 0;
            if (getpid() == online[i].procid)
                me = 1;
            if (!me && !showhidden && rights_check("hideinwho", online[i].currentdir, 2))
                continue;
            if (!me && !showhidden && !invaliduser(online[i].username, 0) && !load_userfile(online[i].username) && has_access_ug("hideuser", 1, 0, NULL))
                continue;
        }
        num++;
    }
    return (num);
}

int dokill(int msgcode, char *args)
{
    long pidtokill;
    uid_t oldid = geteuid();
    register int i;

    pidtokill = atol(args);

    for (i = 0; i < max_users; i++) {
        if (online[i].procid == 0)
            continue;
        if (online[i].procid == pidtokill) {
            /* mirror killuser()'s siteop/master protection (pids.c:834-848):
               uf is the caller (login-time), ug is the target loaded here. */
            if (!invaliduser(online[i].username, 0) && !load_userfile(online[i].username)
                && strcmp(uf.name, ug.name) && has_type(ug.flags, _SITEOP_)) {
                int ismaster = 0;
                struct aclmember *entry = NULL;
                int mi;
                if (getaclentry("master", &entry) && ARG0 != NULL) {
                    for (mi = 0; entry->arg[mi]; mi++) {
                        if (strcmp(entry->arg[mi], uf.name) == 0)
                            ismaster++;
                    }
                }
                if (!ismaster || !has_type(uf.flags, _SITEOP_)) {
                    stringreply(msgcode, 294, 0);
                    /*reply(msgcode, "Cannot kick a SITEOP."); */
                    return 1;
                }
            }
            delay_signaling();
            seteuid(0);
            stringreply(msgcode, 287, 0, online[i].procid, online[i].username);
            /*reply(msgcode, "!HPID !C%ld !H(!C%.23s!H) killed.!0", online[i].procid, online[i].username); */
            sysoplog("'%.23s' killed PID %d (%.23s).", uf.name, online[i].procid, online[i].username);
            kill(online[i].procid, SIGTERM);
            memset(&online[i], 0, sizeof(struct ONLINE));
            memset(&online_ext[i], 0, sizeof(struct ONLINE_EXT));
            seteuid(oldid);
            enable_signaling();
            break;
        }
    }
    lreply(msgcode, "%s", "");
    if (i == max_users) {
        stringreply(msgcode, 288, 0, pidtokill);
        /*reply(msgcode, "!C%ld!h: !BInvalid PiD.!0", pidtokill); */
        return 1;
    }
    return 0;
}

int howmanygrp(gid_t which)
{
    register int i, num;

    for (num = 0, i = 0; i < max_users; i++) {
        if (online[i].procid == 0)
            continue;
        if (online[i].groupid == (int) which)
            num++;
    }
    return (num);
}

int howmanytimes(char *which)
{
    register int i, num;

    for (num = 0, i = 0; i < max_users; i++) {
        if (online[i].procid == 0)
            continue;
        if (!strcmp(online[i].username, which))
            num++;
    }
    return (num);
}

int check_simul(char *name, int num)
{
    int i, count = 0;

    for (i = 0; i < max_users; i++) {
        if (online[i].procid == 0)
            continue;
        if (strcmp(name, online[i].username) == 0) {
            if (online_ext != NULL && online_ext[i].remoteip[0] != '\0' && remoteip[0] != '\0') {
                if (strcmp(online_ext[i].remoteip, remoteip) == 0)
                    count++;
            } else {
                const char *at = strrchr(online[i].host, '@');
                if (at != NULL && strcmp(at + 1, remotehost) == 0)
                    count++;
            }
        }
    }
    if (count >= num)
        return 1;
    return 0;
}

int check_simul_xfers(char *name, int num, char type)
{
    int i, count = 0;

    if (num == 0)
        return 1;               /* deny */

    for (i = 0; i < max_users; i++) {
        /* don't count our own session in case shared memory doesn't reflect our
         * real action. */
        if (i == PID)
            continue;

        if (name && strcmp(name, online[i].username) != 0)
            continue;
        if (type == 1) {        /* user uploading */
            if ((!strncasecmp(online[i].status, "STOR", 4) || !strncasecmp(online[i].status, "APPE", 4)) && online[i].bytes_xfer != 0)
                count++;
        } else {                /* user downloading */
            if (!strncasecmp(online[i].status, "RETR", 4) && online[i].bytes_xfer != 0)
                count++;
        }
    }
    if (count >= num)
        return 1;

    return 0;
}

void display_time(void)
{
    time_t utctime = time(NULL) + zonecorr;
    time_t temptime;
    time_t difftime;
    char cbuf[32];

    stringreply(200, 289, 1);
    /*lreply(200, "!D!5+------------------------------------------------------------+!0"); */
    stringreply(200, 290, 1, ctime_r(&utctime, cbuf) ? trim(cbuf) : "Unknown");
    /*lreply(200, "!D!5|!G!5Current time: %-46s!D!5|!0", trim(ctime(&utctime))); */
    stringreply(200, 291, 1, ctime_r(&logintime, cbuf) ? trim(cbuf) : "Unknown");
    /*lreply(200, "!D!5|!G!5Logged on at: %-46s!D!5|!0", trim(ctime(&logintime))); */
    (void) hms_format(logintime);
    stringreply(200, 292, 1, trim(dhmbuf));
    /*lreply(200, "!D!5|!G!5Time Online : %-46s!D!5|!0", trim(dhmbuf)); */

    difftime = weekstart();
    difftime += (time_t) 604800;
    temptime = difftime - utctime;
    temptime = utctime - temptime;
    ll_hms_format(temptime);
    stringreply(200, 293, 1, trim(lldhmbuf));
    /*lreply(200, "!D!5|                                                            |!0
       \n!D!5|!G!5Weekly stats reset in : %-36s!D!5|!0", trim(lldhmbuf)); */
    stringreply(200, 289, 1);
    /*lreply(200, "!D!5+------------------------------------------------------------+!0"); */
    stringreply(200, 7, 0);
    /*reply(200, "!HCommand Successful.!0"); */
}

void pid_hms_format(time_t testtime)
{
    time_t timenow = time(NULL) + zonecorr;
    time_t difftime;

    int hours = 0;
    int minutes = 0;
    difftime = timenow - testtime;
    if (difftime < 0)
        difftime = 0;
    while (difftime >= (time_t) 3600) {
        difftime -= (time_t) 3600;
        hours++;
    }
    while (difftime >= (time_t) 60) {
        difftime -= (time_t) 60;
        minutes++;
    }
    if (hours != 0)
        snprintf(hmsbuf, sizeof(hmsbuf), "%02d:%02d:%02d", hours, minutes % 60, (int) difftime);
    else
        snprintf(hmsbuf, sizeof(hmsbuf), "   %02d:%02d", minutes, (int) difftime);
}

void resolve_global_rate(const char *path, int direction, struct xfer_rate_limit *out)
{
    struct aclmember *entry = NULL;

    out->global_rate = 0U;
    out->pathmask[0] = '\0';

    /* Check for a global rate */
    while (getaclentry("speed_limit", &entry) && ARG0) {
        if (ARG3 && !has_access("speed_limit", 1, 3, entry))
            continue;
        if (compare(ARG0, (char *) path, 0)) {
            if (direction && ARG1)
                out->global_rate = atol(ARG1);  /* Download Limit */
            else if (ARG2)
                out->global_rate = atol(ARG2);  /* Upload Limit */
            if (out->global_rate > 0)
                gl_trunc_strcpy(out->pathmask, ARG0, sizeof(out->pathmask));
            break;
        }
    }
}

unsigned long get_global_rate(char *path, int direction)
{
    struct xfer_rate_limit rl;

    resolve_global_rate(path, direction, &rl);
    return rl.global_rate;
}

void check_rate_resolved(const struct xfer_rate_limit *rl, unsigned long user_rate, int direction)
{
    unsigned long global_rate = rl ? rl->global_rate : 0U;
    struct timeval tstop;

    /* No use and no global rate have been set */
    if (!global_rate && !user_rate)
        return;

    /* Get the stop time to calculate the speed with */
    gettimeofday(&tstop, (struct timezone *) 0);

    if (!global_rate && user_rate) {    /* Only an individual limit is set, so just process ourselves */
        register unsigned long should_usecs = 0U, used_usecs = 0U;

        /* We did less than 1 kb, no need to check the speed */
        if (online[PID].bytes_txfer < 1024)
            return;

        /* Calculate the user's usecs */
        used_usecs = ((tstop.tv_sec - online[PID].txfer.tv_sec) * 1000000) + (tstop.tv_usec - online[PID].txfer.tv_usec);
        if (used_usecs < 1000)
            used_usecs = 1000;
        should_usecs = (unsigned long) (((float) online[PID].bytes_txfer / (float) user_rate) * 1000000.0);

        /* Check if we took less time than we should of, ifso sleep the remainer */
        if (should_usecs > used_usecs)
            usleep(should_usecs - used_usecs);

        /* Check if the temp speed buf is more than a second, ifso reset */
        if (used_usecs > 1000000) {
            {
                struct timeval tmp;
                gettimeofday(&tmp, (struct timezone *) 0);
                tmTO32(&online[PID].txfer, &tmp);
            }

            online[PID].bytes_txfer = (unsigned long long) 0;
        }

        return;
    } else {                    /* There is a global rate, and possibly a user rate too */
        register int i, found = 0;
        unsigned long should_usecs = 0U, should_global_usecs = 0U, used_usecs = 0U;
        register unsigned long total_usecs = 0U, total_bytes = 0U;

        for (i = 0; i < max_users; i++) {
            /* The user did less than 1 kb, no need to check .. or if its init something went bad */
            if (online[i].bytes_txfer < 1024 || online[i].procid == 0)
                continue;
            /* Check if its the right direction we are counting */
            if (direction) {
                if (strncasecmp(online[i].status, "RETR", 4))
                    continue;
            } else {
                if (!strncasecmp(online[i].status, "RETR", 4))
                    continue;
            }

            /* Calc the usecs/bytes for the logged in user */
            if (i == PID) {
                used_usecs = ((tstop.tv_sec - online[PID].txfer.tv_sec) * 1000000) + (tstop.tv_usec - online[PID].txfer.tv_usec);
                if (used_usecs < 1000)
                    used_usecs = 1000;
                /* Only calc the should_be if there is a user_rate (division by zero) */
                if (user_rate)
                    should_usecs = (unsigned long) (((float) online[PID].bytes_txfer / (float) user_rate) * 1000000.0);
            }
            /* Check if the path matches, ifso, add to the total */
            if (rl->pathmask[0] != '\0' && compare((char *) rl->pathmask, online[i].currentdir, 0)) {
                total_usecs += ((tstop.tv_sec - online[i].txfer.tv_sec) * 1000000) + (tstop.tv_usec - online[i].txfer.tv_usec);
                total_bytes += online[i].bytes_txfer;
                if (total_usecs < 1000)
                    total_usecs = 1000;
                found++;
            }
        }
        should_global_usecs = (unsigned long) (((float) total_bytes / (float) global_rate) * 1000000.0);

        if (user_rate) {        /* A user limit has been set */
            /* Check for a personal limit, ifso sleep to fix it and count it to the done usecs */
            if (should_usecs > used_usecs) {
                usleep(should_usecs - used_usecs);
                total_usecs += (should_usecs - used_usecs);
                used_usecs = should_usecs;
            }
        }

        if (found > 0) {
            /* Calc the number of usecs for the curret user on a global rate base */
            should_usecs = (unsigned long) (((float) online[PID].bytes_txfer / ((float) global_rate / (float) found)) * 1000000.0);

            /* Did we use less time than required globally? */
            if (total_usecs <= should_global_usecs) {
                /* Are we using less usecs than we should? */
                if (should_usecs > used_usecs)
                    usleep(should_usecs - used_usecs);
            }
        }

        /* Check if the temp speed buf is more than a second, ifso reset */
        if (used_usecs > 1000000) {
            {
                struct timeval tmp;
                gettimeofday(&tmp, (struct timezone *) 0);
                tmTO32(&online[PID].txfer, &tmp);
            }

            online[PID].bytes_txfer = (unsigned long long) 0;
        }
    }
    return;
}

void check_rate(char *path, unsigned long user_rate, int direction)
{
    struct xfer_rate_limit rl;

    resolve_global_rate(path, direction, &rl);
    check_rate_resolved(&rl, user_rate, direction);
}

void who(int msgcode, int mode)
{
    int hidden, i, showhidden;
    char filename[13], actionbuf[35], work_buff[255], *ptr;
    struct gl_group *grp;
    struct aclcookie *cookie = NULL;
    double speed, total_uspeed, total_dspeed;

    showhidden = has_access("-showhiddenusers", 1, 0, NULL);

    total_uspeed = 0;
    total_dspeed = 0;

    gl_trunc_sprintf(cc.cookie_temp8, 20, "%-.1f%s", calc_display_val((unsigned long long) total_uspeed, speedindex), speedunits[speedindex]);
    gl_trunc_sprintf(cc.cookie_temp9, 20, "%-.1f%s", calc_display_val((unsigned long long) total_dspeed, speedindex), speedunits[speedindex]);

    if (mode == 1)
        show_text(200, "who.head");
    if (mode == 0)
        show_text(200, "swho.head");
    for (i = 0; i < max_users; i++) {
        int me = 0;
        speed = 0;
        if (online[i].procid == 0)
            continue;
        hidden = 0;
        if (getpid() == online[i].procid)
            me = 1;
        if (!me && !showhidden && rights_check("hideinwho", online[i].currentdir, 2))
            continue;
        if (!me && !showhidden && !invaliduser(online[i].username, 0) && !load_userfile(online[i].username) && has_access_ug("hideuser", 1, 0, NULL))
            ++hidden;
        gl_trunc_sprintf(actionbuf, 18, "\%s", online[i].status);
        trim(actionbuf);

        if ((!hidden) || (me)) {
            online_login = online[i].login_time;
            online_idle = online[i].tstart.tv_sec;
            online_idle += zonecorr;
            online_xfer = online[i].txfer.tv_sec;

            if ((grp = (struct gl_group *) getgroupid(online[i].groupid)))
                gl_auto_check_strcpy(cc.cookie_temp7, grp->gr_name, sizeof(cc.cookie_temp7));
            else
                sprintf(cc.cookie_temp7, "%d", online[i].groupid);

            gl_auto_check_strcpy(cc.cookie_temp5, online[i].username, sizeof(cc.cookie_temp5));
            gl_trunc_strcpy(cc.cookie_temp3, online[i].host, sizeof(cc.cookie_temp3));
            gl_trunc_strcpy(cc.cookie_temp1, online[i].currentdir, sizeof(cc.cookie_temp1));
            gl_auto_check_strcpy(cc.cookie_temp4, online[i].tagline, sizeof(cc.cookie_temp4));
            sprintf(cc.cookie_temp6, "%d", online[i].procid);

            if (online[i].ssl_flag == 2)
                gl_auto_strcpy(cc.cookie_temp10, "ctrl&data");
            else if (online[i].ssl_flag == 1)
                gl_auto_strcpy(cc.cookie_temp10, "ctrl");
            else
                gl_auto_strcpy(cc.cookie_temp10, "none");

            memset(filename, '\0', sizeof(filename));
            ptr = NULL;
            if ((!strncasecmp(online[i].status, "STOR", 4) || !strncasecmp(online[i].status, "APPE", 4)) && online[i].bytes_xfer != 0) {
                if ((ptr = strrchr(online[i].status + 5, '/')) != NULL)
                    /* downloading /path/to/file.zip */
                    gl_trunc_strcpy(filename, ++ptr, sizeof(filename));
                else
                    gl_trunc_strcpy(filename, online[i].status + 5, sizeof(filename));
                trim(filename);
                speed = (double) calc_time(i);
                total_uspeed += speed;
                gl_trunc_sprintf(cc.cookie_temp2, 40, "UL: %-12.12s at %-.1f%s", filename, calc_display_val((unsigned long long) speed, speedindex),
                                 speedunits[speedindex]);
                gl_trunc_sprintf(cc.cookie_temp8, 20, "%-.1f%s", calc_display_val((unsigned long long) total_uspeed, speedindex), speedunits[speedindex]);
            } else if (strncasecmp(online[i].status, "RETR", 4) == 0 && online[i].bytes_xfer != 0) {
                if ((ptr = strrchr(online[i].status + 5, '/')) != NULL)
                    /* downloading /path/to/file.zip */
                    gl_trunc_strcpy(filename, ++ptr, sizeof(filename));
                else
                    gl_trunc_strcpy(filename, online[i].status + 5, sizeof(filename));
                trim(filename);
                speed = (double) calc_time(i);
                total_dspeed += speed;
                gl_trunc_sprintf(cc.cookie_temp2, 40, "DL: %-12.12s at %-.1f%s", filename, calc_display_val((unsigned long long) speed, speedindex),
                                 speedunits[speedindex]);
                gl_trunc_sprintf(cc.cookie_temp9, 20, "%-.1f%s", calc_display_val((unsigned long long) total_dspeed, speedindex), speedunits[speedindex]);
            } else if ((time(NULL) - online[i].tstart.tv_sec) > 5) {
                /* 5 second idle threshold */
                hms_format(online[i].tstart.tv_sec + zonecorr);
                trim(dhmbuf);
                sprintf(cc.cookie_temp2, "IDLE for %-s", dhmbuf);
            } else if (mode == 1 && strncasecmp(online[i].status, "PORT", 4)
                       == 0)    /* hide port commands from site who (to hide IP) */
                strcpy(cc.cookie_temp2, "PORT");
            else {
                gl_auto_check_strcpy(cc.cookie_temp2, actionbuf, sizeof(cc.cookie_temp2));
            }
            if (mode) {         /* who display */
                while (getacookie("who.body", &cookie) && COOKIE[0]) {
                    cookiefmt(msgcode, COOKIE, work_buff, sizeof(work_buff), NULL);
                    lreply(msgcode, "%s", work_buff);
                }
            } else {            /* swho display */
                while (getacookie("swho.body", &cookie) && COOKIE[0]) {
                    cookiefmt(msgcode, COOKIE, work_buff, sizeof(work_buff), NULL);
                    lreply(msgcode, "%s", work_buff);
                }
            }                   /* else */
        }                       /* if not hiddden block */
    }                           /* for loop */
    if (mode == 1)
        show_text(200, "who.foot");
    if (mode == 0)
        show_text(200, "swho.foot");
    return;
}


int killuser(int msgcode, char *args)
{
    int i, me = 0, found = 0;
    uid_t oldid = geteuid();
    char *tokptr, usertokill[24];

    tokptr = strtok(args, " ");
    if (tokptr)
        gl_trunc_strcpy(usertokill, tokptr, sizeof(usertokill));
    else {                      /* i don't think else is possible here */
        stringreply(msgcode, 597, 0);
        /*reply(msgcode, "!GInvalid Entry!0"); */
        return 1;
    }

    if (invaliduser(usertokill, 0) || load_userfile(usertokill)) {
        stringreply(msgcode, 370, 0, usertokill);
        /*reply(msgcode, "!HError loading userfile for %s!0", usertokill); */
        return 1;
    }
    if (strcmp(uf.name, ug.name) && has_type(ug.flags, _SITEOP_)) {
        int ismaster = 0;
        struct aclmember *entry = NULL;
        if (getaclentry("master", &entry) && ARG0 != NULL) {
            for (i = 0; entry->arg[i]; i++) {
                if (strcmp(entry->arg[i], uf.name) == 0)
                    ismaster++;
            }
        }
        if (!ismaster || !has_type(uf.flags, _SITEOP_)) {
            stringreply(msgcode, 294, 0);
            /*reply(msgcode, "Cannot kick a SITEOP."); */
            return 1;
        }
    }

    for (i = 0; i < max_users; i++) {
        if (online[i].procid == 0) {
            continue;
        }
        me = 0;

        if (getpid() == online[i].procid)
            me = 1;
        if (!strcmp(online[i].username, usertokill) && !me) {
            found++;
            delay_signaling();
            seteuid(0);
            sysoplog("'%.23s' killed PID %d (%.23s).", uf.name, online[i].procid, online[i].username);
            kill(online[i].procid, SIGTERM);
            memset(&online[i], 0, sizeof(struct ONLINE));
            memset(&online_ext[i], 0, sizeof(struct ONLINE_EXT));
            seteuid(oldid);
            enable_signaling();
        }
    }
    if (found > 0)
        stringreply(msgcode, 295, 0, found, (found > 1) ? "s" : "");
    /*reply(msgcode, "!GKilled %d connection%s.!0", found, (found > 1) ? "s" : ""); */
    else {
        stringreply(msgcode, 296, 0);
        /*reply(msgcode, "!GUser Not Found!0"); */
        return 1;
    }

    return 0;
}

void killghost(int msgcode, char *usertokill)
{
    uid_t oldid = geteuid();
    int i, found = 0, ghost = -1;
    time_t idle = time(NULL);
    pid_t mypid = getpid();

    for (i = 0; i < max_users; i++) {
        if (online[i].procid == 0 || online[i].procid == mypid)
            continue;
        if (!strcmp(online[i].username, usertokill)) {
            found++;
            if (online[i].tstart.tv_sec < idle) {       /* older than last found */
                ghost = i;
                idle = online[i].tstart.tv_sec;
            }
        }
    }
    if (ghost >= 0) {
        delay_signaling();
        seteuid(0);
        kill(online[ghost].procid, SIGTERM);
        loginlog("'%.23s' killed a ghost with PID %d.", uf.name, online[ghost].procid);
        memset(&online[ghost], 0, sizeof(struct ONLINE));
        memset(&online_ext[ghost], 0, sizeof(struct ONLINE_EXT));
        seteuid(oldid);
        enable_signaling();
        stringreply(msgcode, 297, 1, time(NULL) - idle, found, (found > 1) ? "s" : "");
        /*lreply(msgcode, "!GKilled 1 (idle %d sec) out of %d connection%s.!0", time(NULL) - idle, found, (found > 1) ? "s" : ""); */
    } else
        stringreply(msgcode, 298, 1);
    /*lreply(msgcode, "!GNo dead connections found.!0"); */
    return;
}
