struct dirlog {
    ushort status;		/* 0 = NEWDIR, 1 = NUKE, 2 = UNNUKE, 3 = DELETED */
    time_t uptime;
    ushort uploader;
    ushort group;
    ushort files;
    unsigned long long bytes;
    char dirname[255];
    struct dirlog *nxt;
    struct dirlog *prv;
};

void init_dirlog_cache();
void destroy_dirlog_cache();
void botscript_exec(const char *type, const char *arg);
void logdir(char *logdir);
void dirlog_update(char *dirpath, unsigned long long bytes, int mode);
void dirlog_edit(char *dirpath, char *newpath, int update);


//#define DEBUG_DIRLOG_CACHE
