struct dirlog {
        ushort status;     /* 0 = NEWDIR, 1 = NUKE, 2 = UNNUKE, 3 = DELETED */
        time_t uptime;
        ushort uploader;
        ushort group;
        ushort files;
        unsigned long long bytes;
        char dirname[255];
        struct dirlog *nxt;
        struct dirlog *prv;
};
