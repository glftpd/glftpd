struct gl_group {
    char *gr_name;
    char *gr_passwd;
    gid_t gr_gid;
    int gr_slots;
};

struct gr_file_entry {
    char *grf_line;
    int grf_changed;
    struct gl_group *grf_entry;
    struct gr_file_entry *grf_next;
};
