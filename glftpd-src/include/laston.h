struct lastonlog {
    char uname[24];		/* username */
    char gname[24];		/* groupname */
    char tagline[64];		/* users tagline */
    time_t logon;		/* users logon time */
    time_t logoff;		/* users logoff time */
    unsigned long long upload;	/* bytes uploaded */
    unsigned long long download;	/* bytes downloaded */
    char stats[7];		/* what did the user do ? */
};
