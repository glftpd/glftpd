int display_num = 10;   /* Default number of lines to display in listing */

struct GROUP {
        char name[ 24 ];
	char passwd[30];
        unsigned int members;
        unsigned int files_up;
        unsigned long long bytes_up;
        unsigned int files_up_wk;
        unsigned long long bytes_up_wk;
        unsigned int files_down;
        unsigned long long bytes_down;
        unsigned int files_down_wk;
        unsigned long long bytes_down_wk;
};

struct gnode {
   struct GROUP group;
   char status;
   struct gnode *next;
};

struct USER {
   char username[ 24 ];              /* The username associated */
   char tagline[ 64 ];               /* User's tagline */
   unsigned long long bytes_up;      /* Total # bytes uploaded */
   unsigned long long bytes_down;    /* Total # bytes downloaded */
   unsigned int transfers;           /* Total # transfers (up or down) */
   unsigned int uploads;             /* Number of uploads this user */
   unsigned int downloads;           /* Number of downloads this user */
   time_t total_uptime;              /* Total time spend uploading */
   time_t total_downtime;            /* Total time spent downloading */
   time_t total_time;                /* Total time spend xferring */
   float upspeed;                    /* Average upload speed */
   float downspeed;                  /* Average download speed */
   unsigned int times_nuked;         /* Number of times User was nuked */
   unsigned long long bytes_nuked;   /* Total megs nuked from user */
   char group_user[ 15 ];            /* Groups this user belongs to */
};

struct unode {
   struct USER user;
   char status;
   struct unode *next;
};
