#include <config.h>
#include <sys/param.h>
#include <extensions.h>
#include <online.h>
#include <userfile.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <time.h>
#ifdef HAVE_SYSMACROS
#include <sys/sysmacros.h>
#endif
#include <stdio.h>
#include <dirent.h>
#include <termios.h>
#include <errno.h>
#include <ctype.h>
#include <string.h>
#include <stdarg.h>

#include "headers.h"
#include "tlsutil.h"


/* Get or fake the disk device blocksize.
   Usually defined by sys/param.h (if at all).  */
#ifndef DEV_BSIZE
#ifdef BSIZE
#define DEV_BSIZE BSIZE
#else                           /* !BSIZE */
#define DEV_BSIZE 4096
#endif                          /* !BSIZE */
#endif                          /* !DEV_BSIZE */

/* Extract or fake data from a `struct stat'.
   ST_BLKSIZE: Optimal I/O blocksize for the file, in bytes.
   ST_NBLOCKS: Number of 512-byte blocks in the file
   (including indirect blocks). */
#ifndef HAVE_ST_BLOCKS
#define ST_BLKSIZE(statbuf) DEV_BSIZE
#if defined(_POSIX_SOURCE) || !defined(BSIZE)   /* fileblocks.c uses BSIZE.  */
#define ST_NBLOCKS(statbuf) (((statbuf).st_size + 512 - 1) / 512)
#else                           /* !_POSIX_SOURCE && BSIZE */
#define ST_NBLOCKS(statbuf) (st_blocks ((statbuf).st_size))
#endif                          /* !_POSIX_SOURCE && BSIZE */
#else                           /* HAVE_ST_BLOCKS */
/* Some systems, like Sequents, return st_blksize of 0 on pipes. */
#define ST_BLKSIZE(statbuf) ((statbuf).st_blksize > 0 \
			       ? (statbuf).st_blksize : DEV_BSIZE)
#if defined(hpux) || defined(__hpux__) || defined(__hpux)
/* HP-UX counts st_blocks in 1024-byte units.
   This loses when mixing HP-UX and BSD filesystems with NFS.  */
#define ST_NBLOCKS(statbuf) ((statbuf).st_blocks * 2)
#else                           /* !hpux */
#if defined(_AIX) && defined(_I386)
/* AIX PS/2 counts st_blocks in 4K units.  */
#define ST_NBLOCKS(statbuf) ((statbuf).st_blocks * 8)
#else                           /* not AIX PS/2 */
#if defined(_CRAY)
#define ST_NBLOCKS(statbuf) ((statbuf).st_blocks * ST_BLKSIZE(statbuf)/512)
#else                           /* not AIX PS/2 nor CRAY */
#define ST_NBLOCKS(statbuf) ((statbuf).st_blocks)
#endif                          /* not _CRAY */
#endif                          /* not AIX PS/2 */
#endif                          /* !hpux */
#endif                          /* HAVE_ST_BLOCKS */


/* Convert B 512-byte blocks to kilobytes if K is nonzero,
   otherwise return it unchanged. */
#define convert_blocks(b, k) ((k) ? ((b) + 1) / 2 : (b))
#define STREQ(a,b) (strcmp((a), (b)) == 0)
#define S_IXUGO (S_IXUSR | S_IXGRP | S_IXOTH)
#define obstack_chunk_alloc malloc
#define obstack_chunk_free free
#ifndef INT_MAX
#define INT_MAX 2147483647
#endif
/* Return an int indicating the result of comparing two longs. */
#if (INT_MAX <= 65535)
#define longdiff(a, b) ((a) < (b) ? -1 : (a) > (b) ? 1 : 0)
#else
#define longdiff(a, b) ((a) - (b))
#endif

enum filetype {
    symbolic_link,
    directory,
    arg_directory,              /* Directory given as command line arg. */
    normal                      /* All others. */
};

/* `none' means don't mention the type of files.
   `all' means mention the types of all files.
   `not_programs' means do so except for executables.

   Controlled by -F and -p.  */

enum indicator_style {
    none,                       /* default */
    all,                        /* -F */
    not_programs                /* -p */
};

static enum indicator_style indicator_style;

struct fileinfo {
    /* The file name. */
    char *name;
    struct stat stat;
    /* For symbolic link, name of the file linked to, otherwise zero. */
    char *linkname;
    /* For symbolic link and long listing, st_mode of file linked to, otherwise
       zero. */
    unsigned int linkmode;
    /* For symbolic link and color printing, 1 if linked-to file
       exists, otherwise 0.  */
    int linkok;
    enum filetype filetype;
};
/*
struct LsCache
  {
    char pathname[255];
    int	hits;
    int blocks;
    int blk_size_size;
    int files_index;
    time_t modtime;
    struct fileinfo *files;
  };
 */

#define LEN_STR_PAIR(s) sizeof (s) - 1, s

/* Null is a valid character in a color indicator (think about Epson
   printers, for example) so we have to use a length/buffer string
   type.  */

struct bin_str {
    unsigned int len;           /* Number of bytes */
    char *string;               /* Pointer to the same */
};

static int file_interesting(const struct dirent *next);
static char *make_link_path(const char *path, const char *linkname);
static int compare_atime(const struct fileinfo *file1, const struct fileinfo *file2);
static int rev_cmp_atime(const struct fileinfo *file2, const struct fileinfo *file1);
static int compare_ctime(const struct fileinfo *file1, const struct fileinfo *file2);
static int rev_cmp_ctime(const struct fileinfo *file2, const struct fileinfo *file1);
static int compare_mtime(const struct fileinfo *file1, const struct fileinfo *file2);
static int rev_cmp_mtime(const struct fileinfo *file2, const struct fileinfo *file1);
static int compare_size(const struct fileinfo *file1, const struct fileinfo *file2);
static int rev_cmp_size(const struct fileinfo *file2, const struct fileinfo *file1);
static int compare_name(const struct fileinfo *file1, const struct fileinfo *file2);
static int rev_cmp_name(const struct fileinfo *file2, const struct fileinfo *file1);
static int compare_extension(const struct fileinfo *file1, const struct fileinfo *file2);
static int rev_cmp_extension(const struct fileinfo *file2, const struct fileinfo *file1);
static char *decode_switches(char *p);
static int gobble_file(const char *name, int explicit_arg, const char *dirname, int dfd, const struct dir_acl_filter *filter);
static int is_not_dot_or_dotdot(const char *name);
static void print_color_indicator(CONN * ls_conn, const char *name, unsigned int mode, int linkok);
static void put_indicator(CONN * ls_conn, const struct bin_str *ind);
//void attach(char *dest, const char *dirname, const char *name);
static void clear_files(void);
static void print_many_per_line(CONN * ls_conn);
static void extract_dirs_from_files(const char *dirname, int recursive);
static void get_link_name(int dfd, const char *name, const char *filename, struct fileinfo *f);
static void print_current_files(CONN * ls_conn, const char *where);
static void print_dir(CONN * ls_conn, const char *name, const char *realname);
static void print_file_name_and_frills(CONN * ls_conn, const struct fileinfo *f);
static void print_long_format(CONN * ls_conn, const struct fileinfo *f, const char *where);
static void indent(CONN * ls_conn, int from, int to);
static void print_name_with_quoting(CONN * ls_conn, const char *p, unsigned int mode, int linkok);
static void prep_non_filename_text(CONN * ls_conn);
static void print_type_indicator(CONN * ls_conn, unsigned int mode);
static void queue_directory(const char *name, const char *realname);
static void sort_files(void);
static int use_dir_size_here(const char *currentdir);
static int is_hidden_user_or_group(const char *currentdir, uid_t * hide_user, gid_t * hide_group);


/*
static int lsCache(const char *name, time_t mtime);
static void lsCacheAdd(const char *path, time_t mtime, int blocks);
static void flushCache(int j);
#define CacheSize	10
static struct LsCache ls_cache[CacheSize];
static int Old_Cache;
*/
/* The table of files in the current directory:

   `files' points to a vector of `struct fileinfo', one per file.
   `nfiles' is the number of elements space has been allocated for.
   `files_index' is the number actually in use.  */

/* Address of block containing the files that are described.  */
static struct fileinfo *files;

static char use_dir_size2 = 0;

static char hidden_user_or_group = 0;
static uid_t hide_user = UID_T_UNKNOWN_C;
static gid_t hide_group = GID_T_UNKNOWN_C;

/* Length of block that `files' points to, measured in files.  */
static int nfiles;

/* Print using colors */
static int print_colors;

/* Index of first unused in `files'.  */
static int files_index;

/* The number of chars per hardware tab stop.  Setting this to zero
   inhibits the use of TAB characters for separating columns.  -T */
static int tabsize;

/* The line length to use for breaking lines in many-per-line format.
   Can be set with -w.  */

static int line_length;


/* Record of one pending directory waiting to be listed.  */
struct pending {
    char *name;
    /* If the directory is actually the file pointed to by a symbolic link we
       were told to list, `realname' will contain the name of the symbolic
       link, otherwise zero. */
    char *realname;
    struct pending *next;
};

static struct pending *pending_dirs;

/* Current time (seconds since 1970).  When we are printing a file's time,
   include the year if it is more than 6 months before this time.  */

static time_t current_time;

/* The number of digits to use for block sizes.
   4, or more if needed for bigger numbers.  */

static int block_size_size;

/* Option flags */
enum format {
    long_format,                /* -l */
    one_per_line,               /* -1 */
    many_per_line               /* -C */
};

static enum format format;

/* Type of time to print or sort by.  Controlled by -c and -u.  */

enum time_type {
    time_mtime,                 /* default */
    time_ctime,                 /* -c */
    time_atime                  /* -u */
};

static enum time_type time_type;

/* The file characteristic to sort by.  Controlled by -t, -S, -U, -X. */
enum sort_type {
    sort_none,                  /* -U */
    sort_name,                  /* default */
    sort_extension,             /* -X */
    sort_time,                  /* -t */
    sort_size                   /* -S */
};

static enum sort_type sort_type;

/* Direction of sort.
   0 means highest first if numeric,
   lowest first if alphabetic;
   these are the defaults.
   1 means the opposite order in each case.  -r  */
static int sort_reverse;

/* Nonzero means to NOT display group information.  -G  */
static int inhibit_group;

/* Nonzero means print the user and group id's as numbers rather
   than as names.  -n  */
static int numeric_users;

/* Nonzero means mention the size in 512 byte blocks of each file.  -s  */
static int print_block_size;

/* Nonzero means show file sizes in kilobytes instead of blocks
   (the size of which is system-dependent).  -k */

static int kilobyte_blocks;

/* Nonzero means use colors to mark types.  Also define the different
   colors as well as the stuff for the LS_COLORS environment variable.
   The LS_COLORS variable is now in a termcap-like format.  */
enum indicator_no {
    C_LEFT, C_RIGHT, C_END, C_NORM, C_FILE, C_DIR, C_LINK, C_FIFO, C_SOCK,
    C_BLK, C_CHR, C_MISSING, C_ORPHAN, C_EXEC
};

struct col_ext_type {
    struct bin_str ext;         /* The extension we're looking for */
    struct bin_str seq;         /* The sequence to output when we do */
    struct col_ext_type *next;  /* Next in list */
};

static struct bin_str color_indicator[] = {
    { LEN_STR_PAIR("\033[") },  /* lc: Left of color sequence */
    { LEN_STR_PAIR("m") },      /* rc: Right of color sequence */
    { 0, NULL },                /* ec: End color (replaces lc+no+rc) */
    { LEN_STR_PAIR("0") },      /* no: Normal */
    { LEN_STR_PAIR("0") },      /* fi: File: default */
    { LEN_STR_PAIR("01;34") },  /* di: Directory: bright blue */
    { LEN_STR_PAIR("01;36") },  /* ln: Symlink: bright cyan */
    { LEN_STR_PAIR("33") },     /* pi: Pipe: yellow/brown */
    { LEN_STR_PAIR("01;35") },  /* so: Socket: bright magenta */
    { LEN_STR_PAIR("01;33") },  /* bd: Block device: bright yellow */
    { LEN_STR_PAIR("01;33") },  /* cd: Char device: bright yellow */
    { 0, NULL },                /* mi: Missing file: undefined */
    { LEN_STR_PAIR("01;31") },  /* or: Orphanned symlink */
    { LEN_STR_PAIR("01;32") }   /* ex: Executable: bright green */
};

/* FIXME: comment  */
struct col_ext_type *col_ext_list = NULL;

/* Buffer for color sequences 
static char *color_buf; */

/* Nonzero means when a symbolic link is found, display info on
   the file linked to.  -L  */
static int trace_links;

/* Nonzero means when a directory is found, display info on its
   contents.  -R  */
static int trace_dirs;

/* Nonzero means when an argument is a directory name, display info
   on it itself.  -d  */
static int immediate_dirs;

/* Nonzero means don't omit files whose names start with `.'.  -A */
static int all_files;

/* Nonzero means don't omit files `.' and `..'
   This flag implies `all_files'.  -a  */
static int really_all_files;

/* Nonzero means print each directory name before listing it. */
static int print_dir_name;

/* If nonzero, the file listing format requires that stat be called on
   each file. */
static int format_needs_stat;

/* The exit status to use if we don't get any fatal errors. */
static int exit_status;

int ls(CONN *ls_conn, char *cmd, int nls)
{
    register struct pending *thispend;
    char full_path[MAXPATHLEN];
    char *file = NULL;
    exit_status = 0;
    print_dir_name = 1;
    pending_dirs = 0;
    current_time = time((time_t *) 0);

    if (nls) {
        print_colors = 0;
        format = one_per_line;
    } else {
        if (color_mode)
            print_colors = usecolor;
        else
            print_colors = 0;
        format = long_format;
    }

    /* initialize all switches to default settings */
    time_type = time_mtime;
    sort_type = sort_name;
    sort_reverse = 0;
    numeric_users = 0;
    print_block_size = 0;
    trace_links = 0;
    trace_dirs = 0;
    immediate_dirs = 0;
    inhibit_group = 0;
    all_files = 0;
    really_all_files = 0;
    indicator_style = none;
    line_length = 80;
    tabsize = 8;


    if (switches[0] != 0)
        decode_switches(switches);

    file = decode_switches(cmd);

    if (print_colors) {
        tabsize = 0;
        prep_non_filename_text(ls_conn);
    }

    format_needs_stat = sort_type == sort_time || sort_type == sort_size
        || format == long_format || trace_links || trace_dirs || print_block_size || print_colors || indicator_style != none;

    nfiles = 100;
    files = (struct fileinfo *) malloc(sizeof(struct fileinfo) * nfiles);
    files_index = 0;

    if (file == NULL)
        restrict_home(".", full_path);
    else
        restrict_home(file, full_path);
    gobble_file(full_path, 1, "", -1, NULL);

    if (files_index) {
        sort_files();
        if (!immediate_dirs)
            extract_dirs_from_files("", 0);
        /* `files_index' might be zero now.  */
    }
    if (files_index) {
        use_dir_size2 = 0;      /* i don't know how we get here, so let's not do dir sizes */
        print_current_files(ls_conn, (char *) NULL);
        if (pending_dirs)
            gl_puts(ls_conn, "\r\n");
    } else if (pending_dirs && pending_dirs->next == 0)
        print_dir_name = 0;


    while (pending_dirs) {
        thispend = pending_dirs;
        pending_dirs = pending_dirs->next;
        print_dir(ls_conn, thispend->name, thispend->realname);
        free(thispend->name);
        if (thispend->realname)
            free(thispend->realname);
        free(thispend);
        print_dir_name = 1;
    }

    /* Restore default color before exiting */
    if (print_colors) {
        put_indicator(ls_conn, &color_indicator[C_LEFT]);
        put_indicator(ls_conn, &color_indicator[C_RIGHT]);
    }
    if (files) {
        clear_files();
        free(files);
    }
    return (exit_status);
}

/* Set all the option flags according to the switches specified.
   Return the index of the first non-option argument.  */

static char *decode_switches(char *p)
{

    if (*p == '-') {
        while (*++p != '\0') {
            switch (*p) {
            case ' ':
                return (++p);

            case 'a':
                all_files = 1;
                really_all_files = 1;
                break;

            case 'c':
                time_type = time_ctime;
                sort_type = sort_time;
                break;

            case 'd':
                immediate_dirs = 1;
                break;

            case 'f':
                /* Same as enabling -a -U and disabling -l -s.  */
                all_files = 1;
                really_all_files = 1;
                sort_type = sort_none;
                /* disable -l */
                if (format == long_format)
                    format = one_per_line;
                print_block_size = 0;   /* disable -s */
                break;

            case 'k':
                kilobyte_blocks = 1;
                break;

            case 'l':
                format = long_format;
                break;

            case 'n':
                numeric_users = 1;
                break;

            case 'o':          /* Just like -l, but don't display group info.  */
                inhibit_group = 1;
                break;

            case 'r':
                sort_reverse = 1;
                break;

            case 's':
                print_block_size = 1;
                break;

            case 't':
                sort_type = sort_time;
                break;

            case 'u':
                time_type = time_atime;
                break;

            case 'A':
                really_all_files = 0;
                all_files = 1;
                break;

            case 'C':
                format = many_per_line;
                break;

            case 'F':
                indicator_style = all;
                break;

            case 'G':          /* inhibit display of group info */
                inhibit_group = 1;
                break;

            case 'L':
                trace_links = 1;
                break;

            case 'R':
                if (!ignore_recursive_dirlist) {
                    trace_dirs = 1;
                }
                break;

            case 'S':
                sort_type = sort_size;
                break;

            case 'U':
                sort_type = sort_none;
                break;

            case 'X':
                sort_type = sort_extension;
                break;

            case '1':
                format = one_per_line;
                break;

            default:
                break;
            }
        }
        return NULL;
    }
    return (p);
}

/* Request that the directory named `name' have its contents listed later.
   If `realname' is nonzero, it will be used instead of `name' when the
   directory name is printed.  This allows symbolic links to directories
   to be treated as regular directories but still be listed under their
   real names. */

static void queue_directory(const char *name, const char *realname)
{
    struct pending *new;

    new = (struct pending *) malloc(sizeof(struct pending));
    new->next = pending_dirs;
    pending_dirs = new;
    new->name = (char *) strdup(name);
    if (realname)
        new->realname = (char *) strdup(realname);
    else
        new->realname = 0;
}

/* Read directory `name', and list the files in it.
   If `realname' is nonzero, print its name instead of `name';
   this is used for symbolic links to directories. */

static int dir_filter_add_priv_child(struct dir_acl_filter *f, const char *name, int allowed)
{
    if (f->priv_count == f->priv_cap) {
        size_t new_cap = f->priv_cap ? f->priv_cap * 2 : 8;
        struct dir_priv_child *tmp = (struct dir_priv_child *) realloc(f->priv_children, new_cap * sizeof(*tmp));
        if (!tmp)
            return -1;
        f->priv_children = tmp;
        f->priv_cap = new_cap;
    }
    f->priv_children[f->priv_count].name = strdup(name);
    if (!f->priv_children[f->priv_count].name)
        return -1;
    f->priv_children[f->priv_count].allowed = allowed;
    f->priv_count++;
    return 0;
}

static int dir_filter_add_hidden_rule(struct dir_acl_filter *f, struct aclmember *entry, const char *sub_prefix, size_t sub_len)
{
    if (f->hidden_count == f->hidden_cap) {
        size_t new_cap = f->hidden_cap ? f->hidden_cap * 2 : 8;
        struct dir_hidden_rule *tmp = (struct dir_hidden_rule *) realloc(f->hidden_rules, new_cap * sizeof(*tmp));
        if (!tmp)
            return -1;
        f->hidden_rules = tmp;
        f->hidden_cap = new_cap;
    }
    f->hidden_rules[f->hidden_count].entry = entry;
    f->hidden_rules[f->hidden_count].sub_prefix = sub_prefix;
    f->hidden_rules[f->hidden_count].sub_len = sub_len;
    f->hidden_count++;
    return 0;
}

void dir_acl_filter_free(struct dir_acl_filter *f)
{
    if (!f)
        return;
    for (size_t i = 0; i < f->priv_count; i++)
        free(f->priv_children[i].name);
    free(f->priv_children);
    free(f->hidden_rules);
    memset(f, 0, sizeof(*f));
}

void dir_acl_filter_init(struct dir_acl_filter *f, const char *dirname)
{
    char pfx[MAXPATHLEN + 2];
    char rulebuf[MAXPATHLEN];
    size_t pfx_len;
    struct aclmember *entry;

    memset(f, 0, sizeof(*f));
    f->priv_default = 1;

    if (dirname == NULL || dirname[0] != '/') {
        f->fallback = 1;
        return;
    }

    pfx_len = strlen(dirname);
    if (pfx_len == 0 || pfx_len >= MAXPATHLEN) {
        f->fallback = 1;
        return;
    }
    memcpy(pfx, dirname, pfx_len);
    if (pfx[pfx_len - 1] != '/')
        pfx[pfx_len++] = '/';
    pfx[pfx_len] = '\0';

    entry = NULL;
    while (getaclentry("privpath", &entry) && ARG1) {
        const char *rule = expand_privpath_rule(ARG0, rulebuf, sizeof(rulebuf));
        size_t rlen = strlen(rule);

        if (rlen > 0 && rlen < pfx_len) {
            if (strncmp(rule, pfx, rlen) == 0 && pfx[rlen] == '/') {
                f->priv_default = has_access("privpath", 1, 1, entry);
                break;
            }
        } else if (rlen > pfx_len) {
            if (strncmp(rule, pfx, pfx_len) == 0 && strchr(rule + pfx_len, '/') == NULL) {
                if (dir_filter_add_priv_child(f, rule + pfx_len, has_access("privpath", 1, 1, entry)) < 0) {
                    dir_acl_filter_free(f);
                    f->priv_default = 1;
                    f->fallback = 1;
                    return;
                }
            }
        }
    }

    entry = NULL;
    while (getaclentry("hidden_files", &entry) && entry->arg[0] != NULL) {
        const char *a0 = entry->arg[0];
        size_t a0_len = strlen(a0);

        if (a0_len <= pfx_len) {
            if (strncmp(pfx, a0, a0_len) == 0) {
                if (dir_filter_add_hidden_rule(f, entry, NULL, 0) < 0) {
                    dir_acl_filter_free(f);
                    f->priv_default = 1;
                    f->fallback = 1;
                    return;
                }
            }
        } else {
            if (strncmp(a0, pfx, pfx_len) == 0 && strchr(a0 + pfx_len, '/') == NULL) {
                if (dir_filter_add_hidden_rule(f, entry, a0 + pfx_len, a0_len - pfx_len) < 0) {
                    dir_acl_filter_free(f);
                    f->priv_default = 1;
                    f->fallback = 1;
                    return;
                }
            }
        }
    }
}

int dir_acl_filter_allow(const struct dir_acl_filter *f, const char *name)
{
    int priv_ok = f->priv_default;

    for (size_t i = 0; i < f->priv_count; i++) {
        if (strcmp(f->priv_children[i].name, name) == 0) {
            priv_ok = f->priv_children[i].allowed;
            break;
        }
    }
    if (!priv_ok)
        return 0;

    for (size_t i = 0; i < f->hidden_count; i++) {
        const struct dir_hidden_rule *hr = &f->hidden_rules[i];
        if (hr->sub_prefix != NULL && strncmp(name, hr->sub_prefix, hr->sub_len) != 0)
            continue;
        for (int j = 1; hr->entry->arg[j] != NULL; j++) {
            if (match((char *) name, hr->entry->arg[j]))
                return 0;
        }
    }
    return 1;
}

static void print_dir(CONN *ls_conn, const char *name, const char *realname)
{
    register DIR *reading;
    register struct dirent *next;
    register int total_blocks = 0;
/*  struct stat st; */

    errno = 0;
    reading = opendir(name);
    if (!reading) {
        exit_status = 1;
        return;
    }

    /* Read the directory entries, and insert the subfiles into the `files'
       table.  */

    clear_files();

    {
        int dfd = dirfd(reading);
        struct dir_acl_filter filter;
        dir_acl_filter_init(&filter, name);

        if (filter.fallback || filter.priv_default || filter.priv_count > 0) {
            while ((next = readdir(reading)) != NULL)
                if (file_interesting(next))
                    total_blocks += gobble_file(next->d_name, 0, name, dfd, &filter);
        }
        dir_acl_filter_free(&filter);
    }

    if (closedir(reading))
        exit_status = 1;
    /* Don't return; print whatever we got. */

    /* Sort the directory contents.  */
    sort_files();

    /* If any member files are subdirectories, perhaps they should have their
       contents listed rather than being mentioned here as files.  */
    if (trace_dirs)
        extract_dirs_from_files(name, 1);

    if (print_dir_name) {
        char *dir;

        dir = strdup(realname ? realname : name);
        assert(dir);
        char *s = strip_homedir(dir);
        for (int i = 0; s[i]; i++) {
            if (iscntrl((unsigned char) s[i]))
                s[i] = '?';
        }
        gl_printf(ls_conn, "%s:\r\n", s);
        byte_count += strlen(s) + 3;
        free(dir);
    }

    if (format == long_format || print_block_size)
        gl_printf(ls_conn, "total %u\r\n", total_blocks);

    if (files_index) {
        if (realname) {
            hidden_user_or_group = is_hidden_user_or_group(realname, &hide_user, &hide_group);
            if (use_dir_size)
                use_dir_size2 = use_dir_size_here(realname);
            print_current_files(ls_conn, realname);
        } else {
            hidden_user_or_group = is_hidden_user_or_group(name, &hide_user, &hide_group);
            if (use_dir_size)
                use_dir_size2 = use_dir_size_here(name);
            print_current_files(ls_conn, name);
        }
    }

    if (pending_dirs)
        gl_puts(ls_conn, "\r\n");

}

/* Return nonzero if the file in `next' should be listed. */
static int file_interesting(const struct dirent *next)
{
    if (really_all_files || next->d_name[0] != '.' || (all_files && next->d_name[1] != '\0' && (next->d_name[1] != '.' || next->d_name[2] != '\0')))
        return 1;

    return 0;
}

/* Enter and remove entries in the table `files'.  */

/* Empty the table of files. */

static void clear_files(void)
{
    register int i;

    for (i = 0; i < files_index; i++) {
        free(files[i].name);
        if (files[i].linkname)
            free(files[i].linkname);
    }
    files_index = 0;
    block_size_size = 4;
}

/* Add a file to the current table of files.
   Verify that the file exists, and print an error message if it does not.
   Return the number of blocks that the file occupies.  */

static int gobble_file(const char *name, int explicit_arg, const char *dirname, int dfd, const struct dir_acl_filter *filter)
{
    register int blocks;
    register int val;
    char *path = NULL;
    int rel_dfd = (name[0] != '/') ? dfd : -1;

    if (files_index == nfiles) {
        nfiles *= 2;
        files = (struct fileinfo *) realloc(files, sizeof(*files) * nfiles);
    }

    files[files_index].linkname = 0;
    files[files_index].linkmode = 0;
    files[files_index].linkok = 0;

    if (filter != NULL && !filter->fallback && name[0] != '/') {
        if (!dir_acl_filter_allow(filter, name))
            return 0;
    } else {
        /* `path' is the absolute pathname of this file. */
        if (name[0] == '/' || dirname[0] == 0)
            path = (char *) name;
        else {
            path = (char *) alloca(strlen(name) + strlen(dirname) + 2);
            attach(path, dirname, name);
        }
        if (!check_gpath(path))     /* Check for group path restrictions */
            return 0;

        if (!check_lfile(name, path))
            return 0;
    }

    if (explicit_arg || format_needs_stat) {
        if (rel_dfd >= 0) {
            if (trace_links) {
                val = fstatat(rel_dfd, name, &files[files_index].stat, 0);
                if (val < 0)
                    /* Perhaps a symbolically-linked to file doesn't exist; stat
                       the link instead. */
                    val = fstatat(rel_dfd, name, &files[files_index].stat, AT_SYMLINK_NOFOLLOW);
            } else
                val = fstatat(rel_dfd, name, &files[files_index].stat, AT_SYMLINK_NOFOLLOW);
        } else {
            if (!path) {
                if (name[0] == '/' || dirname[0] == 0)
                    path = (char *) name;
                else {
                    path = (char *) alloca(strlen(name) + strlen(dirname) + 2);
                    attach(path, dirname, name);
                }
            }
            if (trace_links) {
                val = stat(path, &files[files_index].stat);
                if (val < 0)
                    /* Perhaps a symbolically-linked to file doesn't exist; stat
                       the link instead. */
                    val = lstat(path, &files[files_index].stat);
            } else
                val = lstat(path, &files[files_index].stat);
        }
        if (val < 0) {
            exit_status = 1;
            return 0;
        }
#ifdef S_ISLNK
        if (S_ISLNK(files[files_index].stat.st_mode)
            && (explicit_arg || format == long_format || print_colors)) {
            char *linkpath;
            struct stat linkstats;

            if (!path) {
                if (name[0] == '/' || dirname[0] == 0)
                    path = (char *) name;
                else {
                    path = (char *) alloca(strlen(name) + strlen(dirname) + 2);
                    attach(path, dirname, name);
                }
            }
            get_link_name(rel_dfd, name, path, &files[files_index]);
            linkpath = make_link_path(path, files[files_index].linkname);

            /* Avoid following symbolic links when possible, ie, when
               they won't be traced and when no indicator is needed. */
            if (linkpath && ((explicit_arg && format != long_format)
                             || print_colors)
                && stat(linkpath, &linkstats) == 0) {
                files[files_index].linkok = 1;

                /* Symbolic links to directories that are mentioned on the
                   command line are automatically traced if not being
                   listed as files.  */
                if (explicit_arg && format != long_format && S_ISDIR(linkstats.st_mode)) {
                    /* Substitute the linked-to directory's name, but
                       save the real name in `linkname' for printing.  */
                    if (!immediate_dirs) {
                        const char *tempname = name;
                        name = linkpath;
                        linkpath = files[files_index].linkname;
                        files[files_index].linkname = (char *) tempname;
                    }
                    files[files_index].stat = linkstats;
                } else {
                    /* Get the linked-to file's mode for the filetype indicator
                       in long listings.  */
                    files[files_index].linkmode = linkstats.st_mode;
                    files[files_index].linkok = 1;
                }
            }
            if (linkpath)
                free(linkpath);
        }
#endif

#ifdef S_ISLNK
        if (S_ISLNK(files[files_index].stat.st_mode))
            files[files_index].filetype = symbolic_link;
        else
#endif
        if (S_ISDIR(files[files_index].stat.st_mode)) {
            if (explicit_arg && !immediate_dirs)
                files[files_index].filetype = arg_directory;
            else
                files[files_index].filetype = directory;
        } else
            files[files_index].filetype = normal;

        blocks = convert_blocks(ST_NBLOCKS(files[files_index].stat), kilobyte_blocks);
        if (blocks >= 10000 && block_size_size < 5)
            block_size_size = 5;
        if (blocks >= 100000 && block_size_size < 6)
            block_size_size = 6;
        if (blocks >= 1000000 && block_size_size < 7)
            block_size_size = 7;
    } else
        blocks = 0;

    files[files_index].name = (char *) strdup(name);
    files_index++;

    return blocks;
}

#ifdef S_ISLNK

/* Put the name of the file that `filename' is a symbolic link to
   into the `linkname' field of `f'. */

static void get_link_name(int dfd, const char *name, const char *filename, struct fileinfo *f)
{
    char linkbuf[PATH_MAX + 2];
    ssize_t linksize;

    /* Some automounters give incorrect st_size for mount points.
       I can't think of a good workaround for it, though.  */
    if (dfd >= 0 && name != NULL && name[0] != '/')
        linksize = readlinkat(dfd, name, linkbuf, PATH_MAX + 1);
    else
        linksize = readlink(filename, linkbuf, PATH_MAX + 1);
    if (linksize < 0) {
        exit_status = 1;
    } else {
        linkbuf[linksize] = '\0';
        f->linkname = (char *) strdup(linkbuf);
    }
}

/* If `linkname' is a relative path and `path' contains one or more
   leading directories, return `linkname' with those directories
   prepended; otherwise, return a copy of `linkname'.
   If `linkname' is zero, return zero. */

static char *make_link_path(const char *path, const char *linkname)
{
    char *linkbuf;
    int bufsiz;

    if (linkname == 0)
        return 0;

    if (*linkname == '/')
        return (char *) strdup(linkname);

    /* The link is to a relative path.  Prepend any leading path
       in `path' to the link name. */
    linkbuf = (char *) strrchr(path, '/');
    if (linkbuf == 0)
        return (char *) strdup(linkname);

    bufsiz = linkbuf - path + 1;
    {
        size_t llen = strlen(linkname) + 1;
        linkbuf = malloc(bufsiz + llen);
        if (!linkbuf)
            return NULL;
        memcpy(linkbuf, path, bufsiz);
        memcpy(linkbuf + bufsiz, linkname, llen);
    }
    return linkbuf;
}
#endif

/* Remove any entries from `files' that are for directories,
   and queue them to be listed as directories instead.
   `dirname' is the prefix to prepend to each dirname
   to make it correct relative to ls's working dir.
   `recursive' is nonzero if we should not treat `.' and `..' as dirs.
   This is desirable when processing directories recursively.  */

static void extract_dirs_from_files(const char *dirname, int recursive)
{
    register int i, j;
    register char *path;
    int dirlen;

    dirlen = strlen(dirname) + 2;
    /* Queue the directories last one first, because queueing reverses the
       order.  */
    for (i = files_index - 1; i >= 0; i--)
        if ((files[i].filetype == directory || files[i].filetype == arg_directory)
            && (!recursive || is_not_dot_or_dotdot(files[i].name))) {
            if (files[i].name[0] == '/' || dirname[0] == 0) {
                queue_directory(files[i].name, files[i].linkname);
            } else {
                path = (char *) malloc(strlen(files[i].name) + dirlen + 2);
                attach(path, dirname, files[i].name);
                queue_directory(path, files[i].linkname);
                free(path);
            }
            if (files[i].filetype == arg_directory)
                free(files[i].name);
        }

    /* Now delete the directories from the table, compacting all the remaining
       entries.  */

    for (i = 0, j = 0; i < files_index; i++)
        if (files[i].filetype != arg_directory)
            files[j++] = files[i];
    files_index = j;
}

/* Return nonzero if `name' doesn't end in `.' or `..'
   This is so we don't try to recurse on `././././. ...' */

static int is_not_dot_or_dotdot(const char *name)
{
    char *t;

    t = (char *) strrchr(name, '/');
    if (t)
        name = t + 1;

    if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0')))
        return 0;

    return 1;
}

/* Sort the files now in the table.  */

static void sort_files(void)
{
    int (*func)() = NULL;

    switch (sort_type) {
    case sort_none:
        return;
    case sort_time:
        switch (time_type) {
        case time_ctime:
            func = sort_reverse ? rev_cmp_ctime : compare_ctime;
            break;
        case time_mtime:
            func = sort_reverse ? rev_cmp_mtime : compare_mtime;
            break;
        case time_atime:
            func = sort_reverse ? rev_cmp_atime : compare_atime;
            break;
        }
        break;
    case sort_name:
        func = sort_reverse ? rev_cmp_name : compare_name;
        break;
    case sort_extension:
        func = sort_reverse ? rev_cmp_extension : compare_extension;
        break;
    case sort_size:
        func = sort_reverse ? rev_cmp_size : compare_size;
        break;
    }
    qsort(files, files_index, sizeof(struct fileinfo), func);
}

/* Comparison routines for sorting the files. */

static int compare_ctime(const struct fileinfo *file1, const struct fileinfo *file2)
{
    return longdiff(file2->stat.st_ctime, file1->stat.st_ctime);
}

static int rev_cmp_ctime(const struct fileinfo *file2, const struct fileinfo *file1)
{
    return longdiff(file2->stat.st_ctime, file1->stat.st_ctime);
}

static int compare_mtime(const struct fileinfo *file1, const struct fileinfo *file2)
{
    return longdiff(file2->stat.st_mtime, file1->stat.st_mtime);
}

static int rev_cmp_mtime(const struct fileinfo *file2, const struct fileinfo *file1)
{
    return longdiff(file2->stat.st_mtime, file1->stat.st_mtime);
}

static int compare_atime(const struct fileinfo *file1, const struct fileinfo *file2)
{
    return longdiff(file2->stat.st_atime, file1->stat.st_atime);
}

static int rev_cmp_atime(const struct fileinfo *file2, const struct fileinfo *file1)
{
    return longdiff(file2->stat.st_atime, file1->stat.st_atime);
}

static int compare_size(const struct fileinfo *file1, const struct fileinfo *file2)
{
    return longdiff(file2->stat.st_size, file1->stat.st_size);
}

static int rev_cmp_size(const struct fileinfo *file2, const struct fileinfo *file1)
{
    return longdiff(file2->stat.st_size, file1->stat.st_size);
}

static int compare_name(const struct fileinfo *file1, const struct fileinfo *file2)
{
    return strcmp(file1->name, file2->name);
}

static int rev_cmp_name(const struct fileinfo *file2, const struct fileinfo *file1)
{
    return strcmp(file1->name, file2->name);
}

/* Compare file extensions.  Files with no extension are `smallest'.
   If extensions are the same, compare by filenames instead. */

static int compare_extension(const struct fileinfo *file1, const struct fileinfo *file2)
{
    register char *base1, *base2;
    register int cmp;

    base1 = (char *) strrchr(file1->name, '.');
    base2 = (char *) strrchr(file2->name, '.');
    if (base1 == 0 && base2 == 0)
        return strcmp(file1->name, file2->name);
    if (base1 == 0)
        return -1;
    if (base2 == 0)
        return 1;
    cmp = strcmp(base1, base2);
    if (cmp == 0)
        return strcmp(file1->name, file2->name);
    return cmp;
}

static int rev_cmp_extension(const struct fileinfo *file2, const struct fileinfo *file1)
{
    register char *base1, *base2;
    register int cmp;

    base1 = (char *) strrchr(file1->name, '.');
    base2 = (char *) strrchr(file2->name, '.');
    if (base1 == 0 && base2 == 0)
        return strcmp(file1->name, file2->name);
    if (base1 == 0)
        return -1;
    if (base2 == 0)
        return 1;
    cmp = strcmp(base1, base2);
    if (cmp == 0)
        return strcmp(file1->name, file2->name);
    return cmp;
}

/* List all the files now in the table.  */

static void print_current_files(CONN *ls_conn, const char *where)
{
    register int i;

    switch (format) {
    case one_per_line:
        for (i = 0; i < files_index; i++) {
            print_file_name_and_frills(ls_conn, files + i);
            gl_puts(ls_conn, "\r\n");
        }
        break;

    case many_per_line:
        print_many_per_line(ls_conn);
        break;

    case long_format:
        for (i = 0; i < files_index; i++) {
            print_long_format(ls_conn, files + i, where);
            gl_puts(ls_conn, "\r\n");
        }
        break;
    }
}

unsigned long long count_dir_size(char *dirname, const char *where)
{
    unsigned long long bytes = 0ul;
    DIR *dirg;
    struct dirent *dp;
    struct stat st;
    char temppath[MAXPATHLEN], *ptr;
    int path_len;
    int dfd;
    size_t remaining;

    path_len = snprintf(temppath, sizeof(temppath), "%s/%s", where, dirname);
    if (path_len < 0 || (size_t) path_len >= sizeof(temppath) ||
        (size_t) path_len >= sizeof(temppath) - 2)
        return bytes;
    dirg = opendir(temppath);
    if (!dirg)
        return bytes;
    dfd = dirfd(dirg);
    /*gl_strncpy(temppath, dirname, path_len); */
    ptr = temppath + path_len;  /* position pointer where filenames will go */
    remaining = sizeof(temppath) - (size_t) path_len;
    while ((dp = readdir(dirg)) != NULL) {
        if (dp->d_name[0] == '.' &&
            (dp->d_name[1] == '\0' || (dp->d_name[1] == '.' && dp->d_name[2] == '\0')))
            continue;
#ifdef DT_REG
        if (dp->d_type != DT_UNKNOWN && dp->d_type != DT_REG && dp->d_type != DT_LNK)
            continue;
#endif
        if (dfd >= 0) {
            if (fstatat(dfd, dp->d_name, &st, 0) == 0 && S_ISREG(st.st_mode))
                bytes += st.st_size;
        } else {
            int path_size = snprintf(ptr, remaining, "/%s", dp->d_name);
            if (path_size < 0 || (size_t) path_size >= remaining)
                continue;
            if (stat(temppath, &st) == 0 && S_ISREG(st.st_mode)) {
                bytes += st.st_size;
            }
        }
    }
    closedir(dirg);

    if (use_dir_size == 1 || bytes == 0)
        return bytes;

    switch (use_dir_size) {
    case 4:                    /* GiB */
        bytes /= 1024;
        /* FALLTHRU */
    case 3:                    /* MiB */
        bytes /= 1024;
        /* FALLTHRU */
    case 2:                    /* KiB */
        bytes /= 1024;
        /* FALLTHRU */
    case 1:                    /* Bytes, should not happen */
    default:
        if (!bytes)
            bytes = 1;          /* don't report empty dirs if files are very small */
    }

    return bytes;
}

static int use_dir_size_here(const char *currentdir)
{
    struct aclmember *entry = NULL;

    if (getaclentry("use_dir_size", &entry) && entry->arg[1] != NULL) {
        int i;
        for (i = 1; entry->arg[i]; i++)
            if (strncmp(currentdir, entry->arg[i], strlen(entry->arg[i])) == 0)
                return 1;
    }
    return 0;
}

static int is_hidden_user_or_group(const char *currentdir, uid_t *hide_user, gid_t *hide_group)
{
    struct aclmember *entry = NULL;

    *hide_user = UID_T_UNKNOWN_C;
    *hide_group = GID_T_UNKNOWN_C;

    while (getaclentry("hide_user_or_group", &entry)) {
        if (ARG0 != NULL && ARG1 != NULL && ARG2 != NULL) {
            for (int i = 2; entry->arg[i]; i++) {
                if (strncmp(currentdir, entry->arg[i], strlen(entry->arg[i])) == 0) {

                    unsigned long l_id;
                    char *l_endptr = NULL;
                    errno = EOK;
                    l_id = strtoul(ARG0, &l_endptr, 0);
                    if (errno == EOK && *l_endptr == '\0' && l_id < UID_T_UNKNOWN_C) {
                        *hide_user = (uid_t) l_id;
                    } else {
                        *hide_user = UID_T_UNKNOWN_C;
                    }

                    l_endptr = NULL;
                    errno = EOK;
                    l_id = strtoul(ARG1, &l_endptr, 0);
                    if (errno == EOK && *l_endptr == '\0' && l_id < GID_T_UNKNOWN_C) {
                        *hide_group = (gid_t) l_id;
                    } else {
                        *hide_group = GID_T_UNKNOWN_C;
                    }

                    return 1;
                }
            }
        }
    }
    return 0;
}

static size_t __attribute__((format(printf, 4, 5)))
ls_append_fmt(char *buf, size_t bufsize, size_t pos, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (pos + 1 >= bufsize)
        return pos;
    va_start(ap, fmt);
    n = vsnprintf(buf + pos, bufsize - pos, fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t max_add = bufsize - 1 - pos;
        pos += ((size_t) n < max_add) ? (size_t) n : max_add;
    }
    return pos;
}

static void print_long_format(CONN *ls_conn, const struct fileinfo *f, const char *where)
{
    static const char *const ls_months[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    char modebuf[11];
    char buf[256];
    size_t pos = 0;
    unsigned int count = 0;
    uid_t userid;
    gid_t groupid;
    time_t when;
    struct tm tm_buf;
    const char *mon;

#ifdef HAVE_ST_DM_MODE
    mode_string(f->stat.st_dm_mode, modebuf);
#else
    mode_string(f->stat.st_mode, modebuf);
#endif

    modebuf[10] = '\0';

    switch (time_type) {
    case time_ctime:
        when = f->stat.st_ctime;
        break;
    case time_mtime:
        when = f->stat.st_mtime;
        break;
    case time_atime:
        when = f->stat.st_atime;
        break;
    default:
        ASSERT(0);
    }

    if (localtime_r(&when, &tm_buf) == NULL)
        memset(&tm_buf, 0, sizeof(tm_buf));

    if (print_block_size) {
        pos = ls_append_fmt(buf, sizeof(buf), pos, "%*u ", block_size_size,
                            (unsigned int) convert_blocks(ST_NBLOCKS(f->stat), kilobyte_blocks));
    }

    /* The space between the mode and the number of links is the POSIX
       "optional alternate access method flag". */
    userid = f->stat.st_uid;
    groupid = f->stat.st_gid;
    count = groupid % 100;
    groupid -= count;

    if (modebuf[0] == '-' && print_colors && file_dl_count)
        pos = ls_append_fmt(buf, sizeof(buf), pos, "%s Dl:%-u ", modebuf, count);
    else
        pos = ls_append_fmt(buf, sizeof(buf), pos, "%s %3u ", modebuf, (unsigned int) f->stat.st_nlink);

    if (hidden_user_or_group && hide_user != UID_T_UNKNOWN_C) {
        userid = hide_user;
    }

    if (numeric_users) {
        pos = ls_append_fmt(buf, sizeof(buf), pos, "%-8u ", (unsigned int) userid);
    } else {
        pos = ls_append_fmt(buf, sizeof(buf), pos, "%-8.8s ", getuser((uid_t) userid));
    }

    if (!inhibit_group) {
        if (hidden_user_or_group && hide_group != GID_T_UNKNOWN_C) {
            groupid = hide_group;
        }
        if (numeric_users)
            pos = ls_append_fmt(buf, sizeof(buf), pos, "%-8u ", (unsigned int) groupid);
        else
            pos = ls_append_fmt(buf, sizeof(buf), pos, "%-8.8s ", getgroup((gid_t) groupid));
    }

    if (S_ISCHR(f->stat.st_mode) || S_ISBLK(f->stat.st_mode))
        pos = ls_append_fmt(buf, sizeof(buf), pos, "%3u, %3u ",
                            (unsigned) major(f->stat.st_rdev), (unsigned) minor(f->stat.st_rdev));
    else {
        if (S_ISDIR(f->stat.st_mode) && use_dir_size && use_dir_size2) {
            pos = ls_append_fmt(buf, sizeof(buf), pos, "%8llu ", count_dir_size(f->name, where));
        } else {
            if (hide_incomplete_file_size &&
                ((f->stat.st_mode & 0777) == 0755 || (f->stat.st_mode & 0777) == 0600) &&
                (f->stat.st_mtime > (current_time - 30))) {
                pos = ls_append_fmt(buf, sizeof(buf), pos, "%8llu ", (unsigned long long) 0);
            } else {
                pos = ls_append_fmt(buf, sizeof(buf), pos, "%8llu ", (unsigned long long) f->stat.st_size);
            }
        }
    }

    mon = ls_months[(tm_buf.tm_mon >= 0 && tm_buf.tm_mon < 12) ? tm_buf.tm_mon : 0];
    if (current_time > when + 6L * 30L * 24L * 60L * 60L        /* Old. */
        || current_time < when - 60L * 60L) {   /* In the future. */
        /* The file is fairly old or in the future.
           POSIX says the cutoff is 6 months old;
           approximate this by 6*30 days.
           Allow a 1 hour slop factor for what is considered "the future",
           to allow for NFS server/client clock disagreement.
           Show the year instead of the time of day.  */
        pos = ls_append_fmt(buf, sizeof(buf), pos, "%s %2d  %04d ",
                            mon, tm_buf.tm_mday, tm_buf.tm_year + 1900);
    } else {
        pos = ls_append_fmt(buf, sizeof(buf), pos, "%s %2d %02d:%02d ",
                            mon, tm_buf.tm_mday, tm_buf.tm_hour, tm_buf.tm_min);
    }

    if (pos == 0)
        buf[0] = '\0';
    byte_count += pos;

    gl_puts(ls_conn, buf);
    print_name_with_quoting(ls_conn, f->name, f->stat.st_mode, f->linkok);

    if (f->filetype == symbolic_link) {
        if (f->linkname) {
            gl_puts(ls_conn, " -> ");
            print_name_with_quoting(ls_conn, f->linkname, f->linkmode, f->linkok - 1);
            if (indicator_style != none)
                print_type_indicator(ls_conn, f->linkmode);
        }
    } else if (indicator_style != none)
        print_type_indicator(ls_conn, f->stat.st_mode);
}

static void print_name_with_quoting(CONN *ls_conn, const char *p, unsigned int mode, int linkok)
{
    char stackbuf[PATH_MAX + 1];
    char *heapstr = NULL;
    char *str;
    char *s;
    size_t plen;

    if (print_colors)
        print_color_indicator(ls_conn, p, mode, linkok);

    if (p[0] != '/' && p[0] != '\0') {
        const char *scan = p;
        while (*scan && !iscntrl((unsigned char) *scan))
            scan++;
        if (*scan == '\0') {
            gl_puts(ls_conn, p);
            if (print_colors)
                prep_non_filename_text(ls_conn);
            return;
        }
    }

    plen = strlen(p);
    if (plen < sizeof(stackbuf)) {
        memcpy(stackbuf, p, plen + 1);
        str = stackbuf;
    } else {
        heapstr = (char *) malloc(plen + 1);
        assert(heapstr);
        memcpy(heapstr, p, plen + 1);
        str = heapstr;
    }

    s = (str[0] == '/' || str[0] == '\0') ? strip_homedir(str) : str;
    for (int i = 0; s[i]; i++) {
        if (iscntrl((unsigned char) s[i]))
            s[i] = '?';
    }
    gl_puts(ls_conn, s);
    free(heapstr);

    if (print_colors)
        prep_non_filename_text(ls_conn);
}

static void prep_non_filename_text(CONN *ls_conn)
{
    if (color_indicator[C_END].string != NULL)
        put_indicator(ls_conn, &color_indicator[C_END]);
    else {
        put_indicator(ls_conn, &color_indicator[C_LEFT]);
        put_indicator(ls_conn, &color_indicator[C_NORM]);
        put_indicator(ls_conn, &color_indicator[C_RIGHT]);
    }
}

/* Print the file name of `f' with appropriate quoting.
   Also print file size, and filetype indicator character,
   as requested by switches.  */

static void print_file_name_and_frills(CONN *ls_conn, const struct fileinfo *f)
{
    if (print_block_size)
        gl_printf(ls_conn, "%*u ", block_size_size, (unsigned) convert_blocks(ST_NBLOCKS(f->stat), kilobyte_blocks));

    print_name_with_quoting(ls_conn, f->name, f->stat.st_mode, f->linkok);
    if (indicator_style != none)
        print_type_indicator(ls_conn, f->stat.st_mode);
}

static void print_color_indicator(CONN *ls_conn, const char *name, unsigned int mode, int linkok)
{
    int type = C_FILE;
    struct col_ext_type *ext;   /* Color extension */
    size_t len;                 /* Length of name */

    /* Is this a nonexistent file?  If so, linkok == -1.  */

    if (linkok == -1 && color_indicator[C_MISSING].string != NULL) {
        ext = NULL;
        type = C_MISSING;
    } else {
        if (S_ISDIR(mode))
            type = C_DIR;

#ifdef S_ISLNK
        else if (S_ISLNK(mode))
            type = ((!linkok && color_indicator[C_ORPHAN].string)
                    ? C_ORPHAN : C_LINK);
#endif

#ifdef S_ISFIFO
        else if (S_ISFIFO(mode))
            type = C_FIFO;
#endif

#ifdef S_ISSOCK
        else if (S_ISSOCK(mode))
            type = C_SOCK;
#endif

#ifdef S_ISBLK
        else if (S_ISBLK(mode))
            type = C_BLK;
#endif

#ifdef S_ISCHR
        else if (S_ISCHR(mode))
            type = C_CHR;
#endif

        if (type == C_FILE && (mode & S_IXUGO) != 0)
            type = C_EXEC;

        /* Check the file's suffix only if still classified as C_FILE.  */
        ext = NULL;
        if (type == C_FILE) {
            /* Test if NAME has a recognized suffix.  */

            len = strlen(name);
            name += len;        /* Pointer to final \0.  */
            for (ext = col_ext_list; ext != NULL; ext = ext->next) {
                if (ext->ext.len <= len && strncmp(name - ext->ext.len, ext->ext.string, ext->ext.len) == 0)
                    break;
            }
        }
    }

    put_indicator(ls_conn, &color_indicator[C_LEFT]);
    put_indicator(ls_conn, ext ? &(ext->seq) : &color_indicator[type]);
    put_indicator(ls_conn, &color_indicator[C_RIGHT]);
}

/* Output a color indicator (which may contain nulls).  */
static void put_indicator(CONN *ls_conn, const struct bin_str *ind)
{
    register int i;
    register char *p;

    p = ind->string;

    for (i = ind->len; i > 0; --i)
        gl_putc(ls_conn, *(p++));
}

static void print_type_indicator(CONN *ls_conn, unsigned int mode)
{
    if (S_ISDIR(mode))
        gl_putc(ls_conn, '/');

#ifdef S_ISLNK
    if (S_ISLNK(mode))
        gl_putc(ls_conn, '@');
#endif

#ifdef S_ISFIFO
    if (S_ISFIFO(mode))
        gl_putc(ls_conn, '|');
#endif

#ifdef S_ISSOCK
    if (S_ISSOCK(mode))
        gl_putc(ls_conn, '=');
#endif

    if (S_ISREG(mode) && indicator_style == all && (mode & S_IXUGO))
        gl_putc(ls_conn, '*');
}

static int length_of_file_name_and_frills(const struct fileinfo *f)
{
    register char *p = f->name;
    register unsigned char c;
    register int len = 0;

    if (print_block_size)
        len += 1 + block_size_size;

    while ((c = *p++)) {
        len += 1;
    }

    if (indicator_style != none) {
        unsigned filetype = f->stat.st_mode;

        if (S_ISREG(filetype)) {
            if (indicator_style == all && (f->stat.st_mode & S_IXUGO))
                len += 1;
        } else if (S_ISDIR(filetype)
#ifdef S_ISLNK
                   || S_ISLNK(filetype)
#endif
#ifdef S_ISFIFO
                   || S_ISFIFO(filetype)
#endif
#ifdef S_ISSOCK
                   || S_ISSOCK(filetype)
#endif
            )
            len += 1;
    }

    return len;
}

static void print_many_per_line(CONN *ls_conn)
{
    int filesno;                /* Index into files. */
    int row;                    /* Current row. */
    int max_name_length;        /* Length of longest file name + frills. */
    int name_length;            /* Length of each file name + frills. */
    int pos;                    /* Current character column. */
    int cols;                   /* Number of files across. */
    int rows;                   /* Maximum number of files down. */

    /* Compute the maximum file name length.  */
    max_name_length = 0;
    for (filesno = 0; filesno < files_index; filesno++) {
        name_length = length_of_file_name_and_frills(files + filesno);
        if (name_length > max_name_length)
            max_name_length = name_length;
    }

    /* Allow at least two spaces between names.  */
    max_name_length += 2;
    /* Calculate the maximum number of columns that will fit. */
    cols = line_length / max_name_length;
    if (cols == 0)
        cols = 1;
    /* Calculate the number of rows that will be in each column except possibly
       for a short column on the right. */
    rows = files_index / cols + (files_index % cols != 0);
    /* Recalculate columns based on rows. */
    cols = files_index / rows + (files_index % rows != 0);

    for (row = 0; row < rows; row++) {
        filesno = row;
        pos = 0;
        /* Print the next row.  */
        while (1) {
            print_file_name_and_frills(ls_conn, files + filesno);
            name_length = length_of_file_name_and_frills(files + filesno);

            filesno += rows;
            if (filesno >= files_index)
                break;
            indent(ls_conn, pos + name_length, pos + max_name_length);
            pos += max_name_length;
        }
        gl_puts(ls_conn, "\r\n");
    }
}


/* Assuming cursor is at position FROM, indent up to position TO.
   Use a TAB character instead of two or more spaces whenever possible.  */

static void indent(CONN *ls_conn, int from, int to)
{
    while (from < to) {
        if (tabsize > 0 && to / tabsize > (from + 1) / tabsize) {
            gl_putc(ls_conn, '\t');
            from += tabsize - from % tabsize;
        } else {
            gl_putc(ls_conn, ' ');
            from++;
        }
    }
}



/* Put DIRNAME/NAME into DEST, handling `.' and ` /' properly. */
void attach(char *dest, const char *dirname, const char *name)
{
    const char *dirnamep = dirname;

    /* Copy dirname if it is not ".". */
    if (dirname[0] != '.' || dirname[1] != 0) {
        while (*dirnamep)
            *dest++ = *dirnamep++;
        /* Add ' / ' if `dirname' doesn 't already end with it. */
        if (dirnamep > dirname && dirnamep[-1] != '/')
            *dest++ = '/';
    }
    while (*name)
        *dest++ = *name++;
    *dest = 0;
}

int check_lfile(const char *checkfile, const char *dirname)
{
    struct aclmember *entry = NULL;
    int i;

    while (getaclentry("hidden_files", &entry) && entry->arg[0] != NULL) {
        if (strncmp((char *) dirname, entry->arg[0], strlen(entry->arg[0])) == 0) {
            for (i = 1; entry->arg[i]; i++) {
                if (match((char *) checkfile, entry->arg[i]))
                    return 0;
            }
        }
    }

    return 1;                   /* access to all by default */
}
