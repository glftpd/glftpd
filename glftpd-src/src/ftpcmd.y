%{
#include "config.h"
#include "headers.h"
#include "userfile.h"
#include "extensions.h"
#include "online.h"
#include "flagdefs.h"
#include "alarm.h"

#include <sys/file.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/ftp.h>
#include <signal.h>
#include <setjmp.h>
#include <syslog.h>
#include <time.h>
#include <stdio.h>
#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdarg.h>


#ifndef NBBY
#define NBBY 8
#endif

#include "tlsutil.h"

static char * copy(char *s);

    struct tab
    {
        char      *name;
        short     token;
        short     state;
        short     implemented;
        char      *help;
    };

    struct tab cmdtab[];
    struct tab sitetab[];

    unsigned long long restart_point;
    static int cmd_type;
    static int cmd_form;
    static int cmd_bytesz;
    char cbuf[1024];
    char mystatus[1024];
    char tempbuf[1024];
    char *fromname;
    char emulator = 0, icandositestat = 0;
    int *i;
    int yyerrorcalled;
    int commandret = 0; /* 0 means success */
    int epsvall = 0;

    int sizecmd(char *filename);
    int yylex();
    int upper(register char *s);
    int cdpath();
    void tagline(char *);
    int help(struct tab *ctab, char *s);
    void alias (char *);

    static void clear_fromname(void)
    {
        if (fromname != NULL)
        {
            free(fromname);
            fromname = NULL;
        }
    }

    static int parse_lex_number(const char *cp)
    {
        unsigned long long v;
        errno = 0;
        v = strtoull(cp, NULL, 10);
        if (errno == ERANGE || v > (unsigned long long) INT_MAX)
            return -1;
        return (int) v;
    }

    static void optscmd(const char *args)
    {
        const char *p = args;
        const char *cmd_start, *val_start;
        size_t cmd_len, val_len;
        struct aclmember *entry = NULL;
        int utf8_enabled = 0;

        commandret = 1;
        if (p == NULL) {
            reply(501, "OPTS: Syntax error, expected OPTS <command> [parameters].");
            return;
        }
        while (*p == ' ' || *p == '\t')
            p++;
        cmd_start = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        cmd_len = (size_t) (p - cmd_start);
        if (cmd_len == 0) {
            reply(501, "OPTS: Syntax error, expected OPTS <command> [parameters].");
            return;
        }

        if (cmd_len == 4 && strncasecmp(cmd_start, "UTF8", 4) == 0) {
            if (getaclentry("show_extension_utf8", &entry) && ARG0 &&
                strcasecmp("yes", ARG0) == 0)
                utf8_enabled = 1;

            if (!utf8_enabled) {
                reply(502, "UTF8 option is not enabled.");
                return;
            }

            while (*p == ' ' || *p == '\t')
                p++;
            val_start = p;
            while (*p && *p != ' ' && *p != '\t')
                p++;
            val_len = (size_t) (p - val_start);
            while (*p == ' ' || *p == '\t')
                p++;

            if (val_len == 0 || *p != '\0') {
                reply(501, "OPTS UTF8: Expected ON or OFF.");
                return;
            }
            if (val_len == 2 && strncasecmp(val_start, "ON", 2) == 0) {
                reply(200, "UTF8 set to on.");
                commandret = 0;
                return;
            }
            if (val_len == 3 && strncasecmp(val_start, "OFF", 3) == 0) {
                reply(200, "UTF8 set to off.");
                commandret = 0;
                return;
            }
            reply(501, "OPTS UTF8: Expected ON or OFF.");
            return;
        }

        reply(501, "OPTS: Option not understood.");
    }

    %}

%token
A    B    C    E    F    I
L    N    P    R    S    T

SP   CRLF COMMA

USER PASS ACCT REIN QUIT PORT
PASV TYPE STRU MODE RETR STOR
APPE MLFL MAIL MSND MSOM MSAM
MRSQ MRCP ALLO REST RNFR RNTO
ABOR DELE CWD  LIST NLST SITE
STAT HELP NOOP MKD  RMD  PWD
CDUP STOU SMNT SYST SIZE MDTM MFMT
IDNT FEAT OPTS EPRT EPSV CEPR

AUTH	PBSZ	PROT	CPSV	SSCN

WKUP      WKDN      ALUP      ALDN      DELUSER   STATS     EMULATE
VERS      WHO       MSG       GIVE      WELCOME   MONTHUP   FDUPE
NUKE      TIME      NUKES     DUPE      ALIAS     MONTHDN   TRAFFIC
NEW       ADDIP     DELIP     CHANGE    SYSLOG    SEEN      DAYUP
CHMOD     SWHO      KICK      KILL      ADDUSER   DAYDN     REQLOG
READD     REQUEST   CHPASS    IDLE      ONEL      GROUPS    REQFILLED
GROUP     CHGRP     GPAL      GPWK      SEARCH    FLAGS     TAGLINE
GINFO     LOGINS    COLOR     UNDUPE    GPAD      USERS     WIPE
TAKE      UPDATE    NUKETOP   GPWD      LASTON    ERRLOG    XDUPE
GRPADD    GRPDEL    GRPNFO    UNNUKE    UNNUKES   PASSWD    PURGE
CDPATH    SHOW      GRPREN    GADDUSER  RENUSER   PREDUPE   GRP
GRPCHANGE CHGADMIN  GPMONTHUP GPMONTHDN CHPGRP    GPDAYUP   GPDAYDN

LEXERR

%union
{
    char *String;
    int Number;
}

%token <String> STRING
%token <Number> NUMBER

%type <String> password pathname pathstring username
%type <Number>  byte_size check_login form_code host_port mode_code octal_number
%type <Number> struct_code
%type <String> auth_type prot_level
%type <Number> af_host_port pbsz_size

%start    cmd_list

%%

cmd_list:	/* empty */
| cmd_list cmd
{
    clear_fromname();
    restart_point = (unsigned long long)0;
}
| cmd_list pcmd
{
    clear_fromname();
}
| cmd_list rcmd
;

cmd:
USER SP username CRLF
{
    user((char *) $3);
    free( $3);
}
|	PASS SP password CRLF
{
    pass((char *) $3);
    free( $3);
}

|	IDNT SP pathstring CRLF
{
    errorlog("SECURITY : attempt to reissue IDNT command : %s",(char *)$3);
    //if (port_bouncer)
    //	extract_ident((char *) $3);
    free( $3);
}
|	RETR check_login SP pathname CRLF
{
    commandret = 1;
    if ($2 && $4 != NULL)
    {
        if (uf.max_downloads >= 0 &&
            check_simul_xfers(uf.name, uf.max_downloads, 0) != 0)
            stringreply(553, 172, 0);
        /*reply(553, "You have reached your maximum simultaneous downloads allowed."); */
        else if (total_sim_downloads >= 0 && !has_type(uf.flags, _EXEMPT_) &&
            check_simul_xfers(NULL, total_sim_downloads, 0) != 0)
            stringreply(553, 170, 0);
        /*reply(553, "Too many downloads in progress, try again later."); */
        else
            commandret = retrieve((char *) $4);
    }
    if ($4 != NULL)
        free( $4);
}
|	STOR check_login SP pathname CRLF
{
    commandret = 1;
    if ($2 && $4 != NULL)
    {
        if (uf.max_uploads >= 0 &&
            check_simul_xfers(uf.name, uf.max_uploads, 1) != 0)
            stringreply(553, 171, 0);
        /*reply(553, "You have reached your maximum simultaneous uploads allowed."); */
        else if (total_sim_uploads >= 0 && !has_type(uf.flags, _EXEMPT_) &&
            check_simul_xfers(NULL, total_sim_uploads, 1) != 0)
            stringreply(553, 169, 0);
        /*reply(553, "Too many uploads in progress, try again later."); */
        else
            commandret = store((char *) $4, "w", 0);
    }
    if ($4 != NULL)
        free( $4);
}
|	APPE check_login SP pathname CRLF
{
    commandret = 1;
    if ($2 && $4 != NULL)
    {
        if (uf.max_uploads >= 0 &&
            check_simul_xfers(uf.name, uf.max_uploads, 1) != 0)
            stringreply(553, 171, 0);
        /*reply(553, "You have reached your maximum simultaneous uploads allowed."); */
        else if (total_sim_uploads >= 0 && !has_type(uf.flags, _EXEMPT_) &&
            check_simul_xfers(NULL, total_sim_uploads, 1) != 0)
            stringreply(553, 169, 0);
        /*reply(553, "Too many uploads in progress, try again later."); */
        else
            commandret = store((char *) $4, "a", 0);
    }
    if ($4 != NULL)
        free( $4);
}
|	NLST check_login CRLF
{
    if ($2)
        list ( ".", 1 );
}
|	NLST check_login SP STRING CRLF
{
    if ($2 && $4 != NULL)
        list( $4, 1 );
    if ($4 != NULL)
        free( $4);
}
|  LIST check_login CRLF
{
    if ($2)
        list( ".", 0 );

}

|  LIST check_login SP pathname CRLF
{
    if ($2 && $4 != NULL)
        list( $4, 0 );
    if ($4 != NULL)
        free( $4);
}
|	DELE check_login SP pathname CRLF
{
    commandret = 1;
    if ($2 && $4 != NULL)
        commandret = delcmd((char *) $4);
    if ($4 != NULL)
        free( $4);
}
|	RNTO check_login SP pathname CRLF
{
    commandret = 1;
    if ($2)
    {
        if (fromname)
        {
            commandret = renamecmd(fromname, (char *) $4);
            free(fromname);
            fromname = NULL;
        }
        else
            stringreply(503, 184, 0);
        /*reply(503, "Bad sequence of commands."); */
    }
    free( $4);
}
|	ABOR CRLF
{
    gl_close_data();
    stringreply(225, 9, 0, "ABOR");
    /*reply(225, "%s command successful.", "ABOR"); */
}
|	CWD check_login CRLF
{
    commandret = 1;
    if ($2)
        commandret = cwd(".");   /*cwd(pw->pw_dir); */
}
|	CWD check_login SP pathname CRLF
{
    commandret = 1;
    if ($2 && $4 != NULL)
        commandret = cwd($4);
    if ($4 != NULL)
        free($4);
}
|	MKD check_login SP pathname CRLF
{
    commandret = 1;
    if ($2 && $4 != NULL)
        commandret = makedir($4);
    if ($4 != NULL)
        free($4);
}
|	RMD check_login SP pathname CRLF
{
    commandret = 1;
    if ($2 && $4 != NULL)
        commandret = removedir($4);
    if ($4 != NULL)
        free($4);
}
|	CDUP check_login CRLF
{
    commandret = 1;
    if ($2)
        commandret = cwd("..");
}

|  SITE SP CDPATH check_login CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
        cdpath();
}

|  SITE SP ALIAS check_login CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
        alias((char *)NULL);
}

|  SITE SP ALIAS check_login SP STRING CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
        alias($6);
    free($6);
}

|  SITE SP HELP check_login SP STRING CRLF
{
    if ($4 && has_access("-help", 0, 0, NULL))
        help(sitetab, (char *) $6);
    free($6);
}

|  SITE SP HELP check_login CRLF
{
    if ($4 && has_access("-help", 0, 0, NULL))
    {
        char tempbuf[MAXPATHLEN];
        struct stat st;
        gl_auto_check_sprintf(tempbuf, MAXPATHLEN, "%s/help/site.help", datapath);
        if (stat(tempbuf, &st) < 0)
            help(sitetab, (char *)NULL);
        else
        {
            show_help( 200, "site.help" );
            stringreply(200, 187, 0);
            /*reply(200, "Use \"SITE HELP <command>\" for syntax help."); */
        }
    }
}

|  SITE SP FLAGS check_login CRLF
{
    if ($4 && has_access("-flags",0, 0, NULL))
        display_flags(uf.name);
}

|  SITE SP FLAGS check_login SP STRING CRLF
{
    if ($4 && has_access("-flags", 0, 0, NULL))
        display_flags($6);

    free($6);
}

|  SITE SP KILL check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-kill", 0, 0, NULL))
    {
        show_help( 200, "site.kill" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
        commandret = 0;
    }
}


|  SITE SP KILL check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-kill", 0, 0, NULL))
        commandret = dokill(200, $6);

    free($6);
}

|  SITE SP KICK check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-kick", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.kick" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP KICK check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-kick", 0, 0, NULL))
        commandret = killuser( 200, $6);

    free($6);
}

|  SITE SP EMULATE check_login SP STRING CRLF
{
    if ($4)
    {
        if (emulator || has_access("-emulate", 1, 0, NULL))
        {
            if (load_userfile($6) != 0)
                stringreply(200, 370, 0, $6);
            /*reply(200, "!HError loading userfile for %s!0", $6); */
            else
            {
                emulator = 1;
                sysoplog("User '%s' is now emulating '%s'",
                    uf.name, ug.name);
                copy_user(&uf, &ug);
                load_environ(1);
                stringreply(200, 631, 0, $6);
                /*reply(200, "You are now %s.", $6); */
            }
        }
        else
            stringreply(200, 22, 0); /* no access */
        /*reply(200, "You do not have access to this command."); */
    }
    free($6);
}

|  SITE SP GRPDEL check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-grpdel", 0, 0, NULL))
    {
        commandret = 0;
        show_help(200, "site.grpdel");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GRPDEL check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-grpdel", 0, 0, NULL))
        commandret = groupdel(200, $6);
    free($6);
}

|  SITE SP GRPREN check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-grpren", 0, 0, NULL))
    {
        commandret = 0;
        show_help(200, "site.grpren");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GRPREN check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-grpren", 0, 0, NULL))
    {
        commandret = group_rename(200, $6);
    }
    free($6);
}

|  SITE SP GRPADD check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-grpadd", 0, 0, NULL))
    {
        commandret = 0;
        show_help(200, "site.grpadd");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GRPADD check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-grpadd", 0, 0, NULL))
        commandret = groupadd(200, $6);
    free($6);
}

|  SITE SP GRPNFO check_login CRLF
{
    if ($4 && has_access("-grpnfo", 0, 0, NULL))
    {
        show_help(200,"site.grpnfo");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GRPNFO check_login SP STRING CRLF
{
    if ($4 && has_access("-grpnfo", 0, 0, NULL))
        groupdesc(200, $6);
    free ($6);
}

|  SITE SP GRP check_login CRLF
{
    if ($4 && has_access("-grp", 0, 0, NULL))
    {
        show_help(200,"site.grp");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GRP check_login SP STRING CRLF
{
    if ($4 && has_access("-grp", 0, 0, NULL))
        showgroup(200, $6);
    free($6);
}

|  SITE SP GRPCHANGE check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-grpchange", 0, 0, NULL))
    {
        commandret = 0;
        show_help(200, "site.grpchange");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GRPCHANGE check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-grpchange", 0, 0, NULL))
    {
        if ($6[0] == '{' && $6[1] == ' ')
            commandret = gfchange_mult($6);
        else if ($6[0] == '*' && $6[1] == ' ')
            commandret = gfchange_all(&$6[2]);
        else
            commandret = gfchange(200, $6, 0);
    }
    free( $6 );
}

|  SITE SP ADDUSER check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-adduser", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.adduser" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP ADDUSER check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-adduser", 0, 0, NULL))
        commandret = adduser( 200, (char *)NULL, $6);
    free($6);
}

|  SITE SP RENUSER check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-renuser", 0, 0, NULL)) {
        commandret = 0;
        stringreply(200, 191, 0);
        /*reply(200, "USAGE: SITE RENUSER <old_username> <new_username>"); */
    }
}

|  SITE SP RENUSER check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-renuser", 0, 0, NULL))
        commandret = renuser(200, $6);
    free($6);
}

|  SITE SP GADDUSER check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-gadduser", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.gadduser" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GADDUSER check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-gadduser", 0, 0, NULL))
    {
        char *uname, *gname, *upass;
        char argument[BUFSIZ];
        char *argend = $6+strlen($6);

        gname = strtok($6, " ");
        uname = strtok(NULL, " ");
        if (uname)
        {
            upass = uname+strlen(uname)+1;
            if (upass > argend)
                upass = " ";
            snprintf(argument, sizeof(argument), "%s %s", uname, upass);
            commandret = adduser(200, gname, argument);
        }
        else
            stringreply(530, 192, 0);
        /*reply(530, "Username not specified."); */
    }
    free($6);
}

|  SITE SP DELUSER check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-deluser", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.deluser" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP DELUSER check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-deluser", 0, 0, NULL))
        commandret = deluser(200, $6);

    free($6);
}


|  SITE SP READD check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-readd", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.readd.top" );
        if ( !list_deleted_users( 200 ) )
            stringreply(200, 193, 1);
        /*lreply( 200, "<None>"); */
        show_help( 200, "site.readd.bottom" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP READD check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-readd", 0, 0, NULL))
        commandret = readd(200, $6);

    free($6);
}

|  SITE SP LASTON check_login CRLF
{
    if ($4 && has_access("-laston", 0, 0, NULL))
    {
        show_text(200, "laston.head");
        show_lastonline(200, "");
        show_text(200, "laston.foot");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP LASTON check_login SP STRING CRLF
{
    if ($4 && has_access("-laston", 0, 0, NULL))
    {
        show_text(200, "laston.head");
        show_lastonline(200, $6);
        show_text(200, "laston.foot");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP UPDATE check_login CRLF
{
    if ($4 && has_access("-update", 0, 0, NULL))
    {
        show_help(200, "site.update");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP UPDATE check_login SP STRING CRLF
{
    if ($4 && has_access("-update", 0, 0, NULL))
    {
        if (!strcmp($6, "-v"))
        {
            show_help(200, "site.update");
            stringreply(200, 7, 0);
            /*reply(200, "!HCommand Successful.!0"); */
        }
        else if (!strncmp($6, "-v ", 3))
            update($6 + 3, 0);
        else
            update($6, 1);
    }
    free($6);
}

|  SITE SP CHGRP check_login CRLF
{
    if ($4 && has_access("-chgrp", 0, 0, NULL))
    {
        show_help( 200, "site.chgrp" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP CHGRP check_login SP STRING CRLF
{
    if ($4 && has_access("-chgrp", 0, 0, NULL))
        sgroup( 200, $6 );
    free($6);
}

|  SITE SP CHPGRP check_login CRLF
{
    if ($4 && has_access("-chpgrp", 0, 0, NULL))
    {
        show_help( 200, "site.chpgrp" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP CHPGRP check_login SP STRING CRLF
{
    if ($4 && has_access("-chpgrp", 0, 0, NULL))
        chpgroup( 200, $6 );
    free($6);
}

|  SITE SP CHGADMIN check_login CRLF
{
    if ($4 && has_access("-chgadmin", 0, 0, NULL))
    {
        show_help(200, "site.chgadmin");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP CHGADMIN check_login SP STRING CRLF
{
    if ($4 && has_access("-chgadmin", 0, 0, NULL))
        changegroupadmin(200, $6);
    free($6);
}

|  SITE SP VERS check_login CRLF
{
    if ($4 && has_access("-misc", 0, 0, NULL))
        stringreply(200, 194, 0, GetGlVersion());
    /*reply(200, "%s", GetGLVersion()); */
}

|  SITE SP UNNUKES check_login CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_text(200, "unnukes.head");
        list_unnukes(200, "10");
        show_text(200, "unnukes.foot");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP UNNUKES check_login SP STRING CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_text(200, "unnukes.head");
        list_unnukes(200, $6);
        show_text(200, "unnukes.foot");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP NUKES check_login CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_text(200, "nukes.head");
        list_nukes(200, "10" );
        show_text(200, "nukes.foot");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP NUKES check_login SP STRING CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_text(200, "nukes.head");
        list_nukes(200, $6 );
        show_text(200, "nukes.foot");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP PURGE check_login CRLF
{
    if ($4 && has_access("-purge", 0, 0, NULL))
    {
        show_help( 200, "site.purge" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP PURGE check_login SP STRING CRLF
{
    if ($4 && has_access("-purge", 0, 0, NULL))
        purge_users(200, $6);
    free ($6);
}

|  SITE SP LOGINS check_login CRLF
{
    if ($4 && has_access("-logins", 0, 0, NULL))
        show_log(200, 0, "login.log");
}

|  SITE SP LOGINS check_login SP STRING CRLF
{
    if ($4 && has_access("-logins", 0, 0, NULL))
        show_log(200, $6, "login.log");
    free ($6);
}

|  SITE SP REQLOG check_login CRLF
{
    if ($4 && has_access("-reqlog", 0, 0, NULL))
        show_log(200, 0, "request.log");
}

|  SITE SP REQLOG check_login SP STRING CRLF
{
    if ($4 && has_access("-reqlog", 0, 0, NULL))
        show_log(200, $6, "request.log");
    free ($6);
}

|  SITE SP SYSLOG check_login CRLF
{
    if ($4 && has_access("-syslog", 0, 0, NULL))
        show_log(200, NULL, "sysop.log");
}

|  SITE SP SYSLOG check_login SP STRING CRLF
{
    if ($4 && has_access("-syslog", 0, 0, NULL))
        show_log(200, $6, "sysop.log");
    free ($6);
}


|  SITE SP ERRLOG check_login CRLF
{
    if ($4 && has_access("-errlog", 0, 0, NULL))
        show_log(200, NULL, "error.log");
}

|  SITE SP ERRLOG check_login SP STRING CRLF
{
    if ($4 && has_access("-errlog", 0, 0, NULL))
        show_log(200, $6, "error.log");
    free ($6);
}

|  SITE SP NUKETOP check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 11, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP NUKETOP check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 11, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP TRAFFIC check_login CRLF
{
    if ($4 && has_access("-traffic", 0, 0, NULL))
    {
        site_traffic(200);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP WKUP check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 1, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free ($6);
}

|  SITE SP WKUP check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 1, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP WKDN check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 2, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP WKDN check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 2, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP ALUP check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 3, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP ALUP check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 3, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP ALDN check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 4, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP ALDN check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 4, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GPAL check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 9, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP GPAL check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 9, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GPWK check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 10, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP GPWK check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 10, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GPWD check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats( 200, 12, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP GPWD check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 12, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GPAD check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 13, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP GPAD check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 13, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP MONTHUP check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 7, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP MONTHUP check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 7, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP MONTHDN check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 8, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}
|  SITE SP MONTHDN check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 8, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GPMONTHUP check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 14, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP GPMONTHUP check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 14, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GPMONTHDN check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 15, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP GPMONTHDN check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 15, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP DAYUP check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 5, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP DAYUP check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 5, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP DAYDN check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 6, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP DAYDN check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 6, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GPDAYUP check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 16, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP GPDAYUP check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 16, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GPDAYDN check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 17, $6);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}

|  SITE SP GPDAYDN check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
    {
        site_stats(200, 17, "10");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP WHO check_login CRLF
{
    if ($4 && has_access("-who", 0, 0, NULL))
    {
        who( 200, 1);
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP SWHO check_login CRLF
{
    if ($4 && has_access("-swho", 0, 0, NULL))
    {
        who( 200, 0 );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP TAGLINE check_login CRLF
{
    if ($4 && has_access("-user", 0, 0, NULL))
        stringreply(200, 195, 0, uf.tagline);
    /*reply(200, "!GCurrent Tagline: !D%s!0", uf.tagline); */
}

|  SITE SP TAGLINE check_login SP STRING CRLF
{
    if ($4 && has_access("-user", 0, 0, NULL))
        tagline($6);
    free($6);
}

|  SITE SP MSG check_login CRLF
{
    if ($4 && has_access("-msg", 0, 0, NULL))
    {
        show_help(200, "site.msg");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}


|  SITE SP MSG check_login SP STRING CRLF
{
    if ($4 && has_access("-msg", 0, 0, NULL))
    {
        if (!strcasecmp($6, "read"))
            read_msgs(200, 1);
        else if (!strcasecmp($6, "tread"))
            read_msgs(200, 0);
        else if (!strcasecmp($6, "save"))
            save_msgs(200);
        else if (!strcasecmp($6, "purge"))
        {
            del_msgs();
            stringreply(200, 196, 0);
            /*reply(200, "Your TRASH has been emptied."); */
        }
        else if ($6[0] == '{' && $6[1] == ' ')
            send_mult_msg($6);
        else if ($6[0] == '*' && $6[1] == ' ')
            send_glob_msg(&$6[2]);
        else if ($6[0] == '=')
            send_grp_msg(&$6[1]);
        else /* if (has_access("-msg", 0, 0, NULL)) */
            send_msg( 200, $6, 1 );
    }
    free($6);
}


|  SITE SP WELCOME check_login CRLF
{
    if ($4 && has_access("-info", 0, 0, NULL))
    {
        struct aclmember *entry=NULL;
        while (getaclentry("welcome_msg", &entry) && ARG1)
        {
            if (has_access("welcome_msg", 1, 1, entry))
            {
                if (!show_message( 200, ARG0 ))
                    stringreply(200, 197, 1);
                /*reply(200, "No welcome message found!"); */
            }
        }
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP ONEL check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-onel", 0, 0, NULL))
    {
        show_text( 200, "onel.head" );
        commandret = show_oneliners(200);
        if (commandret > 0)
            commandret = 0;
        else
            commandret = 1;
        show_text( 200, "onel.foot" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}


|  SITE SP ONEL check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-oneladd", 0, 0, NULL))
        commandret = add_oneliner( $6 );
    free($6);
}

|  SITE SP PASSWD check_login CRLF
{
    if ($4 && has_access("-passwd", 0, 0, NULL))
        stringreply(200, 198, 0);
    /*reply(200, "Usage: SITE PASSWD <password>"); */
}

|  SITE SP PASSWD check_login SP STRING CRLF
{
    if ($4 && has_access("-passwd", 0, 0, NULL))
    {
        char tempbuf[BUFSIZ];
        if (strlen($6) > MAX_PASS_SIZ) /* DES limit */
            stringreply(200, 199, 0, MAX_PASS_SIZ);
        /*reply(200, "Password too long: max %d chars", MAX_PASS_SIZ); */
        else
        {
            snprintf(tempbuf, sizeof(tempbuf), "%s %s", uf.name, $6);
            if (userpass(200, 0, tempbuf) == 0)
                stringreply(200, 7, 0);
            /*reply(200, "!HCommand Successful.!0"); */
            else
                stringreply(200, 200, 0);
            /*reply(200, "Password change failed."); */
        }
    }
    free($6);
}

|  SITE SP CHPASS check_login CRLF
{
    if ($4 && has_access("-chpass", 0, 0, NULL))
        stringreply(200, 201, 0);
    /*reply(200, "Usage: SITE CHPASS <username> <password>"); */
}

|  SITE SP CHPASS check_login SP STRING CRLF
{
    if ($4 && has_access("-chpass", 0, 0, NULL))
    {
        if (userpass( 200, 1, $6) == 0)
            stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
        else
            stringreply(200, 200, 0);
        /*reply(200, "Password change failed."); */
    }
    free($6);
}

|  SITE SP REQUEST check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-requestadd", 0, 0, NULL))
        commandret = add_request($6);

    free($6);
}
|  SITE SP REQUEST check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-request", 0, 0, NULL))
    {
        show_text( 200, "request.head" );
        commandret = show_requests(200);
        if (commandret > 0)
            commandret = 0;  /* success */
        else
            commandret = 1;
        show_text( 200, "request.foot" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP REQFILLED check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-request", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.reqfilled");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}


|  SITE SP REQFILLED check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-request", 0, 0, NULL))
        commandret = request_filled($6);

    free($6);
}

|  SITE SP SEEN check_login CRLF
{
    if ($4 && has_access("-seen", 0, 0, NULL))
        stringreply(200, 202, 0);
    /*reply(200, "You must supply a username."); */
}
|  SITE SP SEEN check_login SP STRING CRLF
{
    if ($4 && has_access("-seen", 0, 0, NULL))
        seen_user( 200, $6);

    free($6);
}
|  SITE SP TAKE check_login CRLF
{
    if ($4 && has_access("-take", 0, 0, NULL))
    {
        show_help(200, "site.take" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}
|  SITE SP TAKE check_login SP STRING CRLF
{
    if ($4 && has_access("-take", 0, 0, NULL))
        take_credits(200, $6);
    free ($6);
}

|  SITE SP GIVE check_login CRLF
{
    if ($4 && has_access("-give", 0, 0, NULL))
    {
        show_help( 200, "site.give" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}


|  SITE SP GIVE check_login SP STRING CRLF
{
    if ($4 && has_access("-give", 0, 0, NULL))
        give_credits( 200, $6 );
    free( $6 );
}

|  SITE SP UNNUKE check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-unnuke", 0, 0, NULL))
    {
        commandret = 0;
        show_help(200, "site.unnuke");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP UNNUKE check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-unnuke", 0, 0, NULL))
        commandret = unnuke(200, $6);
    free( $6 );
}

|  SITE SP NUKE check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-nuke", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.nuke" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}


|  SITE SP NUKE check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-nuke", 0, 0, NULL))
        commandret = nuke( 200, $6 );
    free( $6 );
}

|  SITE SP SEARCH check_login CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_help( 200, "site.search" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}


|  SITE SP SEARCH check_login SP STRING CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
        slocate( 200, $6 );

    free( $6 );
}

|  SITE SP ADDIP check_login CRLF
{
    if ($4 && has_access("-addip", 0, 0, NULL))
    {
        show_help( 200, "site.addip" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}


|  SITE SP ADDIP check_login SP STRING CRLF
{
    if ($4 && has_access("-addip", 0, 0, NULL))
    {
        addip( 200, $6 );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free( $6 );
}

|  SITE SP DELIP check_login CRLF
{
    if ($4 && (has_access("-delip", 1, 0, NULL) || has_access("-delownip", 1, 0, NULL)))
    {
        show_help( 200, "site.delip" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    else
    {
        nareply("-delip");
    }
}

|  SITE SP DELIP check_login SP STRING CRLF
{
    if ($4 && (has_access("-delip", 1, 0, NULL) || has_access("-delownip", 1, 0, NULL)))
    {
        delip( 200, $6 );
    }
    else
    {
        nareply("-delip");
    }
    free( $6 );
}

|  SITE SP CHANGE check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-change", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.change" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP CHANGE check_login SP STRING CRLF
{
    commandret = 1;
    if ($4)
    {
        if ($6[0] == '{' && $6[1] == ' ')
            commandret = ufchange_mult($6);
        else if ($6[0] == '*' && $6[1] == ' ')
            commandret = ufchange_all(&$6[2]);
        else if ($6[0] == '=')
            commandret = ufchange_grp(&$6[1]);
        else
            commandret = ufchange( 200, $6, 0 );
    }
    free( $6 );
}

|  SITE SP USERS check_login CRLF
{
    if ($4 && has_access("-users", 0, 0, NULL))
        list_detail(200, "ALL");
}

|  SITE SP USERS check_login SP STRING CRLF
{
    if ($4 && has_access("-users", 0, 0, NULL))
        list_detail(200, $6);
    free( $6 );
}

|  SITE SP USER check_login CRLF
{
    if ($4 && has_access("-users", 0, 0, NULL))
    {
        int retval;
        retval = userlist( 200 );
        stringreply(200, 203, 0, retval);
        /*reply(200, "%d total users on site.", retval); */
    }
}

|  SITE SP USER check_login SP STRING CRLF
{
    if ($4 && has_access("-user", 0, 0, NULL))
        showuser( 200, $6 );

    free( $6 );
}

|  SITE SP SHOW check_login CRLF
{
    if ($4 && has_access("-show", 0, 0, NULL))
    {
        show_help(200, "site.show");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP SHOW check_login SP STRING CRLF
{
    if ($4 && has_access("-show", 0, 0, NULL))
        show_userfile(200, $6);
    free( $6 );
}

|  SITE SP GROUPS check_login CRLF
{
    if ($4 && has_access("-groups", 0, 0, NULL))
        list_available_groups( 200 );
}

|  SITE SP GROUP check_login CRLF
{
    if ($4 && has_access("-group", 0, 0, NULL))
    {
        list_groups( 200 );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP GROUP check_login SP STRING CRLF
{
    if ($4 && has_access("-group", 0, 0, NULL))
        setgroup( 200, $6 );
    free( $6 );
}

|  SITE SP COLOR check_login CRLF
{
    if ($4 && has_access("-misc", 0, 0, NULL))
    {
        if (lockload_userfile(uf.name))
        {
            unlock_userfile(uf.name);
            stringreply(200, 370, 0, uf.name);
            /*reply(200, "!HError loading userfile for %s!0", uf.name); */
        }
        else
        {
            if ( usecolor != 0 )
            {
                usecolor = 0;
                stringreply(200, 205, 0);
                /*reply(200, "Color Mode Off."); */
                change_flags(uf.flags, "-5");
            }
            else
            {
                usecolor = 1;
                stringreply(200, 206, 0);
                /*reply(200, "Color Mode On."); */
                change_flags(uf.flags, "+5");
            }
            update_user(&uf);
        }
    }
}

|  SITE SP COLOR check_login SP STRING CRLF
{
    if ($4 && has_access("-misc", 0, 0, NULL))
    {
        if (lockload_userfile(uf.name))
        {
            unlock_userfile(uf.name);
            stringreply(200, 370, 0, uf.name);
            /*reply(200, "!HError loading userfile for %s!0", uf.name); */
        }
        else
        {
            if (strcmp($6, "off") == 0)
            {
                usecolor = 0;
                stringreply(200, 205, 0);
                /*reply(200, "Color Mode Off."); */
                change_flags(uf.flags, "-5");
            }
            else if (strcmp($6, "on") == 0)
            {
                usecolor = 1;
                stringreply(200, 206, 0);
                /*reply(200, "Color Mode On."); */
                change_flags(uf.flags, "+5");
            }
            else
            { /* just display status */
                if (usecolor == 0)
                    stringreply(200, 205, 0);
                /*reply(200, "Color Mode Off."); */
                else /* if (usecolor == 1) */
                    stringreply(200, 206, 0);
                /*reply(200, "Color Mode On."); */
            }
            update_user(&uf);
        }
    }
    free( $6 );
}

|  SITE SP GINFO check_login CRLF
{
    if ($4 && has_access("-ginfo", 0, 0, NULL))
    {
        char tempbuf[24];
        if (has_type(uf.flags, _GADMIN_) && first_gadmin_group(tempbuf))
            groupinfo(200, tempbuf);
        else
        {
            show_help( 200, "site.ginfo" );
            stringreply(200, 7, 0);
            /*reply(200, "!HCommand Successful.!0"); */
        }
    }
}

|  SITE SP GINFO check_login SP STRING CRLF
{
    if ($4 && has_access("-ginfo", 0, 0, NULL))
    {
        char tempbuf[24];
        if (strlen($6) < sizeof(tempbuf))
        {
            gl_auto_check_strcpy(tempbuf, $6, sizeof(tempbuf));
            if (has_type(uf.flags, _GADMIN_) && isgroup(tempbuf, 0, 0, 0))
            {
                if (isgadmin(&uf, tempbuf))
                    groupinfo(200, tempbuf);
                else
                    stringreply(200, 207, 0, $6);
                /*reply(200, "You are not GADMIN for %s", $6); */
            }
            else
                groupinfo(200, $6);
        }
        else
            groupinfo(200, $6);
    }
    free( $6 );
}

|  SITE SP DUPE check_login CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_help( 200, "site.dupe" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}


|  SITE SP DUPE check_login SP STRING CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        (void)sitedupe( 200, $6 );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free( $6 );
}

|  SITE SP UNDUPE check_login CRLF
{
    if ($4 && has_access("-undupe", 0, 0, NULL))
    {
        show_help( 200, "site.undupe" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}
|  SITE SP UNDUPE check_login SP STRING CRLF
{
    if ($4 && has_access("-undupe", 0, 0, NULL))
    {
        delete_dupe( $6, 1 );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free( $6 );
}

|  SITE SP PREDUPE check_login CRLF
{
    if ($4 && has_access("-predupe", 0, 0, NULL))
    {
        show_help( 200, "site.predupe" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}
|  SITE SP PREDUPE check_login SP STRING CRLF
{
    if ($4 && has_access("-predupe", 0, 0, NULL))
    {
        if (add_dupe($6) == 0) /* error adding? */
            stringreply(200, 243, 0, $6);
        /*reply(200, "Error adding %s to dupefile.", $6); */
        else
            stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free( $6 );
}
|  SITE SP FDUPE check_login CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_help( 200, "site.fdupe");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}
|  SITE SP FDUPE check_login SP STRING CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        (void)sitefdupe( 200, $6 );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free($6);
}
|  SITE SP TIME check_login CRLF
{
    if ($4 && has_access("-misc", 0, 0, NULL))
        display_time();
}

|  SITE SP NEW check_login CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_text(200, "new.head");
        show_newx( 200, NULL, "10" );
        show_text(200, "new.foot");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP NEW check_login SP STRING CRLF
{
    if ($4 && has_access("-dirs", 0, 0, NULL))
    {
        show_text(200, "new.head");
        if ($6[0] == '.')
        {
            if ($6[1] == ' ' && $6[2] != '\0')
                show_newx(200, ".", $6+2);
            else
                show_newx(200, ".", "10");
        }
        else
            show_newx( 200, NULL, $6 );
        show_text(200, "new.foot");
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
    free( $6 );
}

|  SITE SP STAT check_login CRLF
{
    if ($4)
    {
        if (icandositestat || has_access("-stat", 1, 0, NULL))
        {
            show_stats(0);
            icandositestat = 1;
        }
        else
            nareply("-stat");
    }
}

|  SITE SP STATS check_login CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
        (void)show_xferstats(200, pw->pw_name );
}

|  SITE SP STATS check_login SP STRING CRLF
{
    if ($4 && has_access("-stats", 0, 0, NULL))
        (void)show_xferstats(200, $6);
    free($6);
}

|  SITE SP WIPE check_login CRLF
{
    commandret = 1;
    if ($4 && has_access("-wipe", 0, 0, NULL))
    {
        commandret = 0;
        show_help( 200, "site.wipe" );
        stringreply(200, 7, 0);
        /*reply(200, "!HCommand Successful.!0"); */
    }
}

|  SITE SP WIPE check_login SP STRING CRLF
{
    commandret = 1;
    if ($4 && has_access("-wipe", 0, 0, NULL))
        commandret = sitewipe(200, $6);
    free($6);
}

|  SITE SP CHMOD check_login SP octal_number SP pathname CRLF
{
    if ($4 && has_access("-chmod", 0, 0, NULL))
    {
        uid_t   oldid = geteuid();
        delay_signaling();
        seteuid(0);
        if ($6 > 0777 || $6 < 0)
            stringreply(501, 208, 0);
        /*reply(501, "CHMOD: Mode value must be between 0 and 0777"); */
        else
        {
            char fulldir[MAXPATHLEN];
            gl_real_path($8 , fulldir, 1);
            if (check_home(fulldir))
            {
                /* act on a pinned fd, not the re-resolved string: a symlink
                 * swap after check_home() makes the O_NOFOLLOW open fail
                 * (ELOOP) instead of redirecting this root-euid chmod. */
                int cfd = open(fulldir, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
                if (cfd < 0 || fchmod(cfd, $6) < 0)
                    perror_reply(550, (char *) $8);
                else
                    stringreply(200, 9, 0, "CHMOD");
                if (cfd >= 0)
                    close(cfd);
                /*reply(200, "%s command successful.", "CHMOD"); */
            }
            else
            {
                stringreply(501, 584, 0);
                /*reply(501, "CHMOD: It is not possible to CHMOD outside your homedir!"); */
            }
        }
        seteuid(oldid);
        enable_signaling();
    }
    free( $8);
}

|  SITE SP IDLE check_login CRLF
{
    if ($4 && has_access("-misc", 0, 0, NULL))
        stringreply(200, 210, 0, timeout, maxtimeout);
    /*reply(200, "Current IDLE time limit is %d seconds; max %d", timeout, maxtimeout); */
}

|  SITE SP IDLE check_login SP NUMBER CRLF
{
    if ($4 && has_access("-misc", 0, 0, NULL))
    {
        int check_ok=1;

        if ($6 == 0)
        {
            if ((uf.idle_time!=0) && (!has_type(uf.flags, _IDLER_)))
            {
                //trying to set zero idle time and is not idler
                check_ok=0;
            }
        }

        if (($6 <= 0) || ($6 > maxtimeout))
        {
            //trying to set totally wrong timeout
            check_ok=0;
        }

        if (check_ok==0)
        {
            stringreply(501, 211, 0, maxtimeout);
            /*reply(501, "Maximum IDLE time must be between 1 and %d seconds", maxtimeout); */
        }
        else
        {
            timeout = $6;
            alarm((unsigned) timeout);
            stringreply(200, 212, 0, timeout);
            /*reply(200, "Maximum IDLE time set to %d seconds", timeout); */
        }
    }
}

|  SITE SP XDUPE check_login CRLF
{
    if ($4)
        get_xdupemode();
}
|  SITE SP XDUPE check_login SP STRING CRLF
{
    if ($4)
        set_xdupemode ((char *) $6);

    free( $6);
}
|  STOU check_login SP pathname CRLF
{
    commandret = 1;
    if ($2)
    {
        //unique doesnt work properly anyway
        stringreply(504, 219, 0, "STOU");
        /*reply(504,"%s is not a supported command", "STOU"); */
    }
    if ($4 != NULL)
        free( $4);
}
|  QUIT CRLF {
    struct aclmember *entry = NULL;
    if ( logged_in )
    {
        while (getaclentry("goodbye_msg", &entry) && ARG1)
        {
            if (has_access("goodbye_msg", 1, 1, entry))
            {
                show_message(221, ARG0);
                reply(221, "%s", "");
                break;
            }
        }
        del_msgs(); /* if user uses quit, purge his trash 'basket'
                    messages won't be purged if user loses connection */
    }
    else
        stringreply(221, 173, 0);
    /*reply(221, "Goodbye."); */
    dologout(0);
}
|	error CRLF
{
    yyerrok;
}
;

pcmd:
PORT check_login SP host_port CRLF
{
    if ($2 && $4)
    {
        if (epsvall)
        {
            stringreply(503, 30, 0, "PORT");
            /*reply(503, "%s rejected after EPSV ALL.", "PORT"); */
        }
        else
        {
            usedefault = MODE_ACTIVE;
            datacmdmode = CMD_MODE_PORT;
            gl_close_data();
            stringreply(200, 9, 0, "PORT");
            /*reply(200, "%s command successful.", "PORT"); */
        }
    }
}
|	EPRT check_login SP af_host_port CRLF
{
    if ($2 && $4)
    {
        if (epsvall)
        {
            stringreply(503, 30, 0, "EPRT");
            /*reply(503, "%s rejected after EPSV ALL.", "EPRT"); */
        }
        else
        {
            usedefault = MODE_ACTIVE;
            datacmdmode = CMD_MODE_EPRT;
            gl_close_data();
            stringreply(200, 9, 0, "EPRT");
            /*reply(200, "%s command successful.", "EPRT"); */
        }
    }
}
|	PASV check_login CRLF
{
    commandret = 1;
    if ($2)
    {
        if (epsvall)
        {
            stringreply(503, 30, 0, "PASV");
            /*reply(503, "%s rejected after EPSV ALL.", "PASV"); */
        }
        else
        {
            commandret = passive(CMD_MODE_PASV, AF_INET);
        }
    }
}
|	EPSV check_login CRLF
{
    commandret = 1;
    if ($2)
        commandret = passive(CMD_MODE_EPSV, AF_UNSPEC);
}
|	EPSV check_login SP STRING CRLF
{
    commandret = 1;
    if ($2)
    {
        if ($4[0] == '1' && !$4[1])
            commandret = passive(CMD_MODE_EPSV, AF_INET);
        else if ($4[0] == '2' && !$4[1])
            commandret = passive(CMD_MODE_EPSV, AF_INET6);
        else if (!strcasecmp("ALL", $4))
        {
            epsvall = 1;
            stringreply(200, 29, 0);
            /*reply(200, "EPSV ALL accepted, rejecting all other data commands."); */
        }
        else
        {
            stringreply(522, 26, 0, "1,2");
            /*reply(522, "Network protocol not supported, use (%s)", "1,2"); */
        }
    }
    free($4);
}
|	CEPR check_login CRLF
{
    commandret = 1;
    if ($2)
    {
        commandret = 0;
        if (cepr_on)
        {
            stringreply(200, 33, 0, "enabled");
            /*reply(200, "Custom Extended Passive Reply %s", "enabled"); */
        }
        else
        {
            stringreply(200, 33, 0, "disabled");
            /*reply(200, "Custom Extended Passive Reply %s", "disabled"); */
        }
    }
}
|	CEPR check_login SP STRING CRLF
{
    commandret = 1;
    if ($2 && $4)
    {
        commandret = 0;

        if (!strcasecmp($4, "ON"))
        {
            cepr_on = 1;
            stringreply(200, 33, 0, "enabled");
            /*reply(200, "Custom Extended Passive Reply %s", "enabled"); */
        }
        else if (!strcasecmp($4, "OFF"))
        {
            cepr_on = 0;
            stringreply(200, 33, 0, "disabled");
            /*reply(200, "Custom Extended Passive Reply %s", "disabled"); */
        }
        else
        {
            stringreply(504, 34, 0);
            /*reply(504, "Wrong CEPR command. Only supported are CEPR ON and CEPR OFF"); */
            commandret = 1;
        }
    }
    free($4);
}
|	SSCN check_login CRLF
{
    commandret = 1;
    if ($2)
    {
        commandret = 0;
        if (sscn_on)
        {
            stringreply(200, 627, 0, "CLIENT");
            /*reply(200, "SSCN:%s METHOD", "CLIENT"); */
        }
        else
        {
            stringreply(200, 627, 0, "SERVER");
            /*reply(200, "SSCN:%s METHOD", "SERVER"); */
        }
    }
}
|	SSCN check_login SP STRING CRLF
{
    commandret = 1;
    if ($2 && $4)
    {
        commandret = 0;

        if (strcasecmp($4, "ON")==0)
        {
            sscn_on = 1;
            stringreply(200, 627, 0, "CLIENT");
            /*reply(200, "SSCN:%s METHOD", "CLIENT"); */
        }
        else
            if (strcasecmp($4, "OFF")==0)
            {
                sscn_on = 0;
                stringreply(200, 627, 0, "SERVER");
                /*reply(200, "SSCN:%s METHOD", "SERVER"); */
            }
            else
            {
                stringreply(504, 628, 0);
                /*reply(504, "Wrong SSCN command. Only supported are SSCN ON and SSCN OFF"); */
                commandret = 1;
            }

    }
    free($4);
}
|	CPSV check_login CRLF
{
    commandret = 1;
    if ($2)
    {
        if (epsvall)
        {
            stringreply(503, 30, 0, "CPSV");
            /*reply(503, "%s rejected after EPSV ALL.", "CPSV"); */
        }
        else
        {
            commandret = passive(CMD_MODE_CPSV, AF_INET);
        }
    }
}
|	TYPE SP type_code CRLF
{
    commandret = 1;
    switch (cmd_type)
    {
    case TYPE_A:
        if (cmd_form == FORM_N)
        {
            stringreply(200, 16, 0, 'A');
            /*reply(200, "Type set to %c.", 'A'); */
            type = cmd_type;
            commandret = 0;
        }
        else
            stringreply(504, 174, 0);
        /*reply(504, "Form must be N."); */
        break;

    case TYPE_E:
        stringreply(504, 175, 0);
        /*reply(504, "Type E not implemented."); */
        break;

    case TYPE_I:
        stringreply(200, 16, 0, 'I');
        /*reply(200, "Type set to %c.", 'I'); */
        type = cmd_type;
        commandret = 0;
        break;

    case TYPE_L:
#if NBBY == 8

        if (cmd_bytesz == 8)
        {
            stringreply(200, 177, 0);
            /*reply(200, "Type set to L (byte size 8)."); */
            type = cmd_type;
            commandret = 0;
        }
        else
            stringreply(504, 178, 0);
        /*reply(504, "Byte size must be 8."); */
#else /* NBBY == 8 */

        UNIMPLEMENTED for NBBY != 8
#endif /* NBBY == 8 */

    }
}
|	STRU SP struct_code CRLF
{
    switch ($3)
    {

    case STRU_F:
        stringreply(200, 179, 0);
        /*reply(200, "STRU F ok."); */
        break;

    default:
        stringreply(504, 180, 0);
        /*reply(504, "Unimplemented STRU type."); */
        commandret = 1;
    }
}
|	MODE SP mode_code CRLF
{
    switch ($3)
    {

    case MODE_S:
        stringreply(200, 181, 0);
        /*reply(200, "MODE S ok."); */
        break;

    default:
        stringreply(502, 182, 0);
        /*reply(502, "Unimplemented MODE type."); */
        commandret = 1;
    }
}
|	ALLO SP NUMBER CRLF
{
    if ($3 < 0)
    {
        reply(501, "Invalid ALLO argument.");
        commandret = 1;
    }
    else
        stringreply(202, 183, 0);
    /*reply(202, "ALLO command ignored."); */
}
|	ALLO SP NUMBER SP R SP NUMBER CRLF
{
    if ($3 < 0 || $7 < 0)
    {
        reply(501, "Invalid ALLO argument.");
        commandret = 1;
    }
    else
        stringreply(202, 183, 0);
    /*reply(202, "ALLO command ignored."); */
}
|	STAT check_login SP pathname CRLF
{
    if ($2 && $4 != NULL)
        statfilecmd((char *) $4);
    if ($4 != NULL)
        free( $4);
}
|	STAT check_login CRLF
{
    if ($2)
        statcmd();
}
|  FEAT CRLF
{
    char *feats[] = {"AUTH TLS", "AUTH SSL", "PBSZ", "PROT", "CPSV", "SSCN", "MDTM", "SIZE", "REST STREAM", "SYST", "EPRT", "EPSV", "CEPR"};

    stringreply(211, 629, 1);
    /*lreply(211, "Extensions supported:"); */

    for (size_t i=0; i < sizeof(feats)/sizeof(char*); i++) {
            gl_puts(&ctrl_conn, " ");
            gl_puts(&ctrl_conn, feats[i]);
            gl_puts(&ctrl_conn, "\r\n");
    }

    struct aclmember* entry = NULL;
    {
        int has_mfmt = 0;
        while (getaclentry("filetime", &entry)) {
            if (ARG0 && ARG1) {
                has_mfmt = 1;
                break;
            }
        }
        if (!has_mfmt) {
            entry = NULL;
            while (getaclentry("filetimeown", &entry)) {
                if (ARG0 && ARG1) {
                    has_mfmt = 1;
                    break;
                }
            }
        }
        if (has_mfmt) {
            gl_puts(&ctrl_conn, " ");
            gl_puts(&ctrl_conn, "MFMT");
            gl_puts(&ctrl_conn, "\r\n");
        }
    }

    entry = NULL;
    if (getaclentry("show_extension_utf8", &entry) && ARG0) {
        if (strcasecmp("yes", ARG0) == 0) {
            gl_puts(&ctrl_conn, " ");
            gl_puts(&ctrl_conn, "UTF8");
            gl_puts(&ctrl_conn, "\r\n");
        }
    }

    entry = NULL;
    if (getaclentry("add_feat_capability", &entry) && ARG0) {
        for (size_t i = 0; i < MAXARGS && (entry->arg[i] != (char *) NULL) && (*(entry->arg[i]) != '\0'); i++) {
            gl_puts(&ctrl_conn, " ");
            gl_puts(&ctrl_conn, entry->arg[i]);
            gl_puts(&ctrl_conn, "\r\n");
        }
    }

    gl_flush(&ctrl_conn);

    stringreply(211, 630, 0);
    /*reply(211, "End"); */
}
|  OPTS CRLF
{
    commandret = 1;
    reply(501, "OPTS: Syntax error, expected OPTS <command> [parameters].");
}
|  OPTS SP STRING CRLF
{
    optscmd((const char *) $3);
    if ($3 != NULL)
        free($3);
}
|	HELP check_login CRLF
{
    if ($2)
        help(cmdtab, (char *)NULL);
}
|	HELP check_login SP STRING CRLF
{
    register char *cp = (char *)$4;
    if ($2)
    {
        if (strncasecmp(cp, "SITE", 4) == 0)
        {
            if (has_access("-help", 0, 0, NULL))
            {
                cp = (char *)$4 + 4;
                if (*cp == ' ')
                    cp++;
                if (*cp)
                    help(sitetab, cp);
                else
                    help(sitetab, (char *)NULL);
            }
        }
        else
            help(cmdtab, (char *) $4);
    }
    free ($4);
}
|	NOOP CRLF
{
    stringreply(200, 9, 0, "NOOP");
    /*reply(200, "%s command successful.", "NOOP"); */
}
|	PWD check_login CRLF
{
    if ($2)
        pwd();
}
|  SYST CRLF
{
    stringreply(215, 213, 0);
    /*reply(215, "UNIX Type: L8"); */
}

/*
* SIZE is not in RFC959, but Postel has blessed it and
* it will be in the updated RFC.
*
* Return size of file in a format suitable for
* using with RESTART (we just count bytes).
*/
|  SIZE check_login SP pathname CRLF
{
    if ($2 && $4 != NULL)
        sizecmd((char *) $4);
    if ($4 != NULL)
        free( $4);
}

/* TLS stuff */
| AUTH SP auth_type CRLF
{
    /* convert to upper case */
    char *cp = $3;
    while (*cp)
    {
        *cp = toupper((unsigned char) *cp);
        cp++;
    }
    if (!strcmp($3, "TLS") || !strcmp($3, "TLS-C"))
    {
        if(tls_on_ctrl)
        {
            stringreply(534, 214, 0);
            /*reply(534, "Already in TLS mode"); */
        }
        else
        {
            stringreply(234, 215, 0);
            /*reply(234, "AUTH TLS successful"); */
            char errorBuffer[MAXPATHLEN] = "";
            if (tls_accept_ctrl(errorBuffer, sizeof(errorBuffer)))
            {
                errorlog("Failed TLS negotiation on control channel, disconnected. (%s)", errorBuffer);

                stringreply(421, 216, 0, errorBuffer);
                /*reply(421, "Failed TLS negotiation on control channel, disconnected (%s)", errorBuffer); */
                /* TODO: is this _really_ a clean shutdown? */
                /* exit if we fail */
                free($3);
                dologout(1);
            }
            tls_on_ctrl = 1;
            online[PID].ssl_flag = 1;
        }
    }
    else if (!strcmp($3, "SSL") || !strcmp($3, "TLS-S"))
    {
        if(tls_on_ctrl)
        {
            stringreply(534, 214, 0);
            /*reply(534, "Already in TLS mode"); */
        }
        else
        {
            stringreply(234, 217, 0);
            /*reply(234, "AUTH SSL successful"); */
            char errorBuffer[MAXPATHLEN] = "";
            if (tls_accept_ctrl(errorBuffer, sizeof(errorBuffer)))
            {
                errorlog("Failed TLS negotiation on control channel, disconnected. (%s)", errorBuffer);
                stringreply(421, 216, 0, errorBuffer);
                /*reply(421, "Failed TLS negotiation on control channel, disconnected (%s)", errorBuffer); */
                /* TODO: is this _really_ a clean shutdown? */
                /* exit if we fail */
                free($3);
                dologout(1);
            }
            tls_on_ctrl = 1;
            tls_on_data = 1;
            online[PID].ssl_flag = 2;
        }
    }
    else
        stringreply(504, 218, 0, $3);
    /*reply(504, "AUTH %s unsupported", $3); */
    free($3);
}

| PBSZ SP pbsz_size CRLF
{
    /* we only accept "PBSZ 0" */
    if ($3 == 0)
        stringreply(200, 220, 0);
    /*reply(200, "PBSZ 0 successful"); */
    else if ($3 < 0)
        reply(504, "PBSZ size out of range");
    else
        stringreply(504, 221, 0, $3);
    /*reply(504, "PBSZ %d unsupported", $3); */
}

| PROT SP prot_level CRLF
{
    /* convert to upper case */
    char *cp = $3;
    while (*cp)
    {
        *cp = toupper((unsigned char) *cp);
        cp++;
    }
    /* only PROT C or PROT P is valid in respect to SSL/TLS */
    if (!strcmp($3, "C"))
    {
        stringreply(200, 223, 0);
        /*reply(200, "Protection set to Clear"); */
        tls_on_data = 0;
        online[PID].ssl_flag = tls_on_ctrl ? 1 : 0;
    }
    else if (!strcmp($3, "P"))
    {
        stringreply(200, 224, 0);
        /*reply(200, "Protection set to Private"); */
        tls_on_data = 1;
        online[PID].ssl_flag = 2;
    }
    else
        stringreply(504, 225, 0, $3);
    /*reply(504, "PROT %s unsupported", $3); */
    free($3);
}
/* end TLS stuff */


/*
* MDTM is not in RFC959, but Postel has blessed it and
* it will be in the updated RFC.
*
* Return modification time of file as an ISO 3307
* style time. E.g. YYYYMMDDHHMMSS or YYYYMMDDHHMMSS.xxx
* where xxx is the fractional second (of any precision,
* not necessarily 3 digits)
*/
|  MDTM check_login SP pathname CRLF
{
    if ($2 && $4 != NULL)
    {
        struct stat stbuf;
        char fulldir[MAXPATHLEN];
        gl_real_path($4, fulldir, 1);
        if (!check_gpath(fulldir) || !check_home(fulldir))
        {
            stringreply(553, 512, 0, (char *) $4);
        }
        else if (stat(fulldir, &stbuf) < 0)
            perror_reply(550, (char *) $4);
        else if ((stbuf.st_mode&S_IFMT) != S_IFREG)
        {
            stringreply(550, 165, 0, (char *) $4);
            /*reply(550, "%s: not a plain file.", (char *) $4); */
        }
        else
        {
            struct tm tm_buf;
            struct tm *t = gmtime_r(&stbuf.st_mtime, &tm_buf);
            if (t == NULL)
            {
                perror_reply(550, (char *) $4);
            }
            else
            {
                /* can't use stringreply due to the prefixing %04/%02 */
                reply(213, "%04d%02d%02d%02d%02d%02d",
                      t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                      t->tm_hour, t->tm_min, t->tm_sec);
            }
        }
    }
    if ($4 != NULL)
        free( $4);
}
/*
* MFMT (draft-somers-ftp-mfxx-04): Modify Fact: Last Modified Time.
* Syntax: MFMT <SP> YYYYMMDDHHMMSS[.sss...] <SP> <pathname> <CRLF>
* Reply:  213 Modify=YYYYMMDDHHMMSS; <pathname>
*/
|  MFMT check_login SP STRING CRLF
{
    commandret = 1;
    if ($2 && $4 != NULL)
        commandret = mfmtcmd((char *) $4);
    if ($4 != NULL)
        free($4);
}
|  MFMT check_login CRLF
{
    commandret = 1;
    if ($2)
        reply(501, "MFMT: Syntax error, expected MFMT YYYYMMDDHHMMSS <pathname>.");
}
|  REST SP STRING CRLF
{
    char *p = $3;
    int valid = (*p != '\0');
    while (*p)
    {
        if (!isdigit((unsigned char) *p))
        {
            valid = 0;
            break;
        }
        p++;
    }
    if (!valid)
    {
        restart_point = (unsigned long long) 0;
        stringreply(350, 585, 0, $3);
        /*reply(350, "Invalid restart point %s!", $3); */
    }
    else
    {
        char *endptr = NULL;
        unsigned long long rp;
        errno = 0;
        rp = strtoull($3, &endptr, 10);
        if (errno == ERANGE || *endptr != '\0' || rp > (unsigned long long) LLONG_MAX)
        {
            restart_point = (unsigned long long) 0;
            stringreply(350, 585, 0, $3);
            /*reply(350, "Invalid restart point %s!", $3); */
        }
        else
        {
            restart_point = rp;
            stringreply(350, 176, 0, restart_point);
            /*reply(350, "Restarting at %llu. Send STORE or RETRIEVE to initiate transfer.", restart_point); */
        }
    }
    free($3);
}
;

rcmd:
RNFR check_login SP pathname CRLF
{
    clear_fromname();
    restart_point = (unsigned long long) 0;
    if ($2 && $4)
        fromname = renamefrom($4);
    if (fromname == NULL)
        commandret = 1;
    if (fromname == (char *) 0 && $4)
        free( $4);
}
;

username:
STRING
;

password:	/* empty */
{
    $$ = (char *)malloc(1);
    $$[0] = '\0';
}
|	STRING
;

byte_size:
NUMBER
;

host_port:
NUMBER COMMA NUMBER COMMA NUMBER COMMA NUMBER COMMA
NUMBER COMMA NUMBER
{
    if ($1 < 0 || $1 > 255 || $3 < 0 || $3 > 255 ||
        $5 < 0 || $5 > 255 || $7 < 0 || $7 > 255 ||
        $9 < 0 || $9 > 255 || $11 < 0 || $11 > 255)
    {
        reply(501, "Invalid PORT parameters.");
        $$ = 0;
        yyerrorcalled = 1;
    }
    else
    {
        char hostip[16], hostport[6];
        snprintf(hostip, sizeof(hostip), "%d.%d.%d.%d", $1, $3, $5, $7);
        snprintf(hostport, sizeof(hostport), "%d", $9 * 256 + $11);
        if (validate_and_fill_data_dest("PORT", hostip, hostport)) {
            $$ = 1;
        } else {
            $$ = 0;
            yyerrorcalled = 1;
        }
    }
}
;

af_host_port:
STRING
{
    char *hostip, hostport[6];
    char *p = $1;
    unsigned char delim = (unsigned char) *p++;

    if (33 > delim || delim > 126)
    {
        stringreply(501, 25, 0, delim);
        /*reply(501, "The delimiter is not valid or not the same in all places: %c.", delim); */
        $$ = 0;
        yyerrorcalled = 1;
    }
    else if (!isdigit((unsigned char) *p))
    {
        stringreply(522, 26, 0, "1,2");
        /*reply(522, "Network protocol not supported, use (%s)", "1,2"); */
        $$ = 0;
        yyerrorcalled = 1;
    }
    else
    {
        char *endp = NULL;
        unsigned long af_ul;
        errno = 0;
        af_ul = strtoul(p, &endp, 10);

        if (errno == ERANGE || endp == p || (af_ul != 1 && af_ul != 2))
        {
            stringreply(522, 26, 0, "1,2");
            /*reply(522, "Network protocol not supported, use (%s)", "1,2"); */
            $$ = 0;
            yyerrorcalled = 1;
        }
        else if ((unsigned char) *endp != delim)
        {
            stringreply(501, 25, 0, *endp ? *endp : ' ');
            /*reply(501, "The delimiter is not valid or not the same in all places: %c.", *p); */
            $$ = 0;
            yyerrorcalled = 1;
        }
        else
        {
            int af = (int) af_ul;
            char *pp = endp + 1;
            char colon = 0;
            p = pp;

            if (af == 1) /* ipv4 */
            {
                while (isdigit((unsigned char) *p) || *p == '.')
                    ++p;
            }
            else /* ipv6 */
            {
                /* '.' for ipv4-mapped ipv6, set colon to 1 when one is encountered */
                while (isxdigit((unsigned char) *p) || *p == '.' || (*p == ':' && (colon = 1)))
                {
                    ++p;
                }
            }

            if (p == pp)
            {
                reply(501, "The provided network address or port is not valid.");
                $$ = 0;
                yyerrorcalled = 1;
            }
            else if (af == 2 && !colon)
            {
                stringreply(501, 28, 0);
                /*reply(501, "The given network protocol does not match with the given network address."); */
                $$ = 0;
                yyerrorcalled = 1;
            }
            else if ((unsigned char) *p != delim)
            {
                stringreply(501, 25, 0, *p ? *p : ' ');
                /*reply(501, "The delimiter is not valid or not the same in all places: %c.", *p); */
                $$ = 0;
                yyerrorcalled = 1;
            }
            else
            {
                size_t hlen = (size_t) (p - pp) + 1;
                unsigned long port_ul;
                ++p;
                if (!isdigit((unsigned char) *p))
                {
                    stringreply(501, 27, 0, -1);
                    /*reply(501, "The provided port is not valid: %d.", -1); */
                    $$ = 0;
                    yyerrorcalled = 1;
                }
                else
                {
                    errno = 0;
                    port_ul = strtoul(p, &endp, 10);
                    if (errno == ERANGE || endp == p || port_ul < 1 || port_ul > 65535)
                    {
                        stringreply(501, 27, 0, (port_ul <= (unsigned long) INT_MAX) ? (int) port_ul : -1);
                        /*reply(501, "The provided port is not valid: %d.", af); */
                        $$ = 0;
                        yyerrorcalled = 1;
                    }
                    else if ((unsigned char) *endp != delim || endp[1] != '\0')
                    {
                        char badc = ((unsigned char) *endp != delim) ? *endp : endp[1];
                        stringreply(501, 25, 0, badc ? badc : ' ');
                        /*reply(501, "The delimiter is not valid or not the same in all places: %c.", *p); */
                        $$ = 0;
                        yyerrorcalled = 1;
                    }
                    else
                    {
                        hostip = malloc(hlen);
                        if (hostip == NULL)
                            fatal("Ran out of memory.");
                        /* silently cut off |port| part */
                        gl_trunc_strcpy(hostip, pp, hlen);
                        gl_auto_sprintf(hostport, "%lu", port_ul);

                        if (validate_and_fill_data_dest("EPRT", hostip, hostport)) {
                            $$ = 1;
                        } else {
                            $$ = 0;
                            yyerrorcalled = 1;
                        }

                        free(hostip);
                        hostip = NULL;
                    }
                }
            }
        }
    }
    free($1);
}
;

form_code:
N
{
    $$ = FORM_N;
}
|	T
{
    $$ = FORM_T;
}
|	C
{
    $$ = FORM_C;
}
;

type_code:
A
{
    cmd_type = TYPE_A;
    cmd_form = FORM_N;
}
|	A SP form_code
{
    cmd_type = TYPE_A;
    cmd_form = $3;
}
|	E
{
    cmd_type = TYPE_E;
    cmd_form = FORM_N;
}
|	E SP form_code
{
    cmd_type = TYPE_E;
    cmd_form = $3;
}
|	I
{
    cmd_type = TYPE_I;
}
|	L
{
    cmd_type = TYPE_L;
    cmd_bytesz = NBBY;
}
|	L SP byte_size
{
    cmd_type = TYPE_L;
    cmd_bytesz = $3;
}
/* this is for a bug in the BBN ftp */
|	L byte_size
{
    cmd_type = TYPE_L;
    cmd_bytesz = $2;
}
;

struct_code:
F
{
    $$ = STRU_F;
}
|	R
{
    $$ = STRU_R;
}
|	P
{
    $$ = STRU_P;
}
;

mode_code:
S
{
    $$ = MODE_S;
}
|	B
{
    $$ = MODE_B;
}
|	C
{
    $$ = MODE_C;
}
;

pathname:
pathstring
{
    /*
    * Problem: this production is used for all pathname
    * processing, but only gives a 550 error reply.
    * This is a valid reply in some cases but not in others.
    */
    /*
    if (logged_in && $1 && strncmp($1, "~", 1) == 0) {
    char **globlist;

    globlist = ftpglob($1);
    if (globerr) {
    reply(550, "%s", globerr);
    $$ = NULL;
    if (globlist) {
    blkfree(globlist);
    free( globlist);
    }
    }
    else if (globlist) {
    $$ = *globlist;
    blkfree(&globlist[1]);
    free( globlist);
    }
    else {
    errno = ENOENT;
    perror_reply(550, $1);
    $$ = NULL;
    }
    free($1);
    } else
    */
    $$ = $1;
}
;

pathstring:
STRING
;

octal_number:
NUMBER
{
    register int ret, dec, multby, digit;

    /*
    * Convert a number that was read as decimal number
    * to what it would be if it had been read as octal.
    */
    dec = $1;
    if (dec < 0)
    {
        $$ = -1;
    }
    else
    {
        multby = 1;
        ret = 0;
        while (dec)
        {
            digit = dec%10;
            if (digit > 7 || multby > 0777)
            {
                ret = -1;
                break;
            }
            ret += digit * multby;
            multby *= 8;
            dec /= 10;
        }
        $$ = ret;
    }
}
;

check_login:	/* empty */
{
    if (logged_in)
        $$ = 1;
    else
    {
        stringreply(530, 8, 0);
        /*reply(530, "Please log in first."); */
        $$ = 0;
        yyerrorcalled = 1;
    }
}
;

auth_type
:
STRING
;

prot_level
:
STRING
;

pbsz_size
:
NUMBER
;

%%

extern jmp_buf errcatch;

#define	CMD	0	/* beginning of command */
#define	ARGS	1	/* expect miscellaneous arguments */
#define	STR1	2	/* expect SP followed by STRING */
#define	STR2	3	/* expect STRING */
#define	OSTR	4	/* optional SP then STRING */
#define	ZSTR1	5	/* SP then optional STRING */
#define	ZSTR2	6	/* optional STRING after SP */
#define	SITECMD	7	/* SITE command */
#define	NSTR	8	/* Number followed by a string */
#define STR3	9 	/* expect STRING followed by optional SP then STRING */

struct tab cmdtab[] =
{		/* In order defined in RFC 765 */
    { "USER", USER, STR1, 1,	"<sp> username" },
    { "PASS", PASS, ZSTR1, 1,	"<sp> password" },
    { "IDNT", IDNT, STR1, 1,	"IDNT ident@ip:host" },
    { "ACCT", ACCT, STR1, 0,	"(specify account)" },
    { "SMNT", SMNT, ARGS, 0,	"(structure mount)" },
    { "REIN", REIN, ARGS, 0,	"(reinitialize server state)" },
    { "QUIT", QUIT, ARGS, 1,	"(terminate service)", },
    { "PORT", PORT, ARGS, 1,	"<sp> b0, b1, b2, b3, b4" },
    { "PASV", PASV, ARGS, 1,	"(set server in passive mode)" },
    { "TYPE", TYPE, ARGS, 1,	"<sp> [ A | E | I | L ]" },
    { "STRU", STRU, ARGS, 1,	"(specify file structure)" },
    { "MODE", MODE, ARGS, 1,	"(specify transfer mode)" },
    { "RETR", RETR, STR1, 1,	"<sp> file-name" },
    { "STOR", STOR, STR1, 1,	"<sp> file-name" },
    { "APPE", APPE, STR1, 1,	"<sp> file-name" },
    { "MLFL", MLFL, OSTR, 0,	"(mail file)" },
    { "MAIL", MAIL, OSTR, 0,	"(mail to user)" },
    { "MSND", MSND, OSTR, 0,	"(mail send to terminal)" },
    { "MSOM", MSOM, OSTR, 0,	"(mail send to terminal or mailbox)" },
    { "MSAM", MSAM, OSTR, 0,	"(mail send to terminal and mailbox)" },
    { "MRSQ", MRSQ, OSTR, 0,	"(mail recipient scheme question)" },
    { "MRCP", MRCP, STR1, 0,	"(mail recipient)" },
    { "ALLO", ALLO, ARGS, 1,	"allocate storage (vacuously)" },
    { "REST", REST, STR1, 1,	"(restart command)" },
    { "RNFR", RNFR, STR1, 1,	"<sp> file-name" },
    { "RNTO", RNTO, STR1, 1,	"<sp> file-name" },
    { "ABOR", ABOR, ARGS, 1,	"(abort operation)" },
    { "FEAT", FEAT, ARGS, 1,	"(list features)" },
    { "OPTS", OPTS, OSTR, 1,	"<sp> command [ <sp> parameters ]" },
    { "DELE", DELE, STR1, 1,	"<sp> file-name" },
    { "CWD",  CWD,  OSTR, 1,	"[ <sp> directory-name ]" },
    { "XCWD", CWD,  OSTR, 1,	"[ <sp> directory-name ]" },
    { "LIST", LIST, OSTR, 1,	"[ <sp> path-name ]" },
    { "NLST", NLST, OSTR, 1,	"[ <sp> path-name ]" },
    { "SITE", SITE, SITECMD, 1,	"site-cmd [ <sp> arguments ]" },
    { "SYST", SYST, ARGS, 1,	"(get type of operating system)" },
    { "STAT", STAT, OSTR, 1,	"[ <sp> path-name ]" },
    { "HELP", HELP, OSTR, 1,	"[ <sp> <string> ]" },
    { "NOOP", NOOP, ARGS, 1,	"" },
    { "MKD",  MKD,  STR1, 1,	"<sp> path-name" },
    { "XMKD", MKD,  STR1, 1,	"<sp> path-name" },
    { "RMD",  RMD,  STR1, 1,	"<sp> path-name" },
    { "XRMD", RMD,  STR1, 1,	"<sp> path-name" },
    { "PWD",  PWD,  ARGS, 1,	"(return current directory)" },
    { "XPWD", PWD,  ARGS, 1,	"(return current directory)" },
    { "CDUP", CDUP, ARGS, 1,	"(change to parent directory)" },
    { "XCUP", CDUP, ARGS, 1,	"(change to parent directory)" },
    { "STOU", STOU, STR1, 1,	"<sp> file-name" },
    { "SIZE", SIZE, OSTR, 1,	"<sp> path-name" },
    { "MDTM", MDTM, OSTR, 1,	"<sp> path-name" },
    { "MFMT", MFMT, OSTR, 1,	"<sp> YYYYMMDDHHMMSS <sp> path-name" },
    { "AUTH", AUTH, STR1, 1,	"<sp> auth-type" },
    { "PBSZ", PBSZ, ARGS, 1,	"<sp> pbsz-size" },
    { "PROT", PROT, STR1, 1,	"<sp> prot-level" },
    { "CPSV", CPSV, ARGS, 1,	"(set server in TLS passive mode)" },
    { "SSCN", SSCN, OSTR, 1,	"(set server in TLS passive mode)" },
    { "EPRT", EPRT, STR1, 1,	"<sp> <d> net-prt <d> net-addr <d> tcp-port <d>" },
    { "EPSV", EPSV, OSTR, 1,	"(set server in extended passive mode)" },
    { "CEPR", CEPR, OSTR, 1,	"(set custom extended passive reply showing net-prot and net-addr)" },
    { NULL,   0,    0,    0,	0 }
};

struct tab sitetab[] =
{
    { "CHMOD", CHMOD, NSTR, 1,	"<sp> mode <sp> file-name" },
    { "TIME",  TIME,  ARGS, 1, "[ <sp> ]: Show current local time" },
    { "NEW",   NEW,   OSTR, 1, "[ <sp> num ]: View recent uploads" },
    { "NUKES", NUKES, OSTR, 1, "[ <sp> num ]: Show nukes from today/yesterday" },
    { "UNNUKES", UNNUKES, OSTR, 1, "[ <sp> num ]: Show UnNukes from today/yesterday" },
    { "WHO",   WHO,   ARGS, 1, "[ <sp> ]: Show who's online" },
    { "SWHO",  SWHO,  ARGS, 1, "[ <sp> ]: Show who's online (PID+TIME+IDLE+ACTION)" },
    { "STAT",  STAT,  ARGS, 1, "[ <sp> ]: Show site statistics" },
    { "STATS",  STATS,  OSTR, 1, "[ <sp> user ]: User xfer statistics" },
    { "UPDATE",UPDATE,OSTR, 1, "[ <sp> ]: Update DIRLOG database" },
    { "TRAFFIC",TRAFFIC,ARGS,1,": View site traffic" },
    { "NUKETOP",NUKETOP,OSTR, 1, "[num] [section] [=group]: Display NukeTop" },
    { "SYSLOG",SYSLOG,OSTR, 1, "[number] [string]: View user changes log [for last <number> of days] [only entries matching this string]" },
    { "ERRLOG",ERRLOG,OSTR, 1, "[number] [string]: View the error log [for last <number> of days] [only entries matching this string]" },
    { "REQLOG",REQLOG,OSTR, 1, "[number] [string]: View request log [for last <number> of days] [only entries matching this string]" },
    { "LOGINS",LOGINS,OSTR, 1, "[number] [string]: View login log [for last <number> of days] [only entries matching this string]" },
    { "WKUP",WKUP,OSTR, 1, "[num] [section] [=group]: Week Top Uploaders" },
    { "WKDN",WKDN,OSTR, 1, "[num] [section] [=group]: Week Top Downloaders" },
    { "ALUP",ALUP,OSTR, 1, "[num] [section] [=group]: Top Uploaders" },
    { "ALDN",ALDN,OSTR, 1, "[num] [section] [=group]: Top Downloaders" },
    { "WELCOME",WELCOME,ARGS, 1, "[ <sp> ]: Read the welcome message" },
    { "VERS",  VERS,  ARGS, 1, "[ <sp> ]: Version information" },
    { "HELP",  HELP,  OSTR, 1,	"[ <sp> <string> ]" },
    { "TAGLINE",  TAGLINE,  OSTR, 1, "[ <sp> tagline ]: View/set tagline" },
    { "MSG",   MSG,   OSTR, 1, "[ <sp> username <sp> message ]: View/send message(s)" },
    { "KILL",  KILL,  OSTR, 1, "[ <sp> pidtokill ]: Kill a PID." },
    { "KICK", KICK, OSTR, 1, "[ <sp> usertokill ]: Kick user." },
    { "EMULATE",  EMULATE,  OSTR, 1, "[ <sp> username ]: Become user." },
    { "RENUSER",  RENUSER,  OSTR, 1, "[ <sp> old_username <sp> new_username ]: Rename user." },
    { "ADDUSER",  ADDUSER,  OSTR, 1, "[ <sp> username <sp> password ]: Add user." },
    { "GADDUSER", GADDUSER, OSTR, 1, "[ <sp> group <sp> username <sp> password ]: Add user."},
    { "DELUSER",  DELUSER,  OSTR, 1, "[ <sp> username ]: Delete user." },
    { "READD", READD,  OSTR, 1, "[ <sp> username ]: Re-add a deleted user." },
    { "GRPADD", GRPADD, OSTR, 1, "[ <sp> group name <sp> group info ]: Add group." },
    { "GRPDEL", GRPDEL, OSTR, 1, "[ <sp> group name ]: Delete group." },
    { "CHGRP",  CHGRP,  OSTR, 1, "[ <sp> username <sp> group [<sp> group]]: Change a users group(s)." },
    { "GIVE",  GIVE,  OSTR, 1, "[ <sp> username <sp> kilobytes <sp> message (optional)]:" },
    { "TAKE",  TAKE,  OSTR, 1, "[ <sp> username <sp> kilobytes <sp> message (optional)]:" },
    { "NUKE",  NUKE,  OSTR, 1, "[ <sp> directory <sp> ratio <sp> message ]: Nuke directory & credits." },
    { "UNNUKE", UNNUKE, OSTR, 1, "[ <sp> directory <sp> message ]: UnNuke directory & credits."},
    { "SEARCH", SEARCH, OSTR, 1, "<sp> searchstr1 [searchstr2 ...] : Find a directory on the site." },
    { "ADDIP", ADDIP, OSTR, 1,	"[ <sp> username <sp> ip [...<sp> ip10] ]: Add new IP to user." },
    { "DELIP", DELIP, OSTR, 1,	"[ <sp> username <sp> ip [...<sp> ip10] ]: Remove IP from user." },
    { "CHANGE", CHANGE, OSTR, 1,	"[ <sp> username <sp> field <sp> value ]: Change user information." },
    { "FLAGS", FLAGS, OSTR, 1, "[ <sp> username ]: Display FLAGS for user." },
    { "DUPE",  DUPE,  OSTR, 1, "[-max <num>] searchstr1 [searchstr2 ...] : Search dupe database." },
    { "UNDUPE", UNDUPE, OSTR, 1, "[ <sp> file ]: Delete a file from the dupe library." },
    { "PREDUPE", PREDUPE, OSTR, 1, "[ <sp> file ]: Add a file to the dupe database." },
    { "FDUPE", FDUPE, OSTR, 1, "[ <sp> searchstr ]: Search the filedupe database." },
    { "USER",  USER,  OSTR, 1, "[ <sp> username ]: View all users or a specific user." },
    { "USERS", USERS, OSTR, 1, "[ <sp> option ]: Options: leech, siteop, gadmin, deleted, anonymous, glock, exempt, useredit, nuke, unnuke, undupe, kick, kill, take, give, users, idler, X (a flag), =groupname, usern*"},
    { "GROUP", GROUP, OSTR, 1, "[ <sp> groupname ]: Change group(s)." },
    { "GROUPS", GROUPS, OSTR, 1, "[ <sp> ]: Display available groups." },
    { "GRPNFO", GRPNFO, OSTR, 1, "[ <sp> groupname <sp> group nfo]: Change group nfo." },
    { "GRPREN", GRPREN, OSTR, 1, "[ <sp> oldname <sp> newname ]: Change group names." },
    { "COLOR", COLOR, OSTR, 1, "[ <sp> color [on/off/show]]: Toggle use of VT-100 color codes." },
    { "GINFO", GINFO, OSTR, 1, "[ <sp> groupname ]: Show detailed group info." },
    { "ONEL", ONEL,  OSTR, 1, "[ <sp> message ]: View/Add Oneliner." },
    { "REQFILLED", REQFILLED,  OSTR, 1, "[ <sp> request #]: Mark a request as filled." },
    { "SEEN", SEEN, OSTR, 1, "[ <sp> user ]: Show last time a user logged on."},
    { "LASTON", LASTON, OSTR, 1, "[num] [-user] [=group] [type]: Display a BBS style LASTONLINE listing."},
    { "REQUEST", REQUEST,  OSTR, 1, "[ <sp> request ]: View/Add requests." },
    { "GPAL",  GPAL, OSTR, 1, "[num] [section]: Show alltime top groups." },
    { "GPWK",  GPWK, OSTR, 1, "[num] [section]: Show week top groups." },
    { "GPWD", GPWD, OSTR, 1, "[num] [section]: Show group weektop downloaders." },
    { "GPAD", GPAD, OSTR, 1, "[num] [section]: Show group alltime top downloaders." },
    { "PURGE", PURGE, OSTR, 1, "[ <sp> user ]: Purge deleted users from system." },
    { "WIPE", WIPE, OSTR, 1, "[ <sp> file ]: Wipe a file or directory." },
    { "CHPASS", CHPASS, OSTR, 1, "[ <sp> user <sp> password ]: Change a User's Password." },
    { "PASSWD", PASSWD, OSTR, 1, "[ <sp> password ]: Change password." },
    { "MONTHUP", MONTHUP, OSTR, 1, "[num] [section] [=group]: Month's Top Uploaders." },
    { "MONTHDN", MONTHDN, OSTR, 1, "[num] [section] [=group]: Month's Top Downloaders." },
    { "GPMONTHUP", GPMONTHUP, OSTR, 1, "[num] [section]: Month's Top Uploader Groups." },
    { "GPMONTHDN", GPMONTHDN, OSTR, 1, "[num] [section]: Month's Top Downloader Groups." },
    { "DAYUP", DAYUP, OSTR, 1, "[num] [section] [=group]: Day's Top Uploaders." },
    { "DAYDN", DAYDN, OSTR, 1, "[num] [section] [=group]: Day's Top Downloaders." },
    { "GPDAYUP", GPDAYUP, OSTR, 1, "[num] [section]: Today's Top Uploader Groups." },
    { "GPDAYDN", GPDAYDN, OSTR, 1, "[num] [section]: Today's Top Downloader Groups." },
    { "IDLE", IDLE, ARGS, 1, "[ <sp> maximum-idle-time ]" },
    { "SHOW", SHOW, OSTR, 1, "[ <sp> user ]: Show RAW UserFile." },
    { "ALIAS", ALIAS, OSTR, 1, "[ <sp> alias ] " },
    { "CDPATH", CDPATH, OSTR, 1, "[ <sp> ] " },
    { "XDUPE", XDUPE, OSTR, 1, "[0/1]: Toggle extended dupe information" },
    { "GRPCHANGE", GRPCHANGE, OSTR, 1, "[ <sp> groupname <sp> field <sp> value ]: Change group information." },
    { "GRP", GRP, OSTR, 1, "[ <sp> groupname ]: View a specific group." },
    { "CHGADMIN", CHGADMIN, OSTR, 1, "[ <sp> username <sp> group ]: Change a users gadmin access." },
    { "CHPGRP",  CHPGRP,  OSTR, 1, "[ <sp> username <sp> group ]: Change a users primary group." },
    { NULL,   0,    0,    0,	0 }
};

struct tab *lookup(register struct tab *p, char *cmd)
{
    for (; p->name != NULL; p++)
        if (strcmp(cmd, p->name) == 0)
            return (p);
    return (0);
}


#include <arpa/telnet.h>

/*
* gl_getline - a hacked up version of fgets to ignore TELNET escape codes.
*/
int gl_getline(char *s, int n)
{
    register int c;
    register char *cs;
    char *passtext = "PASS password\r\n";

    cs = s;

    debug_alarm("gl_getline()");

//retry:
    while ((c = gl_getc(&ctrl_conn)) != EOF)
    {
        c &= 0377;
        if (c == IAC)
        {
            if ((c = gl_getc(&ctrl_conn)) != EOF)
            {
                c &= 0377;
                switch (c)
                {
                case WILL:
                case WONT:
                    c = gl_getc(&ctrl_conn);
                    gl_printf(&ctrl_conn,"%c%c%c", IAC, DONT, 0377&c);
                    gl_flush(&ctrl_conn);
                    continue;
                case DO:
                case DONT:
                    c = gl_getc(&ctrl_conn);
                    gl_printf(&ctrl_conn,"%c%c%c", IAC, WONT, 0377&c);
                    gl_flush(&ctrl_conn);
                    continue;
                case IAC:
                    break;
                default:
                    continue;	/* ignore command */
                }
            }
        }
        *cs++ = c;
        if (--n <= 0 || c == '\n')
            break;
    }

    if (n == 0) {
        // line too long
        *(--cs) = '\0';
        return 0;
    }

    if (c == EOF && cs == s)
    {
        /*if (ferror(iop) && (errno == EINTR))
        {
            goto retry;
        }*/

        return -1;
    }

    *cs++ = '\0';

    if (debug)
    {
        if (strncasecmp(passtext, s, 5) == 0)
            errorlog("command: %s", passtext);
        else
            errorlog("command: %s", s);
    }
    log_debug(DEBUGLEVEL_ALLINPUT, "read line %s", s);
    return 1;
}

unsigned int oldalarm = 0L;

int yylex()
{
    static int cpos, state=CMD, n, cscriptret = 0;
    register char *cp, *cp2;
    register struct tab *p;
    struct aclmember *entry = NULL;
    char cbuf2[sizeof(cbuf)];
    time_t now;
    char volatile c = '\0';
    char idlecommand = 0;

    oldalarm=0;

    for (;;)
    {
        /* Return point for ABOR on connection open */
        if (sigsetjmp(urgcatch, 1)) {
            ASSERT(0); //when can this happen ?
        }
        if (sigsetjmp(urgcatch_list, 1)) {
            ASSERT(0); //when can this happen ?
        }
        
        switch( state )
        {

        case CMD:
            yyerrorcalled=0;

            /* custom post-command script  */
            if (cscript_head && commandret == 0 && cscriptret == 0)
            {
                /* if there are custom scripts defined, and both the glftpd function and
                pre cscript for this command were successful */
                struct custscript *cscript;
                cscript = cscript_head;
                gl_auto_check_strcpy(cbuf2, cbuf, sizeof(cbuf2));
                int cbuf2len = strlen(cbuf2);
                if (cbuf2len >= 1 && cbuf2[cbuf2len-1]=='\n') {
                    cbuf2[cbuf2len-1] = '\0';
                    if (cbuf2len >= 2 && cbuf2[cbuf2len-2]=='\r') {
                        cbuf2[cbuf2len-2] = '\0';
                    }
                }

                while (cscript)
                {
                    int len=strlen(cscript->name);
                    if (cscript->when == 2 && strncasecmp(cbuf, cscript->name, len)
                        == 0 && (cbuf[len] == '\n' || cbuf[len] == ' '))
                    {
                        FILE *cmdf;

                        cmdf = glftpd_popen(cscript->path, 3, cbuf2, uf.name, uf.group_user[0]);
                        ftpd_pclose(cmdf);
                        break;
                    }
                    cscript = cscript->next;
                } /* while */
            } /* if */
            cscriptret = 0;

            yyerrorcalled = 0;
            signal( SIGALRM, toolong );

            check_sigalrm();

            /* this changes tstart, so gl_spy, site who show current command */
            if (transflag == TRANSFLAG_EMPTY) {
                struct timeval tmp;
                gettimeofday(&tmp, (struct timezone *)0 );
                tmTO32(&online[PID].tstart,&tmp);
            }


            time(&now);
            now += zonecorr;
            if ( logintime && uf.time_limit != 0 )
                if ( (now - logintime) > (uf.time_limit * 60) )
                {
                    stringreply(421, 186, 0, uf.time_limit);
                    /*reply(421, "Time Limit Expired (%d minutes): closing control connection.", uf.time_limit); */
                    connection_timeout = 1;
                    dologout ( 1 );
                }

                /* finally before we get next command we do some sanity checks */
                /* we make sure the last command didnt leave us in uid 0 mode */
                {
                    if ( logged_in && userid != 0 )
                    {
                        uid_t oldid = geteuid();
                        if (oldid==0)
                        {
                            /* now we are fucked, we cannot allow any more commands
                            so we cannot be compromised = we shutdown */
                            errorlog("FATAL ERROR: command (%s) left us in uid=0 mode, report this problem to glftpd developers ASAP !", cbuf);
                            dologout( 0 );
                        }
                    }
                }
                /* and we make sure the delaying of signals wasnt turned on */
                {
#ifdef NEED_SIGFIX
                    if (delaying)
                    {
                        /* well this is serious too, but we can fix on the fly, so
                        we only send a warning */
                        enable_signaling();
                        errorlog("WARNING: command (%s) left us in signal delaying mode, report this problem to glftpd developers ASAP !", cbuf);
                    }
#endif
                }

                {
                    //the alarm was set after last command was read, but maybe something changed it
                    //make sure its in correct state by now (>0 if the user has timeout set)
                    //if not reset to timeout and notify error.log
                    oldalarm = alarm((unsigned)timeout);
                    if (oldalarm == 0 && timeout > 0)
                    { /* should never happen, but it does */
                        alarm(timeout);
                        errorlog("WARNING: after (%s) alarm() was left with 0, reseting...",cbuf);
                    }
                    //and continue with the old alarm if it passed the check
                    alarm(oldalarm);
                }

                //read next command from the client
                /* beginning of processing of a new command here (probably) */
                process_pending_reload();
                int getline_res = gl_getline( cbuf, sizeof( cbuf ) - 1 );
                if (getline_res == 0 )
                {
                    reply(502, "%s", "Command line too long. Logging out...");
                    errorlog("WARNING: line too long detected (%s)...", cbuf);
                    dologout( 0 );
                }
                if (getline_res == -1) {
                    //connection error
                    dologout( 0 );
                }
                process_pending_reload();

                idlecommand = 0;
                entry = NULL;
                cbuf2[0] = '\0';
                while(idlecommand == 0 && getaclentry("idle_commands", &entry) && ARG0)
                {
                    if (cbuf2[0] == '\0')
                    { /* cbuf2 holds command minus CR/LF */
                        int i = strlen(cbuf);
                        gl_auto_check_strcpy(cbuf2, cbuf, sizeof(cbuf2));
                        if (i >= 2 && cbuf2[i-2] == '\r')
                            cbuf2[i-2] = '\0';
                        else if (i >= 1 && cbuf2[i-1] == '\n')
                            cbuf2[i-1] = '\0';
                    }
                    for(n=0; entry->arg[n] && (idlecommand == 0); n++)
                    {
                        if (compare(entry->arg[n], cbuf2, 0)) /* matched */
                            idlecommand++;
                    }
                }
                oldalarm = alarm((unsigned)timeout);
                if (oldalarm == 0 && timeout > 0)
                { /* should never happen, but it does */
                    toolong(0); /* disconnect user */
                }
                if (idlecommand > 0)
                { /* this is an idle command, like noop */
                    alarm(oldalarm); /* set alarm back to what it was */
                    oldalarm = 0;
                }

                if ((cp = strchr(cbuf, '\r')))
                {
                    *cp++ = '\n';
                    *cp = '\0';
                }

                gl_auto_check_strcpy(mystatus, cbuf, sizeof(mystatus));

                if ((cp = strchr(mystatus, '\n'))) {
                    *cp=0;
                }
                                                                                                                                                                                
                if ((cp = strpbrk(cbuf, " \n")))
                    cpos = cp - cbuf;
                if (cpos == 0)
                    cpos = 4;
                c = cbuf[cpos];
                cbuf[cpos] = '\0';
                upper(cbuf);

                /*
                if (idlecommand == 0)
                gettimeofday(&online[PID].tstart, (struct timezone *)0 );
                */

                commandret = 0;
                gl_auto_check_strcpy(tempbuf, mystatus, sizeof(tempbuf));
                upper(tempbuf);

                //ugly but...
#define CMDPASS "PASS"
#define CMDCHPASS "SITE CHPASS"
#define CMDPASSWD "SITE PASSWD"
#define CMDPORT "PORT"
#define CMDEPRT "EPRT"
#define CMDADDUSER "SITE ADDUSER"
#define CMDGADDUSER "SITE GADDUSER"

                if ((strncmp(tempbuf, CMDPASS, strlen(CMDPASS)) != 0) &&
                    (strncmp(tempbuf, CMDCHPASS, strlen(CMDCHPASS)) != 0) &&
                    (strncmp(tempbuf, CMDPASSWD, strlen(CMDPASSWD)) != 0) &&
                    (strncmp(tempbuf, CMDADDUSER, strlen(CMDADDUSER)) != 0) &&
                    (strncmp(tempbuf, CMDPORT, strlen(CMDPORT)) != 0) &&
                    (strncmp(tempbuf, CMDEPRT, strlen(CMDEPRT)) != 0) &&
                    (strncmp(tempbuf, CMDGADDUSER, strlen(CMDGADDUSER)) != 0))
                {
                    gl_trunc_strcpy(online[PID].status, mystatus, sizeof(online[PID].status) );
                }

                p = lookup(cmdtab,cbuf);
                cbuf[cpos] = c;

                //TODO this should be moved to a function
                /* custom pre-scripts here */
                if (cscript_head)
                {    /* if there are custom scripts defined */
                    struct custscript *cscript;
                    int len=0;
                    cscript = cscript_head;
                    gl_auto_check_strcpy(cbuf2, cbuf, sizeof(cbuf2));
                    int cbuf2len = strlen(cbuf2);
                    if (cbuf2len >= 1 && cbuf2[cbuf2len-1]=='\n') {
                        cbuf2[cbuf2len-1] = '\0';
                        if (cbuf2len >= 2 && cbuf2[cbuf2len-2]=='\r') {
                            cbuf2[cbuf2len-2] = '\0';
                        }
                    }

                    while (cscript)
                    {
                        len=strlen(cscript->name);
                        if (cscript->when == 1 && strncasecmp(cbuf, cscript->name, len)
                            == 0 && (cbuf[len] == '\n' || cbuf[len] == ' '))
                        {
                            FILE *cmdf;
                            char work_buff[BUFSIZ], smsgcode[4], tmp[BUFSIZ];
                            int msgcode = 0;

                            tmp[0] = '\0';
                            cmdf = glftpd_popen(cscript->path, 3, cbuf2, uf.name, uf.group_user[0]);
                            if (!cmdf)
                                break;
                            while (fgets(work_buff, sizeof work_buff, cmdf))
                            {
                                if (tmp[0])
                                {
                                    lreply(msgcode, "%s", tmp);
                                    tmp[0] = '\0';
                                }
                                len = strlen(work_buff);
                                if (len > 0 && work_buff[len - 1] == '\n')
                                    work_buff[--len] = '\0';
                                if (len > 0 && work_buff[len - 1] == '\r')
                                    work_buff[--len] = '\0';
                                gl_trunc_strcpy(smsgcode, work_buff, sizeof(smsgcode));
                                msgcode = atoi(smsgcode);
                                if (len >= 3)
                                    gl_trunc_strcpy(tmp, work_buff + 3, sizeof(tmp));
                                else
                                    tmp[0] = '\0';
                            }
                            len = ftpd_pclose(cmdf);
                            if (len)
                            { /* if not allowed to execute command */
                                cscriptret = len;
                                if (tmp[0] && msgcode)
                                    reply(msgcode, "%s", tmp);
                                else
                                    stringreply(500, 227, 0);
                                /*reply(500, "Error with script (can't execute?)"); */
                                yyerrorcalled = 1;
                                state = CMD;
                                return (CRLF);
                            }
                            else
                            { /* if exit code was 0 */
                                if (tmp[0])
                                {
                                    lreply(msgcode, "%s", tmp);
                                }
                                break;
                            }
                        }
                        cscript = cscript->next;
                    } /* while */
                } /* if cscript_head */

                if ( p != 0 )
                {
                    if ( p->implemented == 0 )
                    {
                        nack(p->name);
                        clear_fromname();
                        longjmp(errcatch,0);
                        /* NOTREACHED */
                    }
                    state = p->state;
                    yylval.String = p->name;
                    return( p->token );
                }
                break;

        case SITECMD:

            if ( cbuf[ cpos ] == ' ' )
            {
                cpos++;
                return( SP );
            }
            cp = &cbuf[ cpos ];
            cp2 = strpbrk( cp, " \n" );
            if (cp2) {
                cpos = cp2 - cbuf;
            } else {
                cpos = cpos + strlen(cp);
            }
            c = cbuf[ cpos ];
            cbuf[ cpos ] = '\0';
            upper( cp );

            if (logged_in && yyerrorcalled == 0)
            {
                entry = NULL;
                while (getaclentry("site_cmd", &entry) && ARG0)
                {
                    if (strcasecmp(ARG0, cp) == 0)
                    {
                        if (!ARG1 || !ARG2)
                            break;
                        if (strcasecmp(ARG1, "is") == 0)
                        {
                            char buf[BUFSIZ];
                            int i;
                            for (i=0; ARG0[i] != '\0'; i++)
                                ARG0[i] = tolower(ARG0[i]);
                            snprintf(buf, sizeof(buf), "custom-%s", ARG0);
                            if (!has_access(buf,0,0,NULL))
                            {
                                commandret=1;
                                cbuf[ cpos ] = c;
                                yyerrorcalled = 1;
                                state = CMD;
                                return (CRLF);
                            }
                            snprintf(cp, sizeof(cbuf) - (size_t) (cp - cbuf), "%s", ARG2);
                            upper(cp);
                            break;
                        }
                        commandret=custom_cmd(200, mystatus+cpos, entry);
                        cbuf[ cpos ] = c;
                        yyerrorcalled = 1;
                        state = CMD;
                        return (CRLF);
                    }
                }
            }

            p = lookup( sitetab, cp );
            cbuf[ cpos ] = c;
            if ( p != 0 )
            {
                if ( p->implemented == 0 )
                {
                    state = CMD;
                    nack( p->name );
                    clear_fromname();
                    longjmp( errcatch, 0 );
                    /* NOTREACHED */
                }
                state = p->state;
                yylval.String = p->name;
                return( p->token );
            }
            state = CMD;
            break;

        case OSTR:
            if ( cbuf[ cpos ] == '\n' )
            {
                state = CMD;
                return( CRLF );
            }
            /* FALLTHROUGH */

        case STR1:
        case ZSTR1:
dostr1:
            if ( cbuf[ cpos ] == ' ' )
            {
                cpos++;
                if (state == OSTR)
                    state=STR2;
                else
                    state++;
                return( SP );
            }
            break;

        case ZSTR2:
            if ( cbuf[ cpos ] == '\n' )
            {
                state = CMD;
                return( CRLF );
            }
            /* FALLTHROUGH */

        case STR2:
            cp = &cbuf[ cpos ];
            n = strlen( cp );
            cpos += n - 1;
            /*
            * Make sure the string is nonempty and \n terminated.
            */
            if ( n > 1 && cbuf[ cpos ] == '\n' )
            {
                cbuf[ cpos ] = '\0';
                yylval.String = copy( cp );
                cbuf[ cpos ] = '\n';
                state = ARGS;
                return( STRING );
            }
            break;

        case NSTR:
            if ( cbuf[ cpos ] == ' ' )
            {
                cpos++;
                return( SP );
            }
            if ( isdigit( (unsigned char) cbuf[ cpos ] ) )
            {
                cp = &cbuf[ cpos ];
                while ( isdigit( (unsigned char) cbuf[ ++cpos ] ) )
                    ;
                c = cbuf[ cpos ];
                cbuf[ cpos ] = '\0';
                yylval.Number = parse_lex_number( cp );
                cbuf[ cpos ] = c;
                state = STR1;
                return( NUMBER );
            }
            state = STR1;
            goto dostr1;

        case STR3:
            if (cbuf[cpos] == ' ')
            {
                cpos++;
                return (SP);
            }
            cp = &cbuf[cpos];
            cp2 = strpbrk(cp, " \n");
            if (cp2 != NULL)
            {
                c = *cp2;
                *cp2 = '\0';
            }
            n = strlen(cp);
            cpos += n;
            if ((cp2 - cp) > 1)
            {
                yylval.String = copy(cp);
                cbuf[cpos] = c;
                state = OSTR;
                return (STRING);
            }
            break;

        case ARGS:
            if ( isdigit( (unsigned char) cbuf[ cpos ] ) )
            {
                cp = &cbuf[ cpos ];
                while ( isdigit( (unsigned char) cbuf[ ++cpos ] ) )
                    ;
                c = cbuf[ cpos ];
                cbuf[ cpos ] = '\0';
                yylval.Number = parse_lex_number( cp );
                cbuf[ cpos ] = c;
                return( NUMBER );
            }
            switch ( cbuf[ cpos++ ] )
            {
            case '\n':
                state = CMD;
                return( CRLF );

            case ' ':
                return( SP );

            case ',':
                return( COMMA );

            case 'A':
            case 'a':
                return( A );

            case 'B':
            case 'b':
                return( B );

            case 'C':
            case 'c':
                return( C );

            case 'E':
            case 'e':
                return( E );

            case 'F':
            case 'f':
                return( F );

            case 'I':
            case 'i':
                return( I );

            case 'L':
            case 'l':
                return( L );

            case 'N':
            case 'n':
                return( N );

            case 'P':
            case 'p':
                return( P );

            case 'R':
            case 'r':
                return( R );

            case 'S':
            case 's':
                return( S );

            case 'T':
            case 't':
                return( T );

            }
            break;

        default:
            fatal( "Unknown state." );
        }
        if (yyerrorcalled == 0)
        {
            yyerror("gl error");
        }
        state = CMD;
        clear_fromname();
        longjmp(errcatch, 0);
    }
}


int upper(register char *s)
{
    while (*s != '\0')
    {
        if (islower((unsigned char) *s))
            *s = toupper((unsigned char) *s);
        s++;
    }
    return 0;
}


char * copy(char *s)
{
    char *p;

    p = (char *)malloc((unsigned) strlen(s) + 1);
    if (p == NULL)
        fatal("Ran out of memory.");
    (void) strcpy(p, s);
    return (p);
}

int help(struct tab *ctab, char *s)
{
    register struct tab *c;
    register int width, NCMDS;
    char *type;
    register int i, j, w;

    if (ctab == sitetab)
        type = "SITE ";
    else
        type = "";
    width = 0, NCMDS = 0;
    for (c = ctab; c->name != NULL; c++)
    {
        int len = strlen(c->name);

        if (len > width)
            width = len;
        NCMDS++;
    }
    width = (width + 8) &~ 7;
    if (s == 0)
    {
        struct aclmember *entry;
        int columns, lines;
        stringreply(214, 228, 1, type);
        /*lreply(214, "The following %scommands are recognized (* => unimplemented).", type); */
        columns = 76 / width;
        if (columns == 0)
            columns = 1;
        lines = (NCMDS + columns - 1) / columns;
        for (i = 0; i < lines; i++)
        {
            char line[BUFSIZ], *ptr = line;
            strcpy(ptr,"   ");
            ptr += 3;
            for (j = 0; j < columns; j++)
            {
                c = ctab + j * lines + i;
                (void)sprintf(ptr,"%s%c", c->name,
                    c->implemented ? ' ' : '*');
                w = strlen(c->name) + 1;
                ptr += w;
                if (c + lines >= &ctab[NCMDS])
                    break;
                while (w < width)
                {
                    *(ptr++) = ' ';
                    w++;
                }
            }
            *ptr = '\0';
            gl_printf(&ctrl_conn, "%s\r\n", line);
        }
        stringreply(214, 229, 1);
        /*lreply(214, "The following SITE commands are also recognized:"); */
        entry = NULL;
        while (getaclentry("site_cmd", &entry) && ARG0 != NULL)
        {
            char buf[BUFSIZ];
            for (i=0; ARG0[i] != '\0'; i++)
                ARG0[i] = tolower(ARG0[i]);
            snprintf(buf, sizeof(buf), "custom-%s", ARG0);
            if (has_access(buf,1,0,NULL))
                lreply_noflush(214, "  %s", ARG0);
        }
        reply_flush();
        entry = NULL;
        getaclentry("email", &entry);
        stringreply(214, 230, 0, entry ? ARG0 : "root@127.0.0.1");
        /*reply(214, "Direct comments to %s.", entry ? ARG0 : "root@127.0.0.1"); */
        return 0;
    }
    upper(s);
    c = lookup(ctab, s);
    if (c == (struct tab *)NULL)
    {
        stringreply(502, 231, 0, s);
        /*reply(502, "Unknown command %s.", s); */
        return 0;
    }
    if (c->implemented) {
        stringreply(214, 232, 0, type, c->name, c->help);
    /*reply(214, "Syntax: %s%s %s", type, c->name, c->help); */
    } else {
        stringreply(214, 233, 0, type, width, c->name, c->help);
    /*reply(214, "%s%-*s	%s; unimplemented.", type, width, c->name, c->help); */
    }
    return 0;
}

void tagline(char *five)
{
    int x = 0, y = 0;
    if ( !logged_in )
    {
        stringreply(530, 8, 0);
        /*reply(530, "Please log in first."); */
        return;
    }
    if (!has_access("-user", 0, 0, NULL))
        return;

    while (five[x] && !y) {
        if (!isprint((unsigned char) five[x]) || five[x] == '!' || five[x] == '"' || five[x] == '%')
            ++y;
        ++x;
    }
    if (y) {
        stringreply(200, 234, 0);
        /*reply(200, "!GIllegal characters specified in new TAGLINE.!0"); */
    }
    else if ((size_t)x >= sizeof(uf.tagline)) {
        stringreply(200, 244, 0);
        /*reply(200, "!GToo many characters specified in new TAGLINE.!0"); */
    }
    else if (lockload_userfile(uf.name))
    {
        unlock_userfile(uf.name);
        stringreply(200, 370, 0, uf.name);
        /*reply(200, "!HError loading userfile for %s!0", uf.name); */
    }
    else
    {
        gl_auto_check_strcpy(uf.tagline, five, sizeof(uf.tagline));
        update_user(&uf);
        gl_auto_check_strcpy(online[PID].tagline, uf.tagline, sizeof(online[PID].tagline));
        stringreply(200, 235, 0, uf.tagline);
        /*reply(200, "!GNew Tagline: !D%s!0", uf.tagline); */
        if (logging)
            log_wtmp("TAGLINE: \"%.23s\" \"%s\" \"%s\"",uf.name, uf.group_user[0], uf.tagline);
    }
}

int sizecmd(char *filename)
{
    char filebuf[MAXPATHLEN+1];
    /* wu_real_path(filename, filebuf); */
    gl_real_path(filename, filebuf, 1);
    if (!check_gpath(filebuf) || !check_home(filebuf)) {
        stringreply(553, 512, 0, filename);
        return 0;
    }

    switch (type)
    {
    case TYPE_L:
    case TYPE_I:
        {
            struct stat stbuf;
            if (stat(filebuf, &stbuf) < 0) {
                perror_reply(550, filename);
            } else if ((stbuf.st_mode&S_IFMT) != S_IFREG) {
                stringreply(550, 165, 0, filename);
                /*reply(550, "%s: not a plain file.", filename); */
            } else {
                reply(213, "%llu", (unsigned long long)stbuf.st_size);
            }
            break;
        }
    default:
        stringreply(504, 632, 0, "?AEIL"[type]);
        /*reply(504, "SIZE not implemented for Type %c.", "?AEIL"[type]); */
    }
    return 0;
}

int cdpath()
{
    struct aclmember *entry = NULL;
    stringreply(214, 236, 1);
    /*lreply(214, "The cdpath is:"); */
    while (getaclentry("cdpath", &entry) && ARG0 != NULL)
        gl_printf(&ctrl_conn, "  %s\r\n", ARG0);
    reply(214, "%s", "");
    return 0;
}

void alias (char *s)
{
    struct aclmember *entry = NULL;

    if (s != (char *)NULL)
    {
        while (getaclentry("alias", &entry) && ARG0 && ARG1 != NULL)
            if (!strcmp(ARG0, s))
            {
                stringreply(214, 237, 0, ARG0, ARG1);
                /*reply(214, "%s is an alias for %s.", ARG0, ARG1); */
                return;
            }
            stringreply(502, 238, 0, s);
            /*reply(502, "Unknown alias %s.", s); */
            return;
    }
    stringreply(214, 239, 1);
    /*lreply(214, "The following aliases are available:"); */
    while (getaclentry("alias", &entry) && ARG0 && ARG1 != NULL)
        gl_printf(&ctrl_conn, "   %-8s %s\r\n", ARG0, ARG1);
    reply(214, "%s", "");
    return;
}

void yyerror(char *s)  
{ 
    //maybe this is wrong
    if (s == NULL || yyerrorcalled != 0) {
        return;
    }

    /* if we have re-set alarm for this command, we will
    set it back to old value, so people can't idle
    forever by issuing bogus commands. */

    if (oldalarm)
    {
        alarm(oldalarm);
        oldalarm = 0;
    }
    if (!logged_in)
    {
        stringreply(530, 8, 0);
        /*reply(530, "Please log in first."); */
    }
    else
    {
        stringreply(500, 5, 0, mystatus);
        /*reply(500, "'%s': Command not understood.", mystatus); */
    }
    
    commandret=1;
    yyerrorcalled = 1;    
}

