#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <util.h>
#include <acl.h>
#include <extensions.h>

char		*config_file = "/etc/glftpd.conf";
char		*rootpath = "/glftpd";
char		*datapath = "/ftp-data";

int		zonecorr = 0;
int		euro = 0;
int		logged_in = 0;

void sysconfig(void)
{
	struct aclmember *entry;

	readacl (config_file);

	entry = NULL;
	getaclentry("rootpath",&entry);
	if(entry!=NULL && ARG0!=NULL)
		rootpath = strdup(ARG0);
	entry = NULL;
	getaclentry("datapath",&entry);
	if(entry!=NULL && ARG0!=NULL)
		datapath = strdup (ARG0);
	getaclentry("timezone",&entry);
	if(entry!=NULL && ARG0!=NULL)
		zonecorr = atoi(ARG0);

}

char * trim( char *str ) {
	char *ibuf;
	char *obuf;
												 
   if ( str ) {
   	for ( ibuf = obuf = str; *ibuf; ) {
        	while ( *ibuf && ( isspace ( *ibuf ) ) )
         	ibuf++;
        	if ( *ibuf && ( obuf != str ) )
            *( obuf++ ) = ' ';
        	while ( *ibuf && ( !isspace ( *ibuf ) ) )
            *( obuf++ ) = *( ibuf++ );
      }
      *obuf = '\0';
   }
   return( str );
}
