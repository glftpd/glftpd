/* Shamelessly stolen from ftp4all */

#include <unistd.h>
#include <stdlib.h>
#include <ctype.h>


int compare(char* wildcard, char* filename, int csens) {
  unsigned char  c1;
  unsigned char  c2;
  unsigned char  c3;
  unsigned char  c4;
  unsigned char* name = (unsigned char*)filename;
  unsigned char* wc   = (unsigned char*)wildcard;

  if (!*wc) return 1;
  while (*name && *wc)
  { switch (*wc)
    { case '?' : break;
      case '*' :
        if ((char*)name == filename)
        { if (*filename == '.') return 0;
          name++;
        }
        switch (*(++wc))
        { case '\0' : return 1;
          case '*' :
          case '?' : c1 = 0; c2 = 255; break;
          case '[' :
            if ((strlen(wc) < 5) || (*(wc+2) != '-') || (*(wc+4) != ']'))
              return 0;
            c1 = *(wc+1);
            c2 = *(wc+3);
            if (!csens)
            { c1 = toupper(c1);
              c2 = toupper(c2);
              c3 = tolower(c1);
              c4 = tolower(c2);
            }
            wc += 4;
            break;
          default  :
            c1 = c2 = *wc;
            if (!csens)
            { c1 = c2 = toupper(c1);
              c3 = c4 = tolower(c1);
            }
        }
        if (csens)
        { while (*name && ((*name < c1) || (*name > c2))) name++;
        } else
        { while (*name && ((*name < c1) || (*name > c2))
            && ((*name < c3) || (*name > c4))) name++;
        }
        if (!*name) return 0;
        break;
      case '[' :
         if ((strlen(wc) < 5) || (*(wc+2) != '-') || (*(wc+4) != ']') ||
           (*name < *(wc+1)) || (*name > *(wc+3))) return 0;
         wc += 4;
         break;
      default  :
        if (csens)
        { if (*wc != *name) return 0;
        } else
        { if (tolower(*wc) != tolower(*name)) return 0;
        }
    }
    name++;
    wc++;
  }
  if (csens)  return (*name == *wc) || (!strcmp(wc,"*"));
    else return (tolower(*name) == tolower(*wc)) || (!strcmp(wc,"*"));
}

