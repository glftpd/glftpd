#ifndef GLSECURITY_H
#define GLSECURITY_H

#include <string.h>

extern inline char *
_C_strncpy (char *dest, const char *src, size_t n)
{
  char *tmp;
  tmp = strncpy (dest, src, n - 1);
  if (tmp != dest)
    {
      //will crash soon
      return NULL;
    }
  //fix end of the string, in case the last char was overwritten too
  dest[n - 1] = '\0';
  return dest;
}

#undef strncpy
#define strncpy _C_strncpy

extern inline char *
_C_strncat (char *dest, const char *src, size_t n)
{
  char *tmp;
  tmp = strncat (dest, src, n - 1);
  if (tmp != dest)
    {
      //will crash soon
      return NULL;
    }
  //fix end of the string, in case the last char was overwritten too
  dest[n - 1] = '\0';
  return dest;
}

#undef strncat
#define strncat _C_strncat


#undef free
#include <stdlib.h>
#define free(x) ({free(x);x=NULL;})
#endif
