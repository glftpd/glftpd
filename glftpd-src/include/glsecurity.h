#ifndef GLSECURITY_H
#define GLSECURITY_H

#include <string.h>

extern inline char *
gl_strncpy (char *dest, const char *src, size_t n)
{
  strncpy (dest, src, n - 1);
  dest[n - 1] = '\0';
  return dest;
}

#undef free
#include <stdlib.h>
#define free(x) ({free(x);x=NULL;})
#endif
