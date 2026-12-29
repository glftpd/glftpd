#ifndef GLSECURITY_H
#define GLSECURITY_H

#include "glassert.h"
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

//_auto_ functions will use sizeof() to guess buffer size
//_auto_check_ functions will compare the auto guessed buffer size with passed size and wont compile if not correct
//_trunc_ functions will allow text truncating but make sure they dont overflow buffer
//other gl_functions will ASSERT() on truncation as we never really handle those correctly anyway

#define gl_auto_check_sprintf(dest, dest_size, format, ...) do { static_assert(dest_size==sizeof(dest),"size doesnt match");gl_sprintf_internal(__FILE__, __LINE__, dest, dest_size, format, __VA_ARGS__);} while(0)
#define gl_auto_sprintf(dest, format, ...) gl_sprintf_internal(__FILE__, __LINE__, dest, sizeof(dest), format, __VA_ARGS__)
#define gl_sprintf(dest,dest_size, format, ...) gl_sprintf_internal(__FILE__, __LINE__, dest, dest_size, format, __VA_ARGS__)
#define gl_trunc_sprintf(dest,dest_size, format, ...) gl_trunc_sprintf_internal(__FILE__, __LINE__, dest, dest_size, format, __VA_ARGS__)


static inline void gl_sprintf_internal(const char *file, unsigned int line, char *dest, size_t dest_size, const char *format, ...)
{
    va_list list;
    va_start(list, format);
    int res = vsnprintf(dest, dest_size, format, list);
    va_end(list);
    ASSERT_LINE(file, line, res >= 0);
    ASSERT_LINE(file, line, (size_t) res + 1 <= dest_size);
}

static inline void gl_trunc_sprintf_internal(const char *file, unsigned int line, char *dest, size_t dest_size, const char *format, ...)
{
    va_list list;
    va_start(list, format);
    int res = vsnprintf(dest, dest_size, format, list);
    va_end(list);
    ASSERT_LINE(file, line, res >= 0);
}

//asserts on memory alloc error
#define gl_strdup(str) gl_strdup_internal(__FILE__,__LINE__,str)
static inline char *gl_strdup_internal(const char *file, unsigned int line, const char *str)
{
    if (str == NULL)
        return NULL;

    char *ret = strdup(str);
    // malloc failed
    ASSERT_LINE(file, line, ret != NULL);
    return ret;
}

#define gl_auto_check_strcpy(dest, src, size) do { static_assert(size==sizeof(dest), "size doesnt match");gl_strcpy_internal(__FILE__,__LINE__,dest,src,size);} while(0)
#define gl_auto_strcpy(dest, src) gl_strcpy_internal(__FILE__,__LINE__,dest,src,sizeof(dest))
#define gl_strcpy(dest, src, size) gl_strcpy_internal(__FILE__,__LINE__,dest,src,size)


static inline void gl_trunc_strcpy(char *dest, const char *src, size_t dest_size)
{
    if (dest_size == 0) {
        return;
    }
    if (src == NULL) {          /* GL-33 / sec-4.2: NULL source must not crash strlen() */
        dest[0] = '\0';
        return;
    }

    size_t srclen = strlen(src);
    if (srclen + 1 > dest_size) {
        //truncate
        memcpy(dest, src, dest_size - 1);
        dest[dest_size - 1] = '\0';
    } else {
        memcpy(dest, src, srclen + 1);
    }
}


static inline void gl_custom_trunc_strcpy(char *dest, const char *src, size_t dest_size, size_t max_copy_size)
{
    if (dest_size == 0) {
        return;
    }
    if (src == NULL) {          /* GL-33 / sec-4.2 */
        dest[0] = '\0';
        return;
    }

    size_t srclen = strlen(src);
    if (srclen > max_copy_size) {
        srclen = max_copy_size; //trunc to max size
    }

    if (srclen + 1 > dest_size) {
        //truncate
        memcpy(dest, src, dest_size - 1);
        dest[dest_size - 1] = '\0';
    } else {
        memcpy(dest, src, srclen + 1);
    }
}

static inline void gl_strcpy_internal(const char *file, unsigned int line, char *dest, const char *src, size_t dest_size)
{
    ASSERT_LINE(file, line, src != NULL);   /* GL-33 / sec-4.2: clean assert, not SIGSEGV */
    size_t srclen = strlen(src);
    ASSERT_LINE(file, line, srclen + 1 <= dest_size);   // can we fit into dest ?
    memcpy(dest, src, srclen + 1);
}

#define gl_auto_check_strcat(dest, src, size) do { static_assert(size==sizeof(dest),"size doesnt match");gl_strcat_internal(__FILE__,__LINE__,dest,src,size); } while(0)
#define gl_auto_strcat(dest,src) gl_strcat_internal(__FILE__,__LINE__,dest,src,sizeof(dest))
#define gl_strcat(dest,src,size) gl_strcat_internal(__FILE__,__LINE__,dest,src,size)

static inline void gl_strcat_internal(const char *file, unsigned int line, char *dest, const char *src, size_t dest_size)
{
    if (src == NULL) {          /* GL-33 / sec-4.2 */
        return;
    }
    size_t srclen = strlen(src);
    if (srclen == 0) {
        return;
    }
    size_t destlen = strlen(dest);
    ASSERT_LINE(file, line, srclen + destlen + 1 <= dest_size);
    memcpy(dest + destlen, src, srclen + 1);
}

static inline void gl_trunc_strcat(char *dest, const char *src, size_t dest_size)
{
    if (src == NULL || dest_size == 0) {          /* GL-33 / sec-4.2 */
        return;
    }
    size_t srclen = strlen(src);
    if (srclen == 0) {
        return;
    }
    size_t destlen = strlen(dest);
    if (destlen >= dest_size - 1) {
        return;
    }
    if (srclen > dest_size - destlen - 1) {
        memcpy(dest + destlen, src, dest_size - destlen - 1);
        dest[dest_size - 1] = '\0';
    } else {
        memcpy(dest + destlen, src, srclen + 1);
    }
}

// delete dest if its the same one held by holder
static inline void gl_safe_unlink(char *dest, int holder_fd)
{
    struct stat fd_stat;
    if (fstat(holder_fd, &fd_stat) == -1) {
        return;
    }
    // 3. Get the metadata of the current filename on disk
    struct stat path_stat;
    if (stat(dest, &path_stat) == -1) {
        return;
    }
    // 4. Compare their Inode numbers and Device IDs
    if (fd_stat.st_ino == path_stat.st_ino && fd_stat.st_dev == path_stat.st_dev) {
        unlink(dest);
    }
}

// It breaks popen.c for sure, external scripts wont work normally anymore
#include <stdlib.h>
#undef free
/* sec-4.3: free(NULL) is a valid no-op in C; asserting on it disconnects the client */
#define free(x) ({ if (x) { free(x); (x) = NULL; } (x); })

#endif
