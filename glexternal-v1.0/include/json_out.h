#ifndef JSON_OUT_H_INCLUDED
#define JSON_OUT_H_INCLUDED

#include <stddef.h>
#include <stdio.h>

/*
 * Emit an RFC 8259 JSON string (or null when s == NULL) to out.
 * Escapes control characters, quotes, backslashes, and any non-UTF-8 bytes
 * so output is guaranteed valid UTF-8 JSON.
 */
void json_print_string(FILE *out, const char *s);

/*
 * Bounded variant for fixed-size buffers that may not be NUL-terminated.
 */
void json_print_string_n(FILE *out, const char *s, size_t maxlen);

/*
 * Emit a finite JSON floating-point number (NaN/Inf normalized to 0.0, -0.0 to 0.0).
 */
void json_print_double(FILE *out, double val, int precision);

#endif /* JSON_OUT_H_INCLUDED */
