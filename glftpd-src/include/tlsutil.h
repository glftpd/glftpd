/*
 * Copyright (c) 2000 Peter 'Luna' Runestig <peter@runestig.com>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modifi-
 * cation, are permitted provided that the following conditions are met:
 *
 *    o Redistributions of source code must retain the above copyright notice,
 *      this list of conditions and the following disclaimer.
 *
 *    o Redistributions in binary form must reproduce the above copyright no-
 *      tice, this list of conditions and the following disclaimer in the do-
 *      cumentation and/or other materials provided with the distribution.
 *
 *    o The names of the contributors may not be used to endorse or promote
 *      products derived from this software without specific prior written
 *      permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LI-
 * ABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUEN-
 * TIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEV-
 * ER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABI-
 * LITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
 * THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef _TLSUTIL_H_
#define _TLSUTIL_H_
#include "config.h"

extern int ftps;
extern int tls_implicit;
extern int tls_on_ctrl;
extern int tls_on_data;
extern int tls_pass_passthrough;
extern char *tls_rsa_key_file;
extern char *tls_rsa_cert_file;
extern char *tls_dsa_key_file;
extern char *tls_dsa_cert_file;

int tls_preinit(void);
int tls_init(void);
//int tls_optarg(char *optarg);
int tls_set_config(void);
int tls_accept_ctrl(int s, char *errorBuffer);
int tls_accept_data(int s, int direction, char *errorBuffer, size_t buffersize);
int tls_connect_data(int s, int direction, char *errorBuffer, size_t buffersize);
void tls_cleanup(void);
void tls_exit(int status);
ssize_t tls_read(int fd, void *buf, size_t count);
ssize_t tls_write(int fd, const void *buf, size_t count);
char *tls_userid_from_client_cert(void);
int tls_is_user_valid(char *user);
void tls_set_defaults(void);
int tls_vfprintf(FILE * stream, const char *format, va_list ap);
int tls_vprintf(const char *format, va_list ap);
int tls_close(int fd);
int tls_fflush(FILE * stream);
int tls_fclose(FILE * stream);
int tls_fgetc(FILE * stream);
int tls_fputc(int c, FILE * stream);
void tls_getconninfo(char *buf, int fd);
#ifdef __STDC__
int tls_fprintf(FILE * stream, const char *fmt, ...);
#else
int tls_fprintf(stream, fmt, va_alist);
FILE *stream;
char *fmt;
va_dcl
#endif
#ifdef __STDC__
int tls_printf(const char *fmt, ...);
#else
int tls_printf(fmt, va_alist);
char *fmt;
va_dcl
#endif
#endif
