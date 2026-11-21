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

#include <openssl/ssl.h>

typedef struct {
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    int rsock, wsock;
    int skip_shutdown;
    int buffering;
//    int has_error;
} CONN;

enum DATA_CONN_DIRECTION {
    DATA_CONN_DIRECTION_EMPTY,
    DATA_CONN_DIRECTION_DIRLIST,
    DATA_CONN_DIRECTION_UPLOAD,
    DATA_CONN_DIRECTION_DOWNLOAD
};

enum DATA_CONN_STATUS {
    DATA_CONN_STATUS_EMPTY,
    DATA_CONN_STATUS_PASV_LISTENING,
    DATA_CONN_STATUS_CONNECTED
};

extern CONN data_conn;
extern CONN ctrl_conn;
extern int data_pasv_fd;
extern enum DATA_CONN_STATUS data_conn_status;
extern enum DATA_CONN_DIRECTION data_conn_direction;

extern int ftps;
extern int tls_implicit;
extern int tls_on_ctrl;
extern int tls_on_data;
extern int tls_pass_passthrough;
extern char *tls_rsa_key_file;
extern char *tls_rsa_cert_file;
extern char *tls_dsa_key_file;
extern char *tls_dsa_cert_file;

void tls_preinit(void);
int tls_init(void);
//int tls_optarg(char *optarg);
int tls_set_config(void);
void tls_set_data_read_buf_size(size_t size);
int tls_accept_ctrl(char *errorBuffer, size_t bufsize);
int tls_accept_data(char *errorBuffer, size_t buffersize);
int tls_connect_data(char *errorBuffer, size_t buffersize);
void tls_cleanup(void);
void tls_exit(int status);


void gl_close_data(void);
void gl_detatch_ctrl(void);
void gl_attach_data_listening(int fd);
void gl_attach_ctrl_conn(void);
void gl_attach_data_conn(int fd, enum DATA_CONN_DIRECTION direction);
int gl_printf(CONN * conn, const char *fmt, ...);
int gl_flush(CONN * conn);
int gl_puts(CONN * conn, const char *s);
int gl_putc(CONN * conn, const int c);
int gl_getc(CONN * conn);

void handle_ssl_error(int error, const char *where, int logAsError, int outer_errno, char *errorBuffer, size_t errorBufferSize);

void gl_activate_buffer(CONN * conn, int buffer_activate);

ssize_t gl_read(CONN * conn, void *buf, size_t count, char *errorBuffer, size_t errorBufferSize);
ssize_t gl_write(CONN * conn, const void *buf, size_t count, char *errorBuffer, size_t errorBufferSize);
char *tls_userid_from_client_cert(void);
int tls_is_user_valid(char *user);
void tls_set_defaults(void);
#endif
