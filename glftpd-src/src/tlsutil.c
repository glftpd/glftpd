/* hacked out of ftpd-tls, you can find it on ftp.runestig.com */

#define _GNU_SOURCE             /*vasprintf */

#include <config.h>
#include "headers.h"

#include <string.h>
#include <errno.h>
#include <syslog.h>
#include "gl_pwd.h"
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#ifndef OSX
#include <sys/poll.h>
#endif                          /* OSX */
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/engine.h>
#include "tls_dh.h"

#ifdef __STDC__
#include <stdarg.h>
#else
#include <varargs.h>
#endif

#include <stdio.h>              /*vasprintf */

#define DEFCERTFILE		"/glftpd/ftpd.pem"
//#define DEFRSAKEYFILE         "ftpd-rsa-key.pem"
//#define DEFDSACERTFILE                "ftpd-dsa.pem"
//#define DEFDSAKEYFILE         "ftpd-dsa-key.pem"
//#define DEFCRLFILE            "ftpd-crl.pem"

//#define DEFAULTCIPHERLIST       "HIGH+EECDH:HIGH+EDH:!aNULL:!MD5:!DSS"
#define DEFAULTCIPHERLIST       "HIGH+EECDH+TLSv1.2:HIGH+EDH+TLSv1.2:!aNULL:!MD5:!DSS:!COMPLEMENTOFDEFAULT"
#define DEFAULTCIPHERDATALIST   DEFAULTCIPHERLIST
#define DEFAULTCIPHERDIRLIST    DEFAULTCIPHERLIST

#define DEFAULTCIPHERLIST13      NULL
// by default keep it NULL and use openssl defaults
// example :
// "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256:TLS_AES_128_CCM_8_SHA256"
#define DEFAULTCIPHERDATALIST13   DEFAULTCIPHERLIST13
#define DEFAULTCIPHERDIRLIST13    DEFAULTCIPHERLIST13

// disable all compression due to CRIME attack
#define DEFAULTOPS SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE      /*| SSL_OP_ALL */

/* define if you want to check for OpenSSL-related memory leaks */
/*#define DEBUG_OPENSSL_MEM*/

typedef struct {
    SSL *ssl;
    int sock;
} CONN;

static char *file_fullpath(char *fn);
int x509_to_user(X509 * peer_cert, char *userid, int len);

int sslops = DEFAULTOPS;
char *ecdhe_curves = NULL;
int ecdhe_manual = 0;

int ftps = 0;
int tls_on_ctrl = 0, tls_on_data = 0, tls_no_verify = 0;
int verify_error_flag = 0;
int tls_pass_passthrough = 0;
SSL_CTX *ssl_ctx = NULL;
SSL_CTX *ssl_dirlist_ctx = NULL;
SSL_CTX *ssl_data_ctx = NULL;
SSL_SESSION *ssl_session = NULL;
X509_STORE *crl_store = NULL;

int tls_min_protocol = TLS1_2_VERSION, tls_max_protocol = 0;

char *tls_cert_file = NULL;
char *tls_key_file = NULL;

char *tls_cipher_list = NULL;
char *tls_cipher_dir_list = NULL;
char *tls_cipher_data_list = NULL;

char *tls13_cipher_suites = NULL;
char *tls13_cipher_data_suites = NULL;
char *tls13_cipher_dir_suites = NULL;

char *tls_dhparam_file = NULL;

CONN data_conn = { NULL, -1 };
CONN ctrl_conn = { NULL, -1 };

DH *tmp_dh = NULL;

static SSL *SOCK_TO_SSL(int s)
{
    /* stdin/stdout needs special treatment since it's two different file
     * numbers reffering to the same socket
     */
    if (s == 0 || s == 1) {
        if (data_conn.sock == 0 || data_conn.sock == 1)
            return data_conn.ssl;
        else if (ctrl_conn.sock == 0 || ctrl_conn.sock == 1)
            return ctrl_conn.ssl;
        else
            return NULL;
    } else
        return s == data_conn.sock ? data_conn.ssl : (s == ctrl_conn.sock ? ctrl_conn.ssl : NULL);
}

const char *get_from_acl(const char *setting, const char *default_setting)
{
    struct aclmember *entry = NULL;
    if (getaclentry(setting, &entry) && ARG0) {
        return ARG0;
    }

    if (default_setting == NULL)
        return NULL;

    return default_setting;
}

int get_from_acl_numeric(const char *setting, int default_setting)
{
    const char *res = get_from_acl(setting, NULL);
    if (res) {
        return atoi(res);
    }
    return default_setting;
}

int decode_tls_protocol(const char *curProtocol)
{
    if (strcasecmp("TLSv1", curProtocol) == 0) {
        return TLS1_VERSION;
    }
    if (strcasecmp("TLSv1.1", curProtocol) == 0) {
        return TLS1_1_VERSION;
    }
    if (strcasecmp("TLSv1.2", curProtocol) == 0) {
        return TLS1_2_VERSION;
    }
    if (strcasecmp("TLSv1.3", curProtocol) == 0) {
        return TLS1_3_VERSION;
    }
    return 0;
}

int read_tls_protocol(int *protocol_var, const char *protocol_acl_name)
{
    ASSERT(protocol_var != NULL);
    ASSERT(protocol_acl_name != NULL);

    const char *protocol = get_from_acl(protocol_acl_name, NULL);
    if (protocol != 0) {
        // protocol not defined, dont modify the var but all is ok
        return 1;
    }

    int decoded = decode_tls_protocol(protocol);
    if (decoded == 0) {
        errorlog("%s is not a valid value for %s", protocol, protocol_acl_name);
        return 0;
    }

    *protocol_var = decoded;
    return 1;
}

void apply_tls_protocol(SSL_CTX * ctx)
{
    if (tls_min_protocol != 0) {
        ASSERT(SSL_CTX_set_min_proto_version(ctx, tls_min_protocol));
    }
    if (tls_max_protocol != 0) {
        ASSERT(SSL_CTX_set_max_proto_version(ctx, tls_max_protocol));
    }
}

/* we need this so we don't mix static and malloc'ed strings */
int tls_set_config(void)
{
    tls_cert_file = strdup(get_from_acl("CERT_FILE", NULL));
    if (tls_cert_file == NULL) {
        tls_cert_file = strdup(get_from_acl("RSA_CERT_FILE", NULL));
    }

    if (tls_cert_file == NULL) {
        tls_cert_file = strdup(get_from_acl("DSA_CERT_FILE", NULL));
    }

    if (tls_cert_file == NULL) {
        tls_cert_file = strdup(DEFCERTFILE);
    }

    tls_dhparam_file = strdup(get_from_acl("DHPARAM_FILE", NULL));

    tls_cipher_dir_list = strdup(get_from_acl("CIPHERS_FOR_DIR", DEFAULTCIPHERDIRLIST));
    tls_cipher_data_list = strdup(get_from_acl("CIPHERS_FOR_DATA", DEFAULTCIPHERDATALIST));
    tls_cipher_list = strdup(get_from_acl("CIPHERS_FOR_CTRL", DEFAULTCIPHERLIST));

    tls_cipher_dir_list = strdup(get_from_acl("CIPHERS13_FOR_DIR", DEFAULTCIPHERDIRLIST13));
    tls_cipher_data_list = strdup(get_from_acl("CIPHERS13_FOR_DATA", DEFAULTCIPHERDATALIST13));
    tls_cipher_list = strdup(get_from_acl("CIPHERS13_FOR_CTRL", DEFAULTCIPHERLIST13));

    ftps = get_from_acl_numeric("TLS_FTPS", 0);
    sslops = get_from_acl_numeric("TLS_OPS", DEFAULTOPS);
    if (!read_tls_protocol(&tls_min_protocol, "TLS_MIN_PROTOCOL")) {
        return 1;
    }

    if (!read_tls_protocol(&tls_max_protocol, "TLS_MAX_PROTOCOL")) {
        return 1;
    }

    char *curves = strdup(get_from_acl("ECDHE_CURVES", NULL));
    if (curves != NULL) {
        ecdhe_curves = curves;
        ecdhe_manual = 1;
    }
    return 0;
}

int tls_active(int s)
{
    if (SOCK_TO_SSL(s))
        return 1;
    else
        return 0;
}

/* if we are using OpenSSL 0.9.6 or newer, we want to use X509_NAME_print_ex()
 * instead of X509_NAME_oneline().
 */
static char *x509_name_oneline(X509_NAME * n, char *buf, int len)
{
#if OPENSSL_VERSION_NUMBER < 0x000906000
    return X509_NAME_oneline(n, buf, len);
#else
    BIO *mem = BIO_new(BIO_s_mem());
    char *data = NULL;
    int data_len = 0, ok;
    ok = X509_NAME_print_ex(mem, n, 0, XN_FLAG_ONELINE);
    if (ok)
        data_len = BIO_get_mem_data(mem, &data);
    if (data) {
        /* the 'data' returned is not '\0' terminated */
        if (buf) {
            memcpy(buf, data, data_len < len ? data_len : len);
            buf[data_len < len ? data_len : len - 1] = 0;
            BIO_free(mem);
            return buf;
        } else {
            char *b = malloc(data_len + 1);
            if (b) {
                memcpy(b, data, data_len);
                b[data_len] = 0;
            }
            BIO_free(mem);
            return b;
        }
    } else {
        BIO_free(mem);
        return NULL;
    }
#endif                          /* OPENSSL_VERSION_NUMBER >= 0x000906000 */
}

char *tls_get_subject_name(SSL * ssl)
{
    static char name[256];
    X509 *cert;
    if ((cert = SSL_get_peer_certificate(ssl))) {
        x509_name_oneline(X509_get_subject_name(cert), name, sizeof(name));
        X509_free(cert);
        return name;
    } else
        return NULL;
}

/* check_file() expands 'file' to an existing full path or NULL if not found */
static void check_file_tls(char **file)
{
    char *p;
    if (*file) {
        p = file_fullpath(*file);
        if (p == *file)         /* same pointer returned from file_fullpath() */
            return;
        free(*file);
        if (p) {
            *file = malloc(strlen(p) + 1);
            strcpy(*file, p);
        } else
            *file = NULL;
    }
}

#ifdef VERIFY_CRAP
/* this one is (very much!) based on work by Ralf S. Engelschall <rse@engelschall.com>.
 * comments by Ralf.
 */
static int verify_crl(int ok, X509_STORE_CTX * ctx)
{
    X509_OBJECT obj;
    X509_NAME *subject;
    X509_NAME *issuer;
    X509 *xs;
    X509_CRL *crl;
    X509_REVOKED *revoked;
    X509_STORE_CTX store_ctx;
    long serial;
    int i, n, rc;
    char *cp;
    /*
     * Unless a revocation store for CRLs was created we
     * cannot do any CRL-based verification, of course.
     */
    if (!crl_store)
        return ok;
    /*
     * Determine certificate ingredients in advance
     */
    xs = X509_STORE_CTX_get_current_cert(ctx);
    subject = X509_get_subject_name(xs);
    issuer = X509_get_issuer_name(xs);
    /*
     * OpenSSL provides the general mechanism to deal with CRLs but does not
     * use them automatically when verifying certificates, so we do it
     * explicitly here. We will check the CRL for the currently checked
     * certificate, if there is such a CRL in the store.
     *
     * We come through this procedure for each certificate in the certificate
     * chain, starting with the root-CA's certificate. At each step we've to
     * both verify the signature on the CRL (to make sure it's a valid CRL)
     * and it's revocation list (to make sure the current certificate isn't
     * revoked).  But because to check the signature on the CRL we need the
     * public key of the issuing CA certificate (which was already processed
     * one round before), we've a little problem. But we can both solve it and
     * at the same time optimize the processing by using the following
     * verification scheme (idea and code snippets borrowed from the GLOBUS
     * project):
     *
     * 1. We'll check the signature of a CRL in each step when we find a CRL
     *    through the _subject_ name of the current certificate. This CRL
     *    itself will be needed the first time in the next round, of course.
     *    But we do the signature processing one round before this where the
     *    public key of the CA is available.
     *
     * 2. We'll check the revocation list of a CRL in each step when
     *    we find a CRL through the _issuer_ name of the current certificate.
     *    This CRLs signature was then already verified one round before.
     *
     * This verification scheme allows a CA to revoke its own certificate as
     * well, of course.
     */
    /*
     * Try to retrieve a CRL corresponding to the _subject_ of
     * the current certificate in order to verify it's integrity.
     */
    memset((char *) &obj, 0, sizeof(obj));
    X509_STORE_CTX_init(&store_ctx, crl_store, NULL, NULL);
    rc = X509_STORE_get_by_subject(&store_ctx, X509_LU_CRL, subject, &obj);
    X509_STORE_CTX_cleanup(&store_ctx);
    crl = obj.data.crl;
    if (rc > 0 && crl != NULL) {
        /*
         * Verify the signature on this CRL
         */
        if (X509_CRL_verify(crl, X509_get_pubkey(xs)) <= 0) {
            errorlog("Invalid signature on CRL!");
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_CRL_SIGNATURE_FAILURE);
            X509_OBJECT_free_contents(&obj);
            return 0;
        }

        /*
         * Check date of CRL to make sure it's not expired
         */
        i = X509_cmp_current_time(X509_CRL_get_nextUpdate(crl));
        if (i == 0) {
            errorlog("Found CRL has invalid nextUpdate field.");
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD);
            X509_OBJECT_free_contents(&obj);
            return 0;
        }
        if (i < 0) {
            errorlog("Found CRL is expired - revoking all certificates until you get updated CRL.");
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_CRL_HAS_EXPIRED);
            X509_OBJECT_free_contents(&obj);
            return 0;
        }
        X509_OBJECT_free_contents(&obj);
    }

    /*
     * Try to retrieve a CRL corresponding to the _issuer_ of
     * the current certificate in order to check for revocation.
     */
    memset((char *) &obj, 0, sizeof(obj));
    X509_STORE_CTX_init(&store_ctx, crl_store, NULL, NULL);
    rc = X509_STORE_get_by_subject(&store_ctx, X509_LU_CRL, issuer, &obj);
    X509_STORE_CTX_cleanup(&store_ctx);
    crl = obj.data.crl;
    if (rc > 0 && crl != NULL) {
        /*
         * Check if the current certificate is revoked by this CRL
         */
        n = sk_X509_REVOKED_num(X509_CRL_get_REVOKED(crl));
        for (i = 0; i < n; i++) {
            revoked = sk_X509_REVOKED_value(X509_CRL_get_REVOKED(crl), i);
            if (ASN1_INTEGER_cmp(revoked->serialNumber, X509_get_serialNumber(xs)) == 0) {

                serial = ASN1_INTEGER_get(revoked->serialNumber);
                cp = x509_name_oneline(issuer, NULL, 0);
                errorlog("Certificate with serial %ld (0x%lX) revoked per CRL from issuer %s", serial, serial, cp ? cp : "(ERROR)");
                if (cp)
                    free(cp);
                X509_STORE_CTX_set_error(ctx, X509_V_ERR_CERT_REVOKED);
                X509_OBJECT_free_contents(&obj);
                return 0;
            }
        }
        X509_OBJECT_free_contents(&obj);
    }
    return ok;
}
#endif
#ifdef VERIFY_CRAP
static int verify_callback(int ok, X509_STORE_CTX * ctx)
{
/* TODO: Make up my mind on what to accept or not.*/
    /* we can configure the server to skip the peer's cert verification */
    if (tls_no_verify)
        return 1;
    ok = verify_crl(ok, ctx);
    if (!ok) {
        switch (ctx->error) {
        case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
            //errorlog( "Error: Client's certificate is self signed.");
            ok = 1;
            break;
        case X509_V_ERR_CERT_HAS_EXPIRED:
            errorlog("Error: Client's certificate has expired.");
            ok = 0;
            break;
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
            errorlog("Error: Client's certificate issuer's certificate isn't available locally.");
            ok = 0;
            break;
        case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
            errorlog("Error: Unable to verify leaf signature.");
            ok = 0;
            break;
        case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
            /* XXX this is strange. we get this error for certain clients (ie Jeff's
             * kftp) when all is ok. I think it's because the client is actually
             * sending the whole CA cert. this must be figured out, but we let it
             * pass for now. if the CA cert isn't available locally, we will fail anyway.
             */
            //syslog(LOG_NOTICE, "Warning: Self signed certificate in chain.");
            ok = 1;
            break;
        case X509_V_ERR_CERT_REVOKED:
            errorlog("Error: Certificate revoked.");
            ok = 0;
            break;
        default:
            errorlog("Error %d while verifying the client's certificate.", ctx->error);
            ok = 0;
            break;
        }
    }
    return ok;
}
#endif

int tls_init_ctx(const char *id, SSL_CTX ** ssl_ctx_res, char *tls_cipher_list, char *tls13_cipher_suites)
{
    int err;
    SSL_CTX *ssl_ctx = NULL;
    ssl_ctx = SSL_CTX_new(SSLv23_method());
    if (!ssl_ctx) {
        errorlog("SSL_CTX_new() %s", (char *) ERR_error_string(ERR_get_error(), NULL));
        return 1;
    }
    apply_tls_protocol(ssl_ctx);
    SSL_CTX_set_options(ssl_ctx, sslops);

/*
	was causing some problems and glftpd doesnt support certs verify yet
	as there is no authentification using client certificate

	SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, verify_callback);
    SSL_CTX_set_default_verify_paths(ssl_ctx);
*/

    /* set up session caching  */
    SSL_CTX_set_session_cache_mode(ssl_ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_session_id_context(ssl_ctx, (unsigned char *) id, strlen(id));
    if (tls_cert_file) {
        err = SSL_CTX_use_certificate_file(ssl_ctx, tls_cert_file, X509_FILETYPE_PEM);
        if (err <= 0) {
            errorlog("SSL_CTX_use_certificate_file(%s) %s", tls_cert_file, (char *) ERR_error_string(ERR_get_error(), NULL));
            return 3;
        }
    }

    if (tls_key_file) {
        err = SSL_CTX_use_PrivateKey_file(ssl_ctx, tls_key_file, X509_FILETYPE_PEM);
        if (err <= 0) {
            errorlog("SSL_CTX_use_PrivateKey_file(%s) %s", tls_key_file, (char *) ERR_error_string(ERR_get_error(), NULL));
            return 4;
        }
    }

    ASSERT(tmp_dh != NULL);
    SSL_CTX_set_tmp_dh(ssl_ctx, tmp_dh); {
#if OPENSSL_VERSION_NUMBER >= 0x10100000L       //openssl 1.1.0 and higher
        if (ecdhe_manual != 0) {
            ASSERT(SSL_CTX_set1_curves_list(ssl_ctx, ecdhe_curves));
        }
#else
#error not supported openssl
#endif
    }

    ASSERT(tls_cipher_list);
    ASSERT(SSL_CTX_set_cipher_list(ssl_ctx, tls_cipher_list));
    ASSERT(tls13_cipher_suites);
    ASSERT(SSL_CTX_set_ciphersuites(ssl_ctx, tls13_cipher_suites));
    (*ssl_ctx_res) = ssl_ctx;
    return 0;
}

void tls_preinit(void)
{
    ASSERT(OPENSSL_init_ssl(OPENSSL_INIT_ENGINE_ALL_BUILTIN, NULL));
}

int tls_init(void)
{
    int err;
    const char id[] = "glftpd-tls";
    const char id_data[] = "glftpd-tls-data";
    const char id_dirlist[] = "glftpd-tls-dirlist";
#ifdef DEBUG_OPENSSL_MEM
#error this is not tested
    CRYPTO_malloc_debug_init();
    CRYPTO_mem_ctrl(CRYPTO_MEM_CHECK_ON);
#endif                          /* DEBUG_OPENSSL_MEM */
    /* let's find out which files are available */
    check_file_tls(&tls_cert_file);
    check_file_tls(&tls_key_file);
    if (!tls_cert_file) {
        errorlog("No certificate files found!");
//      syslog(LOG_ERR, "No certificate files found!");
        return 2;
    }


    {
        if (tls_dhparam_file) {
            check_file_tls(&tls_dhparam_file);
            if (!tls_dhparam_file) {
                errorlog("DHPARAM certificate file not found!");
                return 2;
            }
        }
        // set DHE 2048 key, no support for variable key size, allow override from file
        ASSERT(tmp_dh == NULL);
        tmp_dh = get_dh2048();
        if (tls_dhparam_file) {
            FILE *fp = NULL;
            if ((fp = fopen(tls_dhparam_file, "r")) != NULL) {
                tmp_dh = PEM_read_DHparams(fp, NULL, NULL, NULL);
                if (tmp_dh == NULL) {
                    errorlog("PEM_read_DHparams(%s) %s", tls_dhparam_file, (char *) ERR_error_string(ERR_get_error(), NULL));
                    return 3;
                }
                fclose(fp);
            } else {
                errorlog("DHPARAM file defined but cannot be opened. %s", tls_dhparam_file);
                return 3;
            }
        }
    }

    if (!tls_key_file)
        tls_key_file = strdup(tls_cert_file);
    log_debug("TLS using cert file %s and key file %s", tls_cert_file, tls_key_file);
    log_debug("TLS1.0-1.2 ciphers %s dirlist ciphers %s data ciphers %s", tls_cipher_list, tls_cipher_dir_list, tls_cipher_data_list);
    log_debug("TLS1.3 ciphers %s dirlist ciphers %s data ciphers %s", tls13_cipher_suites, tls13_cipher_dir_suites, tls13_cipher_data_suites);
    err = tls_init_ctx(id, &ssl_ctx, tls_cipher_list, tls13_cipher_suites);
    if (err != 0) {
        errorlog("error creating main ssl ctx %d", err);
        return err;
    }

    err = tls_init_ctx(id_data, &ssl_data_ctx, tls_cipher_data_list, tls13_cipher_data_suites);
    if (err != 0) {
        errorlog("error creating data ssl ctx %d", err);
        return err;
    }

    err = tls_init_ctx(id_dirlist, &ssl_dirlist_ctx, tls_cipher_dir_list, tls13_cipher_data_suites);
    if (err != 0) {
        errorlog("error creating dirlist ssl ctx %d", err);
        return err;
    }
    return 0;
}


void clean_ssl_shutdown(SSL * ssl)
{
    int ret;
    do {
        /* We only do unidirectional shutdown */
        ret = SSL_shutdown(ssl);
        if (ret < 0) {
            switch (SSL_get_error(ssl, ret)) {
            case SSL_ERROR_WANT_READ:
            case SSL_ERROR_WANT_WRITE:
            case SSL_ERROR_WANT_ASYNC:
            case SSL_ERROR_WANT_ASYNC_JOB:
                /* We just do busy waiting. Nothing clever */
                continue;
            }
            ret = 0;
        }
    } while (ret < 0);
}

void tls_close_session(CONN * conn)
{
    if (!conn->ssl)
        return;
    clean_ssl_shutdown(conn->ssl);
    SSL_free(conn->ssl);
    conn->ssl = NULL;
    conn->sock = -1;
}

void tls_getconninfo(char *buf, int fd)
{
    // empty
    buf[0] = 0;
    SSL *ssl = SOCK_TO_SSL(fd);
    if (!ssl) {
        return;
    }

    const char *reusedInfo = SSL_session_reused(ssl) ? "Session Reused : yes" : "Session Reused :  no";
    sprintf(buf, "%s %s (%d bits) (%s)", SSL_get_cipher(ssl), SSL_get_cipher_version(ssl), SSL_get_cipher_bits(ssl, NULL), reusedInfo);
}

void tls_dump_info(SSL * DEBUGONLY(ssl), char *DEBUGONLY(type))
{
#ifdef DEBUG
    char *subject = NULL;
    subject = tls_get_subject_name(ssl);
    log_debug("%s TLS connection using cipher %s (version %s) (%d bits)", type, SSL_get_cipher(ssl),
              SSL_get_cipher_version(ssl), SSL_get_cipher_bits(ssl, NULL));
    /* this is nice to know, reused means lots cpu usage saved */
    log_debug("%s TLS data connection reused status : %s", type, SSL_session_reused(ssl) ? "yes" : "no");
    if (subject)
        log_debug("Client: %s", subject); {
        const COMP_METHOD *comp, *expansion;
        comp = SSL_get_current_compression(ssl);
        expansion = SSL_get_current_expansion(ssl);
        const char *comp_text = comp ? SSL_COMP_get_name(comp) : "NONE";
        const char *exp_text = expansion ? SSL_COMP_get_name(expansion) : "NONE";
        log_debug("%s TLS compression status %s, Expansion %s", type, comp_text, exp_text);
#endif
        }

        int tls_accept_ctrl(int s, char *errorBuffer) {
            int err;
            if (ctrl_conn.ssl) {
                sprintf(errorBuffer, "Already TLS connected!");
                return 1;
            }
            ctrl_conn.ssl = SSL_new(ssl_ctx);
            if (!ctrl_conn.ssl) {
                sprintf(errorBuffer, "SSL_new() %s", (char *) ERR_error_string(ERR_get_error(), NULL));
                log_debug(errorBuffer);
                return 2;
            }

            SSL_set_fd(ctrl_conn.ssl, s);
            ctrl_conn.sock = s;
          retry:
            err = SSL_accept(ctrl_conn.ssl);
            if (err < 1) {
                int ssl_err = SSL_get_error(ctrl_conn.ssl, err);
                if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE)
                    goto retry;
                sprintf(errorBuffer, "SSL_accept(): (%d) %s", ssl_err, (char *) ERR_error_string(ERR_get_error(), NULL));
                log_debug(errorBuffer);
                tls_close_session(&ctrl_conn);
                return 3;
            }

            tls_dump_info(ctrl_conn.ssl, "ctrl");
            return 0;
        }


        int tls_accept_data(int s, int direction, char *errorBuffer) {
            int err;
            if (data_conn.ssl) {
                sprintf(errorBuffer, "Already TLS connected!");
                return 1;
            }
            if (direction == -1) {
                //dirlist
                data_conn.ssl = SSL_new(ssl_dirlist_ctx);
            } else {
                data_conn.ssl = SSL_new(ssl_data_ctx);
            }
            if (!data_conn.ssl) {
                sprintf(errorBuffer, "SSL_new() %s", (char *) ERR_error_string(ERR_get_error(), NULL));
                log_debug(errorBuffer);
                return 2;
            }
            // no compression if its not dirlist
            if (direction != -1) {
                SSL_set_options(data_conn.ssl, SSL_OP_NO_COMPRESSION);
            }

            SSL_set_fd(data_conn.ssl, s);
            data_conn.sock = s;
          retry:
            err = SSL_accept(data_conn.ssl);
            if (err < 1) {
                int ssl_err = SSL_get_error(data_conn.ssl, err);
                if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE)
                    goto retry;
                sprintf(errorBuffer, "SSL_accept(): (%d) %s", ssl_err, (char *) ERR_error_string(ERR_get_error(), NULL));
                log_debug(errorBuffer);
                tls_close_session(&data_conn);
                return 3;
            }

            if (direction == -1) {
                tls_dump_info(data_conn.ssl, "dirlist");
            } else {
                tls_dump_info(data_conn.ssl, "data");
            }

            return 0;
        }

//for CPSV
        int tls_connect_data(int s, char *errorBuffer) {
            int err;
            if (data_conn.ssl) {
                sprintf(errorBuffer, "Already TLS connected!");
                return 1;
            }
            data_conn.ssl = SSL_new(ssl_data_ctx);
            if (!data_conn.ssl) {
                sprintf(errorBuffer, "SSL_new() %s", (char *) ERR_error_string(ERR_get_error(), NULL));
                log_debug(errorBuffer);
                return 2;
            }
            //try to reuse last session
            if (ssl_session) {
                SSL_set_session(data_conn.ssl, ssl_session);
            }
            // no compression for data files
            SSL_set_options(data_conn.ssl, SSL_OP_NO_COMPRESSION);
            SSL_set_fd(data_conn.ssl, s);
            data_conn.sock = s;
          retry:
            err = SSL_connect(data_conn.ssl);
            if (err < 1) {
                int ssl_err = SSL_get_error(data_conn.ssl, err);
                if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE)
                    goto retry;
                sprintf(errorBuffer, "SSL_connect(): (%d) %s", ssl_err, (char *) ERR_error_string(ERR_get_error(), NULL));
                log_debug(errorBuffer);
                tls_close_session(&data_conn);
                return 3;
            }
            if (ssl_session) {
                SSL_SESSION_free(ssl_session);
            }
            ssl_session = SSL_get1_session(data_conn.ssl);
            tls_dump_info(data_conn.ssl, "data conn");
            return 0;
        }

        void tls_shutdown(void) {
            if (data_conn.ssl) {
                clean_ssl_shutdown(data_conn.ssl);
                SSL_free(data_conn.ssl);
                data_conn.ssl = NULL;
                data_conn.sock = -1;
            }
            if (ctrl_conn.ssl) {
                clean_ssl_shutdown(ctrl_conn.ssl);
                SSL_free(ctrl_conn.ssl);
                ctrl_conn.ssl = NULL;
                ctrl_conn.sock = -1;
            }
        }

        void tls_cleanup(void) {
            tls_shutdown();
            if (crl_store) {
                X509_STORE_free(crl_store);
                crl_store = NULL;
            }
            if (ssl_ctx) {
                SSL_CTX_free(ssl_ctx);
                ssl_ctx = NULL;
            }
            if (ssl_data_ctx) {
                SSL_CTX_free(ssl_data_ctx);
                ssl_data_ctx = NULL;
            }
            if (ssl_dirlist_ctx) {
                SSL_CTX_free(ssl_dirlist_ctx);
                ssl_dirlist_ctx = NULL;
            }

            if (tmp_dh) {
                DH_free(tmp_dh);
                tmp_dh = NULL;
            }
            if (ssl_session) {
                SSL_SESSION_free(ssl_session);
            }
#if OPENSSL_VERSION_NUMBER <= 0x10100000L
            EVP_cleanup();      /* release the stuff allocated by SSL_library_init() */
            ERR_free_strings();
            ERR_remove_state(0);
            ENGINE_cleanup();
#endif
            if (tls_key_file) {
                free(tls_key_file);
                tls_key_file = NULL;
            }
            if (tls_cert_file) {
                free(tls_cert_file);
                tls_cert_file = NULL;
            }
            if (tls_cipher_list) {
                free(tls_cipher_list);
                tls_cipher_list = NULL;
            }
            if (tls_cipher_dir_list) {
                free(tls_cipher_dir_list);
                tls_cipher_dir_list = NULL;
            }
            if (tls_cipher_data_list) {
                free(tls_cipher_data_list);
                tls_cipher_data_list = NULL;
            }

            if (tls13_cipher_suites) {
                free(tls13_cipher_suites);
                tls13_cipher_suites = NULL;
            }
            if (tls13_cipher_dir_suites) {
                free(tls13_cipher_dir_suites);
                tls13_cipher_dir_suites = NULL;
            }
            if (tls13_cipher_data_suites) {
                free(tls13_cipher_data_suites);
                tls13_cipher_data_suites = NULL;
            }

            if (tls_dhparam_file) {
                free(tls_dhparam_file);
                tls_dhparam_file = NULL;
            }
#ifdef DEBUG_OPENSSL_MEM
            {

                char fname[] = "/tmp/glftpd_memleak_XXXXXX";
                int fd;
                if ((fd = mkstemp(fname)) != -1) {
                    FILE *f = fdopen(fd, "w");
                    if (f) {
                        CRYPTO_mem_leaks_fp(f);
                        fclose(f);
                    }
                }
            }
#endif                          /* DEBUG_OPENSSL_MEM */
        }

        static void handle_ssl_error(int error, const char *where) {
            switch (error) {
            case SSL_ERROR_NONE:
            case SSL_ERROR_ZERO_RETURN:
                return;
            case SSL_ERROR_SSL:
                errorlog("Panic: SSL_ERROR_SSL in %s!", where);
                break;
            case SSL_ERROR_WANT_READ:
                errorlog("Panic: SSL_ERROR_WANT_READ in %s!", where);
                break;
            case SSL_ERROR_WANT_WRITE:
                errorlog("Panic: SSL_ERROR_WANT_WRITE in %s!", where);
                break;
            case SSL_ERROR_WANT_X509_LOOKUP:
                errorlog("Panic: SSL_ERROR_WANT_X509_LOOKUP in %s!", where);
                break;
            case SSL_ERROR_SYSCALL:
                errorlog("Panic: SSL_ERROR_SYSCALL in %s!", where);
                break;
            case SSL_ERROR_WANT_CONNECT:
                errorlog("Panic: SSL_ERROR_WANT_CONNECT in %s!", where);
                break;
            default:
                errorlog("Panic: SSL_ERROR %d in %s!", error, where);
                break;
            }
            while ((error = ERR_get_error())) {
                errorlog("       More info: %s", ERR_error_string(error, NULL));
            }
            /* if we reply() something here, we might just trigger another handle_ssl_error()
             * call and loop endlessly...
             */

//we just log the error and go on, the function calling us
//well return failure hopefully

//    errorlog( "Unexpected OpenSSL error, disconnected.");
//    dologout(error);
//    /* NOTREACHED */
        }

        static int select_read(int rfd)
/* timeout = 10 seconds */
        {
            fd_set rfds;
            struct timeval tv;
            FD_ZERO(&rfds);
            FD_SET(rfd, &rfds);
            tv.tv_sec = 10;
            tv.tv_usec = 0;
            return select(rfd + 1, &rfds, NULL, NULL, &tv);
        }

        static int select_write(int wfd)
/* timeout = 10 seconds */
        {
            fd_set wfds;
            struct timeval tv;
            FD_ZERO(&wfds);
            FD_SET(wfd, &wfds);
            tv.tv_sec = 10;
            tv.tv_usec = 0;
            return select(wfd + 1, NULL, &wfds, NULL, &tv);
        }

        ssize_t tls_read(int fd, void *buf, size_t count) {
            SSL *ssl = SOCK_TO_SSL(fd);
          retry:
            if (ssl) {
                ssize_t c = SSL_read(ssl, buf, count);
                if (c <= 0) {
                    int err = SSL_get_error(ssl, c);
                    switch (err) {
                    case SSL_ERROR_ZERO_RETURN:
                        /* Clean shutdown did happen, call again to be sure */
                        SSL_shutdown(ssl);
                        c = 0;
                        break;
                    case SSL_ERROR_WANT_WRITE:
                        /* Even with SSL_read(), the need for a write can happen when a re-negotation happened */
                        err = select_write(fd);
                        goto want_err_r;
                    case SSL_ERROR_WANT_READ:
                        /* OpenSSL needs more data from the wire to finish the current block,
                         * so we wait a little while for it. */
                        err = select_read(fd);
                      want_err_r:
                        if (err > 0)
                            goto retry;
                        else if (err == 0)
                            /* still missing data after timeout. simulate an EINTR and return. */
                            errno = EINTR;
                        /* if err < 0, i.e. some error from the select(), everything is already
                         * in place; errno is properly set and this function returns -1. */
                        c = -1;
                        break;
                    case SSL_ERROR_SYSCALL:
                        if (!(err = ERR_get_error())) {
                            if (errno) {
                                handle_ssl_error(SSL_ERROR_SYSCALL, "tls_read()");
                                errorlog("       More info: %s", strerror(errno));
                                c = -1;
                                break;
                            } else if (BIO_eof(SSL_get_rbio(ssl))) {
                                /* 99.9% of cases this will mean the peer having closed the connection
                                 * without following the standard of sending a close-notify */
                                c = 0;
                                break;
                            }
                        }
                        /* falls through with new errorcode */
                        /* FALLTHRU */
                    default:
                        handle_ssl_error(err, "tls_read()");
                        c = -1;
                        break;
                    }
                }
                return c;
            } else
                return read(fd, buf, count);
        }

        ssize_t tls_write(int fd, const void *buf, size_t count) {
            //do not write empty buffer
            if (count == 0)
                return count;
            SSL *ssl = SOCK_TO_SSL(fd);
          retry:
            if (ssl) {
                ssize_t c = SSL_write(ssl, buf, count);
                if (c <= 0) {
                    int err = SSL_get_error(ssl, c);
                    switch (err) {
                    case SSL_ERROR_ZERO_RETURN:
                        /* Clean shutdown did happen, call again to be sure */
                        SSL_shutdown(ssl);
                        c = 0;
                        break;
                    case SSL_ERROR_WANT_READ:
                        /* Even with SSL_write(), the need for a read can happen when a re-negotation happened */
                        err = select_read(fd);
                        goto want_err_w;
                    case SSL_ERROR_WANT_WRITE:
                        /* OpenSSL wants to write more data from the wire */
                        err = select_write(fd);
                      want_err_w:
                        if (err > 0)
                            goto retry;
                        else if (err == 0)
                            /* still missing data after timeout. simulate an EINTR and return. */
                            errno = EINTR;
                        /* if err < 0, i.e. some error from the select(), everything is already
                         * in place; errno is properly set and this function returns -1. */
                        c = -1;
                        break;
                    case SSL_ERROR_SYSCALL:
                        if (!(err = ERR_get_error())) {
                            if (errno) {
                                handle_ssl_error(SSL_ERROR_SYSCALL, "tls_write()");
                                errorlog("       More info: %s", strerror(errno));
                                c = -1;
                                break;
                            } else if (BIO_eof(SSL_get_wbio(ssl))) {
                                /* 99.9% of cases this will mean the peer having closed the connection
                                 * without following the standard of sending a close-notify */
                                c = 0;
                                break;
                            }
                        }
                        /* it falls through with new errorcode */
                        /* FALLTHRU */
                    default:
                        handle_ssl_error(err, "tls_write()");
                        c = -1;
                        break;
                    }
                }
                return c;
            } else
                return write(fd, buf, count);
        }

#ifdef __STDC__
        int tls_fprintf(FILE * stream, const char *fmt, ...)
#else
        int tls_fprintf(stream, fmt, va_alist)
        FILE *stream;
        char *fmt;
        va_dcl
#endif
        {
            SSL *ssl = SOCK_TO_SSL(fileno(stream));
            va_list ap;
#ifdef __STDC__
            va_start(ap, fmt);
#else
            va_start(ap);
#endif
            if (ssl) {
                /* we _should_ do this with a dynamic buffer, but that relies on a proper
                 * vsnprintf() implementation, ie one that returns the number of bytes it
                 * _wants_ to write, regardless of the output buffer size. this is not
                 * true for glibc < 2.1, so we use a static buffer for now. but we should
                 * fix it for OpenBSD.
                 */
                char buf[1024];
                int sent = 0, size, w;
                vsnprintf(buf, sizeof(buf), fmt, ap);
                size = strlen(buf);
                do {
                    w = tls_write(fileno(stream), buf + sent, size - sent);
                    if (w > 0)
                        sent += w;
//        } while ((w < 0 && errno == EINTR) && sent != size);
                    else if (!(w < 0 && errno == EINTR))
                        break;  /* other error than EINTR or w == 0 */
                }
                while (sent != size);
                return sent;
            } else
                return vfprintf(stream, fmt, ap);
        }

/* change this shit if u have broken snprintf */
#define SNPRINTF_OK 1

        int tls_vfprintf(FILE * stream, const char *format, va_list ap) {
#define SNP_MAXBUF 1024000
            SSL *ssl = SOCK_TO_SSL(fileno(stream));
            if (ssl) {
                char *buf;
                int sent = 0, w, size;
                size = vasprintf(&buf, format, ap);
                if (size == -1) {
                    return sent;
                }
                /*success */
                do {
                    w = tls_write(fileno(stream), buf + sent, size - sent);
                    if (w > 0)
                        sent += w;
                    else if (!(w < 0 && errno == EINTR))
                        break;  /* other error than EINTR or w == 0 */
                }
                while (sent != size);
                free(buf);
                return sent;
            } else              /*no ssl */
                return vfprintf(stream, format, ap);
        }

#ifdef __STDC__
        int tls_printf(const char *fmt, ...)
#else
        int tls_printf(fmt, va_alist)
        char *fmt;
        va_dcl
#endif
        {
            va_list ap;
#ifdef __STDC__
            va_start(ap, fmt);
#else
            va_start(ap);
#endif
            return tls_vfprintf(stdout, fmt, ap);
        }

        int tls_vprintf(const char *format, va_list ap) {
            return tls_vfprintf(stdout, format, ap);
        }

        int tls_fgetc(FILE * stream) {
            SSL *ssl = SOCK_TO_SSL(fileno(stream));
            if (ssl) {
                unsigned char r;
                int err;
                do
                    err = tls_read(fileno(stream), &r, 1);
                while (err < 0 && errno == EINTR);
                if (err == 1)
                    return (int) r;
                else
                    return EOF;
            } else
                return fgetc(stream);
        }

        int tls_fputc(int c, FILE * stream) {
            SSL *ssl = SOCK_TO_SSL(fileno(stream));
            if (ssl) {
                unsigned char uc = c;
                int err;
                do
                    err = tls_write(fileno(stream), &uc, 1);
                while (err < 0 && errno == EINTR);
                if (err == 1)
                    return (int) uc;
                else
                    return EOF;
            } else
                return fputc(c, stream);
        }

        int tls_fclose(FILE * stream) {
            SSL *ssl = SOCK_TO_SSL(fileno(stream));
            if (ssl) {
                clean_ssl_shutdown(ssl);
                SSL_free(ssl);
                if (ssl == data_conn.ssl) {
                    data_conn.ssl = NULL;
                    data_conn.sock = -1;
                } else if (ssl == ctrl_conn.ssl) {
                    ctrl_conn.ssl = NULL;
                    ctrl_conn.sock = -1;
                }
            }
            return fclose(stream);
        }

        int tls_close(int fd) {
            SSL *ssl = SOCK_TO_SSL(fd);
            if (ssl) {
                clean_ssl_shutdown(ssl);
                SSL_free(ssl);
                if (ssl == data_conn.ssl) {
                    data_conn.ssl = NULL;
                    data_conn.sock = -1;
                } else if (ssl == ctrl_conn.ssl) {
                    ctrl_conn.ssl = NULL;
                    ctrl_conn.sock = -1;
                }
            }
            return close(fd);
        }

        int tls_fflush(FILE * stream) {
            if (stream == NULL)
                return fflush(NULL);
            if (SOCK_TO_SSL(fileno(stream)))
                return 0;       /* don't do anything! */
            else
                return fflush(stream);
        }

        static char *file_fullpath(char *fn) {
            static char fp[MAXPATHLEN];
            FILE *file;
            char *dir;
            /* check if it is a full path already */
            if ((strchr(fn, '/'))) {
                if ((file = fopen(fn, "r"))) {
                    fclose(file);
                    return fn;
                } else
                    return NULL;
            }
            /* check if it is in current dir */
            if ((file = fopen(fn, "r"))) {
                fclose(file);
                return fn;
            }
            if (!(dir = getenv(X509_get_default_cert_dir_env())))       /* $SSL_CERT_DIR */
                dir = (char *) X509_get_default_cert_dir();
            snprintf(fp, sizeof(fp), "%s/%s", dir, fn);
            if ((file = fopen(fp, "r"))) {
                fclose(file);
                return fp;
            }
            dir = (char *) X509_get_default_private_dir();
            snprintf(fp, sizeof(fp), "%s/%s", dir, fn);
            if ((file = fopen(fp, "r"))) {
                fclose(file);
                return fp;
            }
            return NULL;
        }
