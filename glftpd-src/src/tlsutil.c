/* hacked out of ftpd-tls, you can find it on ftp.runestig.com */
//#define SSLTRACE


#define _GNU_SOURCE             /*vasprintf */

#include <config.h>
#include "headers.h"
#include "tlsutil.h"

#include <string.h>
#include <errno.h>
#include <syslog.h>
#include "gl_pwd.h"
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>          /* inet_ntop for the session cache peer key */
#ifndef OSX
#include <sys/poll.h>
#endif                          /* OSX */
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/engine.h>
#include <openssl/objects.h>

#ifdef SSLTRACE
#include <openssl/trace.h>
#endif

#ifdef __STDC__
#include <stdarg.h>
#else
#include <varargs.h>
#endif

#include <stdio.h>              /*vasprintf */

#define DEFCERTFILE		"/glftpd/ftpd.pem"
//#define DEFRSAKEYFILE         "ftpd-rsa-key.pem"
//#define DEFCRLFILE            "ftpd-crl.pem"

//#define DEFAULTCIPHERLIST       "HIGH+EECDH:HIGH+EDH:!aNULL:!MD5:!DSS"
#define DEFAULTCIPHERLIST       "HIGH+EECDH+TLSv1.2:HIGH+EDH+TLSv1.2:!aNULL:!MD5"
#define DEFAULTCIPHERDATALIST   DEFAULTCIPHERLIST
#define DEFAULTCIPHERDIRLIST    DEFAULTCIPHERLIST

#define DEFAULTCIPHERLIST13      NULL
// by default keep it NULL and use openssl defaults
// example :
// "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256:TLS_AES_128_CCM_8_SHA256"
#define DEFAULTCIPHERDATALIST13   DEFAULTCIPHERLIST13
#define DEFAULTCIPHERDIRLIST13    DEFAULTCIPHERLIST13

/* Prefer ML-KEM post-quantum hybrids (tier 1) and P-384/P-521 (tier 2) ahead
 * of 256-bit curves (tier 3, kept only for legacy classical/TLS 1.2 fallback). */
#define DEFAULTTLSGROUPS          "SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024/secp384r1:secp521r1/X25519:secp256r1"
#define DEFAULTTLSGROUPS_FALLBACK "secp384r1:secp521r1:X25519:secp256r1"

// disable all compression due to CRIME attack
#define DEFAULTOPS SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_PRIORITIZE_CHACHA  | SSL_OP_SINGLE_ECDH_USE

/* define if you want to check for OpenSSL-related memory leaks */
/*#define DEBUG_OPENSSL_MEM*/

static char *file_fullpath(char *fn);
int x509_to_user(X509 * peer_cert, char *userid, int len);
static void gl_close(CONN * conn, int close_sock);

int sslops = DEFAULTOPS;
char *tls_groups_list = NULL;
int tls_groups_manual = 0;

int force_clean_shutdown = 0;
int ftps = 0;
int tls_on_ctrl = 0, tls_on_data = 0, tls_no_verify = 0;
int verify_error_flag = 0;
int tls_pass_passthrough = 0;
SSL_CTX *ssl_ctx = NULL;
SSL_CTX *ssl_dirlist_ctx = NULL;
SSL_CTX *ssl_data_ctx = NULL;
X509_STORE *crl_store = NULL;

/* ---- data-channel client-side session resumption cache (peer-keyed) ----
 * glftpd is one process per login and drives CPSV/FXP data connections
 * sequentially, so a small fixed table keyed by peer IP is plenty: a login
 * only ever talks to a handful of remote sites. Replaces the old single
 * global ssl_session_data, which (a) was freed after one use so TLS1.2
 * peers never resumed twice in a row (~22% ceiling) and (b) was not keyed
 * by peer so a session from site A got offered to site B.
 * ponytail: fixed 8-slot linear scan; bump SESS_CACHE_SLOTS if a single
 * login ever fans out to more remote sites than that. */
#define SESS_CACHE_SLOTS 8
struct sess_cache_ent {
    char ip[INET6_ADDRSTRLEN];  /* "" == empty slot */
    SSL_SESSION *sess;
    unsigned long used;         /* LRU tick, higher = more recent */
};
static struct sess_cache_ent sess_cache[SESS_CACHE_SLOTS];
static unsigned long sess_cache_tick = 0;
/* peer IP of the connect currently in progress; the new-session callback
 * needs it to file the session under the right peer. Single-threaded, one
 * data conn at a time, so a plain global is safe. */
static char sess_connect_peer[INET6_ADDRSTRLEN] = "";

/* peer IP of the given (connected) data socket, into buf. 1 on success. */
static int sess_peer_ip(int fd, char *buf, size_t buflen)
{
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (fd < 0 || getpeername(fd, (struct sockaddr *) &ss, &slen) != 0)
        return 0;
    if (ss.ss_family == AF_INET) {
        return inet_ntop(AF_INET, &((struct sockaddr_in *) &ss)->sin_addr, buf, buflen) != NULL;
    } else if (ss.ss_family == AF_INET6) {
        return inet_ntop(AF_INET6, &((struct sockaddr_in6 *) &ss)->sin6_addr, buf, buflen) != NULL;
    }
    return 0;
}

/* find slot for ip, or NULL. */
static struct sess_cache_ent *sess_cache_find(const char *ip)
{
    int i;
    if (!ip || !*ip)
        return NULL;
    for (i = 0; i < SESS_CACHE_SLOTS; i++) {
        if (sess_cache[i].sess && strcmp(sess_cache[i].ip, ip) == 0)
            return &sess_cache[i];
    }
    return NULL;
}

/* drop the cached session for ip (bad session, or handshake failure). */
static void sess_cache_drop(const char *ip)
{
    struct sess_cache_ent *e = sess_cache_find(ip);
    if (e) {
        SSL_SESSION_free(e->sess);
        e->sess = NULL;
        e->ip[0] = '\0';
    }
}

/* store sess for ip, taking ownership, replacing any prior entry. */
static void sess_cache_store(const char *ip, SSL_SESSION *sess)
{
    struct sess_cache_ent *e;
    int i, victim = 0;
    if (!ip || !*ip) {
        SSL_SESSION_free(sess);
        return;
    }
    e = sess_cache_find(ip);
    if (!e) {
        /* reuse an empty slot, else evict the least recently used */
        for (i = 0; i < SESS_CACHE_SLOTS; i++) {
            if (!sess_cache[i].sess) {
                e = &sess_cache[i];
                break;
            }
            if (sess_cache[i].used < sess_cache[victim].used)
                victim = i;
        }
        if (!e)
            e = &sess_cache[victim];    /* evict LRU; don't free until new is stored */
        gl_strcpy(e->ip, ip, sizeof(e->ip));
    }
    {
        /* publish the new session before releasing the old one, so the
         * slot never holds a freed pointer, even transiently */
        SSL_SESSION *old = e->sess;
        e->sess = sess;
        SSL_SESSION_free(old);
    }
    e->used = ++sess_cache_tick;
}

int tls_min_protocol = TLS1_2_VERSION, tls_max_protocol = 0;

char *tls_cert_file = NULL;
char *tls_key_file = NULL;
char *tls_ml_dsa_cert_file = NULL;
char *tls_ml_dsa_key_file = NULL;
char *tls_slh_dsa_cert_file = NULL;
char *tls_slh_dsa_key_file = NULL;

char *tls_cipher_ctrl_list = NULL;
char *tls_cipher_dir_list = NULL;
char *tls_cipher_data_list = NULL;

char *tls13_cipher_ctrl_suites = NULL;
char *tls13_cipher_data_suites = NULL;
char *tls13_cipher_dir_suites = NULL;

enum DATA_CONN_DIRECTION data_conn_direction = DATA_CONN_DIRECTION_EMPTY;

int data_pasv_fd = -1;

enum DATA_CONN_STATUS data_conn_status = DATA_CONN_STATUS_EMPTY;

CONN data_conn = { NULL, NULL, NULL, -1, -1, 0, 0 };
CONN ctrl_conn = { NULL, NULL, NULL, -1, -1, 0, 0 };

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
    if (protocol == NULL) {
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

void apply_tls_protocol(SSL_CTX *ctx)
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
    tls_cert_file = gl_strdup(get_from_acl("CERT_FILE", NULL));
    if (tls_cert_file == NULL) {
        tls_cert_file = gl_strdup(get_from_acl("RSA_CERT_FILE", NULL));
    }

    if (tls_cert_file == NULL) {
        tls_cert_file = strdup(DEFCERTFILE);
    }

    tls_key_file = gl_strdup(get_from_acl("KEY_FILE", NULL));
    tls_ml_dsa_cert_file = gl_strdup(get_from_acl("MLDSA_CERT_FILE", NULL));
    tls_ml_dsa_key_file = gl_strdup(get_from_acl("MLDSA_KEY_FILE", NULL));
    tls_slh_dsa_cert_file = gl_strdup(get_from_acl("SLHDSA_CERT_FILE", NULL));
    tls_slh_dsa_key_file = gl_strdup(get_from_acl("SLHDSA_KEY_FILE", NULL));

    tls_cipher_dir_list = gl_strdup(get_from_acl("CIPHERS_FOR_DIR", DEFAULTCIPHERDIRLIST));
    tls_cipher_data_list = gl_strdup(get_from_acl("CIPHERS_FOR_DATA", DEFAULTCIPHERDATALIST));
    tls_cipher_ctrl_list = gl_strdup(get_from_acl("CIPHERS_FOR_CTRL", DEFAULTCIPHERLIST));

    tls13_cipher_dir_suites = gl_strdup(get_from_acl("CIPHERS13_FOR_DIR", DEFAULTCIPHERDIRLIST13));
    tls13_cipher_data_suites = gl_strdup(get_from_acl("CIPHERS13_FOR_DATA", DEFAULTCIPHERDATALIST13));
    tls13_cipher_ctrl_suites = gl_strdup(get_from_acl("CIPHERS13_FOR_CTRL", DEFAULTCIPHERLIST13));

    force_clean_shutdown = get_from_acl_numeric("SSL_CLEAN_SHUTDOWN", 0);

    ftps = get_from_acl_numeric("TLS_FTPS", 0);
    sslops = get_from_acl_numeric("TLS_OPS", DEFAULTOPS);
    int ktls = get_from_acl_numeric("TLS_KTLS", 0);
    if (ktls >= 1) {
        sslops = sslops | SSL_OP_ENABLE_KTLS;
    }
    if (ktls >= 2) {
        sslops = sslops | SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE;
    }
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
    if (get_from_acl_numeric("TLS_IGNORE_UNEXPECTED_EOF", 0)) {
        sslops = sslops | SSL_OP_IGNORE_UNEXPECTED_EOF;
    }
#endif

    if (!read_tls_protocol(&tls_min_protocol, "TLS_MIN_PROTOCOL")) {
        return 1;
    }

    if (!read_tls_protocol(&tls_max_protocol, "TLS_MAX_PROTOCOL")) {
        return 1;
    }

    {
        const char *groups = get_from_acl("TLS_GROUPS", NULL);
        const char *legacy_curves = get_from_acl("CURVES_LIST", NULL);

        if (groups != NULL && legacy_curves != NULL) {
            errorlog("Both TLS_GROUPS and CURVES_LIST are configured; use only TLS_GROUPS");
            return 1;
        }
        if (groups == NULL)
            groups = legacy_curves;
        if (groups != NULL) {
            tls_groups_list = gl_strdup(groups);
            tls_groups_manual = 1;
        }
    }
    return 0;
}


/* if we are using OpenSSL 0.9.6 or newer, we want to use X509_NAME_print_ex()
 * instead of X509_NAME_oneline().
 */
static char *x509_name_oneline(const X509_NAME *n, char *buf, int len)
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

char *tls_get_subject_name(SSL *ssl)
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
            *file = strdup(p);
        } else
            *file = NULL;
    }
}

#ifdef VERIFY_CRAP
/* this one is (very much!) based on work by Ralf S. Engelschall <rse@engelschall.com>.
 * comments by Ralf.
 */
static int verify_crl(int ok, X509_STORE_CTX *ctx)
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
static int verify_callback(int ok, X509_STORE_CTX *ctx)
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

#ifdef SSLTRACE
static size_t ssl_trace_cb(const char *buf, size_t cnt, int category, int cmd, void *)
{
    const char *label = NULL;

    switch (cmd) {
    case OSSL_TRACE_CTRL_BEGIN:
        label = "BEGIN";
        break;
    case OSSL_TRACE_CTRL_END:
        label = "END";
        break;
    }

    if (label != NULL) {
        log_debug(DEBUGLEVEL_SSL, "%s TRACE[%s]", label, OSSL_trace_get_category_name(category));
    }
    log_debug(DEBUGLEVEL_SSL, "%s", buf);
    return cnt;
}
#endif

static int tls_ctx_load_cert_pair(SSL_CTX *ctx, const char *label, const char *cert_file, const char *key_file)
{
    if (!cert_file)
        return 0;
    if (!key_file)
        key_file = cert_file;

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) <= 0) {
        errorlog("Failed to load %s certificate (%s): %s", label, cert_file, (char *) ERR_error_string(ERR_get_error(), NULL));
        ERR_clear_error();
        return 3;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) <= 0) {
        errorlog("Failed to load %s private key (%s): %s", label, key_file, (char *) ERR_error_string(ERR_get_error(), NULL));
        ERR_clear_error();
        return 4;
    }
    if (SSL_CTX_check_private_key(ctx) <= 0) {
        errorlog("%s certificate (%s) and private key (%s) do not match: %s", label, cert_file, key_file,
                 (char *) ERR_error_string(ERR_get_error(), NULL));
        ERR_clear_error();
        return 5;
    }
    log_debug(DEBUGLEVEL_SSL, "Loaded %s TLS certificate %s (key %s)", label, cert_file, key_file);
    return 0;
}

static int tls_normalize_cert_pair(char **cert, char **key, const char *label)
{
    if (*key && !*cert) {
        errorlog("%s key configured without a certificate", label);
        return 1;
    }
    if (!*cert)
        return 0;

    {
        char *orig = strdup(*cert);
        check_file_tls(cert);
        if (!*cert) {
            errorlog("%s certificate file not found: %s", label, orig ? orig : "(unknown)");
            free(orig);
            return 1;
        }
        free(orig);
    }
    if (!*key) {
        *key = strdup(*cert);
        return *key != NULL ? 0 : 1;
    }
    {
        char *orig = strdup(*key);
        check_file_tls(key);
        if (!*key) {
            errorlog("%s key file not found: %s", label, orig ? orig : "(unknown)");
            free(orig);
            return 1;
        }
        free(orig);
    }
    return 0;
}

int tls_init_ctx(const char *id, SSL_CTX **ssl_ctx_res, char *tls_cipher_list, char *tls13_cipher_suites)
{
    int err;
    SSL_CTX *ssl_ctx = NULL;
    ssl_ctx = SSL_CTX_new(SSLv23_method());
    if (!ssl_ctx) {
        errorlog("SSL_CTX_new() %s", (char *) ERR_error_string(ERR_get_error(), NULL));
        return 1;
    }

    SSL_CTX_set_mode(ssl_ctx, SSL_MODE_AUTO_RETRY);     //default in openssl 1.1.1, lets try it and see if it causes any problems
    apply_tls_protocol(ssl_ctx);
    SSL_CTX_set_options(ssl_ctx, sslops);

/*
	was causing some problems and glftpd doesnt support certs verify yet
	as there is no authentification using client certificate

	SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, verify_callback);
    SSL_CTX_set_default_verify_paths(ssl_ctx);
*/

    /* set up session caching  */
    SSL_CTX_set_session_cache_mode(ssl_ctx, SSL_SESS_CACHE_BOTH);
    SSL_CTX_set_session_id_context(ssl_ctx, (unsigned char *) id, strlen(id));

    /* OpenSSL 4.x supports multiple certificate/key types per SSL_CTX and
     * automatically selects the best mutually supported certificate based on
     * the client's signature_algorithms extension. */
    err = tls_ctx_load_cert_pair(ssl_ctx, "primary", tls_cert_file, tls_key_file);
    if (err != 0) {
        SSL_CTX_free(ssl_ctx);
        return err;
    }
    err = tls_ctx_load_cert_pair(ssl_ctx, "ML-DSA", tls_ml_dsa_cert_file, tls_ml_dsa_key_file);
    if (err != 0) {
        SSL_CTX_free(ssl_ctx);
        return err;
    }
    err = tls_ctx_load_cert_pair(ssl_ctx, "SLH-DSA", tls_slh_dsa_cert_file, tls_slh_dsa_key_file);
    if (err != 0) {
        SSL_CTX_free(ssl_ctx);
        return err;
    }

    SSL_CTX_set_dh_auto(ssl_ctx, 1);
    if (tls_groups_manual != 0) {
        if (SSL_CTX_set1_groups_list(ssl_ctx, tls_groups_list) <= 0) {
            errorlog("Invalid TLS_GROUPS/TLS group list '%s': %s", tls_groups_list, (char *) ERR_error_string(ERR_get_error(), NULL));
            ERR_clear_error();
            SSL_CTX_free(ssl_ctx);
            return 6;
        }
    } else {
        if (SSL_CTX_set1_groups_list(ssl_ctx, DEFAULTTLSGROUPS) <= 0) {
            ERR_clear_error();
            if (SSL_CTX_set1_groups_list(ssl_ctx, DEFAULTTLSGROUPS_FALLBACK) <= 0) {
                ERR_clear_error();
            }
        }
    }

    ASSERT(tls_cipher_list);
    if (SSL_CTX_set_cipher_list(ssl_ctx, tls_cipher_list) <= 0) {
        errorlog("Invalid TLS cipher list '%s': %s", tls_cipher_list, (char *) ERR_error_string(ERR_get_error(), NULL));
        ERR_clear_error();
        SSL_CTX_free(ssl_ctx);
        return 7;
    }

    if (tls13_cipher_suites) {
        if (SSL_CTX_set_ciphersuites(ssl_ctx, tls13_cipher_suites) <= 0) {
            errorlog("Invalid TLS1.3 cipher suites '%s': %s", tls13_cipher_suites, (char *) ERR_error_string(ERR_get_error(), NULL));
            ERR_clear_error();
            SSL_CTX_free(ssl_ctx);
            return 8;
        }
    }
    (*ssl_ctx_res) = ssl_ctx;
    return 0;
}

void tls_preinit(void)
{
#ifdef SSLTRACE
    OSSL_trace_set_callback(OSSL_TRACE_CATEGORY_DECODER, ssl_trace_cb, NULL);
#endif
    ASSERT(OPENSSL_init_ssl(OPENSSL_INIT_ENGINE_ALL_BUILTIN, NULL));
}

int tls_session_fetcher_data_cb(SSL *ssl, SSL_SESSION *sess)
{
    // we only care about sessions reuse when we are client
    if (SSL_is_server(ssl)) {
        return 0;
    }

    if (!sess) {
        log_debug(DEBUGLEVEL_SSL, "no session?");
        return 0;
    }

    /* Fires for a new TLS1.2 session (after a full handshake) and for each
     * TLS1.3 NewSessionTicket (including on a resumed 1.3 handshake, which
     * refreshes the single-use ticket). File it under the peer we are
     * connecting to now. Returning 1 = we keep the ref and free it later. */
    if (SSL_SESSION_is_resumable(sess)) {
        sess_cache_store(sess_connect_peer, sess);
        log_debug(DEBUGLEVEL_SSL, "cached resumable session for peer %s", sess_connect_peer[0] ? sess_connect_peer : "(unknown)");
        return 1;
    } else {
        log_debug(DEBUGLEVEL_SSL, "got non-resumable session");
        return 0;
    }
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


    if (!tls_key_file)
        tls_key_file = strdup(tls_cert_file);
    if (tls_normalize_cert_pair(&tls_ml_dsa_cert_file, &tls_ml_dsa_key_file, "ML-DSA") != 0 ||
        tls_normalize_cert_pair(&tls_slh_dsa_cert_file, &tls_slh_dsa_key_file, "SLH-DSA") != 0) {
        return 5;
    }
    log_debug(DEBUGLEVEL_SSL, "TLS using cert file %s and key file %s", tls_cert_file, tls_key_file);
    log_debug(DEBUGLEVEL_SSL, "TLS groups %s", tls_groups_manual ? tls_groups_list : DEFAULTTLSGROUPS);
    if (tls_ml_dsa_cert_file)
        log_debug(DEBUGLEVEL_SSL, "TLS ML-DSA certificate %s (key %s)", tls_ml_dsa_cert_file, tls_ml_dsa_key_file);
    if (tls_slh_dsa_cert_file)
        log_debug(DEBUGLEVEL_SSL, "TLS SLH-DSA certificate %s (key %s)", tls_slh_dsa_cert_file, tls_slh_dsa_key_file);
    log_debug(DEBUGLEVEL_SSL, "TLS1.0-1.2 ciphers %s dirlist ciphers %s data ciphers %s", tls_cipher_ctrl_list, tls_cipher_dir_list, tls_cipher_data_list);
    log_debug(DEBUGLEVEL_SSL, "TLS1.3 ciphers %s dirlist ciphers %s data ciphers %s", tls13_cipher_ctrl_suites, tls13_cipher_dir_suites,
              tls13_cipher_data_suites);
    err = tls_init_ctx(id, &ssl_ctx, tls_cipher_ctrl_list, tls13_cipher_ctrl_suites);
    if (err != 0) {
        errorlog("error creating main ssl ctx %d", err);
        return err;
    }

    err = tls_init_ctx(id_data, &ssl_data_ctx, tls_cipher_data_list, tls13_cipher_data_suites);
    if (err != 0) {
        errorlog("error creating data ssl ctx %d", err);
        return err;
    }

    err = tls_init_ctx(id_dirlist, &ssl_dirlist_ctx, tls_cipher_dir_list, tls13_cipher_dir_suites);
    if (err != 0) {
        errorlog("error creating dirlist ssl ctx %d", err);
        return err;
    }

    //send just one reuse ticket by default, no need for 2
    SSL_CTX_set_num_tickets(ssl_ctx, 1);
    SSL_CTX_set_num_tickets(ssl_data_ctx, 1);
    SSL_CTX_set_num_tickets(ssl_dirlist_ctx, 1);

    //read_ahead is enabled per-connection for non-KTLS uploads in tls_accept_data/tls_connect_data

    // listen to resumption tickets from server if it sends one and we are fxp client (wont happen from other glftpd as we disable them...)
    // this is NOT going to work currently as gl only acts as client during fxp (cpsv), usually fxp does upload from the client side and because of tls1.3
    // we had to disable resumption tickets on upload, so yeah...
    SSL_CTX_sess_set_new_cb(ssl_data_ctx, tls_session_fetcher_data_cb);

    return 0;
}


void clean_ssl_shutdown(SSL *ssl)
{
    int ret;
    int fd = SSL_get_fd(ssl);
    if (fd >= 0) {
        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        (void) setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void) setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    for (int attempts = 0; attempts < 4; attempts++) {
        ret = SSL_shutdown(ssl);
        if (ret == 1)
            break;              // success
        if (ret == 0)
            continue;           // try again
        if (ret < 0) {
            int newErr = SSL_get_error(ssl, ret);
            switch (newErr) {
            case SSL_ERROR_WANT_READ:
            case SSL_ERROR_WANT_WRITE:
            case SSL_ERROR_WANT_ASYNC:
            case SSL_ERROR_WANT_ASYNC_JOB:
                errorlog("WANT error happened during SSL_shutdown with error code '%d'", newErr);
                break;
            default:
                break;
            }
            ERR_clear_error();
            break;              // failed
        }
    }
}

void tls_close_session(CONN *conn)
{
    ASSERT(conn);
    ASSERT(!conn->buffering);
    if (!conn->ssl)
        return;
    if (!conn->skip_shutdown) {
        if (!force_clean_shutdown) {
            SSL_shutdown(conn->ssl);    // in our case it should be enough to just send close notify and dont wait for one
        } else {
            clean_ssl_shutdown(conn->ssl);
        }
    }
    SSL_free(conn->ssl);
    conn->skip_shutdown = 0;
    conn->ssl = NULL;
}

static size_t tls_data_read_buf_size = 128 * 1024;

void tls_set_data_read_buf_size(size_t size)
{
    if (size < 64 * 1024)
        size = 64 * 1024;
    else if (size > 256 * 1024)
        size = 256 * 1024;
    tls_data_read_buf_size = size;
}

void tls_dump_info(SSL *ssl, char *type)
{
    if (!logging_initialized || debug_levels[DEBUGLEVEL_SSL] <= 0)
        return;

    char *subject = NULL;
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    char *desc = SSL_CIPHER_description(cipher, NULL, 0);
    if (desc != NULL) {
        log_debug(DEBUGLEVEL_SSL, "%s TLS connection using cipher %s", type, desc);
        OPENSSL_free(desc);
    }
    const char *group_name = SSL_get0_group_name(ssl);
    log_debug(DEBUGLEVEL_SSL, "%s TLS connection using Key Exchange group %s", type, group_name ? group_name : "(unknown)");

    {
        X509 *local_cert = SSL_get_certificate(ssl);
        if (local_cert != NULL) {
            const char *cert_sig = OBJ_nid2sn(X509_get_signature_nid(local_cert));
            log_debug(DEBUGLEVEL_SSL, "%s TLS connection using server certificate signature %s", type,
                      cert_sig ? cert_sig : "(unknown)");
        }
    }

    {
        const char *sig_name;
        int signature_res = SSL_get0_signature_name(ssl, &sig_name);
        if (signature_res) {
            log_debug(DEBUGLEVEL_SSL, "%s TLS connection using signature scheme %s", type, sig_name ? sig_name : "(unknown)");
        }
    }

    {
        const char *sig_name;
        int signature_res = SSL_get0_peer_signature_name(ssl, &sig_name);
        if (signature_res) {
            log_debug(DEBUGLEVEL_SSL, "%s TLS connection using peer signature scheme %s", type, sig_name ? sig_name : "(unknown)");
        }
    }

/* this is nice to know, reused means lots cpu usage saved */
    log_debug(DEBUGLEVEL_SSL, "%s TLS data connection reused status : %s", type, SSL_session_reused(ssl) ? "yes" : "no");

    subject = tls_get_subject_name(ssl);
    if (subject) {
        log_debug(DEBUGLEVEL_SSL, "Client: %s", subject);
    }

    const COMP_METHOD *comp, *expansion;
    comp = SSL_get_current_compression(ssl);
    expansion = SSL_get_current_expansion(ssl);
    const char *comp_text = comp ? SSL_COMP_get_name(comp) : "NONE";
    const char *exp_text = expansion ? SSL_COMP_get_name(expansion) : "NONE";
    log_debug(DEBUGLEVEL_SSL, "%s TLS compression status %s, Expansion %s", type, comp_text, exp_text);

    log_debug(DEBUGLEVEL_SSL, "KTLS enabled ? read %d write %d", BIO_get_ktls_recv(SSL_get_rbio(ssl)), BIO_get_ktls_send(SSL_get_wbio(ssl)));
}

static void ssl_get_errorstring(const char *where, int ssl_err, char *errorBuffer, size_t bufferSize, int errno_copy)
{

    if (ssl_err == SSL_ERROR_SYSCALL && errno_copy != 0) {
        gl_sprintf(errorBuffer, bufferSize, "%s: (SSL_ERROR_SYSCALL) with errno %s", where, strerror(errno_copy));
    } else if (ssl_err == SSL_ERROR_SSL) {
        gl_sprintf(errorBuffer, bufferSize, "%s: (SSL_ERROR_SSL) %s", where, (char *) ERR_error_string(ERR_peek_error(), NULL));
    } else {
        gl_sprintf(errorBuffer, bufferSize, "%s: SSL error %d", where, ssl_err);
    }
}

int tls_accept_ctrl(char *errorBuffer, size_t bufferSize)
{
    ASSERT(ctrl_conn.rsock == STDIN_FILENO);
    ASSERT(ctrl_conn.wsock == STDOUT_FILENO);

    if (ctrl_conn.ssl) {
        gl_strcpy(errorBuffer, "Already TLS connected!", bufferSize);
        log_debug(DEBUGLEVEL_SSL, "%s", errorBuffer);
        return 1;
    }

    ctrl_conn.skip_shutdown = 0;
    ctrl_conn.ssl = SSL_new(ssl_ctx);
    if (!ctrl_conn.ssl) {
        gl_sprintf(errorBuffer, bufferSize, "SSL_new() %s", (char *) ERR_error_string(ERR_get_error(), NULL));
        log_debug(DEBUGLEVEL_SSL, "%s", errorBuffer);
        return 2;
    }

    int buffering = ctrl_conn.buffering;
    ASSERT(buffering);

    if (buffering) {
        gl_activate_buffer(&ctrl_conn, 0);
    }

    SSL_set_rfd(ctrl_conn.ssl, ctrl_conn.rsock);
    SSL_set_wfd(ctrl_conn.ssl, ctrl_conn.wsock);

    int err;
  retry:
    err = SSL_accept(ctrl_conn.ssl);
    int errno_copy = errno;
    if (err < 1) {
        int ssl_err = SSL_get_error(ctrl_conn.ssl, err);
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
            goto retry;
        }
        if (ssl_err == SSL_ERROR_SSL || ssl_err == SSL_ERROR_SYSCALL) {
            ctrl_conn.skip_shutdown = 1;
        }
        handle_ssl_error(ssl_err, "SSL_accept(ctrl)", 0, errno_copy, errorBuffer, bufferSize);

        tls_close_session(&ctrl_conn);

        // error accepting, reactivate buffering without ssl
        if (buffering) {
            gl_activate_buffer(&ctrl_conn, 1);
        }

        return 3;
    }

    // reactivate buffering on ssl
    if (buffering) {
        gl_activate_buffer(&ctrl_conn, 1);
    }

    tls_dump_info(ctrl_conn.ssl, "ctrl");
    return 0;
}


int tls_accept_data(char *errorBuffer, size_t bufferSize)
{
    int err;
    ASSERT(data_conn_status == DATA_CONN_STATUS_CONNECTED);
    ASSERT(data_conn_direction != DATA_CONN_DIRECTION_EMPTY);

    if (data_conn.ssl) {
        gl_strcpy(errorBuffer, "Already TLS connected!", bufferSize);
        log_debug(DEBUGLEVEL_SSL, "%s", errorBuffer);
        return 1;
    }

    ASSERT(!data_conn.buffering);

    data_conn.skip_shutdown = 0;
    if (data_conn_direction == DATA_CONN_DIRECTION_DIRLIST) {
        //dirlist
        data_conn.ssl = SSL_new(ssl_dirlist_ctx);
    } else {
        data_conn.ssl = SSL_new(ssl_data_ctx);
    }

    if (!data_conn.ssl) {
        gl_sprintf(errorBuffer, bufferSize, "SSL_new() %s", (char *) ERR_error_string(ERR_get_error(), NULL));
        log_debug(DEBUGLEVEL_SSL, "%s", errorBuffer);
        return 2;
    }
    /* Skip custom read buffer size when kTLS is enabled: with kTLS RX, OpenSSL's
     * ktls_read_record() passes the full read buffer to recvmsg() and packs the
     * returned length into a 16-bit TLS record length field, which overflows at
     * >= 65536 bytes and triggers "wrong version number" errors (GitHub #115). */
    if (data_conn_direction == DATA_CONN_DIRECTION_UPLOAD
        && !(SSL_get_options(data_conn.ssl) & SSL_OP_ENABLE_KTLS)) {
        SSL_set_default_read_buffer_len(data_conn.ssl, tls_data_read_buf_size);
    }

    ASSERT(data_conn.rsock == data_conn.wsock);
    SSL_set_fd(data_conn.ssl, data_conn.wsock);

    //workaround for TLS1.3 issue with one way upload transfers being cut if client never reads anything coming from server
    //https://github.com/openssl/openssl/issues/7948
    if (data_conn_direction == DATA_CONN_DIRECTION_UPLOAD) {
        log_debug(DEBUGLEVEL_SSL, "upload detected, disabling ssl tickets on data conn");
        SSL_set_num_tickets(data_conn.ssl, 0);
    }


  retry:
    err = SSL_accept(data_conn.ssl);
    int errno_copy = errno;

    if (err < 1) {
        int ssl_err = SSL_get_error(data_conn.ssl, err);
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
            goto retry;
        }
        if (ssl_err == SSL_ERROR_SSL || ssl_err == SSL_ERROR_SYSCALL) {
            data_conn.skip_shutdown = 1;
        }

        handle_ssl_error(ssl_err, "SSL_accept(data)", 0, errno_copy, errorBuffer, bufferSize);

        tls_close_session(&data_conn);
        return 3;
    }

    if (data_conn_direction == DATA_CONN_DIRECTION_UPLOAD && !BIO_get_ktls_recv(SSL_get_rbio(data_conn.ssl))) {
        SSL_set_read_ahead(data_conn.ssl, 1);
    }

    if (data_conn_direction == DATA_CONN_DIRECTION_DIRLIST) {
        tls_dump_info(data_conn.ssl, "dirlist accept");
    } else {
        tls_dump_info(data_conn.ssl, "data accept");
    }

    return 0;
}

//for CPSV
int tls_connect_data(char *errorBuffer, size_t bufferSize)
{
    int err;

    ASSERT(data_conn_status == DATA_CONN_STATUS_CONNECTED);
    ASSERT(data_conn_direction != DATA_CONN_DIRECTION_EMPTY);

    if (data_conn.ssl) {
        gl_strcpy(errorBuffer, "Already TLS connected!", bufferSize);
        log_debug(DEBUGLEVEL_SSL, "%s", errorBuffer);
        return 1;
    }

    ASSERT(!data_conn.buffering);

    data_conn.skip_shutdown = 0;

    data_conn.ssl = SSL_new(ssl_data_ctx);
    if (!data_conn.ssl) {
        gl_sprintf(errorBuffer, bufferSize, "SSL_new() %s", (char *) ERR_error_string(ERR_get_error(), NULL));
        log_debug(DEBUGLEVEL_SSL, "%s", errorBuffer);
        return 2;
    }
    /* Skip custom read buffer size when kTLS is enabled: with kTLS RX, OpenSSL's
     * ktls_read_record() passes the full read buffer to recvmsg() and packs the
     * returned length into a 16-bit TLS record length field, which overflows at
     * >= 65536 bytes and triggers "wrong version number" errors (GitHub #115). */
    if (data_conn_direction == DATA_CONN_DIRECTION_UPLOAD
        && !(SSL_get_options(data_conn.ssl) & SSL_OP_ENABLE_KTLS)) {
        SSL_set_default_read_buffer_len(data_conn.ssl, tls_data_read_buf_size);
    }
    /* try to reuse the session we cached for this peer.
     * key by peer IP so a session from site A is never offered to site B.
     * do NOT free it after offering: a TLS1.2 session stays valid and can be
     * reused many times; a TLS1.3 ticket is single-use but the server sends a
     * fresh one on resumption which the new-session callback re-caches. */
    ASSERT(data_conn.rsock == data_conn.wsock);
    if (!sess_peer_ip(data_conn.wsock, sess_connect_peer, sizeof(sess_connect_peer)))
        sess_connect_peer[0] = '\0';
    int offered = 0;
    {
        struct sess_cache_ent *e = sess_cache_find(sess_connect_peer);
        if (e) {
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
            time_t started = SSL_SESSION_get_time_ex(e->sess);
#else
            time_t started = (time_t) SSL_SESSION_get_time(e->sess);
#endif
            time_t expires = started + SSL_SESSION_get_timeout(e->sess);
            if (expires <= time(NULL)) {
                log_debug(DEBUGLEVEL_SSL, "cached session for peer %s expired, dropping", sess_connect_peer);
                sess_cache_drop(sess_connect_peer);
            } else {
                SSL_set_session(data_conn.ssl, e->sess);
                offered = 1;
                log_debug(DEBUGLEVEL_SSL, "offering cached session for peer %s", sess_connect_peer);
            }
        } else {
            log_debug(DEBUGLEVEL_SSL, "nothing to reuse for peer %s", sess_connect_peer[0] ? sess_connect_peer : "(unknown)");
        }
    }
    // no compression for data files
    SSL_set_options(data_conn.ssl, SSL_OP_NO_COMPRESSION);
    SSL_set_fd(data_conn.ssl, data_conn.wsock);
  retry:
    err = SSL_connect(data_conn.ssl);
    int errno_copy = errno;
    if (err < 1) {
        int ssl_err = SSL_get_error(data_conn.ssl, err);
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
            goto retry;
        }

        if (ssl_err == SSL_ERROR_SSL || ssl_err == SSL_ERROR_SYSCALL) {
            data_conn.skip_shutdown = 1;
        }

        /* a session we offered may be to blame; drop it so we don't retry a
         * bad session forever against this peer. */
        if (offered)
            sess_cache_drop(sess_connect_peer);

        handle_ssl_error(ssl_err, "SSL_connect(data)", 0, errno_copy, errorBuffer, bufferSize);

        tls_close_session(&data_conn);
        return 3;
    }
    log_debug(DEBUGLEVEL_SSL, "data connect peer %s offered=%d reused=%s proto=%s",
              sess_connect_peer[0] ? sess_connect_peer : "(unknown)", offered,
              SSL_session_reused(data_conn.ssl) ? "yes" : "no", SSL_get_version(data_conn.ssl));
    if (data_conn_direction == DATA_CONN_DIRECTION_UPLOAD && !BIO_get_ktls_recv(SSL_get_rbio(data_conn.ssl))) {
        SSL_set_read_ahead(data_conn.ssl, 1);
    }
    tls_dump_info(data_conn.ssl, "data connect");
    return 0;
}

void tls_cleanup(void)
{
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

    {
        int i;
        for (i = 0; i < SESS_CACHE_SLOTS; i++) {
            if (sess_cache[i].sess) {
                SSL_SESSION_free(sess_cache[i].sess);
                sess_cache[i].sess = NULL;
                sess_cache[i].ip[0] = '\0';
            }
        }
    }

    if (tls_key_file) {
        free(tls_key_file);
        tls_key_file = NULL;
    }
    if (tls_cert_file) {
        free(tls_cert_file);
        tls_cert_file = NULL;
    }
    if (tls_ml_dsa_key_file) {
        free(tls_ml_dsa_key_file);
        tls_ml_dsa_key_file = NULL;
    }
    if (tls_ml_dsa_cert_file) {
        free(tls_ml_dsa_cert_file);
        tls_ml_dsa_cert_file = NULL;
    }
    if (tls_slh_dsa_key_file) {
        free(tls_slh_dsa_key_file);
        tls_slh_dsa_key_file = NULL;
    }
    if (tls_slh_dsa_cert_file) {
        free(tls_slh_dsa_cert_file);
        tls_slh_dsa_cert_file = NULL;
    }
    if (tls_groups_list) {
        free(tls_groups_list);
        tls_groups_list = NULL;
    }
    tls_groups_manual = 0;
    if (tls_cipher_ctrl_list) {
        free(tls_cipher_ctrl_list);
        tls_cipher_ctrl_list = NULL;
    }
    if (tls_cipher_dir_list) {
        free(tls_cipher_dir_list);
        tls_cipher_dir_list = NULL;
    }
    if (tls_cipher_data_list) {
        free(tls_cipher_data_list);
        tls_cipher_data_list = NULL;
    }

    if (tls13_cipher_ctrl_suites) {
        free(tls13_cipher_ctrl_suites);
        tls13_cipher_ctrl_suites = NULL;
    }
    if (tls13_cipher_dir_suites) {
        free(tls13_cipher_dir_suites);
        tls13_cipher_dir_suites = NULL;
    }
    if (tls13_cipher_data_suites) {
        free(tls13_cipher_data_suites);
        tls13_cipher_data_suites = NULL;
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

typedef void (*mylogfunc)(const char *fmt, ...);

void log_debug_ssl(const char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    log_debug_va(DEBUGLEVEL_SSL, fmt, argp);
    va_end(argp);
}

void handle_ssl_error(int error, const char *where, int logAsError, int outer_errno, char *errorBuffer, size_t errorBufferSize)
{
    mylogfunc mylog;
    if (logAsError) {
        mylog = errorlog;
    } else {
        mylog = log_debug_ssl;
    }

    ssl_get_errorstring(where, error, errorBuffer, errorBufferSize, outer_errno);

    switch (error) {
    case SSL_ERROR_NONE:
    case SSL_ERROR_ZERO_RETURN:
        return;
    case SSL_ERROR_SSL:
        mylog("Panic: SSL_ERROR_SSL in %s!", where);
        break;
    case SSL_ERROR_WANT_READ:
        mylog("Panic: SSL_ERROR_WANT_READ in %s!", where);
        break;
    case SSL_ERROR_WANT_WRITE:
        mylog("Panic: SSL_ERROR_WANT_WRITE in %s!", where);
        break;
    case SSL_ERROR_WANT_X509_LOOKUP:
        mylog("Panic: SSL_ERROR_WANT_X509_LOOKUP in %s!", where);
        break;
    case SSL_ERROR_SYSCALL:
        mylog("Panic: SSL_ERROR_SYSCALL in %s - %s!", where, strerror(outer_errno));
        break;
    case SSL_ERROR_WANT_CONNECT:
        mylog("Panic: SSL_ERROR_WANT_CONNECT in %s!", where);
        break;
    default:
        mylog("Panic: SSL_ERROR %d in %s!", error, where);
        break;
    }

    const char *file;
    int line;
    const char *func;
    const char *data;
    int flags;

    int err;
    while ((err = ERR_get_error_all(&file, &line, &func, &data, &flags))) {
        mylog("       More info: %s (%s:%d %s %s %d)", ERR_error_string(err, NULL), file, line, func, data, flags);
    }
}

ssize_t gl_read(CONN *conn, void *buf, size_t count, char *errorBuffer, size_t errorBufferSize)
{
    ASSERT(!conn->buffering);

    if (conn && conn->ssl) {
        ERR_clear_error();
        const char *conn_desc = conn == &ctrl_conn ? "gl_read(ctrl)" : "gl_read(data)";
        size_t total_read = 0;

        /* SSL_read returns at most one TLS record (16 KB); drain any additional records
         * already buffered in OpenSSL's read_ahead buffer, then return immediately so
         * slow or dl_incomplete uploads never stall waiting to fill ul_buffer. */
        while (total_read < count) {
            errno = 0;
            ssize_t c = SSL_read(conn->ssl, (char *) buf + total_read, count - total_read);
            int read_errno = errno;

            if (c <= 0) {
                int err = SSL_get_error(conn->ssl, c);
                switch (err) {
                case SSL_ERROR_ZERO_RETURN:
                    /* Clean shutdown did happen, shutdown our side too */
                    SSL_shutdown(conn->ssl);
                    conn->skip_shutdown = 1;
                    return (ssize_t) total_read;

                case SSL_ERROR_WANT_WRITE:
                case SSL_ERROR_WANT_READ:
                    if (read_errno == EINTR)
                        continue;
                    handle_ssl_error(err, conn_desc, 0, read_errno, errorBuffer, errorBufferSize);
                    return -1;

                case SSL_ERROR_SYSCALL:
                    // workaround for https://github.com/openssl/openssl/issues/25254
                    if ((!ERR_peek_error()) && (read_errno == 0)) {
                        /* 99.9% of cases this will mean the peer having closed the connection
                         * without following the standard of sending a close-notify */
                        conn->skip_shutdown = 1;
                        return (ssize_t) total_read;
                    }
                    handle_ssl_error(err, conn_desc, 0, read_errno, errorBuffer, errorBufferSize);
                    conn->skip_shutdown = 1;
                    return -1;

                case SSL_ERROR_SSL:
                    handle_ssl_error(err, conn_desc, 0, read_errno, errorBuffer, errorBufferSize);
                    conn->skip_shutdown = 1;
                    return -1;

                default:
                    handle_ssl_error(err, conn_desc, 1, read_errno, errorBuffer, errorBufferSize);
                    return -1;
                }
            }

            total_read += (size_t) c;

            if (SSL_has_pending(conn->ssl) == 0)
                break;
        }

        return (ssize_t) total_read;
    } else {
        ssize_t res;
        do {
            res = read(conn->rsock, buf, count);
        } while (res < 0 && errno == EINTR);
        if (res < 0) {
            gl_strcpy(errorBuffer, strerror(errno), errorBufferSize);
        }
        return res;
    }
}

ssize_t gl_write(CONN *conn, const void *buf, size_t count, char *errorBuffer, size_t errorBufferSize)
{
    //nothing to write
    if (count == 0)
        return 0;

    ASSERT(!conn->buffering);
    if (conn && conn->ssl) {
        ERR_clear_error();
        const char *conn_desc = conn == &ctrl_conn ? "gl_write(ctrl)" : "gl_write(data)";
        ssize_t c;
        for (;;) {
            errno = 0;
            c = SSL_write(conn->ssl, buf, count);
            int write_errno = errno;
            if (c > 0)
                return c;
            int err = SSL_get_error(conn->ssl, c);
            switch (err) {
            case SSL_ERROR_ZERO_RETURN:
                /* Clean shutdown did happen, shutdown our side too */
                SSL_shutdown(conn->ssl);
                conn->skip_shutdown = 1;
                return 0;
            case SSL_ERROR_WANT_READ:
            case SSL_ERROR_WANT_WRITE:
                if (write_errno == EINTR)
                    continue;
                handle_ssl_error(err, conn_desc, 0, write_errno, errorBuffer, errorBufferSize);
                return -1;
            case SSL_ERROR_SYSCALL:
            case SSL_ERROR_SSL:
                handle_ssl_error(err, conn_desc, 0, write_errno, errorBuffer, errorBufferSize);
                conn->skip_shutdown = 1;
                return -1;
            default:
                handle_ssl_error(err, conn_desc, 1, write_errno, errorBuffer, errorBufferSize);
                return -1;
            }
        }
    } else {
        const unsigned char *p = (const unsigned char *) buf;
        size_t total = 0;
        while (total < count) {
            ssize_t res = write(conn->wsock, p + total, count - total);
            if (res < 0) {
                if (errno == EINTR)
                    continue;
                gl_strcpy(errorBuffer, strerror(errno), errorBufferSize);
                return -1;
            }
            if (res == 0)
                break;
            total += (size_t) res;
        }
        return (ssize_t) total;
    }
}

//#define DEBUG_OUTPUT

void tls_assure_buffering(CONN *conn)
{
    ASSERT(conn);
    if (!conn->buffering) {
        int isControl = 0;
        int isEmpty = 0;

        if (conn->wbio == NULL || conn->rbio == NULL) {
            isEmpty = 1;
        }
        if (conn == &ctrl_conn) {
            isControl = 1;
        }
        errorlog("Error trying to write to CONN! isControl %d isEmpty %d logging initialized %d", isControl, isEmpty, logging_initialized);
        ASSERT(0);
    }
}


int gl_printf(CONN *conn, const char *fmt, ...)
{
    ASSERT(conn);
    tls_assure_buffering(conn);
    BIO *bio = conn->wbio;
    ASSERT(bio);
    va_list list;

#ifdef DEBUG_OUTPUT
    if (conn == &ctrl_conn) {
        va_start(list, fmt);
        char *buf;
        int res = vasprintf(&buf, fmt, list);
        ASSERT(res != -1);
        log_debug(DEBUGLEVEL_SSL, "written printf (%s)", buf);
        free(buf);
        va_end(list);
    }
#endif

    va_start(list, fmt);
    int res = BIO_vprintf(bio, fmt, list);
    va_end(list);
    if (res > 0)
        return res;
    return EOF;
}

int gl_flush(CONN *conn)
{
    ASSERT(conn);
    tls_assure_buffering(conn);

    BIO *bio = conn->wbio;
    ASSERT(bio);

    int res = BIO_flush(bio);
    if (res > 0)
        return res;
    return EOF;
}

int gl_putc(CONN *conn, const int c)
{
    ASSERT(conn);
    tls_assure_buffering(conn);

    BIO *bio = conn->wbio;
    ASSERT(bio);

#ifdef DEBUG_OUTPUT
    if (conn == &ctrl_conn) {
        log_debug(DEBUGLEVEL_SSL, "written putc (%d)", c);
    }
#endif
    unsigned char uc = (unsigned char) c;
    int res = BIO_write(bio, &uc, 1);
    if (res > 0)
        return res;
    return EOF;
}

int gl_puts(CONN *conn, const char *s)
{
    ASSERT(conn);
    tls_assure_buffering(conn);

    BIO *bio = conn->wbio;
    ASSERT(bio);

#ifdef DEBUG_OUTPUT
    if (conn == &ctrl_conn) {
        log_debug(DEBUGLEVEL_SSL, "written puts (%s)", s);
    }
#endif

    int res = BIO_puts(bio, s);
    if (res > 0)
        return res;
    return EOF;
}

int gl_getc(CONN *conn)
{
    ASSERT(conn);
    tls_assure_buffering(conn);

    BIO *bio = conn->rbio;
    ASSERT(bio);
    unsigned char uc;
    int res = BIO_read(bio, &uc, 1);
    if (res > 0)
        return (int) uc;
    return EOF;
}

BIO *create_conn_io_bio(CONN *conn, int read)
{
    ASSERT(conn);
    BIO *bio;
    if (conn->ssl) {
        bio = BIO_new(BIO_f_ssl());
        ASSERT(bio);
        BIO_set_ssl(bio, conn->ssl, SSL_is_server(conn->ssl) ? 0 : 1);
    } else {
        bio = BIO_new(BIO_s_fd());
        ASSERT(bio);
        int sock;
        if (read) {
            sock = conn->rsock;
        } else {
            sock = conn->wsock;
        }
        BIO_set_fd(bio, sock, BIO_NOCLOSE);
    }
    (void) BIO_set_close(bio, BIO_NOCLOSE);
    return bio;
}

void gl_activate_buffer(CONN *conn, int buffer_activate)
{
    ASSERT(conn);
    if (buffer_activate) {
        ASSERT(conn->buffering == 0);
        conn->rbio = BIO_new(BIO_f_buffer());
        BIO_push(conn->rbio, create_conn_io_bio(conn, 1));
        conn->wbio = BIO_new(BIO_f_buffer());
        (void) BIO_set_write_buffer_size(conn->wbio, 65536);
        BIO_push(conn->wbio, create_conn_io_bio(conn, 0));
        conn->buffering = 1;
    } else {
        ASSERT(conn->buffering == 1);

        (void) BIO_flush(conn->wbio);

        conn->buffering = 0;
        BIO_free_all(conn->rbio);
        conn->rbio = NULL;
        BIO_free_all(conn->wbio);
        conn->wbio = NULL;
    }
}

void gl_assert_conn_empty(CONN *conn)
{
    ASSERT(conn);
    ASSERT(conn->buffering == 0);
    ASSERT(conn->ssl == NULL);
    ASSERT(conn->rbio == NULL);
    ASSERT(conn->wbio == NULL);
    ASSERT(conn->rsock == -1);
    ASSERT(conn->wsock == -1);
}

void gl_detatch_ctrl(void)
{
    gl_close(&ctrl_conn, 0);
    gl_assert_conn_empty(&ctrl_conn);
}

void gl_close_data(void)
{
    if (data_conn_status == DATA_CONN_STATUS_EMPTY) {
        gl_assert_conn_empty(&data_conn);
        return;
    }
    if (data_conn_status == DATA_CONN_STATUS_CONNECTED) {
        gl_close(&data_conn, 1);
    } else if (data_conn_status == DATA_CONN_STATUS_PASV_LISTENING) {
        ASSERT(data_pasv_fd != -1);
        close(data_pasv_fd);
        data_pasv_fd = -1;
    }
    gl_assert_conn_empty(&data_conn);
    data_conn_status = DATA_CONN_STATUS_EMPTY;
    data_conn_direction = DATA_CONN_DIRECTION_EMPTY;
}

void gl_attach_data_listening(int fd)
{
    gl_assert_conn_empty(&data_conn);
    ASSERT(data_pasv_fd == -1);
    data_pasv_fd = fd;
    ASSERT(data_conn_status == DATA_CONN_STATUS_EMPTY);
    data_conn_status = DATA_CONN_STATUS_PASV_LISTENING;
}

void gl_attach_ctrl_conn(void)
{
    gl_assert_conn_empty(&ctrl_conn);
    ctrl_conn.rsock = STDIN_FILENO;
    ctrl_conn.wsock = STDOUT_FILENO;
}

void gl_attach_data_conn(int fd, enum DATA_CONN_DIRECTION direction)
{
    ASSERT(data_conn_status == DATA_CONN_STATUS_EMPTY);
    ASSERT(data_conn_direction == DATA_CONN_DIRECTION_EMPTY);
    ASSERT(direction != DATA_CONN_DIRECTION_EMPTY);
    gl_assert_conn_empty(&data_conn);
    data_conn.rsock = fd;
    data_conn.wsock = fd;
    data_conn_direction = direction;
    data_conn_status = DATA_CONN_STATUS_CONNECTED;
}

static void gl_close(CONN *conn, int close_socket)
{
    ASSERT(conn);
    if (conn->buffering) {
        gl_activate_buffer(conn, 0);
    }
    if (conn->ssl) {
        tls_close_session(conn);
    }
    if (close_socket) {
        if (conn->rsock == conn->wsock) {
            close(conn->rsock);
        } else {
            close(conn->rsock);
            close(conn->wsock);
        }
    }
    conn->rsock = -1;
    conn->wsock = -1;
}

static char *file_fullpath(char *fn)
{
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
