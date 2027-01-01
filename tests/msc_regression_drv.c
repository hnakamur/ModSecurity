/*
 * ModSecurity regression test driver without Apache httpd.
 *
 * Runs the request pipeline of the Apache module in-process: the module
 * sources are linked into this binary together with minimal stand-ins for
 * the httpd core functions they use (the same approach as the standalone
 * build in ../standalone/). A request file holds a raw HTTP/1.x request;
 * the driver feeds its body to the engine exactly as httpd would feed the
 * input filter chain, runs the request phases, serves the response from
 * $HTDOCS through the output filter chain (phases 3 and 4), and writes the
 * audit and error logs the test runner matches against.
 *
 * Usage: msc_regression_drv -c conf-file -r request-file [-b body-chunk-size]
 *
 * Environment (same variables the httpd regression runner exports):
 *   DEBUG_LOG, AUDIT_LOG, ERROR_LOG, HTDOCS, TEMP_DIR, DATA_DIR,
 *   UPLOAD_DIR, SERVER_NAME, SERVER_PORT
 *
 * On stdout the driver prints the response as a raw HTTP/1.1 response:
 * status line, headers, empty line, body.
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <errno.h>
#include <stdarg.h>
#include <apr_getopt.h>
#include <ctype.h>

#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"
#include "http_connection.h"
#include "util_filter.h"
#include "ap_mpm.h"
#include "apr_buckets.h"
#include "apr_uri.h"
#include "apr_strings.h"
#include "apr_file_io.h"
#include "scoreboard.h"

#include "modsecurity.h"
#include "apache2.h"
#include "msc_release.h"

/* Engine globals the module defines and the driver initialises. */
extern module AP_MODULE_DECLARE_DATA security2_module;
extern msc_engine *modsecurity;

/* Hook functions registered by register_hooks(), stored by the ap_hook_*
 * stand-ins in ../standalone/hooks.c. */
#define DECLARE_EXTERNAL_HOOK(ns,link,ret,name,args) \
extern ns##_HOOK_##name##_t *hookfn_##name;
#define DECLARE_HOOK(ret,name,args) DECLARE_EXTERNAL_HOOK(ap,AP,ret,name,args)
DECLARE_HOOK(int,pre_config,(apr_pool_t *pconf,apr_pool_t *plog, apr_pool_t *ptemp))
DECLARE_HOOK(int,post_config,(apr_pool_t *pconf,apr_pool_t *plog, apr_pool_t *ptemp,server_rec *s))
DECLARE_HOOK(void,child_init,(apr_pool_t *pchild, server_rec *s))
DECLARE_HOOK(int,process_connection,(conn_rec *c))
DECLARE_HOOK(int,post_read_request,(request_rec *r))
DECLARE_HOOK(int,fixups,(request_rec *r))
DECLARE_HOOK(void, error_log, (const char *file, int line, int level,
                       apr_status_t status, const server_rec *s,
                       const request_rec *r, apr_pool_t *pool,
                       const char *errstr))
DECLARE_HOOK(int,log_transaction,(request_rec *r))
DECLARE_HOOK(void,insert_filter,(request_rec *r))
DECLARE_HOOK(void,insert_error_filter,(request_rec *r))

/* From ../standalone/config.c */
extern const char *process_command_config(server_rec *s, void *mconfig,
    apr_pool_t *p, apr_pool_t *ptemp, const char *filename);

/* From apache2_config.c */
extern void *create_directory_config(apr_pool_t *mp, char *path);

static apr_pool_t *drv_pool = NULL;
static server_rec *drv_server = NULL;
static apr_file_t *drv_error_fd = NULL;
static const char *drv_error_fn = NULL;
static const char *drv_htdocs = ".";
static const char *drv_server_name = "localhost";
static int drv_server_port = 80;
/* The httpd core "Timeout <n>" directive the test configuration sets. */
static int drv_conf_timeout_sec = 0;
static apr_size_t drv_chunk_size = 8192;   /* body bytes per brigade read */
static directory_config *drv_dcfg = NULL;
static request_rec *drv_last_request = NULL;
static ap_conf_vector_t *drv_per_dir_config = NULL;
/* The peer end of the connection socket: readable EOF means the module
 * closed the connection (the drop action). */
static int drv_drop_check_fd = -1;

static const char *drv_line_end(const char *s, const char *end);

/* ------------------------------------------------------------------ */
/* httpd stand-ins not provided by ../standalone/server.c             */
/* ------------------------------------------------------------------ */

/* -- Filter registry and chains -- */

#define DRV_FILTER_MAX 16
struct drv_filter_rec {
    const char *name;
    ap_filter_func func;
    ap_init_filter_func init;
    ap_filter_type ftype;
};
static struct drv_filter_rec drv_filter_recs[DRV_FILTER_MAX];
static int drv_filter_rec_count = 0;

struct drv_filter {
    ap_filter_rec_t *frec;
    void *ctx;
    ap_filter_t *next;
    request_rec *r;
    conn_rec *c;
};

static struct drv_filter drv_in_filters[DRV_FILTER_MAX];
static struct drv_filter drv_out_filters[DRV_FILTER_MAX];
static int drv_in_count = 0, drv_out_count = 0;

ap_filter_rec_t *ap_register_input_filter(const char *name,
        ap_in_filter_func filter_func, ap_init_filter_func filter_init,
        ap_filter_type ftype)
{
    struct drv_filter_rec *rec;
    if (drv_filter_rec_count >= DRV_FILTER_MAX) return NULL;
    rec = &drv_filter_recs[drv_filter_rec_count++];
    rec->name = name;
    rec->func.in_func = filter_func;
    rec->init = filter_init;
    rec->ftype = ftype;
    return (ap_filter_rec_t *)rec;
}

ap_filter_rec_t *ap_register_output_filter(const char *name,
        ap_out_filter_func filter_func, ap_init_filter_func filter_init,
        ap_filter_type ftype)
{
    struct drv_filter_rec *rec;
    if (drv_filter_rec_count >= DRV_FILTER_MAX) return NULL;
    rec = &drv_filter_recs[drv_filter_rec_count++];
    rec->name = name;
    rec->func.out_func = filter_func;
    rec->init = filter_init;
    rec->ftype = ftype;
    return (ap_filter_rec_t *)rec;
}

ap_filter_t *ap_add_input_filter(const char *name, void *ctx,
        request_rec *r, conn_rec *c)
{
    struct drv_filter *f;
    if (drv_in_count >= DRV_FILTER_MAX) return NULL;
    f = &drv_in_filters[drv_in_count++];
    {
        int i;
        f->frec = NULL;
        for (i = 0; i < drv_filter_rec_count; i++) {
            if (strcmp(drv_filter_recs[i].name, name) == 0) {
                f->frec = (ap_filter_rec_t *)&drv_filter_recs[i];
                break;
            }
        }
        if (f->frec == NULL) {
            /* Unregistered: make a record so the name stays valid. */
            if (drv_filter_rec_count >= DRV_FILTER_MAX) return NULL;
            struct drv_filter_rec *rec =
                &drv_filter_recs[drv_filter_rec_count++];
            rec->name = name;
            rec->init = NULL;
            rec->ftype = AP_FTYPE_RESOURCE;
            f->frec = (ap_filter_rec_t *)rec;
        }
    }
    f->ctx = ctx;
    f->r = r;
    f->c = c;
    f->next = NULL;
    /* Insert at the head of the chain. */
    f->next = r->input_filters;
    r->input_filters = (ap_filter_t *)f;
    return (ap_filter_t *)f;
}

ap_filter_t *ap_add_output_filter(const char *name, void *ctx,
        request_rec *r, conn_rec *c)
{
    struct drv_filter *f;
    if (drv_out_count >= DRV_FILTER_MAX) return NULL;
    f = &drv_out_filters[drv_out_count++];
    {
        int i;
        f->frec = NULL;
        for (i = 0; i < drv_filter_rec_count; i++) {
            if (strcmp(drv_filter_recs[i].name, name) == 0) {
                f->frec = (ap_filter_rec_t *)&drv_filter_recs[i];
                break;
            }
        }
        if (f->frec == NULL) {
            if (drv_filter_rec_count >= DRV_FILTER_MAX) return NULL;
            struct drv_filter_rec *rec =
                &drv_filter_recs[drv_filter_rec_count++];
            rec->name = name;
            rec->init = NULL;
            rec->ftype = AP_FTYPE_RESOURCE;
            f->frec = (ap_filter_rec_t *)rec;
        }
    }
    f->ctx = ctx;
    f->r = r;
    f->c = c;
    f->next = r->output_filters;
    r->output_filters = (ap_filter_t *)f;
    return (ap_filter_t *)f;
}

void ap_remove_input_filter(ap_filter_t *f)
{
    /* Unlink f from the chain of its request, if linked. */
    struct drv_filter *cur, *prev = NULL;
    if (f == NULL || f->r == NULL) return;   /* a connection filter has no request */
    cur = (struct drv_filter *)((request_rec *)f->r)->input_filters;
    while (cur != NULL) {
        if ((ap_filter_t *)cur == f) {
            if (prev == NULL) ((request_rec *)f->r)->input_filters = f->next;
            else prev->next = f->next;
            return;
        }
        prev = cur;
        cur = (struct drv_filter *)cur->next;
    }
}

void ap_remove_output_filter(ap_filter_t *f)
{
    struct drv_filter *cur, *prev = NULL;
    if (f == NULL || f->r == NULL) return;   /* a connection filter has no request */
    cur = (struct drv_filter *)((request_rec *)f->r)->output_filters;
    while (cur != NULL) {
        if ((ap_filter_t *)cur == f) {
            if (prev == NULL) ((request_rec *)f->r)->output_filters = f->next;
            else prev->next = f->next;
            return;
        }
        prev = cur;
        cur = (struct drv_filter *)cur->next;
    }
}
/* -- Brigade plumbing -- */

/* The bottom input filter yields the raw request body of the current
 * request in drv_chunk_size pieces (mimicking what HTTP_IN reads from the
 * connection). Chunked request bodies were already decoded by the driver:
 * httpd decodes them in HTTP_IN, before any module filter sees the data. */
static const char *drv_body = NULL;
static apr_size_t drv_body_len = 0;
static apr_size_t drv_body_pos = 0;
/* Chunk boundaries of a Transfer-Encoding: chunked body: the input filter
 * must see one bucket per chunk, as httpd's ap_http_filter produces. */
static apr_size_t *drv_chunk_ofs = NULL;
static apr_size_t *drv_chunk_len = NULL;
static apr_size_t drv_chunk_count = 0;
static apr_size_t drv_chunk_next = 0;   /* index of the current chunk */
static apr_size_t drv_chunk_pos = 0;    /* offset inside the current chunk */

apr_status_t ap_get_brigade(ap_filter_t *filter, apr_bucket_brigade *bb,
        ap_input_mode_t mode, apr_read_type_e block, apr_off_t readbytes)
{
    struct drv_filter *f = (struct drv_filter *)filter;
    apr_bucket *e;
    apr_size_t n;

    if (bb == NULL) return APR_EGENERAL;
    if (f == NULL || f->frec == NULL) return APR_EGENERAL;
    apr_brigade_cleanup(bb);

    /* A MODSECURITY_IN filter forwards what the engine stored: the
     * retrieve API yields the chunks in order. */
    if (f != NULL && strcmp(f->frec->name, "MODSECURITY_IN") == 0) {
        modsec_rec *msr = (modsec_rec *)f->ctx;
        msc_data_chunk *chunk;
        char **rout = NULL;
        if (msr == NULL) return APR_EOF;
        if (msr->reqbody_should_exist != 1) return APR_EOF;
        for (;;) {
            char *error_msg = NULL;
            apr_status_t rc = modsecurity_request_body_retrieve(msr,
                (msc_data_chunk **)&rout, (long)readbytes, &error_msg);
            if (rc < 0) return APR_EGENERAL;
            if (rc == 0) { e = apr_bucket_eos_create(bb->bucket_alloc);
                APR_BRIGADE_INSERT_TAIL(bb, e); return APR_SUCCESS; }
            chunk = (msc_data_chunk *)rout;
            e = apr_bucket_heap_create(chunk->data, chunk->length, NULL,
                bb->bucket_alloc);
            APR_BRIGADE_INSERT_TAIL(bb, e);
            return APR_SUCCESS;   /* one chunk per read, as httpd does */
        }
    }

    /* Bottom filter: raw body source. */
    if (readbytes <= 0) return APR_EINVAL;
    if (drv_body_pos >= drv_body_len) {
        e = apr_bucket_eos_create(bb->bucket_alloc);
        APR_BRIGADE_INSERT_TAIL(bb, e);
        /* httpd answers APR_SUCCESS with the EOS bucket; APR_EOF is only
         * for reads after the stream has ended. */
        return APR_SUCCESS;
    }
    if (drv_chunk_count > 0) {
        /* Chunked body: one bucket per chunk (or per chunk remainder),
         * limited by the read size, as httpd's ap_http_filter does. */
        if (drv_chunk_next >= drv_chunk_count) {
            e = apr_bucket_eos_create(bb->bucket_alloc);
            APR_BRIGADE_INSERT_TAIL(bb, e);
            return APR_SUCCESS;
        }
        n = drv_chunk_len[drv_chunk_next] - drv_chunk_pos;
        if (getenv("DRV_TRACE") != NULL && n == 0) {
            fprintf(stderr, "drv: zero chunk at %lu/%lu\n",
                (unsigned long)drv_chunk_next, (unsigned long)drv_chunk_count);
        }
        if ((apr_off_t)n > readbytes) n = (apr_size_t)readbytes;
        if (n > drv_chunk_size) n = drv_chunk_size;
        e = apr_bucket_heap_create((char *)(drv_body
            + drv_chunk_ofs[drv_chunk_next] + drv_chunk_pos), n, NULL,
            bb->bucket_alloc);
        APR_BRIGADE_INSERT_TAIL(bb, e);
        if (getenv("DRV_TRACE") != NULL) {
            static long drv_trace_buckets = 0;
            if (drv_trace_buckets++ < 10 || drv_trace_buckets % 5000 == 0) {
                fprintf(stderr, "drv: bucket %ld len %lu (chunk %lu/%lu)\n",
                    drv_trace_buckets, (unsigned long)n,
                    (unsigned long)drv_chunk_next, (unsigned long)drv_chunk_count);
            }
        }
        drv_chunk_pos += n;
        if (drv_chunk_pos >= drv_chunk_len[drv_chunk_next]) {
            drv_chunk_next++;
            drv_chunk_pos = 0;
        }
        return APR_SUCCESS;
    }
    n = drv_body_len - drv_body_pos;
    if ((apr_off_t)n > readbytes) n = (apr_size_t)readbytes;
    if (n > drv_chunk_size) n = drv_chunk_size;
    e = apr_bucket_heap_create((char *)(drv_body + drv_body_pos), n, NULL,
        bb->bucket_alloc);
    APR_BRIGADE_INSERT_TAIL(bb, e);
    drv_body_pos += n;
    return APR_SUCCESS;
}

/* The terminal output filter collects the response: data buckets,
 * error buckets (status) and EOS. */
struct drv_sink {
    apr_bucket_brigade *bb;
    int status;
    int seen_eos;
};

static apr_status_t drv_sink_filter(ap_filter_t *f, apr_bucket_brigade *bb)
{
    struct drv_sink *sink = (struct drv_sink *)f->ctx;
    apr_bucket *b;

    for (b = APR_BRIGADE_FIRST(bb);
         b != APR_BRIGADE_SENTINEL(bb);
         b = APR_BUCKET_NEXT(b))
    {
        if (AP_BUCKET_IS_ERROR(b)) {
            sink->status = ((ap_bucket_error *)b->data)->status;
        }
        else if (APR_BUCKET_IS_EOS(b)) {
            sink->seen_eos = 1;
        }
    }
    APR_BRIGADE_CONCAT(sink->bb, bb);
    return APR_SUCCESS;
}

apr_status_t ap_pass_brigade(ap_filter_t *filter, apr_bucket_brigade *bb)
{
    struct drv_filter *f = (struct drv_filter *)filter;
    struct drv_filter_rec *rec;
    if (f == NULL) return APR_SUCCESS;
    if (f->frec == NULL) return APR_EGENERAL;
    rec = (struct drv_filter_rec *)f->frec;
    if (rec->func.out_func == NULL) return APR_EGENERAL;
    return rec->func.out_func(filter, bb);
}

apr_status_t ap_save_brigade(ap_filter_t *f, apr_bucket_brigade **saveto,
        apr_bucket_brigade **b, apr_pool_t *p)
{
    if (*saveto == NULL) {
        *saveto = apr_brigade_create(p, f->c->bucket_alloc);
    }
    APR_BRIGADE_CONCAT(*saveto, *b);
    return APR_SUCCESS;
}

/* The error bucket type, as httpd defines it internally. */
static apr_status_t drv_error_bucket_read(apr_bucket *b, const char **str,
        apr_size_t *len, apr_read_type_e block)
{
    *str = NULL;
    *len = 0;
    return APR_SUCCESS;
}

static void drv_error_bucket_destroy(void *data)
{
    ap_bucket_error *e = (ap_bucket_error *)data;
    apr_bucket_free(e);
}

static apr_status_t drv_error_bucket_setaside(apr_bucket *b, apr_pool_t *pool)
{
    return APR_SUCCESS;
}

static apr_status_t drv_error_bucket_split(apr_bucket *b, apr_size_t point)
{
    return APR_ENOTIMPL;
}

static apr_status_t drv_error_bucket_copy(apr_bucket *e, apr_bucket **c)
{
    (void)e; (void)c;
    return APR_ENOTIMPL;
}

AP_DECLARE_DATA const apr_bucket_type_t ap_bucket_type_error = {
    "ERROR", 5, APR_BUCKET_METADATA,
    drv_error_bucket_destroy,
    drv_error_bucket_read,
    drv_error_bucket_setaside,
    drv_error_bucket_split,
    drv_error_bucket_copy
};

apr_bucket *ap_bucket_error_create(int error, const char *buf,
        apr_pool_t *p, apr_bucket_alloc_t *list)
{
    apr_bucket *b = (apr_bucket *)apr_bucket_alloc(sizeof(apr_bucket), list);
    ap_bucket_error *data = (ap_bucket_error *)apr_bucket_alloc(
        sizeof(ap_bucket_error), list);
    APR_BUCKET_INIT(b);
    b->type = &ap_bucket_type_error;
    b->length = 0;
    /* As every APR bucket: the free function and the owning allocator. */
    b->free = apr_bucket_free;
    b->list = list;
    data->status = error;
    data->data = buf;
    b->data = data;
    return b;
}

int ap_map_http_request_error(apr_status_t rv, int status)
{
    switch (rv) {
        case AP_FILTER_ERROR:
            return AP_FILTER_ERROR;
        case APR_ENOSPC:
            return HTTP_REQUEST_ENTITY_TOO_LARGE;
        default:
            return status;
    }
}
/* -- Logging -- */

/* httpd writes "<ts> [module:level] [pid TID] message" to the error log.
 * The tests match message substrings, not the prefix. */
static const char *drv_log_level_name(int level)
{
    switch (level & APLOG_LEVELMASK) {
        case APLOG_EMERG:  return "emerg";
        case APLOG_ALERT:  return "alert";
        case APLOG_CRIT:   return "crit";
        case APLOG_ERR:    return "error";
        case APLOG_WARNING:return "warning";
        case APLOG_NOTICE: return "notice";
        case APLOG_INFO:   return "info";
        default:           return "debug";
    }
}

/* httpd's log_error_core escapes the message of the error log file with
 * ap_escape_errorlog_item(): a backslash becomes two, control and
 * non-ASCII bytes go as \xHH, everything else (quotes included) is kept. */
static void drv_escape_errorlog(char *dest, apr_size_t dsize, const char *msg)
{
    apr_size_t i = 0, o = 0;

    if (msg == NULL) { dest[0] = '\0'; return; }
    while (msg[i] != '\0' && o + 5 < dsize) {
        unsigned char c = (unsigned char)msg[i];
        if (c == '\\') {
            dest[o++] = '\\'; dest[o++] = '\\';
        }
        else if ((c < 0x20) || (c >= 0x7f)) {
            dest[o++] = '\\'; dest[o++] = 'x';
            dest[o++] = "0123456789abcdef"[(c >> 4) & 0xf];
            dest[o++] = "0123456789abcdef"[c & 0xf];
        }
        else {
            dest[o++] = (char)c;
        }
        i++;
    }
    dest[o] = '\0';
}

static void drv_log_write(const request_rec *r, const char *level_name,
        const char *msg)
{
    char ts[64];
    char line[8192];
    char escaped[8192];
    apr_size_t nbytes = 0;
    apr_time_exp_t tm;
    int gmtoff_h, gmtoff_m;

    if (drv_error_fd == NULL) return;
    apr_time_exp_lt(&tm, apr_time_now());
    gmtoff_h = (int)(tm.tm_gmtoff / 3600);
    gmtoff_m = (int)((tm.tm_gmtoff % 3600) / 60);
    if (gmtoff_m < 0) gmtoff_m = -gmtoff_m;
    apr_snprintf(ts, sizeof(ts),
        "[%02d/%s/%04d:%02d:%02d:%02d %+03d%02d]",
        tm.tm_mday,
        apr_month_snames[tm.tm_mon],
        tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec,
        gmtoff_h, gmtoff_m);
    drv_escape_errorlog(escaped, sizeof(escaped), msg);
    apr_snprintf(line, sizeof(line), "%s [%s] [pid %lu] %s\n",
        ts, level_name, (unsigned long)getpid(), escaped);
    nbytes = strlen(line);
    apr_file_write_full(drv_error_fd, line, nbytes, NULL);
    (void)r;
}

static void drv_vlog(char *buf, apr_size_t buflen, const char *fmt, va_list ap)
{
    apr_vsnprintf(buf, buflen, fmt, ap);
}

#if AP_SERVER_MAJORVERSION_NUMBER > 1 && AP_SERVER_MINORVERSION_NUMBER > 2
AP_DECLARE(void) ap_log_error_(const char *file, int line, int module_index,
        int level, apr_status_t status, const server_rec *s, const char *fmt, ...)
#else
AP_DECLARE(void) ap_log_error_(const char *file, int line, int level,
        apr_status_t status, const server_rec *s, const char *fmt, ...)
#endif
{
    char buf[8192];
    va_list ap;
    va_start(ap, fmt);
    drv_vlog(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    drv_log_write(NULL, drv_log_level_name(level), buf);
}

#if AP_SERVER_MAJORVERSION_NUMBER > 1 && AP_SERVER_MINORVERSION_NUMBER > 2
AP_DECLARE(void) ap_log_rerror_(const char *file, int line, int module_index,
        int level, apr_status_t status, const request_rec *r, const char *fmt, ...)
#else
AP_DECLARE(void) ap_log_rerror_(const char *file, int line, int level,
        apr_status_t status, const request_rec *r, const char *fmt, ...)
#endif
{
    char buf[8192];
    va_list ap;
    va_start(ap, fmt);
    drv_vlog(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    /* The error log hook of the module is invoked directly here: httpd
     * calls it for every line it writes. */
    if (hookfn_error_log != NULL) {
#if AP_SERVER_MAJORVERSION_NUMBER > 1 && AP_SERVER_MINORVERSION_NUMBER > 2
        ap_errorlog_info info;
        memset(&info, 0, sizeof(info));
        info.r = r;
        info.level = level & APLOG_LEVELMASK;
        info.status = status;
        hookfn_error_log(&info, buf);
#else
        hookfn_error_log(file, line, level, status, r->server, r,
            r->pool, buf);
#endif
    }
    drv_log_write(r, drv_log_level_name(level), buf);
}

#if AP_SERVER_MAJORVERSION_NUMBER > 1 && AP_SERVER_MINORVERSION_NUMBER > 2
AP_DECLARE(void) ap_log_cerror_(const char *file, int line, int module_index,
        int level, apr_status_t status, const conn_rec *c, const char *fmt, ...)
#else
AP_DECLARE(void) ap_log_cerror_(const char *file, int line, int level,
        apr_status_t status, const conn_rec *c, const char *fmt, ...)
#endif
{
    char buf[8192];
    va_list ap;
    va_start(ap, fmt);
    drv_vlog(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    drv_log_write(NULL, drv_log_level_name(level), buf);
}

#if AP_SERVER_MAJORVERSION_NUMBER > 1 && AP_SERVER_MINORVERSION_NUMBER > 2
AP_DECLARE(void) ap_log_perror_(const char *file, int line, int module_index,
        int level, apr_status_t status, apr_pool_t *p, const char *fmt, ...)
#else
AP_DECLARE(void) ap_log_perror_(const char *file, int line, int level,
        apr_status_t status, apr_pool_t *p, const char *fmt, ...)
#endif
{
    char buf[8192];
    va_list ap;
    va_start(ap, fmt);
    drv_vlog(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    drv_log_write(NULL, drv_log_level_name(level), buf);
}

/* -- Misc httpd functions used by the module -- */

const char *ap_get_server_name(request_rec *r)
{
    /* httpd answers with the hostname of the request (UseCanonicalName Off
     * default for these tests): the Host header wins when present. */
    if ((r != NULL) && (r->hostname != NULL)) {
        if (getenv("DRV_TRACE") != NULL) {
            fprintf(stderr, "drv: ap_get_server_name -> '%s'\n", r->hostname);
        }
        return r->hostname;
    }
    if (getenv("DRV_TRACE") != NULL) {
        fprintf(stderr, "drv: ap_get_server_name -> fallback '%s' (r=%p)\n",
            drv_server_name, (void *)r);
    }
    return drv_server_name;
}

int ap_mpm_query(int query_code, int *result)
{
    switch (query_code) {
        case AP_MPMQ_HARD_LIMIT_THREADS:   *result = 1; return APR_SUCCESS;
        case AP_MPMQ_HARD_LIMIT_DAEMONS:   *result = 1; return APR_SUCCESS;
        case AP_MPMQ_MAX_THREADS:          *result = 1; return APR_SUCCESS;
        case AP_MPMQ_MAX_DAEMONS:          *result = 1; return APR_SUCCESS;
        case AP_MPMQ_IS_THREADED:          *result = AP_MPMQ_NOT_SUPPORTED; return APR_SUCCESS;
        case AP_MPMQ_IS_FORKED:            *result = AP_MPMQ_NOT_SUPPORTED; return APR_SUCCESS;
        default:                           *result = 0; return APR_ENOTIMPL;
    }
}

module AP_MODULE_DECLARE_DATA core_module = {
    STANDARD20_MODULE_STUFF,
    NULL, NULL, NULL, NULL, NULL, NULL
};

static void drv_noop_void_result(apr_pool_t *p, const char *c)
{
    (void)p; (void)c;
}

void ap_add_version_component(apr_pool_t *pconf, const char *component)
{
    drv_noop_void_result(pconf, component);
}

/* SecServerSignature writes the new signature into the banner, so the
 * buffer must be writable, as httpd's server version string is. */
static char drv_server_banner[] = "Apache/2.4.x (ModSecurity regression driver)";

const char *ap_get_server_banner(void)
{
    return drv_server_banner;
}

const char *ap_get_status_line(int status)
{
    /* The statuses the tests use; anything else falls back generically.
     * The reason phrases are httpd's (http_protocol.c). */
    switch (status) {
        case 100: return "100 Continue";
        case 101: return "101 Switching Protocols";
        case 200: return "200 OK";
        case 201: return "201 Created";
        case 202: return "202 Accepted";
        case 203: return "203 Non-Authoritative Information";
        case 204: return "204 No Content";
        case 205: return "205 Reset Content";
        case 206: return "206 Partial Content";
        case 300: return "300 Multiple Choices";
        case 301: return "301 Moved Permanently";
        case 302: return "302 Found";
        case 303: return "303 See Other";
        case 304: return "304 Not Modified";
        case 305: return "305 Use Proxy";
        case 307: return "307 Temporary Redirect";
        case 308: return "308 Permanent Redirect";
        case 400: return "400 Bad Request";
        case 401: return "401 Unauthorized";
        case 402: return "402 Payment Required";
        case 403: return "403 Forbidden";
        case 404: return "404 Not Found";
        case 405: return "405 Method Not Allowed";
        case 406: return "406 Not Acceptable";
        case 407: return "407 Proxy Authentication Required";
        case 408: return "408 Request Time-out";
        case 409: return "409 Conflict";
        case 410: return "410 Gone";
        case 411: return "411 Length Required";
        case 412: return "412 Precondition Failed";
        case 413: return "413 Request Entity Too Large";
        case 414: return "414 Request-URI Too Long";
        case 415: return "415 Unsupported Media Type";
        case 416: return "416 Requested Range Not Satisfiable";
        case 417: return "417 Expectation Failed";
        case 418: return "418 I'm a teapot";
        case 422: return "422 Unprocessable Entity";
        case 429: return "429 Too Many Requests";
        case 500: return "500 Internal Server Error";
        case 501: return "501 Method Not Implemented";
        case 502: return "502 Bad Gateway";
        case 503: return "503 Service Unavailable";
        case 504: return "504 Gateway Time-out";
        case 505: return "505 HTTP Version Not Supported";
        default: {
            static char buf[32];
            apr_snprintf(buf, sizeof(buf), "%d Status", status);
            return buf;
        }
    }
}

const char *ap_make_content_type(request_rec *r, const char *type)
{
    (void)r;
    return type;
}

module *ap_find_linked_module(const char *name)
{
    /* No other modules are linked into the driver. */
    (void)name;
    return NULL;
}

const char *ap_get_remote_host(conn_rec *conn, void *dir_config, int type,
        int *str_is_ip)
{
    (void)conn; (void)dir_config; (void)type;
    if (str_is_ip != NULL) *str_is_ip = 1;
    return "127.0.0.1";
}

char *ap_server_root_relative(apr_pool_t *p, const char *file)
{
    return apr_pstrdup(p, file);
}

apr_status_t ap_unixd_set_global_mutex_perms(apr_global_mutex_t *gmutex)
{
    (void)gmutex;
    return APR_SUCCESS;
}

apr_status_t ap_unixd_set_proc_mutex_perms(apr_proc_mutex_t *pmutex)
{
    (void)pmutex;
    return APR_SUCCESS;
}

piped_log *ap_open_piped_log(apr_pool_t *p, const char *program)
{
    (void)p; (void)program;
    return NULL;
}

apr_file_t *ap_piped_log_write_fd(piped_log *pl)
{
    (void)pl;
    return NULL;
}

/* httpd builds the environment array the child process is exec'ed with:
 * "KEY=VALUE" strings, NULL terminated. */
char **ap_create_environment(apr_pool_t *p, const apr_table_t *t)
{
    const apr_array_header_t *harr = apr_table_elts(t);
    const apr_table_entry_t *helts = (const apr_table_entry_t *)harr->elts;
    char **env = (char **)apr_palloc(p,
        (size_t)(harr->nelts + 1) * sizeof(char *));
    int i;

    int j = 0;
    for (i = 0; i < harr->nelts; i++) {
        if (helts[i].key == NULL) continue;
        env[j++] = apr_pstrcat(p, helts[i].key, "=",
            (helts[i].val != NULL) ? helts[i].val : "", NULL);
    }
    env[j] = NULL;
    return env;
}

/* The scoreboard stubs: no MPM, no workers. */
AP_DECLARE_DATA scoreboard *ap_scoreboard_image = NULL;
AP_DECLARE_DATA apr_array_header_t *ap_server_config_defines = NULL;

worker_score *ap_get_scoreboard_worker(ap_sb_handle_t *sbh)
{
    (void)sbh;
    return NULL;
}

worker_score *ap_get_scoreboard_worker_from_indexes(int x, int y)
{
    (void)x; (void)y;
    return NULL;
}

apr_uint32_t ap_random_pick(apr_uint32_t min, apr_uint32_t max)
{
    apr_uint32_t v = (apr_uint32_t)rand();
    return (v < min) ? min : ((v > max) ? max : v);
}

void ap_add_cgi_vars(request_rec *r)
{
    apr_table_t *e = r->subprocess_env;

    apr_table_setn(e, "GATEWAY_INTERFACE", "CGI/1.1");
    apr_table_setn(e, "SERVER_PROTOCOL", r->protocol);
    apr_table_setn(e, "REQUEST_METHOD", r->method);
    apr_table_setn(e, "QUERY_STRING", r->args ? r->args : "");
    apr_table_setn(e, "REQUEST_URI", r->unparsed_uri);
    apr_table_setn(e, "SCRIPT_NAME", r->uri);
}

void ap_add_common_vars(request_rec *r)
{
    apr_table_t *e = r->subprocess_env;
    const apr_array_header_t *hdrs_arr = apr_table_elts(r->headers_in);
    const apr_table_entry_t *hdrs = (const apr_table_entry_t *)hdrs_arr->elts;
    int i;

    apr_table_setn(e, "SERVER_SOFTWARE", ap_get_server_banner());
    apr_table_setn(e, "SERVER_NAME", (char *)ap_get_server_name(r));
    apr_table_setn(e, "SERVER_PORT",
        apr_psprintf(r->pool, "%u", r->server->port));
    apr_table_setn(e, "SERVER_ADMIN", r->server->server_admin);
    apr_table_setn(e, "SERVER_SIGNATURE", "");
    apr_table_setn(e, "REMOTE_ADDR", r->useragent_ip);
    apr_table_setn(e, "REMOTE_PORT",
        apr_psprintf(r->pool, "%u", r->connection->client_addr->port));
    for (i = 0; i < hdrs_arr->nelts; i++) {
        char *name = apr_pstrcat(r->pool, "HTTP_", hdrs[i].key, NULL);
        char *p;
        for (p = name + 5; *p != '\0'; p++) {
            if (*p == '-') *p = '_';
            else *p = (char)toupper((unsigned char)*p);
        }
        apr_table_setn(e, name, hdrs[i].val);
    }
}

/* The module's APR implementation of apache2_exec() (compiled as
 * drv_exec_wrap.c with the function renamed) runs the child process
 * through apr_proc_create(): its child side walks the pool cleanup
 * chains in apr_pool_cleanup_for_exec(), which touches memory the
 * driver's bucket allocator blocks reuse after a pool clear, and the
 * child crashed calling a corrupted function pointer. This POSIX
 * implementation keeps the observable behaviour of the module's version
 * (the log lines, the first line of the output, the exit status being
 * ignored) without APR's child-side cleanup walk. */
int apache2_exec(modsec_rec *msr, const char *command, const char **argv,
    char **output)
{
    request_rec *r = msr->r;
    char **env = NULL;
    char *cmdline = NULL;
    char buf[256];
    int pfd[2] = { -1, -1 };
    apr_size_t cap = 0;
    apr_time_t deadline;
    pid_t pid;
    int i, status = 0;

    /* The module's APR version populates the CGI environment of the
     * request before it builds the child environment (apache2_util.c). */
    ap_add_cgi_vars(r);
    ap_add_common_vars(r);
    /* PHP hack, getting around its silly security checks. */
    apr_table_add(r->subprocess_env, "PATH_TRANSLATED", command);
    apr_table_add(r->subprocess_env, "REDIRECT_STATUS", "302");

    env = ap_create_environment(r->pool, r->subprocess_env);
    if (env == NULL) {
        msr_log(msr, 1, "Exec: Unable to create environment.");
        return -1;
    }

    /* APR_SHELLCMD: the command and its arguments go through the shell. */
    cmdline = apr_pstrdup(r->pool, command);
    if (argv != NULL) {
        for (i = 1; argv[i] != NULL; i++) {
            cmdline = apr_pstrcat(r->pool, cmdline, " ", argv[i], NULL);
        }
    }

    if (msr->txcfg->debuglog_level >= 9) {
        msr_log(msr, 9, "Exec: %s", log_escape_nq(r->pool, command));
    }

    if (pipe(pfd) != 0) {
        msr_log(msr, 1, "Exec: Execution failed: %s (%s)",
            log_escape_nq(r->pool, command),
            get_apr_error(r->pool, APR_FROM_OS_ERROR(errno)));
        return -1;
    }

    pid = fork();
    if (pid < 0) {
        close(pfd[0]); close(pfd[1]);
        msr_log(msr, 1, "Exec: Execution failed: %s (%s)",
            log_escape_nq(r->pool, command),
            get_apr_error(r->pool, APR_FROM_OS_ERROR(errno)));
        return -1;
    }
    if (pid == 0) {
        int efd;
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        /* The APR implementation sends the child's stderr to the error
         * log; open it by path here (the file descriptor is an apr_file_t
         * whose OS handle is not exposed). */
        efd = open(drv_error_fn, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (efd >= 0) {
            dup2(efd, STDERR_FILENO);
            close(efd);
        }
        execve("/bin/sh", (char * const[]){ (char *)"sh", (char *)"-c",
            cmdline, NULL }, env);
        /* An execve failure closes the pipe on exit: the parent reads EOF
         * and logs the same "reading output" error the APR version logs
         * when its exec'd shell never starts. The exit status itself is
         * not distinguished (as in the APR version). */
        _exit(127);
    }

    close(pfd[1]);
    deadline = apr_time_now() + r->server->timeout;
    for (;;) {
        struct pollfd pf = { pfd[0], POLLIN, 0 };
        int tmo, prc;
        ssize_t n;

        tmo = (int)((deadline - apr_time_now()) / 1000) + 1;
        if (tmo <= 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            close(pfd[0]);
            msr_log(msr, 1, "Exec: Execution failed while reading output: %s (%s)",
                log_escape_nq(r->pool, command),
                get_apr_error(r->pool, APR_TIMEUP));
            return -1;
        }
        prc = poll(&pf, 1, tmo);
        if (prc < 0) {
            if (errno == EINTR) continue;
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            close(pfd[0]);
            msr_log(msr, 1, "Exec: Execution failed while reading output: %s (%s)",
                log_escape_nq(r->pool, command),
                get_apr_error(r->pool, APR_FROM_OS_ERROR(errno)));
            return -1;
        }
        if (prc == 0) continue;   /* loop re-checks the deadline */
        n = read(pfd[0], buf + cap, (sizeof(buf) - 1) - cap);
        if (n < 0) {
            if (errno == EINTR) continue;
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            close(pfd[0]);
            msr_log(msr, 1, "Exec: Execution failed while reading output: %s (%s)",
                log_escape_nq(r->pool, command),
                get_apr_error(r->pool, APR_FROM_OS_ERROR(errno)));
            return -1;
        }
        if (n == 0) break;   /* EOF: the child closed its output */
        cap += (apr_size_t)n;
        if (cap >= sizeof(buf) - 1) {
            /* The captured output is capped as the APR version's first
             * read is; soak up the rest, under the same deadline (a script
             * that never closes its output must not hang the driver). */
            char sink[4096];
            int drained_deadline = 0;
            for (;;) {
                struct pollfd df = { pfd[0], POLLIN, 0 };
                int dtmo = (int)((deadline - apr_time_now()) / 1000) + 1;
                ssize_t dn;
                if (dtmo <= 0) { drained_deadline = 1; break; }
                if (poll(&df, 1, dtmo) <= 0) continue;   /* re-check the deadline */
                dn = read(pfd[0], sink, sizeof(sink));
                if (dn <= 0) break;   /* EOF or a read error: done */
            }
            if (drained_deadline) {
                kill(pid, SIGKILL);
                waitpid(pid, &status, 0);
                close(pfd[0]);
                msr_log(msr, 1, "Exec: Execution failed while reading output: %s (%s)",
                    log_escape_nq(r->pool, command),
                    get_apr_error(r->pool, APR_TIMEUP));
                return -1;
            }
            break;
        }
    }
    close(pfd[0]);
    {
        int w;
        do { w = waitpid(pid, &status, 0); } while (w < 0 && errno == EINTR);
    }

    if (cap == 0) {
        /* Nothing arrived before EOF: the same message the APR version
         * logs for an empty pipe. */
        msr_log(msr, 1, "Exec: Execution failed while reading output: %s (%s)",
            log_escape_nq(r->pool, command), get_apr_error(r->pool, APR_EOF));
        return -1;
    }

    buf[cap] = '\0';
    /* If there is more than one line, ignore the rest. */
    {
        char *p2 = buf;
        while (*p2 != '\0') {
            if (*p2 == 0x0a) { *p2 = '\0'; break; }
            p2++;
        }
    }

    if (msr->txcfg->debuglog_level >= 4) {
        msr_log(msr, 4, "Exec: First line from script output: \"%s\"",
            log_escape(r->pool, buf));
    }
    if (output != NULL) *output = apr_pstrdup(r->pool, buf);

    return 1;
}
/* ------------------------------------------------------------------ */
/* Request parsing                                                     */
/* ------------------------------------------------------------------ */

/* Reads the whole file into a NUL-terminated buffer from p. */
static char *drv_read_file(apr_pool_t *p, const char *fn, apr_size_t *len)
{
    apr_file_t *fd = NULL;
    apr_status_t rc;
    apr_finfo_t fi;
    char *buf;
    apr_size_t nbytes;

    rc = apr_stat(&fi, fn, APR_FINFO_SIZE, p);
    if (rc != APR_SUCCESS) return NULL;
    rc = apr_file_open(&fd, fn, APR_READ | APR_BINARY, APR_OS_DEFAULT, p);
    if (rc != APR_SUCCESS) return NULL;
    if (fi.size < 0 || fi.size > (apr_off_t)(APR_INT32_MAX)) return NULL;   /* not a file this driver reads */
    buf = (char *)apr_palloc(p, (apr_size_t)fi.size + 1);
    nbytes = (apr_size_t)fi.size;
    /* The real length read: a file that shrank (or a concurrent rewrite)
     * must not leave the tail of the buffer uninitialized. */
    rc = apr_file_read_full(fd, buf, nbytes, &nbytes);
    apr_file_close(fd);
    if (rc != APR_SUCCESS) return NULL;
    buf[nbytes] = '\0';
    if (len != NULL) *len = nbytes;
    return buf;
}

/* httpd core directives (and blocks) the driver does not implement. The
 * configuration the test cases contain is filtered before it reaches the
 * module: the Sec* directives stay, the rest is dropped. */
static const char *const drv_skip_directives[] = {
    "EnableMMAP", "AddDefaultCharset", "AddEncoding", "ErrorDocument",
    "CustomLog", "LogFormat", "ProxyPass", "ProxyPassReverse",
    "RewriteEngine", "RewriteRule", "RewriteCond", "CacheEnable",
    "CacheRoot", "CacheDefaultExpire", "CacheHeader", "CacheDirLevels",
    "CacheDirLength", "Alias", "ScriptAlias", "DirectoryIndex",
    "Require", "Order", "Deny", "Allow", "Satisfy", "ForceType",
    "SetHandler", "Options", "AllowOverride", "ServerSignature",
    "ServerTokens", "KeepAlive", "HostnameLookups", "ExtendedStatus",
    "LimitRequestBody", "AcceptPathInfo", "ReadmeName", "HeaderName",
    "IndexOptions", "DefaultType", "TypesConfig", "ErrorLog", "PidFile",
    "User", "Group", "Listen", "ServerName", "DocumentRoot",
    "CoreDumpDirectory", "ScoreBoardFile", "MaxClients", "StartServers",
    "MinSpareThreads", "MaxSpareThreads", "ThreadsPerChild", "ServerLimit",
    NULL
};

/* Block-opening directives whose whole content the driver keeps (only the
 * wrapper lines are dropped). */
static const char *const drv_block_directives[] = {
    "<Files", "<FilesMatch", "<Directory", "<DirectoryMatch",
    "<Location", "<LocationMatch", "<IfModule", "<IfVersion",
    "<IfDefine", NULL
};

static int drv_line_is_skip(const char *line)
{
    const char *s = line;
    int i;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '#' || *s == '\0' || *s == '\n' || *s == '\r') return 0;
    for (i = 0; drv_skip_directives[i] != NULL; i++) {
        size_t n = strlen(drv_skip_directives[i]);
        if (strncasecmp(s, drv_skip_directives[i], n) == 0
            && (s[n] == ' ' || s[n] == '\t' || s[n] == '\0'
                || s[n] == '\r' || s[n] == '\n'))
        {
            return 1;
        }
    }
    return 0;
}

static int drv_line_is_block(const char *line)
{
    const char *s = line;
    int i;
    while (*s == ' ' || *s == '\t') s++;
    if (*s != '<') return 0;
    for (i = 0; drv_block_directives[i] != NULL; i++) {
        size_t n = strlen(drv_block_directives[i]);
        /* The section name ends at the whitespace or the '>' of the
         * opener: "<FilesX" is not the "<Files" section. */
        if (strncasecmp(s, drv_block_directives[i], n) == 0
            && (s[n] == ' ' || s[n] == '\t' || s[n] == '>')) return 1;
    }
    return 0;
}

static int drv_line_is_block_end(const char *line)
{
    const char *s = line;
    while (*s == ' ' || *s == '\t') s++;
    return (s[0] == '<' && s[1] == '/');
}

/* Filters the configuration text: drops the httpd core directives and the
 * section wrapper lines, keeps everything else (the Sec* directives). */
static char *drv_filter_conf(apr_pool_t *p, const char *conf, apr_size_t len)
{
    char *out = (char *)apr_palloc(p, len + 1);
    apr_size_t pos = 0, opos = 0;
    int block_depth = 0;

    while (pos < len) {
        const char *eol = drv_line_end(conf + pos, conf + len);
        apr_size_t ll = (apr_size_t)(eol - (conf + pos));
        const char *line = conf + pos;
        int skip;

        /* The httpd core "Timeout <n>" directive: honour it as the
         * server I/O timeout (the exec'd approver pipe read uses it)
         * and keep the line out of the module configuration. */
        {
            const char *ls = line;
            while (ls < eol && (*ls == ' ' || *ls == '\t')) ls++;
            if ((size_t)(eol - ls) >= 8
                && strncasecmp(ls, "Timeout", 7) == 0
                && (ls[7] == ' ' || ls[7] == '\t'))
            {
                drv_conf_timeout_sec = atoi(ls + 8);
                skip = 1;
                goto next_line;
            }
        }

        if (drv_line_is_block(line)) {
            block_depth++;
            skip = 1;
        }
        else if (drv_line_is_block_end(line)) {
            if (block_depth > 0) block_depth--;
            skip = 1;
        }
        else if (block_depth > 0) {
            /* Inside a dropped wrapper: keep the line unless it is itself
             * an unimplemented directive. */
            skip = drv_line_is_skip(line);
        }
        else {
            skip = drv_line_is_skip(line);
        }

        if (!skip) {
            memcpy(out + opos, line, ll);
            opos += ll;
            if (eol < conf + len) {
                out[opos++] = '\n';
            }
        }
next_line:
        pos = (apr_size_t)((eol - conf) + ((eol < conf + len) ? 1 : 0));
    }
    out[opos] = '\0';
    if (getenv("DRV_TRACE") != NULL) {
        fprintf(stderr, "drv: filtered conf:<<<%s>>>\n", out);
    }
    return out;
}

/* Line-based helpers over the raw request text. */
static const char *drv_line_end(const char *s, const char *end)
{
    while (s < end && *s != '\n') s++;
    return s;
}

static const char *drv_line_next(const char *s, const char *end)
{
    s = drv_line_end(s, end);
    return (s < end) ? s + 1 : s;
}

/* Parse "Method SP target SP HTTP/x.y" and the headers of a raw request.
 * Returns the offset of the body (after the empty line), or -1 on error. */
static apr_size_t drv_parse_request(apr_pool_t *p, const char *data,
        apr_size_t len, request_rec *r, apr_size_t *body_chunk_sizes)
{
    const char *end = data + len;
    const char *s = data;
    const char *eol;
    char *line, *sp1, *sp2, *lastspace;
    apr_size_t body_ofs;

    /* Request line. */
    eol = drv_line_end(s, end);
    line = apr_pstrmemdup(p, s, eol - s);
    /* strip CR */
    {
        size_t ll = strlen(line);
        while (ll > 0 && (line[ll-1] == '\r' || line[ll-1] == '\n')) line[--ll] = '\0';
    }
    r->the_request = apr_pstrdup(p, line);
    sp1 = strchr(line, ' ');
    if (sp1 == NULL) return (apr_size_t)-1;
    *sp1 = '\0';
    r->method = apr_pstrdup(p, line);
    sp2 = strchr(sp1 + 1, ' ');
    if (sp2 == NULL) return (apr_size_t)-1;
    *sp2 = '\0';
    r->unparsed_uri = apr_pstrdup(p, sp1 + 1);
    r->uri = apr_pstrdup(p, sp1 + 1);
    lastspace = strrchr(sp2 + 1, ' ');
    if (lastspace != NULL && strcmp(lastspace + 1, "INCLUDED") != 0) {
        r->protocol = apr_pstrdup(p, lastspace + 1);
    } else {
        r->protocol = "HTTP/1.1";
    }

    /* Method number. */
    if (strcmp(r->method, "GET") == 0) r->method_number = M_GET;
    else if (strcmp(r->method, "POST") == 0) r->method_number = M_POST;
    else if (strcmp(r->method, "PUT") == 0) r->method_number = M_PUT;
    else if (strcmp(r->method, "DELETE") == 0) r->method_number = M_DELETE;
    else if (strcmp(r->method, "OPTIONS") == 0) r->method_number = M_OPTIONS;
    else if (strcmp(r->method, "CONNECT") == 0) r->method_number = M_CONNECT;
    else if (strcmp(r->method, "HEAD") == 0) r->method_number = M_GET;
    else r->method_number = M_INVALID;

    /* URI components: ap_parse_uri() as httpd's read_request_line() calls
     * it: the CONNECT authority form goes through
     * apr_uri_parse_hostinfo(), everything else through apr_uri_parse().
     * The parser leaves parsed_uri.path NULL for a target without a path
     * ("?a=b", "http:?a=b", "http:", "http://host"); the module
     * variables build their values from the parsed URI (see
     * request_path() in re_variables.c). */
    if (r->method_number == M_CONNECT) {
        if (apr_uri_parse_hostinfo(p, r->uri, &r->parsed_uri) != APR_SUCCESS)
            return (apr_size_t)-1;
        r->uri = apr_pstrdup(p, r->parsed_uri.hostinfo);
        r->args = NULL;
        /* The variables keep the authority form as sent: request_path()
         * returns parsed_uri.path, which is the hostinfo here. */
        r->parsed_uri.path = r->uri;
        r->parsed_uri.query = NULL;
    } else {
        if (apr_uri_parse(p, r->uri, &r->parsed_uri) != APR_SUCCESS)
            return (apr_size_t)-1;
        r->args = r->parsed_uri.query;
        if (r->parsed_uri.path != NULL) {
            r->uri = r->parsed_uri.path;
        }
        else if (r->parsed_uri.hostname != NULL) {
            /* An absolute-form target without a path (RFC 9110, section
             * 4.2.3): "/", or "*" for OPTIONS, as ap_parse_uri() sets
             * r->uri. The module variables keep the parsed URI, whose path
             * stays NULL (request_path() derives their values from it). */
            r->uri = (r->method_number == M_OPTIONS) ? apr_pstrdup(p, "*")
                : apr_pstrdup(p, "/");
        } else {
            /* A target that is only a query: r->uri stays usable for
             * logging as the empty string (parsed_uri.path stays NULL,
             * which is what the variables look at). */
            r->uri = apr_pstrdup(p, "");
        }
    }
    r->parsed_uri.is_initialized = 1;

    /* Headers. */
    s = drv_line_next(eol, end);
    for (;;) {
        char *colon;
        char *name, *value;
        eol = drv_line_end(s, end);
        if (s >= end) return (apr_size_t)-1;
        if (s == eol || (eol - s == 1 && *s == '\r')) { s = eol; break; }  /* empty line */
        line = apr_pstrmemdup(p, s, eol - s);
        {
            size_t ll = strlen(line);
            while (ll > 0 && line[ll-1] == '\r') line[--ll] = '\0';
        }
        colon = strchr(line, ':');
        if (colon == NULL) return (apr_size_t)-1;   /* not a header */
        *colon = '\0';
        name = line;
        value = colon + 1;
        while (*value == ' ' || *value == '\t') value++;
        /* httpd strips the trailing whitespace of a header value. */
        {
            size_t vl = strlen(value);
            while (vl > 0 && (value[vl-1] == ' ' || value[vl-1] == '\t')) {
                value[--vl] = '\0';
            }
        }
        apr_table_addn(r->headers_in, name, value);
        s = drv_line_next(s, end);
    }
    /* Skip the empty line itself. */
    s = drv_line_next(s, end);
    body_ofs = (apr_size_t)(s - data);

    /* httpd takes the request hostname from the Host header (without the
     * port); the audit log and the variables use it. */
    {
        const char *host = apr_table_get(r->headers_in, "Host");
        if (host != NULL) {
            const char *colon = strrchr(host, ':');
            r->hostname = apr_pstrmemdup(p, host,
                (colon != NULL) ? (apr_size_t)(colon - host) : strlen(host));
        }
    }

    if (getenv("DRV_TRACE") != NULL) {
        fprintf(stderr, "drv: hostname '%s'\n",
            (r->hostname != NULL) ? r->hostname : "(null)");
    }

    return body_ofs;
}

/* Decode a Transfer-Encoding: chunked body, keeping the per-chunk sizes
 * the client used (the debug log lines of the input filter show them). */
static char *drv_decode_chunked(apr_pool_t *p, const char *body,
        apr_size_t len, apr_size_t *outlen)
{
    char *out = (char *)apr_palloc(p, len + 1);
    apr_size_t pos = 0, opos = 0;
    apr_size_t cmax = 32;

    drv_chunk_ofs = (apr_size_t *)apr_palloc(p, cmax * sizeof(apr_size_t));
    drv_chunk_len = (apr_size_t *)apr_palloc(p, cmax * sizeof(apr_size_t));
    drv_chunk_count = 0;

    while (pos < len) {
        const char *eol = drv_line_end(body + pos, body + len);
        char *line = apr_pstrmemdup(p, body + pos, eol - (body + pos));
        char *semi;
        apr_size_t chunklen;
        size_t ll = strlen(line);
        while (ll > 0 && line[ll-1] == '\r') line[--ll] = '\0';
        semi = strchr(line, ';');
        if (semi != NULL) *semi = '\0';
        chunklen = (apr_size_t)apr_strtoi64(line, NULL, 16);
        pos = (apr_size_t)(eol - body) + 1;
        if (chunklen == 0) break;
        if (pos + chunklen > len) chunklen = len - pos;
        if (drv_chunk_count == cmax) {
            apr_size_t *nofs, *nlen;
            cmax *= 2;
            nofs = (apr_size_t *)apr_palloc(p, cmax * sizeof(apr_size_t));
            nlen = (apr_size_t *)apr_palloc(p, cmax * sizeof(apr_size_t));
            memcpy(nofs, drv_chunk_ofs, drv_chunk_count * sizeof(apr_size_t));
            memcpy(nlen, drv_chunk_len, drv_chunk_count * sizeof(apr_size_t));
            drv_chunk_ofs = nofs;
            drv_chunk_len = nlen;
        }
        drv_chunk_ofs[drv_chunk_count] = opos;
        drv_chunk_len[drv_chunk_count] = chunklen;
        if (getenv("DRV_TRACE") != NULL && drv_chunk_count < 5) {
            fprintf(stderr, "drv: chunk %lu len %lu line '%s'\n",
                (unsigned long)drv_chunk_count, (unsigned long)chunklen, line);
        }
        drv_chunk_count++;
        memcpy(out + opos, body + pos, chunklen);
        opos += chunklen;
        pos += chunklen;
        /* skip the CRLF after the chunk data */
        if (pos + 1 < len && body[pos] == '\r') pos++;
        if (pos < len && body[pos] == '\n') pos++;
    }
    *outlen = opos;
    return out;
}
/* ------------------------------------------------------------------ */
/* Response serving and the request pipeline                           */
/* ------------------------------------------------------------------ */

static const char *drv_content_type_for(const char *path)
{
    const char *ext = strrchr(path, '.');
    if (ext == NULL) return "text/plain";
    if (strcmp(ext, ".txt") == 0)  return "text/plain";
    if (strcmp(ext, ".html") == 0) return "text/html";
    if (strcmp(ext, ".htm") == 0)  return "text/html";
    if (strcmp(ext, ".pdf") == 0)  return "application/pdf";
    if (strcmp(ext, ".xml") == 0)  return "application/xml";
    if (strcmp(ext, ".hxe") == 0)  return "application/x-hxe";
    return "application/octet-stream";
}

static char *drv_read_body_file(apr_pool_t *p, const char *path,
        apr_size_t *len)
{
    return drv_read_file(p, path, len);
}

/* Builds the response for the request the way httpd serves a static file:
 * the body is read from $HTDOCS, a missing file answers 404. The response
 * passes through the output filter chain so that the module phases 3 and
 * 4 run and the interception happens inside the module. Returns the final
 * response status. */
static int drv_serve_response(request_rec *r, struct drv_sink *sink)
{
    apr_bucket_brigade *bb;
    apr_bucket *e;
    char *path;
    apr_size_t blen = 0;
    char *body = NULL;
    const char *uri = r->uri;
    int status = HTTP_OK;

    /* httpd's ap_die() and the core server for the path-less targets the
     * tests use: OPTIONS * answers 200 with the methods of the server (the
     * body is the Allow list), any other request without a path answers
     * 400 with the standard body. The module still sees the response
     * through the filter chain. */
    if (uri[0] == '\0' || strcmp(uri, "*") == 0) {
        if (r->method_number == M_OPTIONS) {
            status = HTTP_OK;
            body = apr_pstrdup(r->pool, "OPTIONS, GET, HEAD, POST");
            blen = strlen(body);
            r->content_type = "text/plain";
        } else {
            status = HTTP_BAD_REQUEST;
            body = apr_pstrdup(r->pool,
                "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
                "<html><head><title>400 Bad Request</title></head><body>\n"
                "<h1>Bad Request</h1>\n<p>Your browser sent a request that "
                "this server could not understand.<br />\n</p>\n"
                "</body></html>\n");
            blen = strlen(body);
            r->content_type = "text/html; charset=iso-8859-1";
        }
        r->status = status;
        {
            apr_bucket_brigade *ebb = apr_brigade_create(r->pool,
                r->connection->bucket_alloc);
            apr_bucket *ee = apr_bucket_pool_create(body, blen, r->pool,
                r->connection->bucket_alloc);
            APR_BRIGADE_INSERT_TAIL(ebb, ee);
            ee = apr_bucket_eos_create(r->connection->bucket_alloc);
            APR_BRIGADE_INSERT_TAIL(ebb, ee);
            ap_pass_brigade(r->output_filters, ebb);
        }
        r->content_type = NULL;
        return (sink->status != 0) ? sink->status : status;
    }

    path = apr_pstrcat(r->pool, drv_htdocs, uri, NULL);
    /* httpd normalizes the URI path before it walks the directories; a
     * ".." segment would leave $HTDOCS (the file is served to stdout).
     * Decode-safe check: the %2e form decodes in apr_uri_parse already,
     * so the raw path only needs the ".." segment check. */
    {
        const char *seg = uri;
        while (seg != NULL) {
            seg = strstr(seg, "..");
            if (seg == NULL) break;
            /* A ".." that is a whole path segment (httpd's normalize). */
            if ((seg == uri || seg[-1] == '/')
                && (seg[2] == '\0' || seg[2] == '/' || seg[2] == '?'))
            {
                status = HTTP_BAD_REQUEST;
                body = apr_pstrdup(r->pool,
                    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
                    "<html><head><title>400 Bad Request</title></head><body>\n"
                    "<h1>Bad Request</h1>\n<p>Your browser sent a request that "
                    "this server could not understand.<br />\n</p>\n"
                    "</body></html>\n");
                blen = strlen(body);
                r->status = status;
                {
                    apr_bucket_brigade *ebb = apr_brigade_create(r->pool,
                        r->connection->bucket_alloc);
                    apr_bucket *ee = apr_bucket_pool_create(body, blen,
                        r->pool, r->connection->bucket_alloc);
                    APR_BRIGADE_INSERT_TAIL(ebb, ee);
                    ee = apr_bucket_eos_create(r->connection->bucket_alloc);
                    APR_BRIGADE_INSERT_TAIL(ebb, ee);
                    ap_pass_brigade(r->output_filters, ebb);
                }
                r->content_type = NULL;
                return (sink->status != 0) ? sink->status : status;
            }
            seg += 2;
        }
    }
    body = drv_read_body_file(r->pool, path, &blen);
    if (body == NULL) {
        status = HTTP_NOT_FOUND;
        body = apr_pstrdup(r->pool,
            "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
            "<html><head><title>404 Not Found</title></head><body>\n"
            "<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n"
            "</body></html>\n");
        blen = strlen(body);
    } else {
        /* httpd's static handler sets Last-Modified and ETag on files. */
        {
            apr_finfo_t fi;
            if (apr_stat(&fi, path, APR_FINFO_MTIME | APR_FINFO_INODE |
                    APR_FINFO_SIZE, r->pool) == APR_SUCCESS)
            {
                char lm[APR_RFC822_DATE_LEN];
                apr_rfc822_date(lm, fi.mtime);
                apr_table_setn(r->headers_out, "Last-Modified",
                    apr_pstrdup(r->pool, lm));
                apr_table_setn(r->headers_out, "ETag",
                    apr_psprintf(r->pool, "\"%lx-%lx-%lx\"",
                        (unsigned long)fi.inode,
                        (unsigned long)fi.size,
                        (unsigned long)apr_time_sec(fi.mtime)));
            }
        }
    }
    r->status = status;
    /* The engine's output filter reads r->content_type when it decides
     * whether to buffer; under httpd the filter runs before the core
     * applies the default type, so a file response without an explicit
     * type reaches it with NULL ("null" in the mime table matches).
     * Set the type for the printed response after the pass. */
    const char *drv_ct = (status == HTTP_OK)
        ? drv_content_type_for(uri)
        : "text/html; charset=iso-8859-1";

    /* httpd's HTTP header filter adds Content-Length for a body whose
     * length is known; the engine checks it against SecResponseBodyLimit. */
    if (status == HTTP_OK) {
        const char *range = apr_table_get(r->headers_in, "Range");
        if (range != NULL) {
            /* Minimal single-range support, as httpd's byterange filter:
             * "bytes=N-M" (N..M, M may be omitted) on a 200 response. */
            apr_int64_t start = -1, end = -1;
            if (strncmp(range, "bytes=", 6) == 0) {
                const char *s = range + 6;
                char *dash;
                start = apr_strtoi64(s, &dash, 10);
                if (dash != s && *dash == '-') {
                    s = dash + 1;
                    if (*s != '\0' && *s != ' ') {
                        end = apr_strtoi64(s, NULL, 10);
                    }
                } else {
                    start = -1;
                }
            }
            if (start >= 0 && start < (apr_int64_t)blen) {
                if (end < 0 || end >= (apr_int64_t)blen) end = (apr_int64_t)blen - 1;
                if (end >= start) {
                    status = HTTP_PARTIAL_CONTENT;
                    r->status = status;
                    apr_table_setn(r->headers_out, "Content-Range",
                        apr_psprintf(r->pool, "bytes %" APR_INT64_T_FMT
                            "-%" APR_INT64_T_FMT "/%" APR_SIZE_T_FMT,
                            start, end, blen));
                    body += start;
                    blen = (apr_size_t)(end - start + 1);
                }
            }
        }
        apr_table_setn(r->headers_out, "Content-Length",
            apr_psprintf(r->pool, "%" APR_SIZE_T_FMT, blen));
    }

    /* Build the response through the filter chain, MODSECURITY_OUT on top. */
    bb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
    if (bb == NULL) return HTTP_INTERNAL_SERVER_ERROR;

    e = apr_bucket_pool_create(body, blen, r->pool,
        r->connection->bucket_alloc);
    APR_BRIGADE_INSERT_TAIL(bb, e);
    e = apr_bucket_eos_create(r->connection->bucket_alloc);
    APR_BRIGADE_INSERT_TAIL(bb, e);

    ap_pass_brigade(r->output_filters, bb);
    /* The printed response carries the type, as httpd's header filter
     * writes it. */
    r->content_type = drv_ct;
    return (sink->status != 0) ? sink->status : status;
}

/* One request, start to finish. Returns the response status. */
static int drv_run_request(apr_pool_t *rpool, const char *req_data,
        apr_size_t req_len, apr_bucket_brigade **out_bb)
{
    conn_rec *c;
    request_rec *r;
    apr_size_t body_ofs;
    apr_size_t body_len;
    const char *body;
    const char *te;
    struct drv_filter *srcf;
    struct drv_filter *sinkf;
    struct drv_sink *sink;
    int rc;

    c = (conn_rec *)apr_pcalloc(rpool, sizeof(conn_rec));
    c->pool = rpool;
    c->base_server = drv_server;
    c->local_addr = drv_server->addrs->host_addr;
    c->local_ip = "127.0.0.1";
    c->local_host = (char *)drv_server_name;
    c->client_ip = "127.0.0.1";
    c->client_addr = drv_server->addrs->host_addr;
    c->remote_host = NULL;
    c->remote_logname = NULL;
    c->id = 1;
    c->notes = apr_table_make(rpool, 5);
    c->bucket_alloc = apr_bucket_alloc_create(rpool);
    c->keepalive = AP_CONN_CLOSE;
    c->master = NULL;

    /* The connection config holds the connection socket of the core
     * module; the drop action closes it. A real (unused) socket keeps
     * apr_socket_close() happy; the peer end detects the close. */
    {
        void **cc = (void **)apr_pcalloc(rpool,
            (size_t)(core_module.module_index + 2) * sizeof(void *));
        apr_socket_t *csd = NULL;
        apr_os_sock_t fds[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0) {
            if (apr_os_sock_put(&csd, &fds[0], rpool) == APR_SUCCESS) {
                cc[core_module.module_index] = (void *)csd;
            }
            drv_drop_check_fd = fds[1];
        }
        c->conn_config = (struct ap_conf_vector_t *)cc;
    }

    r = (request_rec *)apr_pcalloc(rpool, sizeof(request_rec));
    r->pool = rpool;
    r->connection = c;
    r->server = drv_server;
    r->main = NULL;
    r->next = NULL;
    r->prev = NULL;
    r->notes = apr_table_make(rpool, 10);
    r->subprocess_env = apr_table_make(rpool, 10);
    /* mod_unique_id generates the transaction id; a random one is enough
     * for the tests (they do not match on it, only on its presence). */
    apr_table_setn(r->notes, "UNIQUE_ID",
        apr_psprintf(rpool, "drv-%ld", (long)apr_time_now()));
    r->headers_in = apr_table_make(rpool, 15);
    r->headers_out = apr_table_make(rpool, 10);
    r->err_headers_out = apr_table_make(rpool, 5);
    r->trailers_in = apr_table_make(rpool, 5);
    r->trailers_out = apr_table_make(rpool, 5);
    r->useragent_ip = "127.0.0.1";
    r->useragent_addr = c->client_addr;
    r->request_time = apr_time_now();
    r->proto_num = HTTP_VERSION(1, 1);
    r->assbackwards = 0;
    r->status = HTTP_OK;
    r->read_length = 0;
    r->remaining = 0;
    r->sent_bodyct = 0;
    r->bytes_sent = 0;
    r->input_filters = NULL;
    r->output_filters = NULL;
    r->proto_input_filters = NULL;
    r->proto_output_filters = NULL;
    /* The per-dir config the config file produced. */
    r->per_dir_config = drv_per_dir_config;

    drv_last_request = r;

    /* Parse the raw request. */
    body_ofs = drv_parse_request(rpool, req_data, req_len, r, NULL);
    if (body_ofs == (apr_size_t)-1) {
        /* httpd answers 400 for an unparsable request; give the engine a
         * request_rec with what is known so that its error path can run. */
        if (r->the_request == NULL) r->the_request = "";
        if (r->method == NULL) { r->method = ""; r->method_number = M_INVALID; }
        if (r->uri == NULL) r->uri = "";
        if (r->protocol == NULL) r->protocol = "";
        body_ofs = req_len;
        r->status = HTTP_BAD_REQUEST;
    }

    body = req_data + body_ofs;
    body_len = req_len - body_ofs;
    te = apr_table_get(r->headers_in, "Transfer-Encoding");
    if (te != NULL && strstr(te, "chunked") != NULL) {
        body = drv_decode_chunked(rpool, body, body_len, &body_len);
    }
    {
        const char *cl = apr_table_get(r->headers_in, "Content-Length");
        if (cl != NULL) {
            apr_off_t clen = apr_strtoi64(cl, NULL, 10);
            if (clen >= 0 && (apr_size_t)clen < body_len) body_len = (apr_size_t)clen;
        }
    }

    /* Register the raw-body source filter at the bottom of the input
     * chain: it is what HTTP_IN is in httpd. */
    srcf = (struct drv_filter *)ap_add_input_filter("DRV_BODY_SOURCE",
        NULL, r, c);

    /* The output chain: MODSECURITY_OUT is added by insert_filter later;
     * the sink is the terminal filter. */
    sink = (struct drv_sink *)apr_pcalloc(rpool, sizeof(struct drv_sink));
    sink->status = 0;
    sink->seen_eos = 0;
    sink->bb = apr_brigade_create(rpool, c->bucket_alloc);
    sinkf = (struct drv_filter *)ap_add_output_filter("DRV_SINK", sink, r, c);
    (void)srcf; (void)sinkf;   /* the filters are registered; the handles
                                * are not needed here */

    /* Set the body source. */
    drv_body = body;
    drv_body_len = body_len;
    drv_body_pos = 0;
    drv_chunk_next = 0;
    drv_chunk_pos = 0;

    /* ---- The httpd request pipeline ---- */
    /* post_read_request: creates the transaction, phase 1 (REQUEST_EARLY). */
    if (hookfn_post_read_request != NULL) {
        rc = hookfn_post_read_request(r);
        if (rc != DECLINED && rc != OK) {
            /* Interception in phase 1: the response is an error bucket
             * passed through the output chain (hook uses send_error_bucket).
             * Run insert_error_filter + log_transaction like httpd would
             * for the error response. */
            if (hookfn_insert_error_filter != NULL) hookfn_insert_error_filter(r);
            if (hookfn_log_transaction != NULL) hookfn_log_transaction(r);
            *out_bb = sink->bb;
            return (sink->status != 0) ? sink->status : rc;
        }
    }

    /* insert_filter adds MODSECURITY_IN/MODSECURITY_OUT. In httpd it runs
     * after fixups; the body is read by fixups from the chain below, so
     * keep that order. */
    /* fixups: phase 2, reads the body via the input chain. */
    rc = DECLINED;
    if (hookfn_fixups != NULL) {
        rc = hookfn_fixups(r);
    }

    /* insert_filter + the handler. */
    if (rc == DECLINED || rc == OK) {
        if (hookfn_insert_filter != NULL) hookfn_insert_filter(r);
        /* Serve the response; the output chain runs phases 3 and 4. */
        rc = drv_serve_response(r, sink);
    } else {
        /* Interception in phase 2. */
        if (hookfn_insert_error_filter != NULL) hookfn_insert_error_filter(r);
        /* httpd's ap_die() sends the error response through the output
         * chain (the error filter the hook added is MODSECURITY_OUT's
         * spot): phases 3 and 4 run on the error response. The module
         * itself provides the response through its error bucket; give the
         * chain an empty brigade with just EOS, as the error bucket path
         * of send_error_bucket() does. */
        {
            apr_bucket_brigade *ebb = apr_brigade_create(rpool,
                c->bucket_alloc);
            apr_bucket *ee = apr_bucket_eos_create(c->bucket_alloc);
            APR_BRIGADE_INSERT_TAIL(ebb, ee);
            ap_pass_brigade(r->output_filters, ebb);
        }
    }

    /* log_transaction: phase 5, audit log. */
    if (hookfn_log_transaction != NULL) hookfn_log_transaction(r);

    *out_bb = sink->bb;
    return (sink->status != 0) ? sink->status : rc;
}
/* ------------------------------------------------------------------ */
/* Startup and main                                                    */
/* ------------------------------------------------------------------ */

static void drv_print_response(apr_pool_t *p, apr_bucket_brigade *bb,
        int status, request_rec *r)
{
    apr_bucket *b;
    const apr_array_header_t *harr;
    const apr_table_entry_t *helts;
    int i;

    (void)p;
    printf("HTTP/1.1 %s\r\n", ap_get_status_line(status));
    /* httpd's basic_http_header writes the Server header from the server
     * banner (changed by SecServerSignature). */
    printf("Server: %s\r\n", ap_get_server_banner());
    harr = apr_table_elts(r->headers_out);
    helts = (const apr_table_entry_t *)harr->elts;
    for (i = 0; i < harr->nelts; i++) {
        if (helts[i].key != NULL) {
            printf("%s: %s\r\n", helts[i].key,
                (helts[i].val != NULL) ? helts[i].val : "");
        }
    }
    /* Content-Type is carried in r->content_type by httpd until the
     * http_header_filter serialises it. */
    if (r->content_type != NULL &&
        apr_table_get(r->headers_out, "Content-Type") == NULL)
    {
        printf("Content-Type: %s\r\n", r->content_type);
    }
    printf("\r\n");
    /* HEAD answers with the headers only (httpd's default handler). */
    if (r->method != NULL && strcmp(r->method, "HEAD") == 0) {
        fflush(stdout);
        return;
    }
    for (b = APR_BRIGADE_FIRST(bb);
         b != APR_BRIGADE_SENTINEL(bb);
         b = APR_BUCKET_NEXT(b))
    {
        const char *buf;
        apr_size_t blen;
        if (APR_BUCKET_IS_METADATA(b)) continue;
        if (apr_bucket_read(b, &buf, &blen, APR_BLOCK_READ) == APR_SUCCESS) {
            fwrite(buf, 1, blen, stdout);
        }
    }
    fflush(stdout);
}

static void drv_usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s -c conf-file -r request-file [options]\n"
        "\n"
        "Options:\n"
        "  -c file   ModSecurity configuration file (required)\n"
        "  -r file   Raw HTTP request file (required)\n"
        "  -b N      Body bytes per brigade read (default 8192)\n"
        "  -h        This help\n"
        "\n"
        "Environment: DEBUG_LOG AUDIT_LOG ERROR_LOG HTDOCS TEMP_DIR DATA_DIR\n"
        "UPLOAD_DIR SERVER_NAME SERVER_PORT\n"
        "\n", prog);
}

int main(int argc, const char * const argv[])
{
    apr_getopt_t *opt;
    const char *conf_fn = NULL;
    const char *req_fn = NULL;
    char *conf_data, *req_data;
    apr_size_t conf_len = 0, req_len = 0;
    char ch;
    const char *val;
    apr_status_t rc;
    apr_pool_t *rpool = NULL;
    apr_bucket_brigade *out_bb = NULL;
    int status;
    const char *env;

    apr_app_initialize(&argc, (const char * const **)argv, NULL);
    atexit(apr_terminate);

    apr_pool_create(&drv_pool, NULL);
    apr_pool_create(&rpool, drv_pool);

    rc = apr_getopt_init(&opt, drv_pool, argc, argv);
    if (rc != APR_SUCCESS) return 2;
    while ((rc = apr_getopt(opt, "c:r:b:h", &ch, &val)) == APR_SUCCESS) {
        switch (ch) {
            case 'c':
                conf_fn = val;
                break;
            case 'r':
                req_fn = val;
                break;
            case 'b':
                drv_chunk_size = (apr_size_t)atoi(val);
                if (drv_chunk_size == 0) drv_chunk_size = 8192;
                break;
            case 'h':
                drv_usage(argv[0]);
                return 0;
            default:
                drv_usage(argv[0]);
                return 2;
        }
    }
    if (rc != APR_EOF || conf_fn == NULL || req_fn == NULL) {
        drv_usage(argv[0]);
        return 2;
    }

    /* Environment. */
    env = getenv("ERROR_LOG");
    if (env == NULL) env = "error.log";
    drv_error_fn = apr_pstrdup(drv_pool, env);
    if (apr_file_open(&drv_error_fd, drv_error_fn,
            APR_WRITE | APR_APPEND | APR_CREATE | APR_BINARY,
            APR_OS_DEFAULT, drv_pool) != APR_SUCCESS)
    {
        drv_error_fd = NULL;
    }
    env = getenv("HTDOCS");
    if (env != NULL) drv_htdocs = apr_pstrdup(drv_pool, env);
    env = getenv("SERVER_NAME");
    if (env != NULL) drv_server_name = apr_pstrdup(drv_pool, env);
    env = getenv("SERVER_PORT");
    if (env != NULL) drv_server_port = atoi(env);

    /* ---- Server setup, mirroring httpd start ---- */
    apr_hook_global_pool = drv_pool;
    apr_hook_debug_enabled = 0;

    /* httpd assigns the module index while loading the module; standalone
     * does the same (see ../standalone/api.c). The per-dir config vector is
     * indexed by it. STANDARD20_MODULE_STUFF initialises the index to -1,
     * which would make the conn_config vector of the request a one-entry
     * allocation (and the core's socket a store at cc[-1], an 8-byte heap
     * underflow), so give the core the next index. */
    security2_module.module_index = 0;
    core_module.module_index = 1;
    /* register_hooks() pushes the MODSEC_ defines here; httpd creates the
     * array while reading the configuration. */
    ap_server_config_defines = apr_array_make(drv_pool, 1, sizeof(char *));

    drv_server = (server_rec *)apr_pcalloc(drv_pool, sizeof(server_rec));
    drv_server->process = (process_rec *)apr_pcalloc(drv_pool,
        sizeof(process_rec));
    drv_server->process->pool = drv_pool;
    drv_server->process->pconf = drv_pool;
    drv_server->process->argc = argc;
    drv_server->process->argv = argv;
    drv_server->server_hostname = (char *)drv_server_name;
    drv_server->server_admin = "webmaster@localhost";
    drv_server->server_scheme = "http";
    drv_server->port = (apr_port_t)drv_server_port;
    drv_server->error_fname = (char *)drv_error_fn;
    drv_server->error_log = drv_error_fd;
    drv_server->log.level = APLOG_DEBUG;
    drv_server->log.module_levels = NULL;
    drv_server->timeout = apr_time_from_sec(60);
    drv_server->keep_alive_timeout = apr_time_from_sec(5);
    drv_server->keep_alive_max = 100;
    drv_server->keep_alive = 1;
    drv_server->limit_req_line = 8190;
    drv_server->limit_req_fieldsize = 8190;
    drv_server->limit_req_fields = 100;
    drv_server->is_virtual = 0;
    {
        apr_sockaddr_t *sa = (apr_sockaddr_t *)apr_pcalloc(drv_pool,
            sizeof(apr_sockaddr_t));
        sa->pool = drv_pool;
        sa->hostname = (char *)drv_server_name;
        sa->servname = (char *)drv_server_name;
        sa->port = (apr_port_t)drv_server_port;
        sa->family = APR_INET;
        sa->ipaddr_len = sizeof(struct in_addr);
        sa->addr_str_len = 16;
        sa->salen = sizeof(struct sockaddr_in);
        drv_server->addrs = (server_addr_rec *)apr_pcalloc(drv_pool,
            sizeof(server_addr_rec));
        drv_server->addrs->host_addr = sa;
        drv_server->addrs->host_port = (apr_port_t)drv_server_port;
        drv_server->addrs->virthost = NULL;
    }

    if (security2_module.register_hooks != NULL) {
        security2_module.register_hooks(drv_pool);
    }
    /* register_hooks has registered the hooks; pre_config creates the
     * engine, post_config finishes the start-up. */
#ifdef DRV_TRACE
    fprintf(stderr, "drv: pre_config=%p post_config=%p fixups=%p\n",
        (void *)hookfn_pre_config, (void *)hookfn_post_config,
        (void *)hookfn_fixups);
#endif
    if (hookfn_pre_config != NULL) {
        if (hookfn_pre_config(drv_pool, drv_pool, rpool) != OK) return 1;
    }

    /* Load the test configuration into the module. */
    conf_data = drv_read_file(drv_pool, conf_fn, &conf_len);
    if (conf_data == NULL) {
        fprintf(stderr, "Cannot read conf file: %s\n", conf_fn);
        return 2;
    }
    conf_data = drv_filter_conf(drv_pool, conf_data, conf_len);
    /* The "Timeout" directive read above sets the server I/O timeout the
     * exec'd approver pipe read honours. */
    if (drv_conf_timeout_sec > 0) {
        drv_server->timeout = apr_time_from_sec(drv_conf_timeout_sec);
    }
    /* process_command_config re-reads the file itself; persist the filtered
     * text so the httpd core directives it cannot parse stay out. The
     * filtered copy goes to a sidecar file: the input file (-c) must stay
     * intact (it may be a checked-in conf). The engine resolves relative
     * script paths against the directory of the conf file, and the sidecar
     * lives in the same directory, so the resolution is unchanged. */
    {
        apr_file_t *f;
        char *filtered_fn = apr_pstrcat(drv_pool, conf_fn, ".filtered",
            NULL);
        if (apr_file_open(&f, filtered_fn, APR_WRITE | APR_TRUNCATE | APR_CREATE,
                APR_OS_DEFAULT, drv_pool) == APR_SUCCESS)
        {
            apr_size_t wl = strlen(conf_data);
            apr_file_write(f, conf_data, &wl);
            apr_file_close(f);
            conf_fn = filtered_fn;
        }
        else {
            fprintf(stderr, "Cannot write the filtered conf file: %s\n",
                filtered_fn);
            return 2;
        }
    }
    {
        const char *err;
        drv_dcfg = create_directory_config(drv_pool, NULL);
        if (drv_dcfg == NULL) return 1;
        err = process_command_config(drv_server, (void *)drv_dcfg, drv_pool,
            rpool, conf_fn);
        if (err != NULL) {
            fprintf(stderr, "Config error: %s\n", err);
            return 3;
        }
    }
    if (hookfn_post_config != NULL) {
        if (hookfn_post_config(drv_pool, drv_pool, rpool, drv_server) != OK)
            return 1;
    }
    /* httpd creates the audit-log mutexes when the module is (re)loaded
     * after the configuration test run; there is no second run here. */
    modsecurity_init(modsecurity, drv_pool);
    if (hookfn_child_init != NULL) hookfn_child_init(drv_pool, drv_server);

    /* process_command_config ran the directives against the default
     * directory config of the module (create_directory_config), which httpd
     * would store in the per-dir config vector of the request. Produce that
     * vector here. */
    {
        void **v = (void **)apr_pcalloc(rpool,
            (size_t)(security2_module.module_index + 2) * sizeof(void *));
        v[security2_module.module_index] = (void *)drv_dcfg;
        drv_per_dir_config = (ap_conf_vector_t *)v;
    }

    req_data = drv_read_file(drv_pool, req_fn, &req_len);
    if (req_data == NULL) {
        fprintf(stderr, "Cannot read request file: %s\n", req_fn);
        return 2;
    }

    /* Register the terminal output filter the response is collected in. */
    ap_register_output_filter("DRV_SINK", drv_sink_filter, NULL,
        AP_FTYPE_CONNECTION);

    status = drv_run_request(rpool, req_data, req_len, &out_bb);
    if (getenv("DRV_TRACE") != NULL) {
        fprintf(stderr, "drv: request done, status=%d, bb=%p\n", status,
            (void *)out_bb);
    }

    /* The drop action closed the connection: the client reads EOF and
     * LWP turns that into a 500 response of its own. Print nothing. */
    if (drv_drop_check_fd >= 0) {
        char probe;
        int n = (int)recv(drv_drop_check_fd, &probe, 1,
            MSG_DONTWAIT | MSG_PEEK);
        close(drv_drop_check_fd);
        drv_drop_check_fd = -1;
        if (n == 0) {
            apr_brigade_destroy(out_bb);
            apr_pool_destroy(rpool);
            apr_pool_destroy(drv_pool);
            return 0;
        }
    }

    drv_print_response(rpool, out_bb, status, drv_last_request);

    /* The sink brigade carries buckets handed over by the module's output
     * filter; destroy it before the request pool, so its cleanup does not
     * run on memory the pool has already released. */
    apr_brigade_destroy(out_bb);

    apr_pool_destroy(rpool);
    apr_pool_destroy(drv_pool);
    return 0;
}
