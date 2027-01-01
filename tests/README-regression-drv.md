# Regression tests without Apache httpd

The standard regression harness, `tests/run-regression-tests.pl`, starts an
Apache httpd for every test case of `tests/regression/` and sends the
request of the case over the network. `msc_regression_drv` and
`run-regression-tests-drv.pl` run the very same test cases without httpd:

* `tests/msc_regression_drv.c` links the module sources themselves
  (`apache2/mod_security2.c`, `apache2/apache2_io.c`,
  `apache2/apache2_util.c`, `apache2/apache2_config.c` and the engine
  files) together with stand-ins for the httpd core functions they call.
  It parses a raw HTTP/1.x request, builds the `conn_rec`/`request_rec`,
  and runs the same pipeline httpd runs: `post_read_request` (phase 1),
  `fixups` (phase 2, body read through `modsecurity_request_body_store()`
  and friends via the input filter chain), the response through the output
  filter chain (phases 3 and 4) and `log_transaction` (phase 5, audit log).
* `tests/run-regression-tests-drv.pl` evaluates the `.t` files of
  `tests/regression/` unchanged, writes the `conf` of each case to a file,
  serialises its `request` the way LWP::UserAgent sends it, invokes the
  driver, and applies the same `match_response`/`match_log`/`match_file`/
  `test`/`prerun` checks as `run-regression-tests.pl`.

## Build

The driver is a `check_PROGRAMS` binary: `make` alone does not build it
(it is built by `make check`, which does not run it), so build it
explicitly:

    ./configure
    make -C tests msc_regression_drv

or run the suite, which builds it:

    make -C tests test-regression-drv

A fresh clone needs the generated build files first (`./autogen.sh`,
like the module itself); the generated `run-regression-tests-drv.pl`
comes out of `configure` (`tests/run-regression-tests-drv.pl.in`).

## Run

    cd tests
    perl run-regression-tests-drv.pl                 # everything
    perl run-regression-tests-drv.pl regression/misc/00-multipart-parser.t
    perl run-regression-tests-drv.pl regression/misc/00-multipart-parser.t 3
    perl run-regression-tests-drv.pl -j 6            # 6 parallel workers

Options: `-v` verbose, `-d` debug, `-T dir` work directory for the generated
conf/request files. The driver writes the debug log, the audit log and the
error log to `tests/regression/server_root/logs/` as the httpd harness does,
so the `match_log` checks of the test cases work unchanged.

`-j N` runs the cases in N worker processes. The unit of work is a test
file: the cases of one file can depend on each other (a case reads the
persistent collection the previous case stored), so they run in one
worker sequentially, against one set of directories, while different
files run in parallel. The main process prints the results in the order
of a serial run (it replays the output each case captured) and appends
the logs each case wrote to `tests/regression/server_root/logs/`, so
the shared logs come out the same as with `-j 1`.

Like `test-regression` for the httpd harness, this is not run by
`make check` (a full run takes minutes); run `make -C tests
test-regression-drv` instead. The driver itself is a `check_PROGRAMS`
binary, so `make check` builds it (and fails on a build error) without
running it.

## What is covered

Everything the engine does on its own: rules in all five phases, request
body processors (URLENCODED, MULTIPART, XML, JSON), transformations,
operators, target collections, ctl actions that the module applies itself,
the debug log, the audit log (serial and concurrent, native and JSON) and
the error log messages.

## What is skipped

The cases that need parts of httpd the driver does not implement are
skipped with a reason (the summary names them, and a run ends
successfully when only such cases are skipped):

* `ErrorDocument` and httpd internal redirects
  (`misc/10-phases-errordocument.t`, `misc/10-phases-internal-redirect.t`)
* `mod_proxy` (`action/10-redirect-proxy-target.t`, the five proxy
  cases of `action/00-disruptive-actions.t`)
* `mod_log_config` (`misc/40-log-handler.t`, the three LogFormat cases
  of `action/00-meta.t`)
* `mod_cgid` (`misc/10-error-log-pool.t`)
* `mod_cache`/`mod_headers` and `ForceType`
  (`config/10-hash-engine.t`, `config/10-response-content-type-whitespace.t`)
* httpd access control for the `exec` sub-request cases of
  `action/10-exec.t`
* `SecChroot` (`config/20-chroot.t`)
* httpd subrequests (`misc/10-rsub.t`)
* the proxied response cases of `config/10-response-directives.t`
  (`mod_proxy`), the `SecResponseBodyLimitAction` cases of
  `config/10-body-limit-action-detectiononly.t` whose response has no
  `Content-Length` (a mod_proxy backend), and the
  `ProcessPartial (phase 4 deny)` case of `10-response-directives.t`,
  whose expectation depends on the httpd bucket layout of the running
  httpd (the real httpd of this environment fails it as well)

The per-case skips are in `%SKIP_FILE`/`%SKIP_CASE` at the top of
`run-regression-tests-drv.pl.in` (the template the generated
`run-regression-tests-drv.pl` comes from); extend those tables as the driver learns
more of httpd.

## Notes on the emulation

The conf of a case is filtered before the module parses it: the `Sec*`
directives stay, and the httpd core directives (`EnableMMAP`, `ProxyPass`,
`ErrorDocument`) plus the section wrappers (`<Files>`, `<Location>` and
friends) are dropped.
The `Timeout <n>` directive of the httpd core is honoured: it sets the
server I/O timeout, which the pipe read of an external `exec`/`@inspectFile`
approver uses (the case that expects a timed out approver relies on it).

The response of the driver's static file handler carries the headers the
httpd core would add: `Last-Modified`, `ETag` and `Content-Length`
(checked by the engine against `SecResponseBodyLimit`), and a single
`Range: bytes=N-M` request header produces a 206 partial response.

The request target is parsed with the real `apr_uri_parse()` (the CONNECT
authority form through `apr_uri_parse_hostinfo()`), as `ap_parse_uri()`
does: a target without a path leaves `parsed_uri.path` NULL and the module
variables build their values from the parsed URI, exactly as under httpd.
A path-less absolute-form target is served as `/` (`*` for `OPTIONS`); a
query-only target is served with an empty body (400 for methods other than
`OPTIONS *`, like httpd's `ap_die()`). The error response of a phase 2
interception also goes through the output chain, so the phases 3 and 4 run
on it as httpd's `ap_die()` does.

`apache2_exec()` (the `exec` action and external `@inspectFile` approvers)
is a POSIX implementation in the driver: the module's APR version runs the
child process through `apr_proc_create()`, whose child side walks the pool
cleanup chains in `apr_pool_cleanup_for_exec()`. The driver reuses the
bucket allocator block memory after a pool clear, which overlaps those
chains, so the child crashed calling a corrupted function pointer. The
observable behaviour (the log lines, the first line of the output) is the
same.
