check_PROGRAMS = msc_test msc_regression_drv
msc_test_SOURCES = msc_test.c \
    ../apache2/acmp.c \
    ../apache2/others/libinjection/src/libinjection_html5.c \
    ../apache2/others/libinjection/src/libinjection_sqli.c \
    ../apache2/others/libinjection/src/libinjection_xss.c \
    ../apache2/modsecurity.c \
    ../apache2/msc_status_engine.c \
    ../apache2/msc_remote_rules.c \
    ../apache2/msc_crypt.c \
    ../apache2/msc_geo.c \
    ../apache2/msc_gsb.c \
    ../apache2/msc_json.c \
    ../apache2/msc_logging.c \
    ../apache2/msc_lua.c \
    ../apache2/msc_multipart.c \
    ../apache2/msc_parsers.c \
    ../apache2/msc_pcre.c \
    ../apache2/msc_release.c \
    ../apache2/msc_reqbody.c \
    ../apache2/msc_tree.c \
    ../apache2/msc_unicode.c \
    ../apache2/msc_util.c \
    ../apache2/msc_xml.c \
    ../apache2/persist_dbm.c \
    ../apache2/re_actions.c \
    ../apache2/re.c \
    ../apache2/re_operators.c \
    ../apache2/re_tfns.c \
    ../apache2/re_variables.c \
    ../standalone/regex.c \
    ../standalone/server.c \
    ../standalone/config.c

# The regression test driver that runs the requests in process, without
# Apache httpd (used by run-regression-tests-drv.pl). It links the module
# sources themselves (apache2_io.c, apache2_config.c and mod_security2.c
# on top of the engine files msc_test uses) and stands in for the httpd
# core functions they call. apache2_util.c comes in through
# drv_exec_wrap.c, which compiles it with apache2_exec() renamed (the
# driver provides its own POSIX version; adding apache2_util.c directly
# would define apache2_exec twice).
msc_regression_drv_SOURCES = msc_regression_drv.c \
    ../apache2/acmp.c \
    ../apache2/apache2_config.c \
    ../apache2/apache2_io.c \
    drv_exec_wrap.c \
    ../apache2/mod_security2.c \
    ../apache2/modsecurity.c \
    ../apache2/others/libinjection/src/libinjection_html5.c \
    ../apache2/others/libinjection/src/libinjection_sqli.c \
    ../apache2/others/libinjection/src/libinjection_xss.c \
    ../apache2/persist_dbm.c \
    ../apache2/re.c \
    ../apache2/re_actions.c \
    ../apache2/re_operators.c \
    ../apache2/re_tfns.c \
    ../apache2/re_variables.c \
    ../apache2/msc_status_engine.c \
    ../apache2/msc_remote_rules.c \
    ../apache2/msc_crypt.c \
    ../apache2/msc_geo.c \
    ../apache2/msc_gsb.c \
    ../apache2/msc_json.c \
    ../apache2/msc_logging.c \
    ../apache2/msc_lua.c \
    ../apache2/msc_multipart.c \
    ../apache2/msc_parsers.c \
    ../apache2/msc_pcre.c \
    ../apache2/msc_release.c \
    ../apache2/msc_reqbody.c \
    ../apache2/msc_tree.c \
    ../apache2/msc_unicode.c \
    ../apache2/msc_util.c \
    ../apache2/msc_xml.c \
    ../standalone/hooks.c \
    ../standalone/config.c \
    ../standalone/regex.c

msc_test_CFLAGS = @APR_CFLAGS@ \
    @APU_CFLAGS@ \
    @APXS_CFLAGS@ \
    @CURL_CFLAGS@ \
    @LIBXML2_CFLAGS@ \
    @LUA_CFLAGS@ \
    @MODSEC_EXTRA_CFLAGS@ \
    @PCRE_CFLAGS@ \
    @PCRE2_CFLAGS@ \
    @YAJL_CFLAGS@ \
    @SSDEEP_CFLAGS@

msc_test_CPPFLAGS = -I$(top_srcdir)/apache2 \
    @APR_CPPFLAGS@ \
    @CURL_CPPFLAGS@ \
    @LIBXML2_CFLAGS@ \
    @LIBXML2_CPPFLAGS@ \
    @PCRE_CPPFLAGS@ \
    @PCRE2_CPPFLAGS@

msc_test_LDADD = @APR_LDADD@ \
    @APU_LDADD@ \
    @CURL_LDADD@ \
    @LIBXML2_CFLAGS@ \
    @LIBXML2_LDADD@ \
    @LUA_LDADD@ \
    @PCRE_LDADD@ \
    @PCRE2_LDADD@ \
    @YAJL_LDADD@ \
    @SSDEEP_CFLAGS@

msc_regression_drv_CFLAGS = @APR_CFLAGS@ \
    @APU_CFLAGS@ \
    @APXS_CFLAGS@ \
    @CURL_CFLAGS@ \
    @LIBXML2_CFLAGS@ \
    @LUA_CFLAGS@ \
    @MODSEC_EXTRA_CFLAGS@ \
    @PCRE_CFLAGS@ \
    @PCRE2_CFLAGS@ \
    @YAJL_CFLAGS@ \
    @SSDEEP_CFLAGS@

msc_regression_drv_CPPFLAGS = -I$(top_srcdir)/apache2 \
    @APR_CPPFLAGS@ \
    @CURL_CPPFLAGS@ \
    @LIBXML2_CFLAGS@ \
    @LIBXML2_CPPFLAGS@ \
    @PCRE_CPPFLAGS@ \
    @PCRE2_CPPFLAGS@

msc_regression_drv_LDADD = @APR_LDADD@ \
    @APU_LDADD@ \
    @CURL_LDADD@ \
    @LIBXML2_CFLAGS@ \
    @LIBXML2_LDADD@ \
    @LUA_LDADD@ \
    @PCRE_LDADD@ \
    @PCRE2_LDADD@ \
    @YAJL_LDADD@ \
    @SSDEEP_CFLAGS@

msc_regression_drv_LDFLAGS = @APR_LDFLAGS@ \
    @APU_LDFLAGS@ \
    @APXS_LDFLAGS@ \
    @CURL_LDFLAGS@ \
    @LIBXML2_LDFLAGS@ \
    @LUA_LDFLAGS@ \
    @PCRE_LDFLAGS@ \
    @PCRE2_LDFLAGS@ \
    @YAJL_LDFLAGS@ \
    @SSDEEP_LDFLAGS@

msc_test_LDFLAGS = @APR_LDFLAGS@ \
    @APU_LDFLAGS@ \
    @APXS_LDFLAGS@ \
    @CURL_LDFLAGS@ \
    @LIBXML2_LDFLAGS@ \
    @LUA_LDFLAGS@ \
    @PCRE_LDFLAGS@ \
    @PCRE2_LDFLAGS@ \
    @YAJL_LDFLAGS@ \
    @SSDEEP_LDFLAGS@

check_SCRIPTS = run-unit-tests.pl
TESTS = $(check_SCRIPTS)

test: check

test-regression: run-regression-tests.pl
	$(PERL) run-regression-tests.pl -S .

# The regression tests without Apache httpd: the same test cases of
# tests/regression/, run by msc_regression_drv in process.
# Like test-regression, this is not part of "make check": a full run
# takes minutes.
test-regression-drv: msc_regression_drv run-regression-tests-drv.pl
	$(PERL) run-regression-tests-drv.pl -T $(abs_builddir)/drv-tmp


.PHONY: test test-regression test-regression-drv
