#!/usr/bin/perl
#
# Run the ModSecurity regression tests without Apache httpd.
#
# The test cases are the very files of tests/regression/ that
# run-regression-tests.pl feeds to a real httpd; this runner hands the
# configuration and the raw request of each case to the msc_regression_drv
# binary instead, which runs the request through the module pipeline in
# process. Cases that need httpd features the driver does not implement
# (mod_proxy, mod_rewrite, ErrorDocument, mod_log_config, mod_cache, CGI)
# are skipped with a reason.
#
# Syntax: run-regression-tests-drv.pl [options] [file [N]]
#
use strict;
use Time::HiRes qw(gettimeofday sleep);
use File::Spec::Functions qw(rel2abs);
use File::Basename qw(basename dirname);
use FileHandle;
use IPC::Open3 qw(open3);
use Getopt::Std;
use Data::Dumper;
use HTTP::Request;
use HTTP::Response;
use URI;

my @TYPES = qw(config misc action target rule);
my $SCRIPT = basename($0);
my $SCRIPT_DIR = File::Spec->rel2abs(dirname($0));
my $REG_DIR = "$SCRIPT_DIR/regression";
my $SROOT_DIR = "$REG_DIR/server_root";
my $DATA_DIR = "$SROOT_DIR/data";
my $TEMP_DIR = "$SROOT_DIR/tmp";
my $UPLOAD_DIR = "$SROOT_DIR/upload";
my $CONF_DIR = "$SROOT_DIR/conf";
my $FILES_DIR = "$SROOT_DIR/logs";
my $DRV = "$SCRIPT_DIR/msc_regression_drv";
my $HAVE_YAJL = 1;

my $PASSED = 0;
my $TOTAL = 0;
my $SKIPPED = 0;
my $BUFSIZ = 32768;
my %C = ();
my %FILE = ();
my %LUA_COPIED = ();
my $platform = "apache";

# Files whose redirect responses the driver's client follows, the way
# LWP::UserAgent does for the cases that expect the final response. In
# the other files the cases match the redirect response itself.
my %FOLLOW_REDIRECT = (
    "action/00-disruptive-actions.t" => 1,
);

my %opt;
getopts('vhdT:', \%opt);
my $TMP_WORK = $opt{T} || "/tmp/msc-regression-drv-$$";

if ($opt{d}) {
    $Data::Dumper::Indent = 1;
    $Data::Dumper::Terse = 1;
    $Data::Dumper::Pad = "";
    $Data::Dumper::Quotekeys = 0;
}

sub usage {
    print stderr <<"EOT";
@_
Usage: $SCRIPT [options] [file [N]]

 Options:
  -T dir    Work directory for the generated conf/request files.
  -v        Enable verbose output (details on failure).
  -d        Enable debugging output.
  -h        This help.

EOT
    exit(1);
}

usage() if ($opt{h});
usage("Driver binary not found: $DRV\n") unless (-e $DRV);

$opt{v} = 1 if ($opt{d});

mkdir($TMP_WORK, 0755) unless (-d $TMP_WORK);

%ENV = (
    %ENV,
    SERVER_ROOT => $SROOT_DIR,
    SERVER_PORT => 8088,
    SERVER_NAME => "localhost",
    TEST_SERVER_ROOT => $SROOT_DIR,
    DATA_DIR => $DATA_DIR,
    TEMP_DIR => $TEMP_DIR,
    UPLOAD_DIR => $UPLOAD_DIR,
    CONF_DIR => $CONF_DIR,
    LOGS_DIR => $FILES_DIR,
    SCRIPT_DIR => $SCRIPT_DIR,
    REGRESSION_DIR => $REG_DIR,
    DIST_ROOT => File::Spec->rel2abs(dirname("$SCRIPT_DIR/../..")),
    AUDIT_LOG => "$FILES_DIR/modsec_audit.log",
    DEBUG_LOG => "$FILES_DIR/modsec_debug.log",
    ERROR_LOG => "$FILES_DIR/error.log",
    HTDOCS => "$SROOT_DIR/htdocs",
    USER_AGENT => "ModSecurity Regression Tests/1.2.3",
    RUNASUSER => $ENV{USER} || $ENV{LOGNAME} || $ENV{USERNAME} || 'unknown',
);

# httpd features the driver does not implement. A test file listed here is
# skipped whole; the reason says what is missing.
my %SKIP_FILE = (
    "misc/10-phases-errordocument.t"     => "needs httpd ErrorDocument",
    "misc/10-phases-internal-redirect.t" => "needs httpd internal redirect",
    "misc/10-error-log-pool.t"           => "needs mod_cgid",
    "misc/40-log-handler.t"              => "needs mod_log_config",
    "config/20-chroot.t"                 => "needs httpd chroot",
    "misc/10-rsub.t"                     => "needs httpd subrequests",
    "action/10-redirect-proxy-target.t"  => "needs mod_proxy",
    "config/10-hash-engine.t"            => "needs mod_cache/mod_headers",
    "config/10-response-content-type-whitespace.t" => "needs httpd ForceType",
);

# Some individual cases of the files above (and of the others) are usable:
# this is per-case skip by comment for the mixed files.
my %SKIP_CASE = (
    "config/10-audit-directives.t" => {
        # none: the whole file works without httpd
    },
    "misc/10-multipart-unfinished-upload.t" => {
        # works
    },
    "config/10-response-directives.t" => {
        # The proxied cases need mod_proxy (a backend response without a
        # Content-Length, arriving in several brigades); the phase 4 deny
        # case depends on the httpd bucket layout (a single data bucket
        # never goes over the limit, matching the real httpd of this
        # environment, see the file's expectations).
        "proxied response in several brigades" => "needs mod_proxy",
        "reverse proxy, several brigades" => "needs mod_proxy",
        "Reject (no Content-Length)" => "needs mod_proxy",
        "ProcessPartial (phase 4 deny)" => "depends on the httpd bucket layout",
    },
    "action/00-disruptive-actions.t" => {
        "proxy in phase" => "needs mod_proxy",
        "nocanon proxy" => "needs mod_proxy",
    },
    "action/10-exec.t" => {
        "exec twice in phase 2 with PATH_INFO denied by the server" => "needs httpd access control",
        "exec twice in phase 3 with PATH_INFO denied by the server" => "needs httpd access control",
        "\@inspectFile on FILES_TMPNAMES in two rules, PATH_INFO denied by the server" => "needs httpd access control",
    },
    "config/10-body-limit-action-detectiononly.t" => {
        "SecResponseBodyLimit (partial body with prepend)" => "needs httpd ErrorDocument",
        "no Content-Length" => "needs mod_proxy",
    },
    "action/00-meta.t" => {
        "RULE macro in a LogFormat" => "needs mod_log_config",
        "XML macro in a LogFormat" => "needs mod_log_config (CustomLog)",
        "LogFormat macro when no rule has run" => "needs mod_log_config (CustomLog)",
    },
);

if (defined $ARGV[0]) {
    runfile(dirname($ARGV[0]), basename($ARGV[0]), $ARGV[1]);
    done();
}

for my $type (@TYPES) {
    my $dir = "$SCRIPT_DIR/regression/$type";
    my @cfg = ();

    opendir(DIR, "$dir") or quit(1, "Failed to open \"$dir\": $!");
    @cfg = grep { /\.t$/ && -f "$dir/$_" } readdir(DIR);
    closedir(DIR);

    for my $cfg (sort @cfg) {
        runfile($dir, $cfg);
    }
}
done();



sub runfile {
    my($dir, $cfg, $testnum) = @_;
    my $fn = "$dir/$cfg";
    my $rel = "$cfg";
    my $base = basename($dir) . "/$cfg";
    my @data = ();
    my $edata;
    my @C = ();
    my $teststr;
    my $n = 0;
    my $pass = 0;
    my $skipped = 0;

    open(CFG, "<$fn") or quit(1, "Failed to open \"$fn\": $!");
    @data = <CFG>;

    $edata = q/@C = (/ . join("", @data) . q/)/;
    eval $edata;
    quit(1, "Failed to read test data \"$cfg\": $@") if ($@);

    unless (@C) {
        msg("\nNo tests defined for $fn");
        return;
    }

    my $file_skip;
    for my $k (keys %SKIP_FILE) {
        if ("$base" eq $k || "$cfg" eq basename($k)) {
            $file_skip = $SKIP_FILE{$k};
        }
    }

    msg("\nLoaded ".@C." tests from $fn");
    for my $t (@C) {
        $n++;
        next if (defined $testnum and $n != $testnum);

        my %t = %{$t || {}};
        my $id = sprintf("%3d", $n);
        my $rc = 0;
        my $conf_fn;
        my $req_fn;

        if ($t{skip}) {
            msg(sprintf("%s) %s%s: skipped (%s)", $id, $t{type},
                (exists($t{comment}) ? " - $t{comment}" : ""), $t{skip}));
            $skipped++;
            next;
        }

        if (defined $file_skip) {
            msg(sprintf("%s) %s%s: skipped (%s)", $id, $t{type},
                (exists($t{comment}) ? " - $t{comment}" : ""), $file_skip));
            $skipped++;
            next;
        }

        # Per-case skip (the mixed files).
        my $case_skip;
        if (exists $SKIP_CASE{"$base"}) {
            my $sk = $SKIP_CASE{"$base"};
            for my $ck (keys %$sk) {
                if (($t{comment} || "") =~ /\Q$ck\E/) {
                    $case_skip = $sk->{$ck};
                }
            }
        }
        if (defined $case_skip) {
            msg(sprintf("%s) %s%s: skipped (%s)", $id, $t{type},
                (exists($t{comment}) ? " - $t{comment}" : ""), $case_skip));
            $skipped++;
            next;
        }

        # A test with no request of its own cannot reach the driver.
        unless (exists $t{request}) {
            msg(sprintf("%s) %s%s: skipped (no request)", $id, $t{type},
                (exists($t{comment}) ? " - $t{comment}" : "")));
            $skipped++;
            next;
        }

        # Write the configuration file.
        $conf_fn = sprintf "%s/%s_%s_%06d.conf",
                     $TMP_WORK, $t{type}, $cfg, $n;
        open(CONF, ">$conf_fn") or die "Failed to open conf \"$conf_fn\": $!\n";
        print CONF (ref $t{conf} eq "CODE" ? eval { &{$t{conf}} } : $t{conf});
        msg("$@") if ($@);
        close CONF;

        # The engine resolves relative script paths against the directory of
        # the conf file; the test conf lives in server_root/conf under httpd,
        # where the .lua files of the tests are. Copy them next to the
        # generated conf.
        unless (exists $LUA_COPIED{$TMP_WORK}) {
            for my $lua (glob "$CONF_DIR/*.lua") {
                system("cp", $lua, $TMP_WORK);
            }
            $LUA_COPIED{$TMP_WORK} = 1;
        }

        # Run any prerun setup.
        if (exists $t{prerun} and defined $t{prerun}) {
            vrb("Executing perl prerun...");
            $rc = &{$t{prerun}};
            vrb("Perl prerun returned: $rc");
        }

        # Serialise the request into a raw HTTP request file.
        $req_fn = "$conf_fn.req";
        my $raw = serialize_request($t{request});
        unless (defined $raw) {
            msg(sprintf("%s) %s%s: skipped (unsupported request form)",
                $id, $t{type},
                (exists($t{comment}) ? " - $t{comment}" : "")));
            $skipped++;
            next;
        }
        open(REQ, ">$req_fn") or die "Failed to open request \"$req_fn\": $!\n";
        binmode(REQ);
        print REQ $raw;
        close REQ;

        # Invoke the driver. A redirect response is followed the way
        # LWP::UserAgent does (up to 5 hops): the next request is a GET of
        # the Location header.
        reset_log_fds(\%t);
        my $resp_text = "";
        my $resp_err = "";
        my $drc = 0;
        my $hops = 0;
        my $req_obj = $t{request};
        while (1) {
            my $raw_hop = ($hops == 0) ? $raw : serialize_request($req_obj);
            unless (defined $raw_hop) { last; }
            open(REQ, ">$req_fn") or die "Failed to open request \"$req_fn\": $!\n";
            binmode(REQ);
            print REQ $raw_hop;
            close REQ;
            my $cmd = "$DRV -c $conf_fn -r $req_fn";
            my ($wtr, $rdr, $err);
            $err = new FileHandle;
            my $pid = open3($wtr, $rdr, $err, $cmd);
            close($wtr);
            $resp_text = do { local $/; <$rdr> };
            $resp_err = do { local $/; <$err> };
            close($rdr);
            close($err);
            waitpid($pid, 0);
            $drc = $?;
            if ($drc != 0) {
                msg("Driver failed (rc $drc)" . (($resp_err ne "") ? ":\n$resp_err" : ""));
                $rc = 1;
                last;
            }
            my $hop_resp = ($resp_text =~ /\S/)
                ? HTTP::Response->parse($resp_text) : undef;
            $hop_resp = HTTP::Response->new(500, "Internal Server Error")
                unless (defined $hop_resp);
            if ($hop_resp->is_redirect && $hops < 5
                && defined $hop_resp->header("Location")
                && $FOLLOW_REDIRECT{$base})
            {
                my $loc = $hop_resp->header("Location");
                my $req_base = $t{request};
                my $uri = (ref $req_base eq "HTTP::Request")
                    ? $req_base->uri->clone : URI->new($loc);
                $uri = URI->new_abs($loc, $uri);
                # Follow only the redirects back to this server; a follow
                # of an external target would leave this environment.
                if (defined $uri->host && $uri->host eq $ENV{SERVER_NAME}
                    && $uri->port == $ENV{SERVER_PORT})
                {
                    $req_obj = HTTP::Request->new(GET => $uri,
                        [ "User-Agent" => "ModSecurity Regression Tests/1.2.3" ]);
                    $hops++;
                    next;
                }
            }
            last;
        }

        if ($rc == 0) {
            my $resp;
            if ($resp_text =~ /\S/) {
                $resp = HTTP::Response->parse($resp_text);
            }
            elsif ($drc == 0) {
                # The connection was closed without a response (the drop
                # action): LWP turns that into its own 500 response.
                $resp = HTTP::Response->new(500, "Internal Server Error");
            }
            if (!$resp) {
                msg("invalid response");
                vrb("RESPONSE: ", $resp_text);
                $rc = 1;
            }
            else {
                for my $key (keys %{ $t{match_response} || {}}) {
                    my($neg,$mtype) = ($key =~ m/^(-?)(.*)$/);
                    my $m = $t{match_response}{$key};
                    if (ref($m) eq "HASH") {
                        if ($m->{$platform}) {
                            $m = $m->{$platform};
                        }
                        else {
                            my $ap = join(", ", keys %{$m});
                            msg("Warning: trying to match: $mtype. Nothing " .
                                    "to match in current platform: $platform. " .
                                    "This test only contains cotent for: $ap.");
                            last;
                        }
                    }
                    my $match = match_response($mtype, $resp, $m);
                    if ($neg and defined $match) {
                        $rc = 1;
                        msg("response $mtype matched: $m");
                        vrb($resp_text);
                        last;
                    }
                    elsif (!$neg and !defined $match) {
                        $rc = 1;
                        msg("response $mtype failed to match: $m");
                        vrb($resp_text);
                        last;
                    }
                }
            }
        }

        # Run any arbitrary perl tests.
        if ($rc == 0 and exists $t{test} and defined $t{test}) {
            dbg("Executing perl test(s)...");
            $rc = eval { &{$t{test}} };
            if (! defined $rc) {
                msg("Error running test: $@");
                $rc = -1;
            }
            dbg("Perl tests returned: $rc");
        }

        # Search for all log matches.
        if ($rc == 0 and exists $t{match_log} and defined $t{match_log}) {
            for my $key (keys %{ $t{match_log} || {}}) {
                my($neg,$mtype) = ($key =~ m/^(-?)(.*)$/);
                my $m = $t{match_log}{$key};
                if (ref($m) eq "HASH") {
                    if ($m->{$platform}) {
                        $m = $m->{$platform};
                    }
                    else {
                        my $ap = join(", ", keys %{$m});
                        msg("Warning: trying to match: $mtype. Nothing " .
                                "to match in current platform: $platform. " .
                                "This test only contains cotent for: $ap.");
                        last;
                    }
                }
                my $match = match_log($mtype, @{$m || []});
                if ($neg and defined $match) {
                    $rc = 1;
                    msg("$mtype log matched: $m->[0]");
                    last;
                }
                elsif (!$neg and !defined $match) {
                    $rc = 1;
                    msg("$mtype log failed to match: $m->[0]");
                    last;
                }
            }
        }

        # Search for all file matches.
        if ($rc == 0 and exists $t{match_file} and defined $t{match_file}) {
            for my $key (keys %{ $t{match_file} || {}}) {
                my($neg,$ffn) = ($key =~ m/^(-?)(.*)$/);
                my $m = $t{match_file}{$key};
                my $match = match_file($ffn, $m);
                if ($neg and defined $match) {
                    $rc = 1;
                    msg("$ffn file matched: $m");
                    last;
                }
                elsif (!$neg and !defined $match) {
                    $rc = 1;
                    msg("$ffn file failed match: $m");
                    last;
                }
            }
        }

        if ($rc == 0) {
            $pass++;
        }
        else {
            vrb("Test Config: $conf_fn");
            vrb("Debug Log: $FILE{debug}{fn}");
            dbg(escape("$FILE{debug}{buf}"));
            vrb("Error Log: $FILE{error}{fn}");
            dbg(escape("$FILE{error}{buf}"));
        }

        msg(sprintf("%s) %s%s: %s", $id, $t{type},
            (exists($t{comment}) ? " - $t{comment}" : ""),
            ($rc ? "failed" : "passed")));
    }

    $TOTAL += ($testnum ? 1 : $n) - $skipped;
    $PASSED += $pass;
    $SKIPPED += $skipped;

    msg(sprintf("Skipped: %2d", $skipped)) if ($skipped);
    msg(sprintf("Passed: %2d; Failed: %2d", $pass,
        ($testnum ? 1 : $n) - $skipped - $pass));
}



# Turn the request of a test case into the raw HTTP/1.x text the driver reads.
# Handles HTTP::Request objects (absolute-form URI) and the raw request
# strings the test files build with normalize_raw_request_data().
sub serialize_request {
    my($r) = @_;

    if (ref $r eq "CODE") {
        $r = eval { &{$r} };
        return unless (defined $r);
    }

    if (ref $r eq "HTTP::Request") {
        # Emit the request exactly as LWP::UserAgent sends it over the wire
        # (captured from LWP 6.81): origin-form request line, then TE,
        # Connection, Host, User-Agent, the request headers and finally
        # Content-Length. The FULL_REQUEST tests match this byte for byte.
        my $method = $r->method;
        my $uri = $r->uri;
        my $path = $uri->path_query;
        $path = "/" if ($path eq "");
        my $host = $uri->host;
        my $port = $uri->port;
        $host .= ":$port" unless ($uri->canonical->port == $uri->default_port
            && $host !~ /:/);
        # A request that carries its own Host header sends it as is (LWP
        # does not overwrite it).
        if (defined( my $rhost = $r->header("Host") )) {
            $host = $rhost;
        }
        my $body = $r->content;
        my $raw = "$method $path HTTP/1.1\r\n";
        $raw .= "TE: deflate,gzip;q=0.3\r\n";
        $raw .= "Connection: TE, close\r\n";
        $raw .= "Host: $host\r\n";
        $raw .= "User-Agent: " . ($r->header("User-Agent")
            || "ModSecurity Regression Tests/1.2.3") . "\r\n";
        my $seen_ct = 0;
        $r->headers->scan(sub {
            my($k, $v) = @_;
            return if ($k =~ /^(?:Host|User-Agent|Content-Length|TE|Connection)$/i);
            $raw .= "$k: $v\r\n";
        });
        if (defined $body && length($body)) {
            $raw .= "Content-Length: " . length($body) . "\r\n";
        }
        $raw .= "\r\n";
        $raw .= $body if (defined $body && length($body));
        return $raw;
    }

    # Raw request text, already CRLF-normalised by the test file.
    return $r if (!ref $r);

    return;
}

# Take out any indenting and translate LF -> CRLF (from run-regression-tests.pl)
sub normalize_raw_request_data {
    my $r = $_[0];

    # Allow for indenting in test file
    $r =~ s/^[ \t]*\x0d?\x0a//s;
    my($indention) = ($r =~ m/^([ \t]*)/s); # indention taken from first line
    $r =~ s/^$indention//mg;
    $r =~ s/(\x0d?\x0a)[ \t]+$/$1/s;

    # Translate LF to CRLF
    $r =~ s/^\x0a/\x0d\x0a/mg;
    $r =~ s/([^\x0d])\x0a/$1\x0d\x0a/mg;

    return $r;
}

sub encode_chunked {
    my($data, $size) = @_;
    $size = 128 unless ($size);
    my $chunked = "";

    my $n = 0;
    my $bytes = length($data);
    while ($bytes >= $size) {
        $chunked .= sprintf "%x\x0d\x0a%s\x0d\x0a", $size, substr($data, $n, $size);
        $n += $size;
        $bytes -= $size;
    }
    if ($bytes) {
        $chunked .= sprintf "%x\x0d\x0a%s\x0d\x0a", $bytes, substr($data, $n, $bytes);
    }
    $chunked .= "0\x0d\x0a\x0d\x0a";

    return $chunked;
}

sub match_response {
    my($name, $resp, $re) = @_;

    msg("Warning: Empty regular expression.") if (!defined $re or $re eq "");

    if ($name eq "status") {
        return $& if ($resp->code =~ m/$re/);
    }
    elsif ($name eq "content") {
        return $& if ($resp->content =~ m/$re/m);
    }
    elsif ($name eq "raw") {
        return $& if ($resp->as_string =~ m/$re/m);
    }

    return;
}

sub match_log {
    my($name, $re, $timeout, $graph) = @_;
    my $t0 = gettimeofday;
    my($fh,$rbuf) = ($FILE{$name}{fd}, \$FILE{$name}{buf});
    my $n = length($$rbuf);
    my $rc = undef;

    unless (defined $fh) {
        msg("Error: File \"$name\" is not opened for matching.");
        return;
    }

    $timeout = 0 unless (defined $timeout);

    my $i = 0;
    my $graphed = 0;
    READ: {
        do {
            my $nbytes = $fh->sysread($$rbuf, $BUFSIZ, $n);
            if (!defined($nbytes)) {
                msg("Error: Could not read \"$name\" log: $!");
                last;
            }
            elsif (!defined($re) and $nbytes == 0) {
                last;
            }

            # Remove APR pool debugging
            $$rbuf =~ s/POOL DEBUG:[^\n]+PALLOC[^\n]+\n//sg;

            $n = length($$rbuf);

            #dbg("Match \"$re\" in $name \"$$rbuf\" ($n)");
            if ($$rbuf =~ m/$re/m) {
                $rc = $&;
                last;
            }
            unless ($nbytes == $BUFSIZ) {
                # wait until we can read from the file but max 0.1 secs
                my $rin = '';
                vec($rin, fileno($fh), 1) = 1;
                select($rin, undef, undef, 0.1);
            }
            if ($graph and $opt{d}) {
                $i++;
                if ($i == 10) {
                    $graphed++;
                    $i=0;
                    print STDERR $graph if ($graphed == 1);
                    print STDERR "."
                }
            }
        } while (gettimeofday - $t0 < $timeout);
    }
    print STDERR "\n" if ($graphed);

    return $rc;
}

sub match_file {
    my($neg,$fn) = ($_[0] =~ m/^(-?)(.*)$/);
    unless (exists $FILE{$fn}) {
        eval {
            $FILE{$fn}{fn} = $fn;
            $FILE{$fn}{fd} = new FileHandle($fn, O_RDONLY) or die "$!\n";
            $FILE{$fn}{fd}->blocking(0);
            $FILE{$fn}{buf} = "";
        };
        if ($@) {
            msg("Warning: Failed to open file \"$fn\": $@");
            return;
        }
    }
    return match_log($_[0], $_[1]); # timeout makes no sense
}

# Reopen the log files the case matches against. The driver appends to them;
# the fds start at the end like httpd_reset_fd() does.
sub reset_log_fds {
    my($t) = @_;

    # Cleanup
    for my $key (keys %FILE) {
        if (exists $FILE{$key}{fd} and defined $FILE{$key}{fd}) {
            $FILE{$key}{fd}->close();
        }
        delete $FILE{$key};
    }

    # Error
    eval {
        $FILE{error}{fn} = $ENV{ERROR_LOG};
        $FILE{error}{fd} = new FileHandle($ENV{ERROR_LOG}, O_RDWR|O_CREAT) or die "$!\n";
        $FILE{error}{fd}->blocking(0);
        $FILE{error}{fd}->sysseek(0, 2);
        $FILE{error}{buf} = "";
    };
    if ($@) {
        msg("Warning: Failed to open file \"$ENV{ERROR_LOG}\": $@");
        return undef;
    }

    # Audit
    eval {
        $FILE{audit}{fn} = $ENV{AUDIT_LOG};
        $FILE{audit}{fd} = new FileHandle($ENV{AUDIT_LOG}, O_RDWR|O_CREAT) or die "$!\n";
        $FILE{audit}{fd}->blocking(0);
        $FILE{audit}{fd}->sysseek(0, 2);
        $FILE{audit}{buf} = "";
    };
    if ($@) {
        msg("Warning: Failed to open file \"$ENV{AUDIT_LOG}\": $@");
        return undef;
    }

    # Debug
    eval {
        $FILE{debug}{fn} = $ENV{DEBUG_LOG};
        $FILE{debug}{fd} = new FileHandle($ENV{DEBUG_LOG}, O_RDWR|O_CREAT) or die "$!\n";
        $FILE{debug}{fd}->blocking(0);
        $FILE{debug}{fd}->sysseek(0, 2);
        $FILE{debug}{buf} = "";
    };
    if ($@) {
        msg("Warning: Failed to open file \"$ENV{DEBUG_LOG}\": $@");
        return undef;
    }

    # Any extras listed in "match_log"
    if ($t and exists $t->{match_log}) {
        for my $k (keys %{ $t->{match_log} || {} }) {
            my($neg,$fn) = ($k =~ m/^(-?)(.*)$/);
            next if (!$fn or exists $FILE{$fn});
            eval {
                $FILE{$fn}{fn} = $fn;
                $FILE{$fn}{fd} = new FileHandle($fn, O_RDWR|O_CREAT) or die "$!\n";
                $FILE{$fn}{fd}->blocking(0);
                $FILE{$fn}{fd}->sysseek(0, 2);
                $FILE{$fn}{buf} = "";
            };
            if ($@) {
                msg("Warning: Failed to open file \"$fn\": $@");
                return undef;
            }
        }
    }
}

sub escape {
    my @new = ();
    for my $c (split(//, $_[0])) {
        my $oc = ord($c);
        push @new, ((($oc >= 0x20 and $oc <= 0x7e) or $oc == 0x0a or $oc == 0x0d) ? $c : sprintf("\\x%02x", ord($c)));
    }
    join('', @new);
}

sub dbg {
    return unless(@_ and $opt{d});
    my $out = join "", map {
        (ref $_ ne "" ? Dumper($_) : $_)
    } @_;
    my $t = gettimeofday;
    $out =~ s/^/DBG[$t]: /mg;
    print STDOUT "$out\n";
}

sub vrb {
    return unless(@_ and $opt{v});
    msg(@_);
}

sub msg {
    return unless(@_);
    my $out = join "", map {
        (ref $_ ne "" ? Dumper($_) : $_)
    } @_;
    print STDOUT "$out\n";
}

sub quit {
    my($ec,$msg) = @_;
    $ec = 0 unless (defined $_[0]);

    msg("$msg") if (defined $msg);

    exit $ec;
}

sub done {
    # Skipped tests are not in $TOTAL; name them in the summary so that a
    # build that lost an optional library does not look fully tested.
    my $skipped = $SKIPPED ? ", $SKIPPED skipped" : "";

    if ($PASSED != $TOTAL) {
        quit(1, "\n$PASSED/$TOTAL tests passed$skipped.");
    }

    quit(0, "\nAll tests passed ($TOTAL$skipped).");
}
