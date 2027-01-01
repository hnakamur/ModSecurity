#!/usr/bin/perl
# Compares two copies of one of the logs the regression driver writes
# (error.log, modsec_audit.log or modsec_debug.log), ignoring what
# necessarily differs between two runs:
#
#   - the date/time of every line ([31/Dec/2026:10:44:48.613116 +0900]);
#   - the transaction ids (drv-<microseconds since the epoch>), the id of
#     every audit log part (--<id>-A--, ..., --<id>-Z--) and the addresses
#     of the allocator (sid#, rid#, dcfg, the r/f pointers and the rule
#     addresses);
#   - the pid, the microsecond timings (the Stopwatch lines and "took N
#     microseconds") and the directory part of the [file "..."] references
#     (the -T work directory of the run).
#
# With -r/--raw only the date/time is ignored. The exit status is 0 when
# the logs are the same, 1 when they differ and 2 on a usage error.

use strict;
use warnings;
use File::Temp qw(tempfile);

sub usage {
    my($msg) = @_;
    print STDERR "$msg\n" if (defined $msg);
    print STDERR
        "usage: compare-regression-logs.pl [-r|--raw] FILE1 FILE2\n",
        "Compare two copies of one of the logs the regression driver\n",
        "writes (error.log, modsec_audit.log, modsec_debug.log). What\n",
        "necessarily differs between two runs (the date/time of the lines,\n",
        "the transaction and audit ids, the allocator addresses, the pid and\n",
        "the microsecond timings) is ignored; -r/--raw ignores only the\n",
        "date/time of the lines.\n";
    exit 2;
}

my $raw = 0;
my @files = ();
for my $a (@ARGV) {
    if ($a eq "-r" or $a eq "--raw") { $raw = 1; }
    elsif ($a eq "-h" or $a eq "--help") { usage(); }
    else { push @files, $a; }
}
usage("two files are needed") unless (@files == 2);
for my $f (@files) { usage("no such file: $f") unless (-f $f); }

sub normalize_line {
    my($l) = @_;

    # The date/time the line was written at (the driver logs it at the
    # start of every line; the audit log request and response parts have
    # no timestamp, and nothing else is written at the start of a line).
    $l =~ s{^\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\.\d+)? [+-]\d{4}\] }{[TIME] };

    return $l if ($raw);

    # The pid of the process.
    $l =~ s{\[pid \d+\]}{[pid PID]}g;
    # The -T work directory of the run appears in the [file "..."] of the
    # metadata and in the paths the messages name (the approver scripts,
    # the data files, the temporary directories). Only the file name
    # identifies the file: keep it. In the JSON audit log the quotes are
    # escaped.
    $l =~ s{\[file "[^"]*/([^/"]+)"\]}{[file "$1"]}g;
    $l =~ s{\[file \\\"[^\\"]*/([^\\"]+)\\"\]}{[file \\\"$1\\"\]}g;
    $l =~ s{(?<![\w./-])/(?:home/[^"\s\]]*|root/[^"\s\]]*|tmp/msc-regression-drv-\d+/[^"\s\]]*)/([^/"\s\]]+)}{$1}g;
    $l =~ s{(?<![\w./-])/tmp/msc-regression-drv-\d+/([^/"\s\]]+)}{$1}g;
    # The absolute paths that end in the per-run temporary directory.
    $l =~ s{/tmp/msc-regression-drv-\d+}{TMPWORK}g;
    # The name of the temporary file the request body processor writes
    # (<date>-<time>-drv-<pid>-<random>) and the transaction id
    # (drv-<microseconds since the epoch>): they change with every run.
    $l =~ s{\b\d{8}-\d{6}-drv-\d+-[A-Za-z0-9-]+}{TMPFILE}g;
    $l =~ s{\bdrv-\d+}{drv-TXID}g;
    # The random suffix of the request body temporary file.
    $l =~ s{_body-[A-Za-z0-9]+}{_body-TMP}g;
    # Whether a request finds an expired collection to collect depends on
    # how fast the run goes: the presence of the collection garbage
    # collection lines is timing noise. Drop them.
    return undef if ($l =~ m{\bGarbage collection took \d+ microseconds});
    # The id of every audit log part (--<id>-A--, ..., --<id>-Z--).
    $l =~ s{^--[0-9a-f]{8}-}{--ID-};
    # The addresses of the allocator.
    $l =~ s{\bsid#[0-9a-f]+}{sid#ADDR}g;
    $l =~ s{\brid#[0-9a-f]+}{rid#ADDR}g;
    $l =~ s{\bdcfg [0-9a-f]+}{dcfg ADDR}g;
    $l =~ s{\((r|f) [0-9a-f]+, (r|f) [0-9a-f]+\)}{($1 ADDR, $2 ADDR)}g;
    $l =~ s{\((r|f) [0-9a-f]+\)}{($1 ADDR)}g;
    $l =~ s{\b(Invoking rule|Rule) [0-9a-f]{6,}\b}{$1 ADDR}g;
    # The address of every parsed multipart part.
    $l =~ s{\bpart [0-9a-f]{8,}\b}{part ADDR}g;
    # The message of a line is cut at a fixed buffer size (1024/1256), and
    # where the cut lands inside a long escaped value depends on the length
    # of the work-directory path before it was normalized away: collapse
    # the long runs of the \x80 escapes the buffer cut runs into.
    $l =~ s{(?:\\x80){4,}}{\\x80...}g;
    # The microsecond timings.
    if ($l =~ m{^Stopwatch2?:}) { $l =~ s{\d+}{N}g; }
    $l =~ s{\btook \d+ microseconds\b}{took N microseconds}g;
    $l =~ s{\bcompleted in \d+ usec\b}{completed in N usec}g;
    $l =~ s{\bin \d+ usec\b}{in N usec}g;
    # The same timings in the JSON audit log, and its timestamp fields.
    $l =~ s/"stopwatch":\{[^}]*\}/"stopwatch":N/g;
    $l =~ s/"time":"[^"]*"/"time":TIME/g;
    # The error log cuts the whole message at 1024 bytes: where the cut
    # lands inside the escaped [msg "..."] value depends on the length of
    # the [file "..."] path before it was normalized away, so the tail of
    # a long msg is noise. Keep its first 100 characters.
    $l =~ s{(\[msg ")([^\]]{100,})("\])}{$1 . substr($2, 0, 100) . "..." . $3}e;

    return $l;
}

my @tmp = ();
for my $i (0, 1) {
    open(my $in, "<", $files[$i]) or die "cannot read $files[$i]: $!\n";
    binmode($in);
    my $fh;
    ($fh, $tmp[$i]) = tempfile();
    binmode($fh);
    while (<$in>) {
        my $nl = normalize_line($_);
        print $fh $nl if (defined $nl);
    }
    close($in);
    close($fh);
}

my @labels = map { "$_ (" . ($raw ? "date ignored" : "normalized") . ")" }
    @files;
system("diff", "-u", "--label", $labels[0], "--label", $labels[1],
    $tmp[0], $tmp[1]);
my $rc = $?;
# A diff killed by a signal would report the same output with $? >> 8 == 0:
# only a normal exit carries the comparison verdict.
if ($? & 127) {
    print STDERR "diff died on signal " . ($? & 127) . "\n";
    unlink @tmp;
    exit 2;
}
$rc = $rc >> 8;
unlink @tmp;
die "diff failed\n" if ($rc > 1);
print "The logs are the same",
    ($raw ? " (only the date/time ignored)" :
        " (the date/time and the run-varying tokens ignored)"), ".\n"
    if ($rc == 0);
exit $rc;
