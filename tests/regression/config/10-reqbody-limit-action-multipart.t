{
	type => "config",
	comment => "ProcessPartial + NoFilesLimit inside multi-line form field",
	conf => qq(
		SecRuleEngine On
		SecDebugLog $ENV{DEBUG_LOG}
		SecDebugLogLevel 9
		SecRequestBodyAccess On
		SecRequestBodyLimitAction ProcessPartial
		SecRequestBodyNoFilesLimit 100
		SecRequestBodyLimit 8192
		SecRule REQBODY_ERROR "\@eq 0" "id:'200000',phase:2,t:none,log,msg:'reached phase 2'"
	),
	match_log => {
		error => [ qr/reached phase 2/, 1 ],
	},
	match_response => {
		status => qr/^200$/,
	},
	request => do {
		my $b = "-----------------------------69343412719991675451336310646";
		my $body = "$b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n"
			. join("\r\n", ("xxxxxxxx") x 60) . "\r\n$b--\r\n";
		"POST /test.txt HTTP/1.1\r\n"
			. "Host: $ENV{SERVER_NAME}:$ENV{SERVER_PORT}\r\n"
			. "User-Agent: $ENV{USER_AGENT}\r\n"
			. "Content-Type: multipart/form-data; boundary=" . substr($b, 2) . "\r\n"
			. "Content-Length: " . length($body) . "\r\n\r\n"
			. $body;
	},
},
