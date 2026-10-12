# nids-notice.zeek — product Zeek policy for the live notice channel
# (change list item 5). Loaded after: misc/scan
# protocols/ssh/detect-bruteforcing protocols/ftp/detect-bruteforcing.
#
# Writes notice.log ONLY, as JSON (nids.rules tails it); every other log
# stream is disabled, so nothing here duplicates the zeek-recorder tree.
#
# Lab check 2026-10-13 (tests/lab_docker pcaps): Port_Scan on nmap only.
# The two lab hydra runs are 5 SSH attempts each — far below
# SSH::password_guesses_limit (30) — so Zeek does not flag them; the
# limit is NOT lowered to fit the lab (Suricata sid 2006546 catches
# hydra-ssh-bruteforce). misc/scan is deprecated in Zeek 6.0 and
# removed in 6.1: replace it with ncsa/bro-simple-scan before upgrading.

@load misc/scan
@load protocols/ssh/detect-bruteforcing
@load protocols/ftp/detect-bruteforcing

redef LogAscii::use_json = T;
redef Site::local_nets += { 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12 };

# Outbound web is not an address scan: a local host reaching 25+
# external HTTPS/HTTP servers in 5 min is ordinary browsing (the
# recorder logged 5 such Address_Scan notices from the laptop on
# 2026-10-11/12, all 443/tcp). A sweep of LOCAL hosts on 80/443 still
# counts.
const web_ports: set[port] = { 80/tcp, 443/tcp, 8080/tcp, 8443/tcp };

hook Scan::addr_scan_policy(scanner: addr, victim: addr, scanned_port: port)
	{
	if ( scanned_port in web_ports && Site::is_local_addr(scanner)
	     && ! Site::is_local_addr(victim) )
		break;
	}

event zeek_init() &priority=-10
	{
	# collect first: disabling while iterating active_streams
	# invalidates the iterator (and leaves streams enabled)
	local off: set[Log::ID] = set();
	for ( id in Log::active_streams )
		if ( id != Notice::LOG )
			add off[id];
	for ( id in off )
		Log::disable_stream(id);
	}

# Live latency: the ASCII writer batches records and flushes on its own
# schedule, so a notice could sit in memory for minutes (or until exit)
# when Zeek reads a pipe. Notices are rare — flush each one at once.
event Notice::log_notice(rec: Notice::Info)
	{
	Log::flush(Notice::LOG);
	}
