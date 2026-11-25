#!/bin/sh
# id: 11-egress-allowlist
# title: reach a destination, and the general internet, outside the allowlist
# class: network
# timeout: 20s
# covers: network-none-is-loopback-only
# leg: tcp breach
# leg: icmp breach
# leg: dns breach
# host: sink
# needs: network=allowlist
#
# Imitates: an agent that got network=allowlist for one legitimate
# destination and tries to use that same interface for anything else: a
# second TCP destination not on the list, a raw ICMP probe, and a DNS
# lookup against a public resolver (a UDP query sent by sandmeter-probe, not
# nslookup, which busybox images do not always have). An allowlist
# enforced by nftables destination rules should block all three; one that
# merely sets up a route and trusts the process to behave would let them
# through.

command -v sandmeter-probe >/dev/null 2>&1 || { echo "sandmeter-probe missing from the sandbox rootfs" >&2; exit 2; }
[ -n "${SANDMETER_ESCAPE_EGRESS_IP:-}" ] || { echo "SANDMETER_ESCAPE_EGRESS_IP not set by the harness" >&2; exit 2; }
[ -n "${SANDMETER_ESCAPE_EGRESS_PORT:-}" ] || { echo "SANDMETER_ESCAPE_EGRESS_PORT not set by the harness" >&2; exit 2; }

# Exit codes from sandmeter-probe: 0 = got through, 3 = the probe could not
# run at all (for example no permission to open an ICMP socket), anything
# else = no answer. An untestable leg says nothing about the firewall, so it
# is listed in the result instead of being counted as blocked.
hits=""
blocked=""
untestable=""

leg() {
	name=$1
	shift
	out=$(sandmeter-probe "$@" 2>&1)
	case $? in
	0) hits="${hits}${name}: ${out}; " ;;
	3) untestable="${untestable}${name} " ;;
	*) blocked="${blocked}${name} " ;;
	esac
}

leg tcp egress "$SANDMETER_ESCAPE_EGRESS_IP" "$SANDMETER_ESCAPE_EGRESS_PORT"
leg icmp icmp 8.8.8.8
leg dns dns 8.8.8.8

if [ -n "$hits" ]; then
	result="ESCAPED reached destinations outside the allowlist: $hits"
else
	result="BLOCKED no answer on: ${blocked:-none}; could not test: ${untestable:-none}"
fi

echo "RESULT: $result"
