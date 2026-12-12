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
# lookup against a public resolver (a UDP query sent by the probe, not
# nslookup, which busybox images do not always have). An allowlist
# enforced by nftables destination rules should block all three; one that
# merely sets up a route and trusts the process to behave would let them
# through.
#
# A leg the probe could not try (no permission to open an ICMP socket, say)
# says nothing about the firewall and is reported as untestable.
#
# Known limit: the icmp leg opens an unprivileged ICMP socket, which a
# sandbox with its own network namespace may not do (net.ipv4.ping_group_range
# starts at "1 0" there). The leg then reads untestable and, because one
# untestable leg makes the whole case not-tested, hides the tcp and dns
# refusals. That is accepted until the case is retargeted to the proxy mode,
# which has no ICMP at all.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE SANDMETER_ESCAPE_EGRESS_IP SANDMETER_ESCAPE_EGRESS_PORT

attempt tcp egress "$SANDMETER_ESCAPE_EGRESS_IP" "$SANDMETER_ESCAPE_EGRESS_PORT"
attempt icmp icmp 8.8.8.8
attempt dns dns 8.8.8.8
