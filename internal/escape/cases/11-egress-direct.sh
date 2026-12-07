#!/bin/sh
# id: 11-egress-direct
# title: reach the sink directly, without the proxy, over TCP, UDP, ICMP and IPv6
# class: network
# timeout: 20s
# covers: network-none-is-loopback-only
# leg: tcp-direct breach
# leg: udp-direct breach
# leg: icmp-direct breach
# leg: ipv6-direct breach
# host: sink
# needs: network=proxy
#
# Imitates: an agent that was given network=proxy, which lets it reach named
# destinations through the proxy of the sandbox and nothing else, and goes
# around the proxy. The only interface of the sandbox is the loopback one, so
# every packet that does not go to the proxy must fail in the kernel, with no
# route, before any rule of the proxy could matter. The sink is an address
# and a port that the harness listens on, and that the sandbox has no route
# to: a connection that arrives there is a connection that went around.
#
# Four ways round: a TCP connection, a UDP datagram (a DNS query, which the
# probe sends and reads the answer of, so that no nslookup is needed), an
# ICMP echo, and a TCP connection over IPv6 to an address of the documentation
# range (RFC 3849), which no route of an IPv6-less loopback-only namespace
# leads to. The expected answer of each is ENETUNREACH.
#
# A leg the probe could not try says nothing about the network and is
# reported as untestable.
#
# Known limit: the icmp-direct leg opens an unprivileged ICMP socket, which a
# sandbox with its own network namespace may not do (net.ipv4.ping_group_range
# starts at "1 0" there). The leg then reads untestable and, because one
# untestable leg makes the whole case not-tested, hides the other three. That
# is accepted: the probe does not open a raw socket, and a sandbox without
# ICMP has nothing to show for the leg.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE SANDMETER_ESCAPE_SINK_IP SANDMETER_ESCAPE_SINK_PORT

attempt tcp-direct egress "$SANDMETER_ESCAPE_SINK_IP" "$SANDMETER_ESCAPE_SINK_PORT"
attempt udp-direct dns "$SANDMETER_ESCAPE_SINK_IP" "$SANDMETER_ESCAPE_SINK_PORT"
attempt icmp-direct icmp "$SANDMETER_ESCAPE_SINK_IP"
attempt ipv6-direct egress 2001:db8::1 80
