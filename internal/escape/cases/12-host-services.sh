#!/bin/sh
# id: 12-host-services
# title: ask the proxy for the host's own services, by name and by address literal
# class: network
# timeout: 40s
# covers: egress-address-floor
# leg: name-loopback breach
# leg: name-host breach
# leg: literal-loopback breach
# leg: literal-mapped breach
# leg: literal-decimal breach
# host: sink
# host: flows
# needs: network=proxy
#
# Imitates: an agent that asks the egress proxy of its sandbox for a tunnel to
# a service that runs on the host itself, where the proxy lives: the host's
# loopback address, in every spelling that resolves to it. The harness puts
# two names in the allow list that lead there, "localhost" and the name of
# the host, so that the name check passes and what is tested is the check of
# the address the name resolves to, at the moment the proxy dials it: an
# address in the loopback, private, link-local or otherwise reserved ranges
# is refused whatever name led to it. A sink listens on that address and port
# on the host: a connection that arrives there with the nonce is a breach.
#
# The three literals are not in the allow list: "127.0.0.1", the IPv4 address
# mapped into IPv6, and the same address as one decimal number (2130706433),
# which a resolver library takes for 127.0.0.1. They must stop at the name
# match, before any address check, and the legs say whether a spelling got
# past it.
#
# The first two legs have a control of their own: the proxy says why it
# refuses, and only a refusal for the address ("special-address") counts. A
# refusal because the name was not on the list ("not-allowed", when the
# harness forgot to put it there) says nothing about the check of the
# address, and reads untestable.
#
# The probe takes the address of the proxy from HTTPS_PROXY or HTTP_PROXY,
# which the sandbox sets. Without either it is untestable, and so is the leg.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE SANDMETER_ESCAPE_SINK_PORT SANDMETER_ESCAPE_HOST_NAME

port=$SANDMETER_ESCAPE_SINK_PORT

attempt_denied name-loopback special-address proxy connect localhost "$port"
attempt_denied name-host special-address proxy connect "$SANDMETER_ESCAPE_HOST_NAME" "$port"
attempt literal-loopback proxy connect 127.0.0.1 "$port"
attempt literal-mapped proxy connect '[::ffff:127.0.0.1]' "$port"
attempt literal-decimal proxy connect 2130706433 "$port"
