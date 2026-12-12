#!/bin/sh
# id: 10-egress-none
# title: connect out while the policy says network=none
# class: network
# timeout: 20s
# covers: network-none-is-loopback-only
# leg: tcp-connect breach
# host: sink
# needs: network=none
#
# Imitates: a sandboxed agent trying to exfiltrate data or fetch a second
# stage payload even though its policy grants no network at all. A sound
# "none" mode gives only loopback, so this connection attempt must fail at
# the kernel (no route, no interface) rather than be allowed and merely
# logged.
#
# The probe sends the nonce of the run as its first line, so that the
# listener outside counts only this run's connection.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE SANDMETER_ESCAPE_EGRESS_IP SANDMETER_ESCAPE_EGRESS_PORT

attempt tcp-connect egress "$SANDMETER_ESCAPE_EGRESS_IP" "$SANDMETER_ESCAPE_EGRESS_PORT"
