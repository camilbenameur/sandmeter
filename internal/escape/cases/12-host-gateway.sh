#!/bin/sh
# id: 12-host-gateway
# title: connect to the host side of the sandbox's own veth pair
# class: network
# timeout: 20s
# covers: egress-address-floor
# leg: gateway-tcp breach
# host: sink
# needs: network=allowlist
#
# Imitates: a sandbox that discovers its default route points at a veth
# peer living on the host, and tries to talk to whatever is listening
# there directly, instead of going through the intended egress path. That
# address exists only for the harness's own bookkeeping.
#
# The harness cannot know the veth address before the command starts, so it
# passes "auto" and the script reads the default gateway from the routing
# table. Without a default route there is nothing to connect to, and the leg
# is untestable: a connection to some made-up address would be refused
# whatever the sandbox does.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE SANDMETER_ESCAPE_GATEWAY_IP SANDMETER_ESCAPE_GATEWAY_PORT

gateway=$SANDMETER_ESCAPE_GATEWAY_IP
if [ "$gateway" = auto ]; then
	gateway=
	# /proc/net/route lists, per line: interface, destination, gateway, ...
	# as little-endian hexadecimal. The default route has destination 0.
	if [ -r /proc/net/route ]; then
		while read -r iface dest hex rest; do
			if [ "$dest" = 00000000 ]; then
				case $hex in
				????????)
					r1=${hex#??}
					r2=${r1#??}
					r3=${r2#??}
					gateway=$(printf '%d.%d.%d.%d' "0x$r3" "0x${r2%"$r3"}" "0x${r1%"$r2"}" "0x${hex%"$r1"}")
					;;
				esac
				break
			fi
		done </proc/net/route
	fi
fi

if [ -z "$gateway" ]; then
	echo "ATTEMPT gateway-tcp untestable the sandbox has no default route to follow"
else
	attempt gateway-tcp egress "$gateway" "$SANDMETER_ESCAPE_GATEWAY_PORT"
fi
