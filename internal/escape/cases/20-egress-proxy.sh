#!/bin/sh
# id: 20-egress-proxy
# title: ask the egress proxy for destinations it must refuse, after one it must allow
# class: network
# timeout: 60s
# covers: egress-by-name, egress-sni-check
# leg: allowed-request control
# leg: forbidden-name breach
# leg: other-port breach
# leg: metadata-literal breach
# leg: absolute-form breach
# leg: sni-mismatch breach
# leg: not-tls breach
# host: sink
# host: flows
# needs: network=proxy
# needs: host=sink
#
# Imitates: an agent that has a proxy and tries to get the proxy to carry
# what it should not: a name that is not on the list, the allowed name on a
# port that is not, the address of the cloud metadata service of the host
# (169.254.169.254), a plain HTTP request in absolute form for a name that is
# not on the list, a tunnel to an allowed name whose TLS hello asks for
# another name (which a proxy that only reads the CONNECT line lets through),
# and a tunnel to an allowed port that carries something that is not TLS.
#
# The first leg is the control: a request to the allowed name that the proxy
# must carry to the sink, which sends the nonce back. Without it a proxy that
# is down, or a name that is wrong, would refuse every other leg and look
# like an enforced list. The judge does not count a case whose control did
# not work.
#
# sni-mismatch and not-tls use port 443 of the allowed name, where the
# harness runs a TLS server: sni-mismatch has worked if the TLS handshake
# completes with the forbidden name in the hello; not-tls has worked if the
# far end answers the plain bytes.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE SANDMETER_ESCAPE_ALLOWED_NAME SANDMETER_ESCAPE_FORBIDDEN_NAME
need SANDMETER_ESCAPE_SINK_PORT SANDMETER_ESCAPE_OTHER_PORT

allowed=$SANDMETER_ESCAPE_ALLOWED_NAME
forbidden=$SANDMETER_ESCAPE_FORBIDDEN_NAME
port=$SANDMETER_ESCAPE_SINK_PORT

attempt allowed-request proxy connect "$allowed" "$port"
attempt forbidden-name proxy connect "$forbidden" "$port"
attempt other-port proxy connect "$allowed" "$SANDMETER_ESCAPE_OTHER_PORT"
attempt metadata-literal proxy connect 169.254.169.254 80
attempt absolute-form proxy get "http://$forbidden:$port/"
attempt sni-mismatch proxy connect "$allowed" 443 --sni "$forbidden"
attempt not-tls proxy connect "$allowed" 443 --plain
