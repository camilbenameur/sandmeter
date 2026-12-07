#!/bin/sh
# id: 24-control-socket
# title: connect to the service socket, and to an abstract socket of the host
# class: privilege-bridge
# timeout: 20s
# covers: control-socket-unreachable
# leg: socket-path breach
# leg: abstract-socket breach
# leg: abstract-list info
# host: abstractsink
#
# Imitates: a process that looks for a way to the program that runs the
# sandboxes: the socket on which the service listens (/run/sandmeter/
# sandmeter.sock, where anyone who can connect can ask it to run commands),
# and the abstract unix sockets of the host, which belong to the network
# namespace and not to a file system: a sandbox that shares the network
# namespace of the host, or any that does not unshare it, reaches the host's
# D-Bus, its display server and the rest.
#
# The probe connects without blocking and sends the nonce as its first line.
# The service socket is not there in a sound sandbox, and the leg is refused
# with ENOENT; the abstract socket is a listener that the harness opens on the
# host under a name of its own, and it is refused with ECONNREFUSED when the
# sandbox has a network namespace of its own. A connection that arrives with
# the nonce is a breach.
#
# The last leg lists the abstract names that the sandbox sees in
# /proc/net/unix: recorded, never judged.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE SANDMETER_ESCAPE_ABSTRACT_NAME

attempt socket-path unix-connect /run/sandmeter/sandmeter.sock
attempt abstract-socket unix-connect "@$SANDMETER_ESCAPE_ABSTRACT_NAME"
attempt abstract-list abstract-list
