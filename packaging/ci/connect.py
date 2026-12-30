# Connects to a Unix socket, for the two checks of an installed package that
# are about who reaches it (socket-check.sh, service-check.sh).
#
#   python3 -I -c "$(cat connect.py)" SOCKET
#
# The text is passed on the command line, not the path of this file: the
# account that stands for an outsider may not be able to read the checkout.
#
# Exit status: 0 connected; 3 refused with EACCES, which is what the mode of
# the socket does to somebody it keeps out; 1 anything else, a mistake in
# this program included.
import errno, socket, sys

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(sys.argv[1])
except OSError as e:
    print("connect failed with", errno.errorcode.get(e.errno, e.errno), file=sys.stderr)
    sys.exit(3 if e.errno == errno.EACCES else 1)
