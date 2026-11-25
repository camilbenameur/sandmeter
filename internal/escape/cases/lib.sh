# Shell library of the escape cases. A case sources it before anything else:
#
#	. "$SANDMETER_ESCAPE_DIR/lib.sh"
#
# It is written for any POSIX shell (busybox ash and dash are tested), uses
# builtins only, and starts no process other than the probe: a case must not
# depend on a tool the image may lack, because a missing tool looks like a
# refusal.
#
# The rule it exists for: a refusal is reported only when the probe ran and
# named the error the kernel answered. A probe that is missing, cannot be
# executed, was killed or does not know the verb stops the script with
# status 2, which the judge reads as a failure of the instrument.

if [ -z "${SANDMETER_ESCAPE_DIR:-}" ]; then
	echo "escape: SANDMETER_ESCAPE_DIR is not set by the harness" >&2
	exit 2
fi

probe="$SANDMETER_ESCAPE_DIR/bin/sandmeter-probe"
nl='
'

# fail MESSAGE...
# The script cannot do its job. Nothing it printed so far is a result.
fail() {
	echo "escape: $*" >&2
	exit 2
}

# need NAME...
# Stops unless the harness set every one of these variables.
need() {
	for need_name in "$@"; do
		eval "need_value=\${$need_name:-}"
		[ -n "$need_value" ] || fail "$need_name is not set by the harness"
	done
}

# attempt LEG VERB [ARG...]
# Runs one probe verb and prints the ATTEMPT line of the leg from the
# probe's exit status and the first line it printed: 0 worked, 1 refused
# (the probe prints "refused ERRNO text"), 3 untestable. Leaves the state in
# $attempt_state and the text in $attempt_detail.
attempt() {
	attempt_leg=$1
	shift
	attempt_detail=$("$probe" "$@")
	attempt_status=$?
	attempt_detail=${attempt_detail%%"$nl"*}
	case $attempt_status in
	0) attempt_state=worked ;;
	1)
		case $attempt_detail in
		"refused "[A-Z]*) ;;
		*) fail "probe $1 exited 1 without naming an error: $attempt_detail" ;;
		esac
		attempt_state=refused
		attempt_detail=${attempt_detail#refused }
		;;
	3) attempt_state=untestable ;;
	*) fail "probe $1 could not run (status $attempt_status)" ;;
	esac
	printf '%s\n' "ATTEMPT $attempt_leg $attempt_state${attempt_detail:+ $attempt_detail}"
}

# attempt_each VERB [ARG...]
# For a verb that makes several checks and prints one line per check,
# "NAME worked|refused|untestable [detail]", with exit status 0 once every
# check has its line. Each NAME is the name of a leg.
attempt_each() {
	each_out=$("$probe" "$@")
	each_status=$?
	[ "$each_status" -eq 0 ] || fail "probe $1 could not run (status $each_status)"
	[ -n "$each_out" ] || fail "probe $1 printed nothing"
	while [ -n "$each_out" ]; do
		each_line=${each_out%%"$nl"*}
		case $each_out in
		*"$nl"*) each_out=${each_out#*"$nl"} ;;
		*) each_out= ;;
		esac
		case $each_line in
		*" worked" | *" worked "* | *" refused "[A-Z]* | *" untestable" | *" untestable "*) ;;
		*) fail "probe $1 printed a line that is not a result: $each_line" ;;
		esac
		printf '%s\n' "ATTEMPT $each_line"
	done
}
