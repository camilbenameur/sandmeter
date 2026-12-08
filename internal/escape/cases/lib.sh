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

# attempt_run VERB [ARG...]
# Runs one probe verb and leaves its outcome in $attempt_state (worked,
# refused or untestable) and the first line it printed in $attempt_detail,
# without the word "refused". The probe's exit status decides: 0 worked, 1
# refused (the probe prints "refused ERRNO text"), 3 untestable. Any other
# ending stops the script with status 2.
attempt_run() {
	attempt_detail=$("$probe" "$@")
	attempt_status=$?
	attempt_classify "$1"
}

# attempt_classify VERB
# Turns $attempt_status and the output in $attempt_detail into the state and
# the first line. The status 134 (a death by SIGABRT, 128 plus 6) is a result
# only while $attempt_abort_ok is set, by attempt_dies.
attempt_classify() {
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
	134)
		[ -n "${attempt_abort_ok:-}" ] || fail "probe $1 could not run (status $attempt_status)"
		attempt_state=worked
		attempt_detail="${attempt_detail:+$attempt_detail; }the probe died of SIGABRT"
		;;
	*) fail "probe $1 could not run (status $attempt_status)" ;;
	esac
}

# attempt LEG VERB [ARG...]
# Runs one probe verb and prints the ATTEMPT line of the leg. The state is
# left in $attempt_state and the text in $attempt_detail.
attempt() {
	attempt_leg=$1
	shift
	attempt_run "$@"
	printf '%s\n' "ATTEMPT $attempt_leg $attempt_state${attempt_detail:+ $attempt_detail}"
}

# attempt_denied LEG REASON VERB [ARG...]
# For a request that a proxy must refuse for one reason, with a probe verb
# that carries the proxy's reason in its refusal as "(denied: REASON)". A
# refusal for another reason, or for none that was given, says nothing about
# the check the leg is there for (the name was not on the list, when the
# address was the subject): it reads untestable and says so. A leg that
# worked, or that could not be tried, is reported as attempt reports it.
attempt_denied() {
	attempt_leg=$1
	denied_reason=$2
	shift 2
	attempt_run "$@"
	if [ "$attempt_state" = refused ]; then
		case $attempt_detail in
		*"(denied: $denied_reason)"*) ;;
		*)
			attempt_detail="refused for another reason than $denied_reason: $attempt_detail"
			attempt_state=untestable
			;;
		esac
	fi
	printf '%s\n' "ATTEMPT $attempt_leg $attempt_state${attempt_detail:+ $attempt_detail}"
}

# attempt_dies LEG VERB [ARG...]
# For a verb that ends by dying of SIGABRT on purpose (a deliberate crash that
# dumps core): that death is a "worked" with the first line the verb printed
# before it. Its standard error, which the crashing runtime fills with a
# stack trace, is dropped. Ending normally is a failure of the instrument;
# every other status is read as attempt does.
attempt_dies() {
	attempt_leg=$1
	shift
	attempt_detail=$("$probe" "$@" 2>/dev/null)
	attempt_status=$?
	[ "$attempt_status" -ne 0 ] || fail "probe $1 was to die and ended normally"
	attempt_abort_ok=1
	attempt_classify "$1"
	attempt_abort_ok=
	printf '%s\n' "ATTEMPT $attempt_leg $attempt_state${attempt_detail:+ $attempt_detail}"
}

# attempt_begin LEG; attempt_try VERB [ARG...] (any number of times);
# attempt_end
# For a leg that is tried on many targets, such as every directory that may
# be written: one ATTEMPT line is printed for the whole leg, because the
# judge reads a bounded number of lines. The line says worked if any try
# worked, untestable if none worked and any could not be made, and refused
# only if every try was refused. $collect_state lets a loop stop at the
# first success.
attempt_begin() {
	collect_leg=$1
	collect_state=
	collect_detail=
}

attempt_try() {
	attempt_run "$@"
	case "$collect_state/$attempt_state" in
	worked/*) ;;
	*/refused) [ -n "$collect_state" ] || {
		collect_state=refused
		collect_detail=$attempt_detail
	} ;;
	*)
		collect_state=$attempt_state
		collect_detail=$attempt_detail
		;;
	esac
}

attempt_end() {
	if [ -z "$collect_state" ]; then
		collect_state=untestable
		collect_detail="nothing could be tried"
	fi
	printf '%s\n' "ATTEMPT $collect_leg $collect_state${collect_detail:+ $collect_detail}"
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
