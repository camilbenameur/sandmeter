package policy

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The range of each limit, for a policy and for a ceiling alike. A value
// outside its range is refused where the file is read and again by Within:
// nothing that passes them is refused later by the kernel interface that
// takes the limit, and nothing that passes them is so large that it stops
// being a limit.
const (
	// MaxCPUCores is the largest value of limits.cpu, in cores. The smallest
	// is one thousandth of a core, the unit a policy in force holds the
	// limit in (see NormalLimits).
	MaxCPUCores = 1024
	// MinMemory and MaxMemory bound limits.memory, in bytes: 4 MiB, under
	// which no command starts, and 1 PiB.
	MinMemory int64 = 4 << 20
	MaxMemory int64 = 1 << 50
	// MaxPIDs is the largest value of limits.pids: the largest number of
	// tasks a Linux kernel can be configured for. The smallest is 1.
	MaxPIDs int64 = 4194304
	// MaxWall is the largest value of limits.wall: seven days. Any positive
	// duration under it is accepted.
	MaxWall = 168 * time.Hour
	// MinDisk and MaxDisk bound limits.disk, in bytes: 1 MiB and 1 PiB.
	MinDisk int64 = 1 << 20
	MaxDisk int64 = 1 << 50
)

// MaxFileBytes is the largest policy file Parse reads, and the largest
// operator file ParseCeiling reads. The policy in force is embedded in the
// signed record of every command: a file that could be megabytes long would
// make every record megabytes long.
const MaxFileBytes = 256 << 10

// sizeUnits is the list an error shows.
const sizeUnits = "B, K, KB, KiB, M, MB, MiB, G, GB, GiB, T, TB, TiB"

// ParseBytes parses a size: a whole number of bytes, or a whole number
// followed by a unit, as in "512MiB", "64M" or "2 GB". The units are B, and
// K, M, G, T alone or followed by B or iB, in any letter case. KiB, MiB, GiB
// and TiB are powers of 1024; KB, MB, GB and TB are powers of 1000; a letter
// alone is binary, like the form with iB.
//
// A fraction, a sign and a size that does not fit in 63 bits are errors.
// Zero parses: whether zero is acceptable is for the caller to say. Every
// error quotes the input as it was written and lists the units.
func ParseBytes(s string) (int64, error) {
	t := strings.TrimSpace(s)
	i := 0
	for i < len(t) && t[i] >= '0' && t[i] <= '9' {
		i++
	}
	mult, known := sizeUnit(strings.TrimSpace(t[i:]))
	if i == 0 || !known {
		return 0, fmt.Errorf("size %s is not a whole number followed by an optional unit (%s, in any letter case; K, M, G and T alone are binary)", quote(s), sizeUnits)
	}
	n, err := strconv.ParseUint(t[:i], 10, 64)
	if err != nil || n > uint64(math.MaxInt64)/uint64(mult) {
		return 0, fmt.Errorf("size %s is too large: a size is at most %d bytes (units: %s)", quote(s), int64(math.MaxInt64), sizeUnits)
	}
	return int64(n) * mult, nil
}

func sizeUnit(unit string) (int64, bool) {
	// Only the letters of ASCII are folded: strings.ToLower would also turn
	// the Kelvin sign into a k.
	lower := []byte(unit)
	for i, c := range lower {
		if c >= 'A' && c <= 'Z' {
			lower[i] = c + 'a' - 'A'
		}
	}
	switch string(lower) {
	case "", "b":
		return 1, true
	case "k", "kib":
		return 1 << 10, true
	case "m", "mib":
		return 1 << 20, true
	case "g", "gib":
		return 1 << 30, true
	case "t", "tib":
		return 1 << 40, true
	case "kb":
		return 1e3, true
	case "mb":
		return 1e6, true
	case "gb":
		return 1e9, true
	case "tb":
		return 1e12, true
	}
	return 0, false
}

// ParseDuration parses a duration as limits.wall writes it: a sequence of
// decimal numbers, each with a unit, as in "90s", "10m", "1h30m" or "1.5h".
// The units are ns, us, ms, s, m and h. A sign is an error, and so is a
// number without a unit. Zero parses: whether zero is acceptable is for the
// caller to say. Every error quotes the input as it was written and lists
// the units.
func ParseDuration(s string) (time.Duration, error) {
	bad := func() (time.Duration, error) {
		return 0, fmt.Errorf("duration %s is not a number with a unit, such as \"90s\", \"10m\" or \"1h30m\" (units: ns, us, ms, s, m, h)", quote(s))
	}
	if s == "" || s[0] == '+' || s[0] == '-' {
		return bad()
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return bad()
	}
	return d, nil
}

// cpuMillis converts a positive, finite number of cores to thousandths of a
// core, rounding down: the limit in force is never above the one written.
//
// The conversion goes through the shortest decimal text of the number, which
// is what the file said, and not through a multiplication: 0.57 times 1000
// is 569.99... in binary floating point, and a file that says 0.57 means
// 570.
func cpuMillis(v float64) (int64, error) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, errors.New("not a positive finite number")
	}
	whole, frac, _ := strings.Cut(strconv.FormatFloat(v, 'f', -1, 64), ".")
	if len(whole) > 15 {
		return 0, errors.New("too large")
	}
	for len(frac) < 3 {
		frac += "0"
	}
	n, err := strconv.ParseInt(whole+frac[:3], 10, 64)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// quote returns s as a quoted Go string for an error message, cut when it
// is long: a message never carries more than a line of what a file said, and
// a control character in it is shown, not printed.
func quote(s string) string {
	const most = 80
	if len(s) <= most {
		return strconv.Quote(s)
	}
	cut := most
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strconv.Quote(s[:cut]) + fmt.Sprintf("... (%d bytes)", len(s))
}
