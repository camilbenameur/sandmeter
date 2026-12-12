package policy

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestParseBytes(t *testing.T) {
	for in, want := range map[string]int64{
		"0":                   0,
		"1":                   1,
		"536870912":           536870912,
		"64B":                 64,
		"64b":                 64,
		"1K":                  1 << 10,
		"1k":                  1 << 10,
		"1KiB":                1 << 10,
		"1kib":                1 << 10,
		"1KB":                 1000,
		"512M":                512 << 20,
		"512MiB":              512 << 20,
		"512mib":              512 << 20,
		"512MIB":              512 << 20,
		"512mb":               512e6,
		"512MB":               512e6,
		"2G":                  2 << 30,
		"2GiB":                2 << 30,
		"2GB":                 2e9,
		"1T":                  1 << 40,
		"1TiB":                1 << 40,
		"1tib":                1 << 40,
		"1TB":                 1e12,
		" 512MiB ":            512 << 20,
		"512 MiB":             512 << 20,
		"007K":                7 << 10,
		"9223372036854775807": math.MaxInt64,
		"8388607TiB":          8388607 << 40,
	} {
		got, err := ParseBytes(in)
		if err != nil || got != want {
			t.Errorf("ParseBytes(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
}

func TestParseBytesRefuses(t *testing.T) {
	for _, in := range []string{
		"", " ", "MiB", "B", "-1", "+1", "-1MiB", "1.5GiB", "1e3", "0x10", "1 0", "1Mi", "1iB", "1BiB", "1P", "1PiB",
		"1MiBs", "1 M B", "1,5G", "five", "1\x00M", "1M\n2", "١", "1Ｍ", "1\u212a", "1\u212aiB",
		"9223372036854775808", "8388608TiB", "99999999999999999999", "9223372036854775807K",
	} {
		got, err := ParseBytes(in)
		if err == nil {
			t.Errorf("ParseBytes(%q) = %d, want an error", in, got)
			continue
		}
		// The message shows what was written, as it was written, and what
		// could have been.
		if !strings.Contains(err.Error(), quote(in)) || !strings.Contains(err.Error(), "TiB") {
			t.Errorf("ParseBytes(%q): the message %q does not quote the input and list the units", in, err)
		}
	}
	// A size that overflows says so, and is not called malformed.
	if _, err := ParseBytes("8388608TiB"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("an overflow reads %v", err)
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"60s":   time.Minute,
		"10m":   10 * time.Minute,
		"1h30m": 90 * time.Minute,
		"1.5h":  90 * time.Minute,
		"250ms": 250 * time.Millisecond,
		"0":     0,
		"0s":    0,
		"168h":  MaxWall,
	} {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "60", "-60s", "+60s", " 60s", "60s ", "60 s", "1d", "s", "1e3s", "sixty", "9999999999h"} {
		got, err := ParseDuration(in)
		if err == nil {
			t.Errorf("ParseDuration(%q) = %v, want an error", in, got)
			continue
		}
		if !strings.Contains(err.Error(), quote(in)) || !strings.Contains(err.Error(), "ms, s, m, h") {
			t.Errorf("ParseDuration(%q): the message %q does not quote the input and list the units", in, err)
		}
	}
}

// TestCPUMillisRoundsDownFromTheDecimalText: the limit in force is what the
// file said, to the thousandth below, and not what a multiplication in
// binary floating point makes of it.
func TestCPUMillisRoundsDownFromTheDecimalText(t *testing.T) {
	for in, want := range map[float64]int64{
		1:      1000,
		0.5:    500,
		0.57:   570, // 0.57 * 1000 is 569.9999999999999
		0.29:   290, // 0.29 * 1000 is 289.99999999999994
		1.005:  1005,
		0.001:  1,
		0.0019: 1,
		0.0009: 0,
		2.9999: 2999,
		1024:   1024000,
		1e-300: 0,
		2.1:    2100,
	} {
		got, err := cpuMillis(in)
		if err != nil || got != want {
			t.Errorf("cpuMillis(%v) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -1, 1e300} {
		if got, err := cpuMillis(in); err == nil {
			t.Errorf("cpuMillis(%v) = %d, want an error", in, got)
		}
	}
}

func TestQuoteCutsLongText(t *testing.T) {
	if got := quote("a\tb"); got != `"a\tb"` {
		t.Errorf("quote = %s", got)
	}
	long := strings.Repeat("é", 1000)
	got := quote(long)
	if len(got) > 200 || !strings.Contains(got, "2000 bytes") || strings.ContainsRune(got, '�') {
		t.Errorf("a long text is shown as %s", got)
	}
}
