package config

import (
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// TestDefaultImageSupportCheck injects the date: the check is quiet until
// 60 days before the end of support, and fails from then on.
func TestDefaultImageSupportCheck(t *testing.T) {
	ends, err := time.ParseInLocation("2006-01-02", layout.DefaultImageSupportEnds, time.UTC)
	if err != nil {
		t.Fatalf("layout.DefaultImageSupportEnds = %q: %v", layout.DefaultImageSupportEnds, err)
	}
	day := 24 * time.Hour
	for _, tc := range []struct {
		name string
		now  time.Time
		want string // part of the error; empty when the check passes
	}{
		{"two years before", ends.Add(-730 * day), ""},
		{"61 days before", ends.Add(-61 * day), ""},
		{"60 days and a second before", ends.Add(-60*day - time.Second), ""},
		{"60 days before", ends.Add(-60 * day), "60 days from now"},
		{"59 days before", ends.Add(-59 * day), "59 days from now"},
		{"the day before", ends.Add(-day), "1 days from now"},
		{"the day itself", ends, "out of support since " + layout.DefaultImageSupportEnds},
		{"a year after", ends.Add(365 * day), "out of support since"},
	} {
		err := CheckDefaultImageSupport(tc.now)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "move the default image to a supported branch")):
			t.Errorf("%s: %v; want an error that says %q and what to do", tc.name, err, tc.want)
		}
	}
}

// TestDefaultImageIsPinned: the default is one image, not whatever a tag
// points to on the day of a pull.
func TestDefaultImageIsPinned(t *testing.T) {
	if err := checkPinned(layout.DefaultImage); err != nil {
		t.Errorf("layout.DefaultImage = %q %v", layout.DefaultImage, err)
	}
	if Builtin().Images.Default != layout.DefaultImage {
		t.Errorf("the built-in configuration names %q", Builtin().Images.Default)
	}
}
