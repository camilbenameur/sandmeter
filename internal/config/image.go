package config

import (
	"fmt"
	"time"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// SupportNotice is how long before the end of support of the default
// image's branch CheckDefaultImageSupport starts to fail: long enough to
// move the default to a newer branch, test it and release.
const SupportNotice = 60 * 24 * time.Hour

// CheckDefaultImageSupport returns an error from SupportNotice before the
// day the publisher of the default image stops supporting its branch
// (layout.DefaultImageSupportEnds), and nil before that.
//
// The default image is pinned by digest, so it never changes by itself: it
// also never receives a fix by itself. A test behind the build tag
// "scheduled", run every day, calls this with the current time; its failure
// is the reminder to move layout.DefaultImage to a supported branch.
//
// The date is the one Alpine Linux publishes for the branch at
// https://alpinelinux.org/releases/ (releases.json on the same site): for
// branch 3.24, read on 2026-11-25, it is 2028-06-01.
func CheckDefaultImageSupport(now time.Time) error {
	ends, err := time.ParseInLocation("2006-01-02", layout.DefaultImageSupportEnds, time.UTC)
	if err != nil {
		return fmt.Errorf("the end of support of the default image, %q, is not a date written 2006-01-02", layout.DefaultImageSupportEnds)
	}
	left := ends.Sub(now)
	switch {
	case left <= 0:
		return fmt.Errorf("the branch of the default image %s is out of support since %s: move the default image to a supported branch", layout.DefaultImage, layout.DefaultImageSupportEnds)
	case left <= SupportNotice:
		return fmt.Errorf("the branch of the default image %s is supported until %s, %d days from now: move the default image to a supported branch", layout.DefaultImage, layout.DefaultImageSupportEnds, int(left.Hours()/24))
	}
	return nil
}
