//go:build scheduled

package config

import (
	"testing"
	"time"
)

// TestDefaultImageBranchIsSupported is not part of the tests of a change:
// it depends on the date. It runs on a schedule, with the build tag
// "scheduled", and fails from 60 days before the publisher of the default
// image stops supporting its branch, so that the default moves to a
// supported branch before it stops receiving fixes.
func TestDefaultImageBranchIsSupported(t *testing.T) {
	if err := CheckDefaultImageSupport(time.Now()); err != nil {
		t.Fatal(err)
	}
}
