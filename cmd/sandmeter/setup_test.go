package main

import "testing"

// With the default directories the mount options of an overlay name 35 image
// layers: a pull refuses more.
func TestPullRefusesImagesThatCannotStart(t *testing.T) {
	t.Setenv("SANDMETER_HOME", "")
	if got := store().Limits.MaxLayers; got != 35 {
		t.Errorf("the pull accepts %d layers, want 35", got)
	}
}
