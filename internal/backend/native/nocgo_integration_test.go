//go:build integration && linux && !cgo

package native_test

// cgoBuild says that this test binary was built with cgo, where Go cannot
// change the credentials of every thread and the backend refuses to run.
const cgoBuild = false
