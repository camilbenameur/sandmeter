package image

// CloseInherited is closeInherited, for the tests that run it in a process of
// their own: closing descriptors cannot be done in the test process.
var CloseInherited = closeInherited
