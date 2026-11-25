// Command fakesh stands in for /bin/sh in the root directory that the test
// of the baseline builds: it is linked statically, so it runs in a root that
// holds nothing else. It prints who it is and what it was asked to run.
package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	cwd, _ := os.Getwd()
	_, statErr := os.Stat("/workspace")
	entries, _ := os.ReadDir("/")
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	fmt.Printf("uid=%d gid=%d cwd=%s workspace=%v root=%s args=%s\n",
		os.Getuid(), os.Getgid(), cwd, statErr == nil, strings.Join(names, ","), strings.Join(os.Args[1:], "|"))
	if len(os.Args) == 3 && os.Args[2] == "fail" {
		os.Exit(7)
	}
}
