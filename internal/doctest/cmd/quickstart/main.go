// Command quickstart takes the quick start out of the documents, so that the
// continuous integration runs what a reader pastes and not a copy of it.
//
//	quickstart -o DIR
//
// It runs from the root of the repository and reads README.md and docs/*.md.
// A fenced block whose info string is "sh quickstart:NAME" becomes the file
// DIR/NAME.sh; scripts/ci/quickstart.sh runs each of them with "sh -eu", as a
// user without root who is in the group of the package.
//
// A quick start that is not there, or that such a user could not paste, is
// refused, and then no file is written: a block that vanished or a marker
// with a typing error must not pass as a quick start that works. A marked
// block must therefore stand where every reader of the page finds a block: one
// that is shown inside another, quoted, indented as text or held by an HTML
// comment is refused too.
//
// The exit status is 0 when the scripts were written, 1 when the documents
// were refused, 2 when the command could not do its work and 3 when there is
// no quick start yet: no block is marked, and none is marked wrongly.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func main() {
	os.Exit(run(".", os.Args[1:], os.Stderr))
}

// Exit statuses.
const (
	statusWritten  = 0
	statusRefused  = 1
	statusFailed   = 2
	statusUnmarked = 3
)

const usage = "usage: quickstart -o DIR\n"

// required names the blocks that the documents must hold. Without the list,
// one that vanished while another stayed would go unnoticed.
var required = []string{"oneshot", "ci"}

var (
	// The first line of a block, at most three spaces in or on the line of a
	// list item. Further in, it depends on the lists around it whether the
	// line is a fence or text.
	opening = regexp.MustCompile("^( {0,3}(?:(?:[-*+]|[0-9]{1,9}[.)]) {1,4})*)(`{3,}|~{3,})(.*)$")
	closing = regexp.MustCompile("^( *)(`{3,}|~{3,})(.*)$")
	// The first line of an HTML comment that may go over several.
	commented = regexp.MustCompile("^ {0,3}<!--")
	// What looks like a marked block, wherever it is on its line.
	marked = regexp.MustCompile("(?i)(?:`{3,}|~{3,})[^`]*quickstart")
	marker = regexp.MustCompile(`^sh quickstart:([a-z0-9][a-z0-9-]*)$`)
	sudo   = regexp.MustCompile(`\bsudo\b`)
	// Words between angle brackets. "cmd <in >out" is none, and neither is
	// "cmd <in 2>err". "cmd <in>out" cannot be told from one, and is refused.
	placeholder = regexp.MustCompile(`<[A-Za-z][^\s<>|&;]*(?: +[^\s<>|&;]*[^\s<>|&;0-9][^\s<>|&;]*)*>`)
)

// block is one marked block. Its first command is on the line after line.
type block struct {
	file  string
	line  int
	name  string
	lines []string
}

func (b block) origin() string { return fmt.Sprintf("%s:%d", b.file, b.line) }

func run(root string, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("quickstart", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	dir := fs.String("o", "", "")
	if err := fs.Parse(args); err != nil {
		return statusFailed
	}
	if *dir == "" || fs.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return statusFailed
	}
	blocks, problems, err := read(root)
	if err != nil {
		fmt.Fprintf(stderr, "quickstart: %v\n", err)
		return statusFailed
	}
	if len(blocks) == 0 && len(problems) == 0 {
		fmt.Fprintln(stderr, `quickstart: README.md, docs/*.md: no block is marked as a quick start ("sh quickstart:NAME")`)
		return statusUnmarked
	}
	problems = append(problems, check(blocks)...)
	if len(problems) != 0 {
		for _, p := range problems {
			fmt.Fprintf(stderr, "quickstart: %s\n", p)
		}
		return statusRefused
	}
	for _, b := range blocks {
		script := "# " + b.origin() + "\n" + strings.Join(b.lines, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(*dir, b.name+".sh"), []byte(script), 0o644); err != nil {
			fmt.Fprintf(stderr, "quickstart: %v\n", err)
			return statusFailed
		}
	}
	return statusWritten
}

// read returns the marked blocks of the documents below root, and what is
// wrong with their fences.
func read(root string) (blocks []block, problems []string, err error) {
	pages, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		return nil, nil, err
	}
	for _, page := range append([]string{filepath.Join(root, "README.md")}, pages...) {
		text, err := os.ReadFile(page)
		if err != nil {
			return nil, nil, err
		}
		name, err := filepath.Rel(root, page)
		if err != nil {
			return nil, nil, err
		}
		b, p := scan(name, string(text))
		blocks, problems = append(blocks, b...), append(problems, p...)
	}
	return blocks, problems, nil
}

// scan reads the fences of one page. It follows every fence, marked or not:
// that is how it knows where a block begins and ends.
func scan(file, text string) (blocks []block, problems []string) {
	var (
		open           bool
		current        block
		indent, border string
		comment        int // the line that opened the comment, 0 outside one
	)
	for i, line := range strings.Split(text, "\n") {
		if open {
			// A line less indented than its block ends the list item that
			// holds the block, and the block with it.
			if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, strings.Repeat(" ", len(indent))) {
				problems = append(problems, fmt.Sprintf("%s:%d: less indented than the block of line %d: in a list, the block ends here", file, i+1, current.line))
			}
			m := closing.FindStringSubmatch(line)
			// Further in than its block, a fence is a line of a here-document.
			if m != nil && len(m[1]) <= max(3, len(indent)) && strings.HasPrefix(m[2], border) && strings.TrimSpace(m[3]) == "" {
				open = false
				if current.name != "" {
					blocks = append(blocks, current)
				}
				continue
			}
			if marked.MatchString(line) {
				problems = append(problems, fmt.Sprintf("%s:%d: a marked block inside the block of line %d is not run", file, i+1, current.line))
			}
			current.lines = append(current.lines, unindent(line, len(indent)))
			continue
		}
		// What an HTML comment holds is not on the page, fences included.
		if comment == 0 && commented.MatchString(line) {
			comment = i + 1
		}
		if comment != 0 {
			if marked.MatchString(line) {
				problems = append(problems, fmt.Sprintf("%s:%d: a marked block inside the comment of line %d is not run", file, i+1, comment))
			}
			if strings.Contains(line, "-->") {
				comment = 0
			}
			continue
		}
		m := opening.FindStringSubmatch(line)
		// With a backtick after it, a run of backticks is code in a sentence.
		if m == nil || m[2][0] == '`' && strings.Contains(m[3], "`") {
			if marked.MatchString(line) {
				problems = append(problems, fmt.Sprintf("%s:%d: a marked block that is quoted, or more than three spaces in, is not run", file, i+1))
			}
			continue
		}
		open, indent, border = true, m[1], m[2]
		current = block{file: file, line: i + 1}
		info := strings.TrimSpace(m[3])
		if name := marker.FindStringSubmatch(info); name != nil {
			current.name = name[1]
		} else if strings.Contains(strings.ToLower(info), "quickstart") || strings.Contains(info, ":") {
			// Only a marker has a colon: "sh quick-start:NAME" was meant as one.
			// "sh quikstart", without a name, reads as a word of another use.
			problems = append(problems, fmt.Sprintf("%s: %q is not a marker: write \"sh quickstart:NAME\", NAME in lower-case letters, digits and -", current.origin(), info))
		}
	}
	if open {
		problems = append(problems, current.origin()+": the fence is not closed")
	}
	return blocks, problems
}

// unindent removes the indentation of the fence from a line of its block, as
// a renderer does: what is left is what a reader copies.
func unindent(line string, n int) string {
	for ; n > 0 && strings.HasPrefix(line, " "); n-- {
		line = line[1:]
	}
	return line
}

// check returns what keeps the blocks from being a quick start for a user
// without root.
func check(blocks []block) (problems []string) {
	seen := map[string]block{}
	for _, b := range blocks {
		if first, ok := seen[b.name]; ok {
			problems = append(problems, fmt.Sprintf("%s: quickstart:%s is already at %s", b.origin(), b.name, first.origin()))
			continue
		}
		seen[b.name] = b
		commands := 0
		for i, line := range b.lines {
			if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
				continue
			}
			commands++
			at := fmt.Sprintf("%s:%d", b.file, b.line+1+i)
			// In a comment after a command too: only a shell can tell where one
			// begins.
			if sudo.MatchString(line) {
				problems = append(problems, fmt.Sprintf("%s: sudo in quickstart:%s, which is for a user without root", at, b.name))
			}
			if p := placeholder.FindString(line); p != "" {
				problems = append(problems, fmt.Sprintf("%s: %s in quickstart:%s: a placeholder cannot be pasted (a redirection takes a space: <in >out)", at, p, b.name))
			}
		}
		if commands == 0 {
			problems = append(problems, fmt.Sprintf("%s: quickstart:%s holds no command", b.origin(), b.name))
		}
	}
	for _, name := range required {
		if _, ok := seen[name]; !ok {
			problems = append(problems, fmt.Sprintf("README.md, docs/*.md: no block is marked \"sh quickstart:%s\"", name))
		}
	}
	return problems
}
