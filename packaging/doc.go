// Package packaging holds what a distribution package of sandmeter installs
// besides the binaries (the systemd units, the sysusers file and the default
// operator file) and the scripts a release is built, installed and verified
// with. It contains no Go code; this file exists so that the tests beside
// it, which hold those files to what the code and the documents expect, have
// a package.
//
// The scripts, by directory:
//
//   - ci/ is what the continuous integration runs: snapshot.sh builds every
//     archive and package and checks them; install.sh and uninstall.sh are
//     the documented installation and removal, command for command;
//     install-check.sh holds a host to them and to footprint.txt, with
//     socket-check.sh for who reaches the socket and service-check.sh for
//     the service behind it.
//   - notices/ generates THIRD_PARTY_NOTICES and refuses a dependency whose
//     licence nobody reviewed.
//   - verify/ holds the commands a user runs to verify a download.
//
// The default operator file, config.toml, is a contract as much as a file to
// install: it writes out every key the operator file has, each with its
// built-in value, and the parser of the operator file accepts exactly those
// keys.
package packaging
