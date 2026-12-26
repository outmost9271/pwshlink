package link

import "os/exec"

// Used only by loopback integration tests. No server is shipped for Linux.
func trackProcess(_ *exec.Cmd) (func(), error) { return func() {}, nil }
