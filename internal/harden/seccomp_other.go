//go:build linux && !amd64 && !arm64

package harden

import (
	"fmt"
	"runtime"
)

// ErrSeccompUnsupported is returned on architectures without a filter.
// SeccompSupported reports whether this architecture has a seccomp filter.
const SeccompSupported = false

var ErrSeccompUnsupported = fmt.Errorf("seccomp: unsupported architecture %s", runtime.GOARCH)

// InstallSeccomp is only implemented for amd64 and arm64; elsewhere the rest
// of the hardening still applies.
func InstallSeccomp() error { return ErrSeccompUnsupported }
