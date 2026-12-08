//go:build linux

package harden

import "golang.org/x/sys/unix"

const (
	auditArch     = unix.AUDIT_ARCH_AARCH64
	foreignABIBit = 0
)

var archDenied []uintptr
