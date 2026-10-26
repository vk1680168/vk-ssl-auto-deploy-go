//go:build !windows

package service

// POSIX access is already restricted by chmod before writing any bytes.
func protectPrivateCertPath(_ string, _ bool) error { return nil }
