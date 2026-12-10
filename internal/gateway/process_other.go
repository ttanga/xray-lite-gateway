//go:build !linux

package gateway

import "syscall"

func childAttrs() *syscall.SysProcAttr {
	return nil
}
