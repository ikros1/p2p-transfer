//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// runRole replaces the manager process with the role binary. This preserves
// systemd's PID/signal handling and avoids an extra idle supervisor process.
func runRole(root, binary string, args []string) error {
	path := filepath.Join(root, filepath.FromSlash(binary))
	if st, err := os.Stat(path); err != nil {
		return fmt.Errorf("role binary %s: %w", path, err)
	} else if st.IsDir() {
		return fmt.Errorf("role binary %s is a directory", path)
	}
	if err := os.Chdir(root); err != nil {
		return err
	}
	argv := append([]string{path}, args...)
	return syscall.Exec(path, argv, os.Environ())
}
