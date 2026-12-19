//go:build windows

package main

import "errors"

// The Windows build is not shipped as a manager. Windows clients use
// p2p-transfer.exe (the native GUI), whose entry point accepts the client
// command. Returning an explicit error keeps the manager package compilable
// and testable on Windows without starting a second console process.
func runRole(root, binary string, args []string) error {
	return errors.New("the Linux manager is required to start this role; on Windows run p2p-transfer.exe client")
}
