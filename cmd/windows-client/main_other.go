//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "p2p-windows is a Windows-only native GUI binary")
	os.Exit(1)
}
