//go:build ignore

// Keep the original go run scripts/mutation.go entry point. The mutation
// build tag isolates the runner from the package's statement coverage.
package main

import (
	"fmt"
	"os"
	"os/exec"
)

func main() {
	args := append([]string{"run", "-tags", "mutation", "./scripts"}, os.Args[1:]...)
	cmd := exec.Command("go", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState == nil {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
}
