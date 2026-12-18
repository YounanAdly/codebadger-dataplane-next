package main

import (
	"fmt"
	"os"
	"os/exec"
)

func run(input string) error {
	cmd := exec.Command("echo", input)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("echo failed: %w", err)
	}
	return nil
}

func main() {
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
