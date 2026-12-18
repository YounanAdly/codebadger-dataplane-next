package main

import (
	"fmt"
	"os"
	"os/exec"
)

func run(input string) {
	cmd := exec.Command("sh", "-c", input)
	_ = cmd.Run()
	fmt.Println("done")
	os.Exit(0)
}
