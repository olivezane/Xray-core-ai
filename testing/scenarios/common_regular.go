//go:build !coverage

package scenarios

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
)

func buildXray() error {
	genTestBinaryPath()

	fmt.Printf("Building Xray into path (%s)\n", testBinaryPath)
	cmd := exec.CommandContext(context.Background(), "go", "build", "-o="+testBinaryPath, GetSourcePath())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func RunXrayConfig(config []byte) *exec.Cmd {
	genTestBinaryPath()
	proc := exec.CommandContext(context.Background(), testBinaryPath, "-config=stdin:", "-format=json")
	proc.Stdin = bytes.NewBuffer(config)
	proc.Stderr = os.Stderr
	proc.Stdout = os.Stdout

	return proc
}
