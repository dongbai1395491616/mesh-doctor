package main

import (
	"os"

	"github.com/dongbai1395491616/mesh-doctor/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
