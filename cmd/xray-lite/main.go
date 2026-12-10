package main

import (
	"os"

	"github.com/ttanga/xray-lite-gateway/internal/gateway"
)

func main() {
	os.Exit(gateway.CLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
