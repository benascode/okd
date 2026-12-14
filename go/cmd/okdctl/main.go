// Command okdctl prepares Proxmox VE for OKD and operates the installation.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/benascode/okd/go/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Execute(ctx)
	stop()
	os.Exit(code)
}
