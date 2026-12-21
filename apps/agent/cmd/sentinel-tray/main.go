// sentinel-tray runs only in an interactive user's desktop session. The
// service remains in Session 0 / the systemd service context and is not a UI.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"sentinel-inspect/agent/internal/ipc"
	"sentinel-inspect/agent/internal/trayui"
)

func main() {
	address := flag.String("ipc", ipc.DefaultAddress(), "local agent IPC endpoint")
	show := flag.Bool("show", false, "show the status and authorized-exit window immediately on startup")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := trayui.RunWithOptions(ctx, *address, *show); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
