// Command sentinel is the SentinelTriage CLI.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/codext4fn-afk/sentineltriage/internal/cli"
)

func main() {
	// The process lives for well under a second and its memory is bounded by
	// the file and finding caps, so it can afford to collect less often.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(200)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first signal, restore default handling so a second Ctrl+C
	// terminates immediately even if report flushing is wedged on slow I/O.
	go func() {
		<-ctx.Done()
		stop()
	}()
	code := cli.New(os.Stdout, os.Stderr).Run(ctx, os.Args[1:])
	stop()
	os.Exit(int(code))
}
