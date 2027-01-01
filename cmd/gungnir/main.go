package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/g0ldencybersec/gungnir/pkg/runner"
)

func main() {
	options, err := runner.ParseOptions()
	if err != nil {
		log.Fatalf("Error parsing options: %v", err)
	}

	runner, err := runner.NewRunner(options)
	if err != nil {
		log.Fatalf("Error creating runner: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		fmt.Fprintf(os.Stderr, "Shutdown signal received\n")
		// Restore default handling so a second signal exits immediately.
		stop()
	}()

	runner.RunContext(ctx)
}
