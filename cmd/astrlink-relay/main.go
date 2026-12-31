package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Calcium-Ion/astrlink-relay/internal/config"
	"github.com/Calcium-Ion/astrlink-relay/internal/server"
)

func main() {
	if err := run(); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "astrlink-relay:", err)
		os.Exit(1)
	}
}

func run() error {
	if err := disableCoreDumps(); err != nil {
		return errors.New("cannot disable core dumps")
	}
	cfg, err := config.Load(os.Args[1:], os.Stderr)
	if err != nil {
		return err
	}
	os.Unsetenv("RELAY_STORAGE_MASTER_KEY")
	os.Unsetenv("RELAY_STORAGE_MASTER_KEY_FILE")
	s, err := server.New(cfg)
	clear(cfg.MasterKey)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return s.Run(ctx)
}
