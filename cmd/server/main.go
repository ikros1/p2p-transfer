package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"p2p-transfer/internal/config"
	"p2p-transfer/internal/logx"
	"p2p-transfer/internal/server"
)

func main() {
	configPath := flag.String("config", config.DefaultConfigPath(), "path to server JSON config")
	flag.Parse()

	cfg, err := config.LoadServer(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		os.Exit(2)
	}
	log, closer, err := logx.NewWithFile(cfg.LogLevel, cfg.LogFile)
	if err != nil {
		log = logx.New(cfg.LogLevel)
		log.Warn("server log file unavailable; using stderr only", "path", cfg.LogFile, "err", err)
	} else {
		defer closer.Close()
	}
	srv := server.New(cfg, log)
	if err := srv.Start(); err != nil {
		log.Error("server failed to start", "err", err)
		os.Exit(1)
	}
	log.Info("server started", "config", *configPath)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Warn("shutdown error", "err", err)
	}
	log.Info("server stopped")
}
