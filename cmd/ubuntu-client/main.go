package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"p2p-transfer/internal/agent"
	"p2p-transfer/internal/config"
	"p2p-transfer/internal/logx"
	"p2p-transfer/internal/protocol"
)

func main() {
	configPath := flag.String("config", config.DefaultConfigPath(), "path to client JSON config")
	flag.Parse()

	cfg, err := config.LoadClient(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		os.Exit(2)
	}
	log := logx.New("info")
	a, err := agent.New(cfg, protocol.RoleUbuntu, log)
	if err != nil {
		log.Error("create agent", "err", err)
		os.Exit(2)
	}
	if err := a.Start(); err != nil {
		log.Error("start agent", "err", err)
		os.Exit(1)
	}
	log.Info("ubuntu client started", "server", cfg.ServerURL, "receive_dir", cfg.ReceiveDir)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case <-a.Done():
		// The agent stops reconnecting on an authentication failure to avoid
		// hammering the server. The process stays alive so a systemd restart
		// policy does not repeat the failed login; status is visible in the
		// logs and in the Windows UI.
		st := a.Status()
		log.Error("client stopped", "state", st.ConnState, "message", st.ConnMessage)
		<-sig
	}
	a.Close()
	log.Info("ubuntu client stopped")
}
