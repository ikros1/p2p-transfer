//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/lxn/walk"

	"p2p-transfer/internal/agent"
	"p2p-transfer/internal/config"
	"p2p-transfer/internal/logx"
	"p2p-transfer/internal/protocol"
)

func fatalDialog(message string) {
	walk.MsgBox(nil, "P2P 文件传输", message, walk.MsgBoxIconError|walk.MsgBoxOK)
}

func main() {
	path, err := clientConfigPath(os.Args[1:])
	if err != nil {
		fatalDialog("参数错误：\n" + err.Error())
		return
	}

	cfg, err := config.LoadClient(path)
	if err != nil {
		fatalDialog("读取配置失败：\n" + err.Error())
		return
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		fatalDialog("无法创建状态目录：\n" + err.Error())
		return
	}
	// Logging is diagnostic. A read-only profile or a transient antivirus
	// namespace denial must not prevent the client from starting; transfers
	// and UI errors still work without a log file.
	logFile, logErr := os.OpenFile(filepath.Join(cfg.StateDir, "windows-client.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	var logOut = os.Stderr
	if logErr == nil {
		defer logFile.Close()
		logOut = logFile
	}
	logger := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: logx.ParseLevel("debug")}))
	if logErr != nil {
		logger.Warn("cannot open client log file; continuing without it", "path", filepath.Join(cfg.StateDir, "windows-client.log"), "err", logErr)
	}

	a, err := agent.New(cfg, protocol.RoleWindows, logger)
	if err != nil {
		fatalDialog("初始化客户端失败：\n" + err.Error())
		return
	}
	if err := a.Start(); err != nil {
		fatalDialog("启动客户端失败：\n" + err.Error())
		return
	}
	defer a.Close()

	ui, err := newAppUI(a, logger)
	if err != nil {
		fatalDialog("创建界面失败：\n" + fmt.Sprint(err))
		return
	}
	if err := ui.run(); err != nil {
		fatalDialog("运行界面失败：\n" + err.Error())
	}
}

// clientConfigPath accepts either the generated `p2p-transfer.exe client`
// command or the legacy `-config path.json` form. In the generated Windows
// package client.json sits next to the executable. config.json remains a
// fallback for older manual deployments.
func clientConfigPath(args []string) (string, error) {
	if len(args) > 0 && args[0] == "client" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("p2p-transfer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "path to client JSON config")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 0 {
		return "", fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if *configPath != "" {
		return *configPath, nil
	}

	exe, err := os.Executable()
	if err != nil {
		return config.DefaultConfigPath(), nil
	}
	dir := filepath.Dir(exe)
	for _, name := range []string{"client.json", "config.json"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("could not find client.json or config.json next to the executable")
}
