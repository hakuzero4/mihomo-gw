package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mihomo-gw/internal/config"
	"mihomo-gw/internal/core"
	"mihomo-gw/internal/server"
	"mihomo-gw/internal/tproxy"
	"mihomo-gw/internal/updater"
)

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v := strings.TrimSpace(strings.ToLower(os.Getenv(key))); v != "" {
		return v == "true" || v == "1" || v == "yes"
	}
	return def
}

func main() {
	dataDir := envStr("DATA_DIR", "/data")
	listenPort := envInt("PANEL_PORT", 7777)
	panelHTML := envStr("PANEL_HTML", "/app/panel/index.html")
	fallbackBin := envStr("MIHOMO_BIN", "/usr/local/bin/mihomo")
	bundledUI := envStr("BUNDLED_UI_DIR", "/usr/share/mihomo-gw/ui")
	enableTproxy := envBool("ENABLE_TPROXY", false)
	mcpToken := envStr("MCP_TOKEN", "")
	if enableTproxy {
		config.SetDefaultRoutingMark(255)
	}

	ports := server.PortsConfig{
		PanelPort:     envInt("EXTERNAL_PANEL_PORT", listenPort),
		ZashboardPort: envInt("ZASHBOARD_PORT", 9090),
		MixedPort:     envInt("EXTERNAL_MIXED_PORT", 7890),
		DNSPort:       envInt("EXTERNAL_DNS_PORT", 53),
	}

	store, err := config.NewStore(dataDir)
	if err != nil {
		log.Fatalf("init store failed: %v", err)
	}

	// Seed Zashboard static UI into /data/mihomo/ui if not present
	uiDst := filepath.Join(dataDir, "mihomo", "ui")
	if _, err := os.Stat(filepath.Join(uiDst, "index.html")); os.IsNotExist(err) {
		if _, err2 := os.Stat(filepath.Join(bundledUI, "index.html")); err2 == nil {
			if err := server.CopyDir(bundledUI, uiDst); err != nil {
				log.Printf("warn: copy bundled UI failed: %v", err)
			}
		}
	}

	// Seed initial config.yaml if missing, or recompile when TProxy requires routing-mark
	txt, cfgErr := store.ReadConfigYAML()
	needCompile := cfgErr != nil || strings.TrimSpace(txt) == ""
	needRoutingMark := enableTproxy && !needCompile && !strings.Contains(txt, "routing-mark:")
	if needCompile || needRoutingMark {
		st := store.GetState()
		compiled := config.CompileYAML(&st)
		if !compiled.Ok {
			log.Fatalf("compile config failed: %s", compiled.Error)
		}
		if err := store.WriteConfigYAML(compiled.YAML); err != nil {
			log.Fatalf("write config failed: %v", err)
		}
		if needCompile {
			_, _ = store.CreateSnapshot("首次启动初始基准配置", compiled.YAML)
		} else {
			log.Printf("recompiled config.yaml with routing-mark: 255 for TProxy output loop prevention")
			_, _ = store.CreateSnapshot("启用 TProxy 防环路自动注入 routing-mark", compiled.YAML)
		}
	}

	coreMgr, err := core.NewManager(dataDir, fallbackBin)
	if err != nil {
		log.Fatalf("init core manager failed: %v", err)
	}

	st := store.GetState()
	tproxyMgr := tproxy.NewManager(enableTproxy, st.AdvancedParams.TproxyPort)
	tproxyMgr.SetOnStateChange(func(level, msg string) {
		coreMgr.AddLog("tproxy", level, msg)
	})
	updaterMgr := updater.NewManager(dataDir, st.AdvancedParams.MixedPort, coreMgr)

	if err := coreMgr.Start(); err != nil {
		log.Fatalf("start mihomo failed: %v", err)
	}
	watchCtx, watchCancel := context.WithCancel(context.Background())
	if enableTproxy {
		tproxyMgr.SetReadyCheck(func() bool {
			return coreMgr.IsRunning() && tproxyMgr.PortReady()
		})
		if err := tproxyMgr.Apply(); err != nil {
			coreMgr.AddLog("tproxy", "ERROR", err.Error())
		} else {
			coreMgr.AddLog("tproxy", "INFO", "mounted nftables table inet mihomo_gw")
		}
		watchIntervalSec := envInt("TPROXY_WATCHDOG_INTERVAL_SEC", 15)
		if watchIntervalSec < 5 {
			watchIntervalSec = 5
		}
		tproxyMgr.StartWatchdog(watchCtx, time.Duration(watchIntervalSec)*time.Second)
		coreMgr.AddLog("tproxy", "INFO", fmt.Sprintf("started TProxy auto-recovery watchdog (interval=%ds)", watchIntervalSec))
	} else {
		coreMgr.AddLog("tproxy", "INFO", "ENABLE_TPROXY=false: safe isolated mode active")
	}

	srv := server.New(store, coreMgr, tproxyMgr, updaterMgr, panelHTML, ports, mcpToken)
	httpSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", listenPort),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	mcpAuthMode := "none"
	if mcpToken != "" {
		mcpAuthMode = "bearer"
	}

	go func() {
		log.Printf("mihomo-gw listening on :%d (tproxy=%v, mcp=/mcp auth=%s)", listenPort, enableTproxy, mcpAuthMode)
		coreMgr.AddLog("panel", "INFO", fmt.Sprintf("mihomo-gw panel listening on 0.0.0.0:%d (mcp=/mcp auth=%s)", listenPort, mcpAuthMode))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http serve failed: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("shutting down mihomo-gw...")
	watchCancel()
	_ = tproxyMgr.Flush()
	coreMgr.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
