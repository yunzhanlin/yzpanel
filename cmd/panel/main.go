package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/telemetry"
	"local/panel/internal/upgradeguard"
)

func main() {
	data := flag.String("data", "/var/lib/panel", "state directory")
	web := flag.String("web", "/opt/panel/web", "static files")
	listen := flag.String("listen", "127.0.0.1:19100", "loopback listener")
	socket := flag.String("executor", "/run/panel-executor/control.sock", "executor socket")
	origin := flag.String("origin", "http://127.0.0.1:19100", "allowed browser origin")
	recoverAccount := flag.String("recover-account", "", "root-only local account recovery; read new password from stdin")
	toolbox := flag.String("toolbox", "", "root-only local yz maintenance; JSON input on stdin")
	flag.Parse()
	if *toolbox != "" {
		if upgradeguard.Blocked() {
			log.Fatal("program upgrade pending; toolbox refused")
		}
		if err := localToolbox(*data, *toolbox); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *recoverAccount != "" {
		if upgradeguard.Blocked() {
			log.Fatal("program upgrade pending; account recovery refused")
		}
		if e := recoverLocalAccount(*data, *recoverAccount); e != nil {
			log.Fatal(e)
		}
		log.Print("账户已恢复：密码已更新，双重验证与恢复码已清除，原有会话已撤销")
		return
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("development build only supports an explicit loopback listen address")
	}
	if err := upgradeguard.CheckStartup(); err != nil {
		log.Fatal(err)
	}
	store, err := core.OpenStore(filepath.Join(*data, "panel.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer store.DB.Close()
	staging := os.Getenv("PANEL_INSTALLER_STAGING") == "1"
	if !staging {
		if err = store.Recover(); err != nil {
			log.Fatal(err)
		}
	}
	app, err := core.NewServer(store, core.Config{
		DataDir: *data, WebDir: *web, Socket: *socket, Origin: *origin, Listen: *listen,
		WebhookLoopbackAllowlist: os.Getenv("PANEL_WEBHOOK_LOOPBACK_ALLOWLIST"),
	})
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if !staging {
		observeLoadBalance := app.PrepareLoadBalanceStreamObservers(ctx)
		go func() {
			if !upgradeguard.Wait(ctx) {
				return
			}
			if reporter := telemetry.FromEnvironment(*data); reporter != nil {
				go runTelemetryWhenReady(ctx, app.Executor, reporter)
			}
			observeLoadBalance()
			go core.RunWorker(ctx, store, app.Executor)
			app.StartAppDailyWorker(ctx)
			app.StartAnalyticsMaintenance(ctx)
			app.StartFileShareMaintenance(ctx)
			app.StartOutboundNotifications(ctx)
			app.StartPlatformResourceAlerts(ctx)
		}()
	}
	srv := &http.Server{Addr: *listen, Handler: upgradeguard.Handler(installationHandlerWithBootstrap(app, staging, os.Getenv("PANEL_INSTALLER_FIRST_BOOTSTRAP") == "1"), "/api/ready"), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 60 * time.Second}
	go func() {
		<-ctx.Done()
		stop, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = srv.Shutdown(stop)
	}()
	log.Printf("panel development server listening on %s", *listen)
	if err = srv.Serve(listener); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// The installer restarts Core after lifting its staging environment. Check the
// same executor readiness condition as /api/ready before reporting that boot.
func runTelemetryWhenReady(ctx context.Context, executor *core.ExecutorClient, reporter *telemetry.Reporter) {
	for ctx.Err() == nil {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		var result map[string]string
		err := executor.Call(probe, http.MethodGet, "/v1/health", nil, &result)
		cancel()
		if err == nil && result["status"] == "ok" {
			reporter.Run(ctx)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
