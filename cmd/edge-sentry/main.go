// Command edge-sentry is the layer 7 admission proxy.
//
// It terminates client connections, parses just enough of the application
// protocol to decide whether to admit them, answers status pings from a local
// cache, and splices admitted connections through to the real proxy. Repeat
// offenders are pushed into the XDP blocklist so their next packets die in the
// kernel.
//
// It runs as a separate process from edged on purpose: a bug in the control
// plane must not take the data path down with it.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/AveGamers/edge-protection/internal/metrics"
	"github.com/AveGamers/edge-protection/internal/proxy"
	"github.com/AveGamers/edge-protection/internal/version"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

func main() {
	configPath := flag.String("config", "/etc/edge-protection/sentry.yml", "configuration file")
	protectionGate := flag.String("protection-gate", "", "path to the soft-block gate (VPN/GeoIP ranges + username allow list) written by edged; empty disables L7 soft-block")
	eventLog := flag.String("event-log", "", "path to a JSON-lines file of hostile verdicts for CrowdSec to parse; empty disables it")
	posturePath := flag.String("posture", "", "path to the posture tuning file written by edged; empty keeps the config-file L7 limits")
	check := flag.Bool("check", false, "validate the configuration and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("edge-sentry", version.Get())
		return
	}

	fc, err := proxy.LoadFile(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "edge-sentry:", err)
		os.Exit(1)
	}

	cfg := fc.ToConfig()
	cfg.Logger = newLogger(fc.LogLevel)
	var gate *proxy.GateProtection
	if *protectionGate != "" {
		gate = proxy.NewGateProtection(*protectionGate, cfg.Logger)
		cfg.Protection = gate
		cfg.Logger.Info("L7 soft-block enabled", "gate", *protectionGate)
	}

	// Build the server before anything else, so a bad route table is caught
	// while it is still cheap. This is also what --check exercises: a config
	// with a catch-all route or a duplicate host fails here, in a systemd
	// pre-start, rather than after a restart has already dropped connections.
	srv, err := proxy.NewServer(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "edge-sentry:", err)
		os.Exit(1)
	}

	if *check {
		fmt.Printf("configuration valid: %d routes, listening on %s\n",
			len(cfg.Routes), cfg.Listen)
		return
	}

	// Open the hostile-verdict event log for CrowdSec. Done after --check so the
	// validation pass — which runs as root in the systemd pre-start — does not
	// create the file with an owner the service user cannot write.
	if *eventLog != "" {
		f, err := os.OpenFile(*eventLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			fmt.Fprintln(os.Stderr, "edge-sentry: opening event log:", err)
			os.Exit(1)
		}
		defer f.Close()
		cfg.Events = slog.New(slog.NewJSONHandler(f, &slog.HandlerOptions{Level: slog.LevelInfo}))
		if srv, err = proxy.NewServer(cfg); err != nil {
			fmt.Fprintln(os.Stderr, "edge-sentry:", err)
			os.Exit(1)
		}
		cfg.Logger.Info("hostile-verdict event log enabled", "path", *eventLog)
	}

	// Attach to the XDP filter if it is loaded. Optional by design: the sentry
	// protects on its own, it just cannot push offenders into the kernel — or
	// export the kernel's counters — without it.
	//
	// The loader satisfies proxy.Blocklist (via Block) and metrics.XDPSource
	// (via Stats/Config/Blocklist) directly, so one handle serves both.
	var xdpLoader *xdp.Loader
	if fc.Blocking.Enabled {
		l, err := xdp.Open(fc.Blocking.PinPath)
		if err != nil {
			cfg.Logger.Warn("XDP filter unavailable, continuing without kernel-level blocking or metrics",
				"err", err)
		} else {
			defer l.Close()
			xdpLoader = l
			cfg.Logger.Info("XDP filter connected",
				"after", fc.Blocking.After, "for", fc.Blocking.For)
			cfg.Blocklist = l
			srv, err = proxy.NewServer(cfg)
			if err != nil {
				fmt.Fprintln(os.Stderr, "edge-sentry:", err)
				os.Exit(1)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Registered before serving: an unhandled SIGHUP would kill the process.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go reloadOnHUP(ctx, hup, *configPath, fc, srv, cfg.Logger)

	// Keep the soft-block gate in sync with edged's feed refreshes without a
	// restart.
	if gate != nil {
		go gate.Watch(ctx)
	}

	// Follow the protection posture: edged writes the L7 rate budgets for the
	// current level, sentry retunes its limiters in place (no restart, no
	// dropped players).
	go srv.WatchPosture(ctx, *posturePath)

	if fc.Metrics != "" {
		startMetrics(ctx, fc.Metrics, srv, xdpLoader, cfg.Logger)
	} else {
		// No Prometheus endpoint: fall back to the periodic log summary so the
		// sentry is never a complete black box.
		go reportMetrics(ctx, srv, cfg.Logger)
	}

	if err := srv.ListenAndServe(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "edge-sentry:", err)
		os.Exit(1)
	}
	cfg.Logger.Info("edge-sentry stopped")
}

// reloadOnHUP re-reads the route table on SIGHUP. Other settings need a
// restart; a reload that changes them is logged and only its routes apply.
func reloadOnHUP(ctx context.Context, hup <-chan os.Signal, path string, running *proxy.FileConfig, srv *proxy.Server, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
		}
		fc, err := proxy.LoadFile(path)
		if err != nil {
			log.Error("reload failed; keeping current routes", "err", err)
			continue
		}
		if !proxy.RoutesOnlyDiffer(*running, *fc) {
			log.Warn("reload changes more than routes; restart edge-sentry to apply the rest")
		}
		if err := srv.SetRoutes(fc.ToConfig().Routes); err != nil {
			log.Error("reload failed; keeping current routes", "err", err)
		}
	}
}

// startMetrics runs the Prometheus /metrics endpoint. It exports the sentry's
// own counters always, and the XDP filter's counters when the filter is
// connected.
func startMetrics(ctx context.Context, addr string, srv *proxy.Server, l *xdp.Loader, log *slog.Logger) {
	collectors := []prometheus.Collector{metrics.NewSentryCollector(&srv.Metrics)}
	if l != nil {
		collectors = append(collectors, metrics.NewXDPCollector(l))
	}
	ms := metrics.NewServer(addr, collectors...)

	go func() {
		log.Info("metrics endpoint listening", "addr", addr)
		if err := ms.ListenAndServe(ctx); err != nil {
			log.Error("metrics endpoint failed", "err", err)
		}
	}()
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// reportMetrics logs a periodic summary.
//
// Without it the sentry is a black box if the exporter is not scraped, and a
// silently misfiring filter is worse than none.
func reportMetrics(ctx context.Context, s *proxy.Server, log *slog.Logger) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()

	var last proxy.Metrics
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m := &s.Metrics
			log.Info("sentry summary",
				"accepted", m.Accepted.Load()-last.Accepted.Load(),
				"forwarded", m.Forwarded.Load()-last.Forwarded.Load(),
				"status_cached", m.StatusCached.Load()-last.StatusCached.Load(),
				"status_fetched", m.StatusFetch.Load()-last.StatusFetch.Load(),
				"unknown_host", m.UnknownHost.Load()-last.UnknownHost.Load(),
				"malformed", m.Malformed.Load()-last.Malformed.Load(),
				"rate_limited", m.RateLimited.Load()-last.RateLimited.Load(),
				"timeouts", m.Timeouts.Load()-last.Timeouts.Load(),
				"backend_fail", m.BackendFail.Load()-last.BackendFail.Load(),
				"blocked", m.Blocked.Load()-last.Blocked.Load(),
			)
			last.Accepted.Store(m.Accepted.Load())
			last.Forwarded.Store(m.Forwarded.Load())
			last.StatusCached.Store(m.StatusCached.Load())
			last.StatusFetch.Store(m.StatusFetch.Load())
			last.UnknownHost.Store(m.UnknownHost.Load())
			last.Malformed.Store(m.Malformed.Load())
			last.RateLimited.Store(m.RateLimited.Load())
			last.Timeouts.Store(m.Timeouts.Load())
			last.BackendFail.Store(m.BackendFail.Load())
			last.Blocked.Store(m.Blocked.Load())
		}
	}
}
