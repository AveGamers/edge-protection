package metrics

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Server hosts the /metrics endpoint.
type Server struct {
	addr string
	reg  *prometheus.Registry
	srv  *http.Server
}

// NewServer builds a metrics server bound to addr, registering the given
// collectors alongside the standard Go runtime and process collectors.
//
// addr should be a private address — loopback or the management tunnel. The
// counters here describe traffic volume, drop reasons and blocklist size, which
// is exactly the feedback an attacker wants on whether their flood is working.
func NewServer(addr string, cs ...prometheus.Collector) *Server {
	reg := prometheus.NewRegistry()
	// Go runtime and process metrics come for free and are worth having: they
	// are how you notice the exporter itself leaking goroutines or memory.
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	for _, c := range cs {
		reg.MustRegister(c)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		// A collector panic must not take the process down — the sentry hosts
		// this, and the data path matters more than a scrape.
		ErrorHandling: promhttp.ContinueOnError,
	}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	return &Server{
		addr: addr,
		reg:  reg,
		srv: &http.Server{
			Addr:              addr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		},
	}
}

// Registry exposes the underlying registry, for tests.
func (s *Server) Registry() *prometheus.Registry { return s.reg }

// ListenAndServe runs the server until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutCtx)
	}()

	err := s.srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
