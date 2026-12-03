package forward

import (
	"net"
	"testing"
	"time"
)

func TestRelayEndsOnStop(t *testing.T) {
	client, clientPeer := net.Pipe()
	backend, backendPeer := net.Pipe()
	defer clientPeer.Close()
	defer backendPeer.Close()

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		Relay(client, backend, Options{Stop: stop})
		close(done)
	}()

	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay kept running after stop")
	}
}
