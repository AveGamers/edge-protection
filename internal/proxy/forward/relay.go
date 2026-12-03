package forward

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Stats records what a relayed connection moved.
type Stats struct {
	ToBackend   int64
	ToClient    int64
	Duration    time.Duration
	ClientFail  error
	BackendFail error
}

// Options tunes a relay.
type Options struct {
	// MaxDuration caps how long a single connection may live. Zero means no
	// cap. This is a blunt backstop against connections that stay technically
	// alive forever; normal sessions end long before it.
	MaxDuration time.Duration

	// KeepAlive configures TCP keepalive probes on both sides. This is how a
	// vanished peer is detected — a client that loses power sends no FIN, and
	// without probes its socket would sit there until the process restarts.
	KeepAlive time.Duration

	// Stop closes both sides when it fires, so a shutdown does not wait for
	// sessions to end on their own.
	Stop <-chan struct{}

	// EmptyCloseNotice is written to the client when the backend closes
	// without having sent a single byte, before the client side is closed.
	EmptyCloseNotice []byte
}

// DefaultKeepAlive is aggressive by edge standards on purpose. A Minecraft
// session is chatty, so a genuinely silent socket is almost certainly gone,
// and holding dead sockets open is the cheapest denial of service there is.
const DefaultKeepAlive = 30 * time.Second

// Relay pipes bytes between client and backend until either side closes.
//
// The copies are plain io.Copy over *net.TCPConn, which the Go runtime turns
// into splice(2) on Linux: the payload moves between sockets inside the kernel
// and never enters this process. Past the handshake the edge has no interest
// in the bytes, so copying them through userspace would double the memory
// traffic for nothing.
//
// That fast path is fragile — it only engages when the destination is a real
// *net.TCPConn and the source is one too. Wrapping either in a type that
// counts bytes or refreshes a timestamp silently disables it. Idle detection
// is therefore left to TCP keepalive and MaxDuration rather than to a wrapper.
func Relay(client, backend net.Conn, opts Options) Stats {
	start := time.Now()

	keepAlive := opts.KeepAlive
	if keepAlive == 0 {
		keepAlive = DefaultKeepAlive
	}
	configureKeepAlive(client, keepAlive)
	configureKeepAlive(backend, keepAlive)

	// A hard cap on connection lifetime, enforced through deadlines so it
	// interrupts a blocking copy.
	if opts.MaxDuration > 0 {
		deadline := start.Add(opts.MaxDuration)
		_ = client.SetDeadline(deadline)
		_ = backend.SetDeadline(deadline)
	}

	if opts.Stop != nil {
		finished := make(chan struct{})
		defer close(finished)
		go func() {
			select {
			case <-opts.Stop:
				_ = client.Close()
				_ = backend.Close()
			case <-finished:
			}
		}()
	}

	var (
		stats Stats
		wg    sync.WaitGroup
	)

	copyDir := func(dst, src net.Conn, n *int64, failed *error, notice []byte) {
		defer wg.Done()

		written, err := io.Copy(dst, src)
		*n = written
		if err != nil && !isExpectedClose(err) {
			*failed = err
		}
		if written == 0 && len(notice) > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = dst.Write(notice)
		}

		// Half-close rather than a full close: the peer may still have data
		// to send. Closing outright here would truncate a disconnect message
		// the player was meant to see.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	wg.Add(2)
	go copyDir(backend, client, &stats.ToBackend, &stats.ClientFail, nil)
	go copyDir(client, backend, &stats.ToClient, &stats.BackendFail, opts.EmptyCloseNotice)
	wg.Wait()

	_ = client.Close()
	_ = backend.Close()

	stats.Duration = time.Since(start)
	return stats
}

// configureKeepAlive enables keepalive probes where the connection supports
// them. Best effort: a connection type without keepalive still relays fine,
// it just relies on MaxDuration to bound it.
func configureKeepAlive(c net.Conn, period time.Duration) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(period)
}

// isExpectedClose reports whether an error is just the other side hanging up.
//
// Players close connections constantly; logging each as an error would bury
// the ones that matter.
func isExpectedClose(err error) bool {
	if err == nil ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	// "connection reset by peer" is how an impatient client leaves.
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		return opErr.Err.Error() == "connection reset by peer"
	}
	return false
}
