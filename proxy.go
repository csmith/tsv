package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const idleTimeout = 5 * time.Minute

// Proxy handles proxying connections to WireGuard
type Proxy struct {
	wgClient *WireGuardClient
	ctx      context.Context
}

// NewProxy creates a new proxy
func NewProxy(wgClient *WireGuardClient, ctx context.Context) *Proxy {
	return &Proxy{
		wgClient: wgClient,
		ctx:      ctx,
	}
}

func (p *Proxy) HandleConnection(clientConn net.Conn, src, dst netip.AddrPort) {
	defer clientConn.Close()

	destAddr := dst.String()
	srcAddr := src.String()

	slog.Debug("Connection opened", "destination", destAddr, "source", srcAddr)

	dialCtx, dialCancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer dialCancel()

	serverConn, err := p.wgClient.DialContext(dialCtx, "tcp", destAddr)
	if err != nil {
		slog.Error("Failed to dial through WireGuard", "destination", destAddr, "source", srcAddr, "error", err)
		return
	}
	defer func() {
		serverConn.Close()
		slog.Debug("Connection closed", "destination", destAddr, "source", srcAddr)
	}()

	slog.Debug("Connected to destination via WireGuard", "destination", destAddr, "source", srcAddr)

	if setter, ok := clientConn.(interface{ SetNoDelay(noDelay bool) error }); ok {
		_ = setter.SetNoDelay(true)
	}

	if splice(clientConn, serverConn, idleTimeout) {
		slog.Debug("Connection idle timeout", "destination", destAddr, "source", srcAddr)
	}
}

// splice copies data between client and server until the server side finishes,
// or until neither direction has carried any data for the idle timeout, in
// which case both connections are closed. It reports whether it timed out.
func splice(client, server net.Conn, idle time.Duration) bool {
	var timedOut atomic.Bool
	timer := time.AfterFunc(idle, func() {
		timedOut.Store(true)
		_ = client.Close()
		_ = server.Close()
	})
	defer timer.Stop()

	go copyHalf(server, client, timer, idle)
	copyHalf(client, server, timer, idle)

	return timedOut.Load()
}

func copyHalf(dst, src net.Conn, timer *time.Timer, idle time.Duration) {
	if _, err := io.Copy(&activityWriter{w: dst, timer: timer, idle: idle}, src); err != nil {
		slog.Debug("Copy error", "from", src.RemoteAddr(), "to", dst.RemoteAddr(), "error", err)
	}
	if closer, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
}

// activityWriter pushes the idle timer back whenever data passes through it.
type activityWriter struct {
	w     io.Writer
	timer *time.Timer
	idle  time.Duration
}

func (a *activityWriter) Write(p []byte) (int, error) {
	a.timer.Reset(a.idle)
	n, err := a.w.Write(p)
	a.timer.Reset(a.idle)
	return n, err
}
