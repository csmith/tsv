package main

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startSplice(t *testing.T, idle time.Duration) (clientPeer, serverPeer net.Conn, result <-chan bool) {
	clientConn, clientPeer := net.Pipe()
	serverConn, serverPeer := net.Pipe()
	t.Cleanup(func() {
		_ = clientPeer.Close()
		_ = serverPeer.Close()
	})

	ch := make(chan bool, 1)
	go func() { ch <- splice(clientConn, serverConn, idle) }()
	return clientPeer, serverPeer, ch
}

func TestSplice_ActiveConnectionOutlivesIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientPeer, serverPeer, result := startSplice(t, 5*time.Minute)

		buf := make([]byte, 4)
		for range 10 {
			time.Sleep(4 * time.Minute)
			go func() { _, _ = clientPeer.Write([]byte("ping")) }()
			_, err := io.ReadFull(serverPeer, buf)
			require.NoError(t, err)

			time.Sleep(4 * time.Minute)
			go func() { _, _ = serverPeer.Write([]byte("pong")) }()
			_, err = io.ReadFull(clientPeer, buf)
			require.NoError(t, err)
		}

		synctest.Wait()
		select {
		case <-result:
			t.Fatal("active connection was closed")
		default:
		}

		time.Sleep(5 * time.Minute)
		synctest.Wait()
		select {
		case timedOut := <-result:
			assert.True(t, timedOut)
		default:
			t.Fatal("idle connection was not closed")
		}
	})
}

func TestSplice_ServerCloseEndsConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, serverPeer, result := startSplice(t, 5*time.Minute)

		require.NoError(t, serverPeer.Close())
		synctest.Wait()

		select {
		case timedOut := <-result:
			assert.False(t, timedOut)
		default:
			t.Fatal("splice did not return after the server closed")
		}
	})
}
