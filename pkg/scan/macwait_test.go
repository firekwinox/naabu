//go:build linux || darwin || windows

package scan

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMacWaitersDeadHostDoesNotDelayLiveHost(t *testing.T) {
	dead := make(chan struct{})
	var resolves atomic.Int32
	sent := make(chan string, 10)
	w := newMacWaiters(100, 4, func(hop string) error {
		resolves.Add(1)
		if hop == "dead" {
			<-dead
			return errors.New("no reply")
		}
		return nil
	}, func(pkg *PkgSend) { sent <- pkg.ip })

	lh := NewListenHandler()
	s := &Scanner{ListenHandler: lh}
	for range 3 {
		lh.addPending(1)
		w.park("dead", &PkgSend{ListenHandler: lh, ip: "dead"})
	}
	require.Eventually(t, func() bool { return resolves.Load() == 1 }, time.Second, time.Millisecond)
	lh.addPending(1)
	w.park("live", &PkgSend{ListenHandler: lh, ip: "live"})

	select {
	case ip := <-sent:
		require.Equal(t, "live", ip)
	case <-time.After(2 * time.Second):
		t.Fatal("live host was held back by the dead one")
	}

	// The scan must keep waiting while packets are parked, and stop on ctx.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	s.WaitSent(ctx)
	require.Error(t, ctx.Err(), "WaitSent returned with packets still parked")

	close(dead)
	s.WaitSent(context.Background())
	require.Zero(t, lh.pending.Load())
	require.EqualValues(t, 2, resolves.Load(), "one lookup per hop")
	require.Empty(t, sent, "packets of a dead host are dropped")
}

func TestMacWaitersLimitDoesNotDeadlock(t *testing.T) {
	var sent atomic.Int32
	w := newMacWaiters(2, 1, func(string) error { time.Sleep(time.Millisecond); return nil },
		func(*PkgSend) { sent.Add(1) })
	lh := NewListenHandler()
	for i := range 50 {
		lh.addPending(1)
		w.park(string(rune('a'+i%5)), &PkgSend{ListenHandler: lh})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	(&Scanner{ListenHandler: lh}).WaitSent(ctx)
	require.NoError(t, ctx.Err())
	require.EqualValues(t, 50, sent.Load())
}
