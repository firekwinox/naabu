//go:build linux || darwin || windows

package scan

import (
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/pkg/routing"
)

const (
	// maxMacLookups bounds the concurrent address resolutions. Each one can
	// block for seconds on a host that does not answer.
	maxMacLookups = 256
	// maxParkedPackets bounds the memory held by packets waiting for a MAC.
	maxParkedPackets = 1 << 16
)

// unresolvedHopError reports a packet that needs the MAC of hop before it can
// be sent.
type unresolvedHopError struct{ hop string }

func (e *unresolvedHopError) Error() string { return "mac of " + e.hop + " is not resolved yet" }

// macWaiters holds packets while the MAC of their next hop is resolved, so that
// a dead host delays only its own packets and not the whole send queue.
type macWaiters struct {
	resolve func(hop string) error
	send    func(pkg *PkgSend)
	limit   int
	slots   chan struct{}

	mu     sync.Mutex
	space  *sync.Cond
	parked map[string][]*PkgSend
	count  int
}

var waitingForMac = newMacWaiters(maxParkedPackets, maxMacLookups,
	func(hop string) error {
		_, err := routing.GetGatewayMac(hop)
		return err
	},
	func(pkg *PkgSend) { SendAsyncPkg(pkg.ListenHandler, pkg.ip, pkg.port, pkg.flag) },
)

func newMacWaiters(limit, lookups int, resolve func(string) error, send func(*PkgSend)) *macWaiters {
	w := &macWaiters{
		resolve: resolve,
		send:    send,
		limit:   limit,
		slots:   make(chan struct{}, lookups),
		parked:  make(map[string][]*PkgSend),
	}
	w.space = sync.NewCond(&w.mu)
	return w
}

// park queues pkg until hop is resolved. It blocks while too many packets wait.
func (w *macWaiters) park(hop string, pkg *PkgSend) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.count >= w.limit {
		w.space.Wait()
	}
	_, resolving := w.parked[hop]
	w.parked[hop] = append(w.parked[hop], pkg)
	w.count++
	if !resolving {
		go w.release(hop)
	}
}

// release resolves hop, then sends its packets, or drops them when the host did
// not answer.
func (w *macWaiters) release(hop string) {
	w.slots <- struct{}{}
	err := w.resolve(hop)
	<-w.slots

	w.mu.Lock()
	pkgs := w.parked[hop]
	delete(w.parked, hop)
	w.count -= len(pkgs)
	w.space.Broadcast()
	w.mu.Unlock()

	if err != nil {
		gologger.Debug().Msgf("dropping %d packets, could not find MAC of %s: %s\n", len(pkgs), hop, err)
	}
	for _, pkg := range pkgs {
		if err == nil {
			w.send(pkg)
		}
		pkg.ListenHandler.addPending(-1)
	}
}
