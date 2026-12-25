package tunnel

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type resettingAdapter struct {
	C.ProxyAdapter
	resets chan struct{}
	block  chan struct{}
}

func (a *resettingAdapter) ResetSession(string) {
	if a.block != nil {
		<-a.block
	}
	a.resets <- struct{}{}
}

type proxyOf struct {
	C.Proxy
	adapter C.ProxyAdapter
}

func (p proxyOf) Adapter() C.ProxyAdapter { return p.adapter }

type providerOf struct {
	P.ProxyProvider
	proxies []C.Proxy
}

func (p providerOf) Proxies() []C.Proxy { return p.proxies }

func TestResetOutboundSessionsVisitsEveryResetterOnce(t *testing.T) {
	quic := &resettingAdapter{resets: make(chan struct{}, 8)}
	// its reset waits for a handshake in flight and holds up nobody
	busy := &resettingAdapter{resets: make(chan struct{}, 8), block: make(chan struct{})}
	plain := &struct{ C.ProxyAdapter }{}
	shared := proxyOf{adapter: quic}

	oldProxies, oldProviders := Proxies(), Providers()
	t.Cleanup(func() { UpdateProxies(oldProxies, oldProviders) })
	UpdateProxies(map[string]C.Proxy{
		"quic":  shared,
		"alias": shared,
		"busy":  proxyOf{adapter: busy},
		"tcp":   proxyOf{adapter: plain},
	}, map[string]P.ProxyProvider{
		"p": providerOf{proxies: []C.Proxy{shared, proxyOf{adapter: plain}}},
	})

	if got := ResetOutboundSessions("test"); got != 2 {
		t.Fatalf("reset %d outbounds, want 2", got)
	}
	select {
	case <-quic.resets:
	case <-time.After(5 * time.Second):
		t.Fatal("the QUIC outbound was not reset")
	}
	close(busy.block)
	select {
	case <-busy.resets:
	case <-time.After(5 * time.Second):
		t.Fatal("the busy outbound was not reset")
	}
	time.Sleep(50 * time.Millisecond)
	if len(quic.resets) != 0 {
		t.Fatal("the QUIC outbound was reset more than once")
	}
}
