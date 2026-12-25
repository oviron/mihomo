package tunnel

import (
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// ResetOutboundSessions asks every outbound that keeps a long-lived transport
// session (C.SessionResetter) to drop it: the named proxies and every
// provider's proxies, each outbound once however many names carry it. Nothing
// is dialed here; the next connection through such an outbound handshakes
// anew. Returns how many outbounds are reset.
//
// The resets run in the background: one waits for a handshake in flight of its
// outbound, which on a dead path takes seconds, and must hold up neither the
// caller, the interface monitor, nor the other outbounds.
func ResetOutboundSessions(reason string) int {
	configMux.RLock()
	currentProxies, currentProviders := proxies, providers
	configMux.RUnlock()

	seen := make(map[C.SessionResetter]struct{})
	visit := func(proxy C.Proxy) {
		if proxy == nil {
			return
		}
		resetter, ok := proxy.Adapter().(C.SessionResetter)
		if !ok {
			return
		}
		if _, done := seen[resetter]; done {
			return
		}
		seen[resetter] = struct{}{}
		go resetter.ResetSession(reason)
	}
	for _, proxy := range currentProxies {
		visit(proxy)
	}
	for _, provider := range currentProviders {
		for _, proxy := range provider.Proxies() {
			visit(proxy)
		}
	}
	if len(seen) > 0 {
		log.Infoln("[Tunnel] %s: resetting %d outbound session(s)", reason, len(seen))
	}
	return len(seen)
}
