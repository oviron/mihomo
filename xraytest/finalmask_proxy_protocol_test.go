package xraytest

import (
	"fmt"
	"testing"
)

// The proxy-protocol mask: the server requires the header ahead of the data.
func TestFinalmaskProxyProtocol(t *testing.T) {
	tg := startTargets(t)
	start := func(t *testing.T, tls bool, masks ...obj) obj {
		port := freePort(t)
		stream := obj{"network": "raw", "finalmask": obj{"tcp": []obj{fmMask("proxy-protocol", nil)}}}
		proxy := obj{"type": "vless", "port": port, "uuid": userUUID, "udp": true}
		if len(masks) > 0 {
			proxy["finalmask"] = obj{"tcp": masks}
		}
		if tls {
			stream["security"] = "tls"
			stream["tlsSettings"] = tlsSettings()
			proxy["tls"] = true
			proxy["skip-cert-verify"] = true
			proxy["servername"] = "example.org"
		}
		startXray(t, fmInbound("vless", port, fmVlessSettings(""), stream))
		return proxy
	}
	for _, tls := range []bool{false, true} {
		for _, settings := range []obj{nil, {"version": 1}, {"version": 2}} {
			t.Run(fmt.Sprintf("tls=%v/%v", tls, settings), func(t *testing.T) {
				proxy := fmProxy(t, start(t, tls, fmMask("proxy-protocol", settings)))
				checkTCP(t, proxy, tg)
				checkUDP(t, proxy, tg)
			})
		}
	}
	t.Run("fails-without-the-mask", func(t *testing.T) {
		fmCheckFails(t, fmProxy(t, start(t, false)), tg)
	})
}
