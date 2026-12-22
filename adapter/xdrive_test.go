package adapter

import (
	"testing"

	"github.com/metacubex/mihomo/transport/vless/encryption"

	"github.com/stretchr/testify/require"
)

// Over xdrive a proxy is in Mux.Cool without being told so, and nothing can
// be taken out of it.
func TestParseProxyXDriveMux(t *testing.T) {
	_, _, password, err := encryption.GenX25519("")
	require.NoError(t, err)
	parse := func(extra map[string]any) error {
		mapping := map[string]any{
			"name": "xdrive", "type": "vless", "server": "storage.invalid", "port": 443,
			"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "mlkem768x25519plus.native.0rtt." + password,
			"network": "xdrive", "xdrive-opts": map[string]any{"service": "local", "remote-folder": t.TempDir()},
		}
		for k, v := range extra {
			mapping[k] = v
		}
		proxy, err := ParseProxy(mapping)
		if err == nil {
			err = proxy.Close()
		}
		return err
	}
	require.NoError(t, parse(nil))
	require.NoError(t, parse(map[string]any{"mux": map[string]any{"enabled": true, "concurrency": 8, "xudp-proxy-udp443": "allow"}}))
	require.ErrorContains(t, parse(map[string]any{"smux": map[string]any{"enabled": true}}), "mux and smux")
	for _, mux := range []map[string]any{{"concurrency": -1}, {"xudp-concurrency": -1}, {"xudp-proxy-udp443": "skip"}} {
		require.ErrorContains(t, parse(map[string]any{"mux": mux}), "xdrive")
	}
}
