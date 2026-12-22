package xmc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/finalmask/mask"
)

// version is a Minecraft release. The packets the mask uses have the same IDs
// in all of them.
type version struct {
	number int32
	name   string
	// sessionID tells that the Login Success packet ends with a session ID.
	sessionID bool
}

// versions are the releases Xray-core knows, the oldest first. A server
// presents one of them and refuses a client of any other.
var versions = []version{
	{number: 767, name: "1.21.1"},
	{number: 768, name: "1.21.3"},
	{number: 769, name: "1.21.4"},
	{number: 770, name: "1.21.5"},
	{number: 771, name: "1.21.6"},
	{number: 772, name: "1.21.8"},
	{number: 773, name: "1.21.9"},
	{number: 774, name: "1.21.11"},
	{number: 775, name: "26.1"},
	{number: 776, name: "26.2", sessionID: true},
	{number: 777, name: "26.3", sessionID: true},
}

var latestVersion = versions[len(versions)-1]

func versionByNumber(number int32) (version, error) {
	for _, v := range versions {
		if v.number == number {
			return v, nil
		}
	}
	return version{}, fmt.Errorf("protocol version %d is not supported, want %d (%s) to %d (%s)",
		number, versions[0].number, versions[0].name, latestVersion.number, latestVersion.name)
}

const (
	// probeTimeout bounds the status request after the connection is made.
	probeTimeout = 5 * time.Second
	// probeTTL is how long the answer of a server is good for.
	probeTTL      = 10 * time.Minute
	maxProbeCache = 256
)

type probed struct {
	version version
	expires time.Time
}

var (
	probesMu sync.Mutex
	probes   = map[string]probed{} // by server address
)

// forgetProbes is called when a server refuses the version of the client.
func forgetProbes() {
	probesMu.Lock()
	defer probesMu.Unlock()
	probes = map[string]probed{}
}

func isVersionRefusal(reason string) bool {
	return strings.Contains(reason, "multiplayer.disconnect.incompatible") ||
		strings.Contains(reason, "multiplayer.disconnect.outdated_client")
}

// detectVersion returns the version the server at address presents. A server
// that does not tell gets the latest one, as in Xray-core.
func (m *Mask) detectVersion(ctx context.Context, dialer mask.Dialer, address string) (version, error) {
	now := time.Now()
	probesMu.Lock()
	known, ok := probes[address]
	probesMu.Unlock()
	if ok && now.Before(known.expires) {
		return known.version, nil
	}

	number, name, err := m.probe(ctx, dialer, address)
	if err != nil {
		if ctx.Err() != nil {
			return version{}, ctx.Err()
		}
		log.Warnln("[finalmask] xmc: %s does not tell its Minecraft version (%v), trying %s; protocol-version sets it",
			address, err, latestVersion.name)
		return latestVersion, nil
	}
	v, err := versionByNumber(number)
	if err != nil {
		return version{}, fmt.Errorf("the server presents Minecraft %q: %w", name, err)
	}

	probesMu.Lock()
	defer probesMu.Unlock()
	if len(probes) >= maxProbeCache {
		for key, p := range probes {
			if now.After(p.expires) {
				delete(probes, key)
			}
		}
		if len(probes) >= maxProbeCache {
			probes = map[string]probed{}
		}
	}
	probes[address] = probed{version: v, expires: now.Add(probeTTL)}
	return v, nil
}

// probe asks the server for its status over a connection of its own, the way
// a client refreshes its server list.
func (m *Mask) probe(ctx context.Context, dialer mask.Dialer, address string) (number int32, name string, err error) {
	timeout := probeTimeout
	if deadline, ok := ctx.Deadline(); ok {
		// what is left of the time to connect has to do for the login too
		timeout = min(timeout, time.Until(deadline)/2)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	host, port := splitAddress(address)
	if m.hostname != "" {
		host = m.hostname
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]" // the form Xray-core has here, though not in the login
	}
	w := &wire{r: conn, w: conn}
	if err = w.writePacket(idHandshake, helloPacket(latestVersion, host, port, stateStatus)); err != nil {
		return 0, "", err
	}
	if err = w.writePacket(idStatus); err != nil {
		return 0, "", err
	}
	id, data, err := w.readPacket()
	if err != nil {
		return 0, "", err
	}
	if id != idStatus {
		return 0, "", fmt.Errorf("packet 0x%02x instead of the status", id)
	}
	response := fields{data: data}
	text := response.str()
	if response.err != nil {
		return 0, "", response.err
	}
	var status struct {
		Version struct {
			Name     string `json:"name"`
			Protocol int32  `json:"protocol"`
		} `json:"version"`
	}
	if err = json.Unmarshal([]byte(text), &status); err != nil {
		return 0, "", err
	}
	if status.Version.Protocol <= 0 {
		return 0, "", errors.New("the status has no version")
	}
	return status.Version.Protocol, status.Version.Name, nil
}

// splitAddress returns the host and the port of an address; without a port it
// is the game's default.
func splitAddress(address string) (string, int) {
	if host, service, err := net.SplitHostPort(address); err == nil {
		if port, err := strconv.Atoi(service); err == nil {
			return host, port
		}
		return host, defaultPort
	}
	return "", defaultPort
}

// helloPacket is the body of the Handshake packet: protocol version, server
// address and port, the state the client goes to.
func helloPacket(v version, host string, port int, state int32) []byte {
	hello := appendPrefixed(appendVarint(nil, v.number), host)
	return appendVarint(append(hello, byte(port>>8), byte(port)), state)
}
