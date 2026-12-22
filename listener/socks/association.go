package socks

import (
	"net"
	"net/netip"
	"sync"

	C "github.com/metacubex/mihomo/constant"
)

// associationKey ties the datagrams of a client to its UDP ASSOCIATE request.
// They come from another source port than the control connection, but arrive on
// the port it was made to. The port keeps the listeners apart: each may have
// its own users.
type associationKey struct {
	peer netip.Addr
	port uint16
}

type association struct {
	user string
}

var (
	associationMu sync.RWMutex
	// the live associations of a key, the newest last
	associations = make(map[associationKey][]*association)
)

func newAssociationKey(remote, local net.Addr) (key associationKey, ok bool) {
	var r, l C.Metadata
	if r.SetRemoteAddr(remote) != nil || l.SetRemoteAddr(local) != nil {
		return key, false
	}
	peer := r.AddrPort().Addr()
	if !peer.IsValid() {
		return key, false
	}
	return associationKey{peer: peer.Unmap(), port: l.AddrPort().Port()}, true
}

// addAssociation registers the user until the returned func is called.
func addAssociation(key associationKey, user string) (remove func()) {
	entry := &association{user: user}
	associationMu.Lock()
	associations[key] = append(associations[key], entry)
	associationMu.Unlock()

	return func() {
		associationMu.Lock()
		defer associationMu.Unlock()
		old := associations[key]
		left := make([]*association, 0, len(old))
		for _, a := range old {
			if a != entry {
				left = append(left, a)
			}
		}
		if len(left) == 0 {
			delete(associations, key)
		} else {
			associations[key] = left
		}
	}
}

// lookupAssociation returns the user of the newest live association.
func lookupAssociation(key associationKey) (user string, ok bool) {
	associationMu.RLock()
	defer associationMu.RUnlock()
	live := associations[key]
	if len(live) == 0 {
		return "", false
	}
	return live[len(live)-1].user, true
}
