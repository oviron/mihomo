// Package xmc is the "xmc" TCP mask of Xray-core's finalmask: the connection
// looks like a Minecraft Java Edition client logging in to a server and joining
// the world.
//
// The client sends the Handshake and Login Start packets with one of the
// configured player profiles, the server answers with an Encryption Request
// carrying an RSA key that both sides derive from the password, the client
// returns the session key and the password encrypted with it, and from then
// on both directions are AES-128-CFB8 as in the game. The server confirms the
// login with the signed profile of the player, and the two sides send padding
// shaped like the traffic of a player joining, in plugin message packets of
// the channel "xmc:pad". After that the payload travels in those of the channel
// "xmc:data", all that has come together once per game tick of 50 ms. A tick
// always sends something, so an idle connection has the pulse of a real one.
//
// The server presents one Minecraft version and refuses clients of any other.
// Unless it is configured, the client asks the server for its status first, as
// the game does for its server list.
//
// The server needs the same password, profiles and channels. An account of a
// third-party Yggdrasil API can take the place of password and profiles.
package xmc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/transport/finalmask/mask"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/http"
)

func init() {
	mask.RegisterTCP("xmc", func(settings map[string]any) (mask.TCPMask, error) {
		return New(settings)
	})
}

// Options are the settings of the mask.
type Options struct {
	// Password is the secret shared with the server.
	Password string `mask:"password,omitempty"`
	// Hostname is the server address the client names in its Handshake
	// packet; when empty it is the address the connection goes to.
	Hostname string `mask:"hostname,omitempty"`
	// Profiles are the players the client logs in as, one picked at random
	// for every connection. The server must have every one of them.
	Profiles []ProfileOptions `mask:"profiles,omitempty"`
	// Paddings is the padding sent after the login, instead of the preset. An
	// empty list turns the padding off, as NoPadding does.
	Paddings  []PaddingOptions `mask:"paddings,omitempty"`
	NoPadding bool             `mask:"no-padding,omitempty"`
	// DataChannel and PaddingChannel name the plugin message channels.
	DataChannel    string `mask:"data-channel,omitempty"`
	PaddingChannel string `mask:"padding-channel,omitempty"`
	// ProtocolVersion is the Minecraft version the server presents, 777 for
	// 26.3; 0 asks the server.
	ProtocolVersion int32 `mask:"protocol-version,omitempty"`
	// Yggdrasil is an account that replaces Password and Profiles.
	Yggdrasil *YggdrasilOptions `mask:"yggdrasil,omitempty"`
}

// PaddingOptions is one turn of the padding.
type PaddingOptions struct {
	// Length is the number of bytes, or a range of it.
	Length string `mask:"length,omitempty"`
	// Direction is "c2s" or "s2c".
	Direction string `mask:"direction,omitempty"`
	// Delay is the pause before the turn in milliseconds, or a range of it.
	Delay string `mask:"delay,omitempty"`
}

// ProfileOptions is a Minecraft account as the session server describes it
// (sessionserver.mojang.com/session/minecraft/profile/<uuid>?unsigned=false):
// the name, the UUID and the signed "textures" property.
type ProfileOptions struct {
	Username          string `mask:"username,omitempty"`
	UUID              string `mask:"uuid,omitempty"`
	TexturesValue     string `mask:"textures-value,omitempty"`
	TexturesSignature string `mask:"textures-signature,omitempty"`
}

type profile struct {
	username          string
	uuid              [16]byte
	texturesValue     string
	texturesSignature string
}

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9_]{3,16}$`)

// Mask is a parsed xmc mask.
type Mask struct {
	password string
	hostname string
	profiles []profile
	key      *serverKey

	paddings  []turn // nil for the preset
	noPadding bool

	dataChannel    string
	paddingChannel string
	dataField      []byte // the names as they are sent
	paddingField   []byte

	version *version // nil to ask the server

	account    *yggdrasil // nil for the login with the password
	clientOnce sync.Once
	client     *http.Client // for the API of the account
	clientErr  error
}

const (
	defaultDataChannel    = "xmc:data"
	defaultPaddingChannel = "xmc:pad"
	maxChannelName        = 128
)

var channelPattern = regexp.MustCompile(`^[a-z0-9_.-]+:[a-z0-9/._-]+$`)

// checkChannel accepts what the game does as the name of a channel, except for
// the game's own.
func checkChannel(name string) error {
	namespace, _, _ := strings.Cut(name, ":")
	switch {
	case len(name) > maxChannelName:
		return fmt.Errorf("%q is longer than %d bytes", name, maxChannelName)
	case !channelPattern.MatchString(name) || namespace == "..":
		return fmt.Errorf("%q is not a name like %s, of a-z, 0-9, '_', '-', '.', and '/' after the colon", name, defaultDataChannel)
	case namespace == "minecraft":
		return fmt.Errorf("%q: the minecraft namespace belongs to the game", name)
	}
	return nil
}

// New builds the mask from its settings.
func New(settings map[string]any) (*Mask, error) {
	var options Options
	if err := mask.Decode(settings, &options); err != nil {
		return nil, err
	}
	m := &Mask{
		password:       options.Password,
		hostname:       options.Hostname,
		noPadding:      options.NoPadding || (options.Paddings != nil && len(options.Paddings) == 0),
		dataChannel:    options.DataChannel,
		paddingChannel: options.PaddingChannel,
	}
	if options.Yggdrasil != nil {
		account, err := newYggdrasil(options.Yggdrasil)
		if err != nil {
			return nil, fmt.Errorf("yggdrasil: %w", err)
		}
		m.account, m.password = account, "" // Xray-core ignores it as well
	} else if len(options.Profiles) == 0 {
		return nil, errors.New("profiles are required")
	} else if m.password == "" {
		return nil, errors.New("empty password")
	}
	if len(m.password) > maxPasswordLength {
		return nil, fmt.Errorf("the password is %d bytes long, the protocol carries at most %d", len(m.password), maxPasswordLength)
	}
	if len(m.hostname) > maxString {
		return nil, fmt.Errorf("the hostname is longer than %d bytes", maxString)
	}
	for i, p := range options.Profiles {
		if !usernamePattern.MatchString(p.Username) {
			return nil, fmt.Errorf("profiles[%d]: invalid username %q", i, p.Username)
		}
		id, err := parseUUID(p.UUID)
		if err != nil {
			return nil, fmt.Errorf("profiles[%d]: invalid uuid: %w", i, err)
		}
		if p.TexturesValue == "" || p.TexturesSignature == "" {
			return nil, fmt.Errorf("profiles[%d]: textures-value and textures-signature are required", i)
		}
		// The server sends them back as strings, which have this limit.
		if len(p.TexturesValue) > maxString || len(p.TexturesSignature) > maxString {
			return nil, fmt.Errorf("profiles[%d]: the textures are longer than %d bytes", i, maxString)
		}
		m.profiles = append(m.profiles, profile{
			username:          p.Username,
			uuid:              id,
			texturesValue:     p.TexturesValue,
			texturesSignature: p.TexturesSignature,
		})
	}
	if m.noPadding && len(options.Paddings) > 0 {
		return nil, errors.New("no-padding and paddings exclude each other")
	}
	var err error
	if m.paddings, err = parsePaddings(options.Paddings); err != nil {
		return nil, fmt.Errorf("paddings: %w", err)
	}
	if m.dataChannel == "" {
		m.dataChannel = defaultDataChannel
	}
	if m.paddingChannel == "" {
		m.paddingChannel = defaultPaddingChannel
	}
	if err = checkChannel(m.dataChannel); err != nil {
		return nil, fmt.Errorf("data-channel: %w", err)
	}
	if err = checkChannel(m.paddingChannel); err != nil {
		return nil, fmt.Errorf("padding-channel: %w", err)
	}
	if m.dataChannel == m.paddingChannel {
		return nil, errors.New("data-channel and padding-channel are the same")
	}
	m.dataField = appendPrefixed(nil, m.dataChannel)
	m.paddingField = appendPrefixed(nil, m.paddingChannel)
	if options.ProtocolVersion != 0 {
		v, err := versionByNumber(options.ProtocolVersion)
		if err != nil {
			return nil, err
		}
		m.version = &v
	}
	if m.account != nil {
		return m, nil // the server has a random key
	}
	// Derived here and not for every connection: it takes a prime search.
	if m.key, err = keyFor(m.password); err != nil {
		return nil, fmt.Errorf("derive the server key: %w", err)
	}
	return m, nil
}

// parseUUID reads a UUID in the spellings Xray-core takes: 32 hex digits, the
// form with dashes, and that form in braces or after "urn:uuid:".
func parseUUID(s string) (uuid.UUID, error) {
	switch {
	case len(s) == 36+9 && strings.EqualFold(s[:9], "urn:uuid:"):
		s = s[9:]
	case len(s) == 36+2 && s[0] == '{' && s[37] == '}':
		s = s[1:37]
	case len(s) != 36 && len(s) != 32:
		return uuid.Nil, fmt.Errorf("%q is not a UUID", s)
	}
	return uuid.FromString(s)
}

// turns returns the padding of one connection.
func (m *Mask) turns() []turn {
	switch {
	case m.noPadding:
		return nil
	case m.paddings != nil:
		return m.paddings
	}
	return presetTurns()
}

// WrapConnTo returns a connection that logs in on its first Read or Write. The
// server is asked for its version here, over a connection of its own.
func (m *Mask) WrapConnTo(ctx context.Context, conn net.Conn, dialer mask.Dialer, address string) (net.Conn, error) {
	if m.account != nil {
		m.clientOnce.Do(func() { m.client, m.clientErr = newYggdrasilClient(dialer) })
		if m.clientErr != nil {
			return nil, fmt.Errorf("xmc: %w", m.clientErr)
		}
	}
	if m.version != nil {
		return m.wrap(conn, *m.version), nil
	}
	v, err := m.detectVersion(ctx, dialer, address)
	if err != nil {
		return nil, fmt.Errorf("xmc: %w", err)
	}
	return m.wrap(conn, v), nil
}

// WrapConn is WrapConnTo without the means to ask the server.
func (m *Mask) WrapConn(conn net.Conn) (net.Conn, error) {
	if m.account != nil {
		return nil, errors.New("xmc: a yggdrasil account needs a dialer to reach its API")
	}
	if m.version != nil {
		return m.wrap(conn, *m.version), nil
	}
	return m.wrap(conn, latestVersion), nil
}

func (m *Mask) wrap(conn net.Conn, v version) *Conn {
	return &Conn{
		conn:          conn,
		mask:          m,
		version:       v,
		wire:          wire{r: conn, w: conn},
		deadlines:     deadlines{conn: conn, changed: make(chan struct{})},
		handshakeDone: make(chan struct{}),
		answers:       make(chan answer, 32),
		room:          make(chan struct{}),
		closed:        make(chan struct{}),
	}
}
