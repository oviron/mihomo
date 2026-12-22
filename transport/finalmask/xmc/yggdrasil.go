package xmc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/transport/finalmask/mask"

	"github.com/metacubex/http"
)

// Yggdrasil is the account API of Minecraft as third-party servers offer it.
// The client logs in to an account there and tells the API which game server
// it joins; the game server asks the API whether that is so. This takes the
// place of the password: the hash the two compare covers the session key and
// the public key of the server, so nobody can sit in between.

const (
	yggdrasilTimeout = 15 * time.Second
	yggdrasilMaxBody = 1 << 20
)

// YggdrasilOptions is an account of a Yggdrasil API.
type YggdrasilOptions struct {
	API      string `mask:"api,omitempty"`
	Username string `mask:"username,omitempty"`
	Password string `mask:"password,omitempty"`
	// Player is needed when the account has several.
	Player string `mask:"player,omitempty"`
	// Allow is for the server.
	Allow any `mask:"allow,omitempty"`
}

type yggdrasilPlayer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// yggdrasilToken is what a login to the account gives.
type yggdrasilToken struct {
	AccessToken string            `json:"accessToken"`
	ClientToken string            `json:"clientToken"`
	Selected    *yggdrasilPlayer  `json:"selectedProfile"`
	Available   []yggdrasilPlayer `json:"availableProfiles"`
}

// yggdrasilError is a refusal of the API.
type yggdrasilError struct {
	status  int
	Code    string `json:"error"`
	Message string `json:"errorMessage"`
}

func (e *yggdrasilError) Error() string {
	return strings.TrimSuffix(fmt.Sprintf("status %d: %s: %s", e.status, e.Code, e.Message), ": ")
}

// yggdrasil is an account. All masks with the same one share it.
type yggdrasil struct {
	api                        string
	username, password, player string

	// turn holds a value while a connection logs in. The API remembers one
	// game server per player: a second login would make it forget the first
	// before that server has asked.
	turn chan struct{}

	mu           sync.Mutex
	token        yggdrasilToken
	signatureKey *rsa.PublicKey
}

var (
	accountsMu sync.Mutex
	accounts   = map[[sha256.Size]byte]*yggdrasil{}
)

func newYggdrasil(options *YggdrasilOptions) (*yggdrasil, error) {
	api, err := url.Parse(strings.TrimSpace(options.API))
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	if (api.Scheme != "http" && api.Scheme != "https") || api.Host == "" || api.RawQuery != "" || api.Fragment != "" {
		return nil, errors.New("api must be an http or https URL without a query")
	}
	if options.Username == "" || options.Password == "" {
		return nil, errors.New("username and password are required")
	}
	if options.Player != "" && !usernamePattern.MatchString(options.Player) {
		return nil, fmt.Errorf("invalid player %q", options.Player)
	}
	y := &yggdrasil{
		api:      strings.TrimSuffix(api.String(), "/"),
		username: options.Username,
		password: options.Password,
		player:   options.Player,
		turn:     make(chan struct{}, 1),
	}
	key := sha256.Sum256([]byte(strings.Join([]string{y.api, y.username, y.password, y.player}, "\x00")))
	accountsMu.Lock()
	defer accountsMu.Unlock()
	if known := accounts[key]; known != nil {
		return known, nil
	}
	accounts[key] = y
	return y, nil
}

// newYggdrasilClient makes the HTTP client for the API, which is reached the
// way the server is, without the masks.
func newYggdrasilClient(dialer mask.Dialer) (*http.Client, error) {
	config, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: yggdrasilTimeout,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSClientConfig:     config,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
		},
		// the password goes to the server of the config and nowhere else
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// call sends request as JSON, or nothing with GET when it is nil, and reads
// the answer into response.
func (y *yggdrasil) call(ctx context.Context, client *http.Client, path string, request, response any) error {
	method, body := http.MethodGet, io.Reader(nil)
	if request != nil {
		encoded, err := json.Marshal(request)
		if err != nil {
			return err
		}
		method, body = http.MethodPost, bytes.NewReader(encoded)
	}
	r, err := http.NewRequestWithContext(ctx, method, y.api+path, body)
	if err != nil {
		return err
	}
	r.Header.Set("Accept", "application/json")
	if request != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	reply, err := client.Do(r)
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	content, err := io.ReadAll(io.LimitReader(reply.Body, yggdrasilMaxBody))
	if err != nil {
		return err
	}
	if reply.StatusCode < 200 || reply.StatusCode > 299 {
		refusal := &yggdrasilError{status: reply.StatusCode}
		_ = json.Unmarshal(content, refusal)
		return refusal
	}
	if response == nil || len(bytes.TrimSpace(content)) == 0 {
		return nil
	}
	return json.Unmarshal(content, response)
}

// login returns the access token and the player, from the login before if
// there was one. The caller holds mu.
func (y *yggdrasil) login(ctx context.Context, client *http.Client) (yggdrasilToken, error) {
	if y.token.AccessToken != "" {
		return y.token, nil
	}
	request := map[string]any{
		"agent":    map[string]any{"name": "Minecraft", "version": 1},
		"username": y.username,
		"password": y.password,
	}
	if y.token.ClientToken != "" {
		request["clientToken"] = y.token.ClientToken
	}
	var token yggdrasilToken
	if err := y.call(ctx, client, "/authserver/authenticate", request, &token); err != nil {
		return token, fmt.Errorf("authenticate: %w", err)
	}
	if token.AccessToken == "" {
		return token, errors.New("authenticate: no access token")
	}
	player, err := y.choose(&token)
	if err != nil {
		return token, err
	}
	if token.Selected == nil || !sameID(token.Selected.ID, player.ID) {
		// The token has to be bound to the player, which the API does by
		// itself only when the account has a single one.
		var bound yggdrasilToken
		err = y.call(ctx, client, "/authserver/refresh", map[string]any{
			"accessToken": token.AccessToken, "clientToken": token.ClientToken, "selectedProfile": player,
		}, &bound)
		if err != nil {
			return token, fmt.Errorf("refresh: %w", err)
		}
		if bound.AccessToken == "" {
			return token, errors.New("refresh: no access token")
		}
		token.AccessToken = bound.AccessToken
		if bound.ClientToken != "" {
			token.ClientToken = bound.ClientToken
		}
		if bound.Selected != nil {
			player = *bound.Selected
		}
	}
	if _, err = player.profile(); err != nil {
		return token, err
	}
	token.Selected, token.Available = &player, nil
	y.token = token
	return token, nil
}

// choose returns the player of the config, or the only one.
func (y *yggdrasil) choose(token *yggdrasilToken) (yggdrasilPlayer, error) {
	if y.player == "" {
		switch {
		case token.Selected != nil:
			return *token.Selected, nil
		case len(token.Available) == 1:
			return token.Available[0], nil
		}
		return yggdrasilPlayer{}, fmt.Errorf("the account has %d players, set player to choose one", len(token.Available))
	}
	for _, player := range token.Available {
		if player.Name == y.player {
			return player, nil
		}
	}
	for _, player := range token.Available {
		if strings.EqualFold(player.Name, y.player) {
			return player, nil
		}
	}
	return yggdrasilPlayer{}, fmt.Errorf("the account has no player %q", y.player)
}

// profile is the player without the textures, which the game server tells.
func (p *yggdrasilPlayer) profile() (profile, error) {
	id, err := parseUUID(p.ID)
	if err != nil {
		return profile{}, err
	}
	return profile{username: p.Name, uuid: id}, nil
}

func sameID(a, b string) bool {
	return strings.EqualFold(strings.ReplaceAll(a, "-", ""), strings.ReplaceAll(b, "-", ""))
}

// currentPlayer logs in to the account if need be.
func (y *yggdrasil) currentPlayer(ctx context.Context, client *http.Client) (profile, error) {
	y.mu.Lock()
	defer y.mu.Unlock()
	token, err := y.login(ctx, client)
	if err != nil {
		return profile{}, err
	}
	return token.Selected.profile()
}

// join tells the API that the player joins the game server with the given
// hash. A token that is not valid any more is renewed once.
func (y *yggdrasil) join(ctx context.Context, client *http.Client, hash string) (profile, error) {
	y.mu.Lock()
	defer y.mu.Unlock()
	for retry := true; ; retry = false {
		token, err := y.login(ctx, client)
		if err != nil {
			return profile{}, err
		}
		err = y.call(ctx, client, "/sessionserver/session/minecraft/join", map[string]any{
			"accessToken":     token.AccessToken,
			"selectedProfile": strings.ReplaceAll(token.Selected.ID, "-", ""),
			"serverId":        hash,
		}, nil)
		if err == nil {
			return token.Selected.profile()
		}
		var refusal *yggdrasilError
		if !errors.As(err, &refusal) || (refusal.status != http.StatusForbidden && refusal.Code != "ForbiddenOperationException") {
			return profile{}, fmt.Errorf("join: %w", err)
		}
		y.token = yggdrasilToken{}
		if !retry {
			return profile{}, fmt.Errorf("join: %w", err)
		}
	}
}

// checkTextures verifies that the API signed the textures the game server
// sent. The key of the API is fetched again when it does not fit.
func (y *yggdrasil) checkTextures(ctx context.Context, client *http.Client, p profile) error {
	signature, err := base64.StdEncoding.DecodeString(p.texturesSignature)
	if err != nil {
		signature, err = base64.RawStdEncoding.DecodeString(p.texturesSignature)
	}
	if err != nil || len(signature) == 0 {
		return errors.New("the textures of the player are not signed")
	}
	digest := sha1.Sum([]byte(p.texturesValue))

	y.mu.Lock()
	defer y.mu.Unlock()
	if y.signatureKey != nil && rsa.VerifyPKCS1v15(y.signatureKey, crypto.SHA1, digest[:], signature) == nil {
		return nil
	}
	var metadata struct {
		Key string `json:"signaturePublickey"`
	}
	if err = y.call(ctx, client, "", nil, &metadata); err != nil {
		// some want the slash at the end
		if y.call(ctx, client, "/", nil, &metadata) != nil {
			return fmt.Errorf("fetch the signature key: %w", err)
		}
	}
	key, err := parseSignatureKey(metadata.Key)
	if err != nil {
		return fmt.Errorf("signature key: %w", err)
	}
	y.signatureKey = key
	if err = rsa.VerifyPKCS1v15(key, crypto.SHA1, digest[:], signature); err != nil {
		return fmt.Errorf("the signature of the player's textures: %w", err)
	}
	return nil
}

// parseSignatureKey reads a public key in PEM or bare base64.
func parseSignatureKey(text string) (*rsa.PublicKey, error) {
	var der []byte
	if block, _ := pem.Decode([]byte(strings.TrimSpace(text))); block != nil {
		der = block.Bytes
	} else {
		var err error
		if der, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), "")); err != nil {
			return nil, err
		}
	}
	return parseRSAKey(der)
}

func parseRSAKey(der []byte) (*rsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	if key.N.BitLen() < 1024 {
		return nil, fmt.Errorf("an RSA key of only %d bits", key.N.BitLen())
	}
	return key, nil
}

// joinHash is how the game names a session: the SHA-1 of the server ID, the
// session key and the server's public key, as a signed number in hex.
func joinHash(serverID string, secret, publicKey []byte) string {
	h := sha1.New()
	h.Write([]byte(serverID))
	h.Write(secret)
	h.Write(publicKey)
	sum := h.Sum(nil)
	n := new(big.Int).SetBytes(sum)
	if sum[0]&0x80 != 0 {
		n.Sub(n, new(big.Int).Lsh(big.NewInt(1), sha1.Size*8))
	}
	return n.Text(16)
}
