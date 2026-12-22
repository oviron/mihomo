package xraytest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fmYggdrasil is an account server with one account of two players. Like the
// real ones it remembers a single game server per player.
type fmYggdrasil struct {
	*httptest.Server
	key     *rsa.PrivateKey
	forged  bool              // sign the textures with another key
	players map[string]string // names by ID

	mu     sync.Mutex
	tokens map[string]string // bound player by token
	joined map[string]string // game server by player
	logins int
}

const (
	fmYggdrasilOne = "0123456789abcdef0123456789abcdef"
	fmYggdrasilTwo = "fedcba9876543210fedcba9876543210"
)

func fmStartYggdrasil(t *testing.T) *fmYggdrasil {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	y := &fmYggdrasil{
		key:     key,
		players: map[string]string{fmYggdrasilOne: "Player_One", fmYggdrasilTwo: "Player_Two"},
		tokens:  map[string]string{},
		joined:  map[string]string{},
	}
	y.Server = httptest.NewServer(http.HandlerFunc(y.serve))
	t.Cleanup(y.Close)
	return y
}

func (y *fmYggdrasil) serve(w http.ResponseWriter, r *http.Request) {
	y.mu.Lock()
	defer y.mu.Unlock()
	var request struct {
		Username, Password, AccessToken, ServerID string
		SelectedProfile                           any
	}
	_ = json.NewDecoder(r.Body).Decode(&request)
	refuse := func() {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(obj{"error": "ForbiddenOperationException", "errorMessage": "Invalid token."})
	}
	switch strings.TrimPrefix(r.URL.Path, "/api") {
	case "/authserver/authenticate":
		if request.Username != "user@example.org" || request.Password != "account password" {
			refuse()
			return
		}
		y.logins++
		token := fmt.Sprint("token", y.logins)
		y.tokens[token] = ""
		_ = json.NewEncoder(w).Encode(obj{"accessToken": token, "clientToken": "client", "availableProfiles": []obj{
			{"id": fmYggdrasilOne, "name": "Player_One"}, {"id": fmYggdrasilTwo, "name": "Player_Two"},
		}})
	case "/authserver/refresh":
		if _, ok := y.tokens[request.AccessToken]; !ok {
			refuse()
			return
		}
		delete(y.tokens, request.AccessToken)
		player := request.SelectedProfile.(map[string]any)
		token := request.AccessToken + "bound"
		y.tokens[token] = player["id"].(string)
		_ = json.NewEncoder(w).Encode(obj{"accessToken": token, "clientToken": "client", "selectedProfile": player})
	case "/sessionserver/session/minecraft/join":
		if player := y.tokens[request.AccessToken]; player == "" || player != request.SelectedProfile {
			refuse()
			return
		}
		y.joined[request.SelectedProfile.(string)] = request.ServerID
		w.WriteHeader(http.StatusNoContent)
	case "/sessionserver/session/minecraft/hasJoined":
		for id, name := range y.players {
			if name == r.URL.Query().Get("username") && y.joined[id] == r.URL.Query().Get("serverId") {
				value := base64.StdEncoding.EncodeToString([]byte("textures of " + name))
				digest := sha1.Sum([]byte(value))
				key := y.key
				if y.forged {
					key, _ = rsa.GenerateKey(rand.Reader, 2048)
				}
				signature, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, digest[:])
				_ = json.NewEncoder(w).Encode(obj{"id": id, "name": name, "properties": []obj{{
					"name": "textures", "value": value, "signature": base64.StdEncoding.EncodeToString(signature),
				}}})
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		der, _ := x509.MarshalPKIXPublicKey(&y.key.PublicKey)
		_ = json.NewEncoder(w).Encode(obj{"signaturePublickey": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))})
	}
}

func TestFinalmaskXMCYggdrasil(t *testing.T) {
	tg := startTargets(t)
	settings := func(y *fmYggdrasil, password string, allow ...string) (server, client obj) {
		list := make([]obj, len(allow))
		for i, id := range allow {
			list[i] = obj{"uuid": id}
		}
		return obj{"yggdrasil": obj{"api": y.URL + "/api", "allow": list}},
			obj{"yggdrasil": obj{"api": y.URL + "/api", "username": "user@example.org", "password": password, "player": "Player_Two"}}
	}

	t.Run("login", func(t *testing.T) {
		y := fmStartYggdrasil(t)
		server, client := settings(y, "account password", fmYggdrasilTwo)
		_, proxy, _ := fmXMCStart(t, "", false, server, client)
		// several connections at once share the account
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, err := proxy.DialContext(t.Context(), tcpMetadata(tg.tcp))
				if err != nil {
					errs[i] = err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
				if _, err = conn.Write([]byte("ping")); err == nil {
					_, err = conn.Read(make([]byte, 4))
				}
				errs[i] = err
			}()
		}
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
		checkTCP(t, proxy, tg)
		y.mu.Lock()
		require.Equal(t, 1, y.logins, "the token is kept")
		clear(y.tokens) // and renewed when it is revoked
		y.mu.Unlock()
		checkTCP(t, proxy, tg)
		y.mu.Lock()
		defer y.mu.Unlock()
		require.Equal(t, 2, y.logins)
	})
	t.Run("not-allowed", func(t *testing.T) {
		server, client := settings(fmStartYggdrasil(t), "account password", fmYggdrasilOne)
		_, proxy, _ := fmXMCStart(t, "", false, server, client)
		require.ErrorContains(t, fmXMCDialError(t, proxy, tg), "multiplayer.disconnect.not_whitelisted")
	})
	t.Run("wrong-account-password", func(t *testing.T) {
		server, client := settings(fmStartYggdrasil(t), "wrong")
		_, proxy, _ := fmXMCStart(t, "", false, server, client)
		require.ErrorContains(t, fmXMCDialError(t, proxy, tg), "ForbiddenOperationException")
	})
	t.Run("forged-textures", func(t *testing.T) {
		y := fmStartYggdrasil(t)
		y.forged = true
		server, client := settings(y, "account password")
		_, proxy, _ := fmXMCStart(t, "", false, server, client)
		require.ErrorContains(t, fmXMCDialError(t, proxy, tg), "signature of the player's textures")
	})
}
