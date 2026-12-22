package xmc

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The examples of the protocol documentation.
func TestJoinHash(t *testing.T) {
	require.Equal(t, "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48", joinHash("Notch", nil, nil))
	require.Equal(t, "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1", joinHash("jeb_", nil, nil))
	require.Equal(t, "88e16a1019277b15d58faf0541e11910eb756f6", joinHash("simon", nil, nil))
	require.Equal(t, joinHash("simon", nil, nil), joinHash("s", []byte("im"), []byte("on")))
}

func TestYggdrasilSettings(t *testing.T) {
	build := func(change map[string]any) (*Mask, error) {
		account := map[string]any{"api": "https://example.org/api/yggdrasil/", "username": "u", "password": "p"}
		for key, value := range change {
			account[key] = value
		}
		return New(map[string]any{"yggdrasil": account})
	}
	m, err := build(map[string]any{"allow": []any{map[string]any{"uuid": "x"}}})
	require.NoError(t, err)
	require.Equal(t, "https://example.org/api/yggdrasil", m.account.api)
	again, err := build(nil)
	require.NoError(t, err)
	require.Same(t, m.account, again.account, "one account, one login at a time")
	other, err := build(map[string]any{"player": "Player_One"})
	require.NoError(t, err)
	require.NotSame(t, m.account, other.account)
	_, err = m.WrapConn(nil)
	require.Error(t, err)

	for name, change := range map[string]map[string]any{
		"no api":      {"api": ""},
		"scheme":      {"api": "ftp://example.org"},
		"no host":     {"api": "https:///api"},
		"query":       {"api": "https://example.org/?a=b"},
		"no username": {"username": ""},
		"no password": {"password": ""},
		"bad player":  {"player": "no player"},
	} {
		_, err := build(change)
		require.ErrorContains(t, err, "yggdrasil: ", name)
	}
}
