package xmc

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	require.NoError(t, err)
	return b
}

func testSettings(password string, usernames ...string) map[string]any {
	var profiles []any
	for _, name := range usernames {
		digest := sha256.Sum256([]byte(name))
		profiles = append(profiles, map[string]any{
			"username":           name,
			"uuid":               hex.EncodeToString(digest[:16]),
			"textures-value":     strings.Repeat("texture-value-", 40),
			"textures-signature": strings.Repeat("texture-signature-", 24),
		})
	}
	return map[string]any{"password": password, "profiles": profiles}
}

func TestSettings(t *testing.T) {
	m, err := New(map[string]any{
		"password": "secret-password",
		"hostname": "mc.example.org",
		"profiles": []any{
			map[string]any{
				"username": "Player_1", "uuid": "0123456789abcdef0123456789abcdef",
				"textures-value": "value", "textures-signature": "signature",
			},
			// the names of Xray-core's JSON and the dashed form of the UUID
			map[string]any{
				"username": "abc", "uuid": "01234567-89ab-cdef-0123-456789abcdef",
				"texturesValue": "v", "texturesSignature": "s",
			},
		},
	})
	require.NoError(t, err)
	require.Equal(t, "mc.example.org", m.hostname)
	id := [16]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	require.Equal(t, []profile{
		{username: "Player_1", uuid: id, texturesValue: "value", texturesSignature: "signature"},
		{username: "abc", uuid: id, texturesValue: "v", texturesSignature: "s"},
	}, m.profiles)
	require.Len(t, m.key.der, 162)

	// The longest password that fits into the encrypted verify token.
	_, err = New(testSettings(strings.Repeat("p", 113), "player"))
	require.NoError(t, err)

	with := func(change func(settings, profile map[string]any)) map[string]any {
		settings := testSettings("secret-password", "player")
		change(settings, settings["profiles"].([]any)[0].(map[string]any))
		return settings
	}
	for name, settings := range map[string]map[string]any{
		"no password":       with(func(s, _ map[string]any) { delete(s, "password") }),
		"long password":     with(func(s, _ map[string]any) { s["password"] = strings.Repeat("p", 114) }),
		"no profiles":       with(func(s, _ map[string]any) { delete(s, "profiles") }),
		"empty profiles":    with(func(s, _ map[string]any) { s["profiles"] = []any{} }),
		"long hostname":     with(func(s, _ map[string]any) { s["hostname"] = strings.Repeat("h", 4097) }),
		"short username":    with(func(_, p map[string]any) { p["username"] = "ab" }),
		"long username":     with(func(_, p map[string]any) { p["username"] = "abcdefghijklmnopq" }),
		"username charset":  with(func(_, p map[string]any) { p["username"] = "play er" }),
		"no uuid":           with(func(_, p map[string]any) { delete(p, "uuid") }),
		"bad uuid":          with(func(_, p map[string]any) { p["uuid"] = "0123456789abcdef" }),
		"no textures value": with(func(_, p map[string]any) { delete(p, "textures-value") }),
		"no signature":      with(func(_, p map[string]any) { p["textures-signature"] = "" }),
		"long textures":     with(func(_, p map[string]any) { p["textures-value"] = strings.Repeat("v", 4097) }),
		"yggdrasil":         with(func(s, _ map[string]any) { s["yggdrasil"] = map[string]any{"api": "https://example.org"} }),
		"old version":       with(func(s, _ map[string]any) { s["protocol-version"] = 766 }),
		"new version":       with(func(s, _ map[string]any) { s["protocolVersion"] = 778 }),
		"negative version":  with(func(s, _ map[string]any) { s["protocol-version"] = -1 }),
		"same channels":     with(func(s, _ map[string]any) { s["data-channel"] = defaultPaddingChannel }),
		"game channel":      with(func(s, _ map[string]any) { s["data-channel"] = "minecraft:brand" }),
		"no namespace":      with(func(s, _ map[string]any) { s["padding-channel"] = "pad" }),
		"two colons":        with(func(s, _ map[string]any) { s["padding-channel"] = "a:b:c" }),
		"dots namespace":    with(func(s, _ map[string]any) { s["padding-channel"] = "..:pad" }),
		"channel charset":   with(func(s, _ map[string]any) { s["data-channel"] = "Xmc:data" }),
		"long channel":      with(func(s, _ map[string]any) { s["data-channel"] = "a:" + strings.Repeat("b", 127) }),
		"unknown type":      with(func(s, _ map[string]any) { s["profiles"] = "player" }),
	} {
		_, err := New(settings)
		require.Error(t, err, name)
	}
}

func TestPaddingSettings(t *testing.T) {
	build := func(change map[string]any) (*Mask, error) {
		settings := testSettings("secret-password", "player")
		for key, value := range change {
			settings[key] = value
		}
		return New(settings)
	}
	m, err := build(nil)
	require.NoError(t, err)
	require.False(t, m.noPadding)
	require.Len(t, m.turns(), 20)
	require.Nil(t, m.version)
	require.Equal(t, "\x08xmc:data", string(m.dataField))
	require.Equal(t, "\x07xmc:pad", string(m.paddingField))

	for _, change := range []map[string]any{
		{"no-padding": true}, {"noPadding": true}, {"paddings": []any{}}, {"noPadding": true, "paddings": []any{}},
	} {
		m, err = build(change)
		require.NoError(t, err)
		require.True(t, m.noPadding, change)
		require.Empty(t, m.turns())
	}

	m, err = build(map[string]any{
		"paddings": []any{
			map[string]any{"length": "100-200", "direction": "c2s", "delay": "5-10"},
			map[string]any{"length": 3000, "direction": "server-to-client", "delay": 20},
			map[string]any{"length": "1", "direction": "client-to-server"},
			map[string]any{"length": "7-9", "direction": "s2c"},
		},
		"dataChannel": "a_b.c-d:e/f", "padding-channel": "x:y", "protocolVersion": 775,
	})
	require.NoError(t, err)
	require.Equal(t, []turn{
		{fromClient: true, min: 100, max: 200, delay: milliseconds(5, 10)},
		{min: 3000, max: 3000, delay: milliseconds(20, 20)},
		{fromClient: true, min: 1, max: 1},
		{min: 7, max: 9},
	}, m.turns())
	require.Equal(t, "a_b.c-d:e/f", m.dataChannel)
	require.Equal(t, "x:y", m.paddingChannel)
	require.EqualValues(t, 775, m.version.number)

	turnOf := func(length, direction, delay string) map[string]any {
		return map[string]any{"length": length, "direction": direction, "delay": delay}
	}
	repeat := func(n int, turn map[string]any) (list []any) {
		for i := 0; i < n; i++ {
			list = append(list, turn)
		}
		return list
	}
	for name, list := range map[string][]any{
		"no length":            {turnOf("", "c2s", "")},
		"zero length":          {turnOf("3", "c2s", ""), turnOf("0", "c2s", "")},
		"reversed length":      {turnOf("20-10", "c2s", "")},
		"bad length":           {turnOf("ten", "c2s", "")},
		"long turn":            {turnOf("8388609", "c2s", "")},
		"long in total":        repeat(9, turnOf("8388608", "c2s", "")),
		"no direction":         {turnOf("10", "", "")},
		"bad direction":        {turnOf("10", "up", "")},
		"negative delay":       {turnOf("10", "c2s", "-1")},
		"reversed delay":       {turnOf("10", "c2s", "5-1")},
		"bad delay":            {turnOf("10", "c2s", "soon")},
		"long delay":           {turnOf("10", "c2s", "110001")},
		"delays in total":      repeat(2, turnOf("10", "c2s", "60000")),
		"too many":             repeat(257, turnOf("10", "c2s", "")),
		"server first":         {turnOf("10", "s2c", ""), turnOf("10", "c2s", "")},
		"first turn too short": {turnOf("2-10", "c2s", "")},
	} {
		_, err = build(map[string]any{"paddings": list})
		require.ErrorContains(t, err, "paddings: ", name)
	}
	_, err = build(map[string]any{"no-padding": true, "paddings": repeat(1, turnOf("10", "c2s", ""))})
	require.Error(t, err)
}

// The vectors were computed with the derivation of Xray-core 26.11.9 fed with
// separately built seeds; the first password and its hash are those of
// Xray-core's own test.
func TestKeyDerivation(t *testing.T) {
	for _, test := range []struct {
		password   string
		privateKey string // SHA-256 of the PKCS#1 private key
		publicKey  string // SHA-256 of the PKIX public key
	}{
		{
			"deterministic-rsa-key-golden",
			"3a8c4ad56a6fb42dab73c4d5fc3af754460a2db1441edc0970cbc7f4e0798d2f",
			"8ba32fc7659e866c673236080355d879efdbb0ed0e55f090014ba34cfd21504b",
		},
		{
			"password",
			"fb063a96a65d69b4227924d56f7cbb7fd21e8e9ccd2fea8545d8ae817f7c2be7",
			"81678ee9a5d1893de3f7f4812086a7b4c65b05766a83964cecb256409a0255e2",
		},
		{
			"0123456789abcdef0123456789abcdef",
			"efda06d26ce8171685268d802caf990a86788abc9ecc27f9fe3e2e9f4005dcc9",
			"c0589e1e67582a3d1d9ca036296f45e8678291bedf88e58d18edec7e4b3cb2da",
		},
		{
			// 36 bytes, a length Xray-core before 26.12 derived a broken key from
			"b831381d-6324-4d53-ad4f-8cda48b30811",
			"76a411670cfa0edf820ed3886c8776f4f04a70e785c280a6b9993d4860ab833f",
			"cf51262aa03626af2ff9e498f5badc7452fb2bbea9d51f1e3320651db4f8c22f",
		},
	} {
		key, err := deriveKey(test.password)
		require.NoError(t, err)
		sum := sha256.Sum256(key.der)
		require.Equal(t, test.publicKey, hex.EncodeToString(sum[:]), test.password)
		require.Equal(t, 1024, key.public.N.BitLen())

		private := testPrivateKey(test.password)
		require.NoError(t, private.Validate())
		require.Equal(t, key.public.N, private.N)
		sum = sha256.Sum256(x509.MarshalPKCS1PrivateKey(private))
		require.Equal(t, test.privateKey, hex.EncodeToString(sum[:]), test.password)
	}

}

// The key of a password is derived once while the password is among the last
// few that were used; the cache does not grow beyond that.
func TestKeyCache(t *testing.T) {
	first, err := keyFor("cached password 0")
	require.NoError(t, err)
	again, err := keyFor("cached password 0")
	require.NoError(t, err)
	require.Same(t, first, again)

	var last *serverKey
	for i := 1; i <= keyCacheSize; i++ {
		last, err = keyFor(fmt.Sprintf("cached password %d", i))
		require.NoError(t, err)
	}
	keysMu.Lock()
	require.Len(t, keys, keyCacheSize)
	keysMu.Unlock()
	again, err = keyFor(fmt.Sprintf("cached password %d", keyCacheSize))
	require.NoError(t, err)
	require.Same(t, last, again)
	// the oldest password was dropped; its key is derived again
	again, err = keyFor("cached password 0")
	require.NoError(t, err)
	require.NotSame(t, first, again)
	require.Equal(t, first.der, again.der)
	keysMu.Lock()
	require.Len(t, keys, keyCacheSize)
	keysMu.Unlock()
}

// The spellings of a UUID are those google/uuid, which Xray-core uses, reads.
func TestUUIDSpellings(t *testing.T) {
	want := [16]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	for _, spelling := range []string{
		"0123456789abcdef0123456789abcdef",
		"0123456789ABCDEF0123456789abcdef",
		"01234567-89ab-cdef-0123-456789abcdef",
		"01234567-89AB-CDEF-0123-456789ABCDEF",
		"{01234567-89ab-cdef-0123-456789abcdef}",
		"urn:uuid:01234567-89ab-cdef-0123-456789abcdef",
		"URN:UUID:01234567-89ab-cdef-0123-456789abcdef",
		"Urn:Uuid:01234567-89AB-cdef-0123-456789abcdef",
	} {
		id, err := parseUUID(spelling)
		require.NoError(t, err, spelling)
		require.EqualValues(t, want, id, spelling)
	}
	for _, spelling := range []string{
		"",
		"0123456789abcdef",
		"0123456789abcdef0123456789abcdeg",
		"01234567-89ab-cdef-0123-456789abcde",
		"0123456789ab-cdef-0123-456789abcdef-",
		"01234567089ab-cdef-0123-456789abcdef",
		"{0123456789abcdef0123456789abcdef}",
		"(01234567-89ab-cdef-0123-456789abcdef)",
		"urn:uuid:0123456789abcdef0123456789abcdef",
		"urn-uuid-01234567-89ab-cdef-0123-456789abcdef",
		"urn:uuid:{01234567-89ab-cdef-0123-456789abcdef}",
	} {
		_, err := parseUUID(spelling)
		require.Error(t, err, spelling)
	}
}

// testPrivateKey is the key of a server with the given password.
func testPrivateKey(password string) *rsa.PrivateKey {
	p, q := derivePrime(password+"-p-prime"), derivePrime(password+"-q-prime")
	one := big.NewInt(1)
	totient := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: rsaExponent},
		D:         new(big.Int).ModInverse(big.NewInt(rsaExponent), totient),
		Primes:    []*big.Int{p, q},
	}
	key.Precompute()
	return key
}

func TestCFB8(t *testing.T) {
	// NIST SP 800-38A, F.3.7 CFB8-AES128.
	key := unhex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	iv := unhex(t, "000102030405060708090a0b0c0d0e0f")
	plaintext := unhex(t, "6bc1bee22e409f96e93d7e117393172aae2d")
	ciphertext := unhex(t, "3b79424c9c0dd436bace9e0ed4586a4f32b9")
	enc, err := newCFB8(key, iv, false)
	require.NoError(t, err)
	got := make([]byte, len(plaintext))
	enc.crypt(got, plaintext)
	require.Equal(t, ciphertext, got)
	dec, err := newCFB8(key, iv, true)
	require.NoError(t, err)
	dec.crypt(got, got)
	require.Equal(t, plaintext, got)

	// A long stream against the definition of the mode on top of
	// crypto/cipher: the first byte of full block CFB with the shift
	// register as the IV.
	plaintext = make([]byte, 3*cfb8Slide+100)
	_, _ = rand.Read(plaintext)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	want := make([]byte, len(plaintext))
	register := append([]byte(nil), iv...)
	for i := range plaintext {
		cipher.NewCFBEncrypter(block, register).XORKeyStream(want[i:i+1], plaintext[i:i+1])
		register = append(register[1:], want[i])
	}
	enc, _ = newCFB8(key, iv, false)
	got = make([]byte, len(plaintext))
	for from := 0; from < len(plaintext); { // in pieces of growing size
		to := from + 1 + from/7
		if to > len(plaintext) {
			to = len(plaintext)
		}
		enc.crypt(got[from:to], plaintext[from:to])
		from = to
	}
	require.Equal(t, want, got)

	// Decryption in place.
	dec, _ = newCFB8(key, iv, true)
	dec.crypt(got, got)
	require.Equal(t, plaintext, got)
}

func TestVarint(t *testing.T) {
	for encoded, value := range map[string]int32{
		"00":         0,
		"01":         1,
		"7f":         127,
		"8001":       128,
		"ff01":       255,
		"ddc701":     25565,
		"ffff7f":     2097151,
		"ffffffff07": 2147483647,
		"ffffffff0f": -1,
		"8080808008": -2147483648,
	} {
		want := unhex(t, encoded)
		require.Equal(t, want, appendVarint(nil, value), value)
		require.Equal(t, len(want), varintSize(value), value)
		got, size, err := parseVarint(append(want, 0xff))
		require.NoError(t, err, value)
		require.Equal(t, value, got)
		require.Equal(t, len(want), size)
	}
	for name, encoded := range map[string]string{
		"padded zero":     "8000",
		"padded one":      "8100",
		"padded to five":  "ff80808000",
		"fifth byte bits": "ffffffff1f",
		"six bytes":       "ffffffffff01",
	} {
		_, _, err := parseVarint(unhex(t, encoded))
		require.Error(t, err, name)
	}
	_, size, err := parseVarint(unhex(t, "8080"))
	require.NoError(t, err)
	require.Zero(t, size, "the varint is not complete")
}

func testWire(data []byte) (*wire, *bytes.Buffer) {
	out := &bytes.Buffer{}
	return &wire{r: bytes.NewReader(data), w: out}, out
}

func TestPacketCodec(t *testing.T) {
	w, out := testWire(nil)
	// Login Acknowledged has no fields.
	require.NoError(t, w.writePacket(idLoginAcknowledged))
	require.Equal(t, []byte{0x01, 0x03}, out.Bytes())
	// A payload packet.
	out.Reset()
	hello := append([]byte{0x0f, 0x02, 0x08}, "xmc:datahello"...)
	field := appendPrefixed(nil, defaultDataChannel)
	require.NoError(t, w.writePacket(idPayloadFromClient, field, []byte("hello")))
	require.Equal(t, hello, out.Bytes())
	// The same after Set Compression.
	out.Reset()
	w.compressed = true
	require.NoError(t, w.writePacket(idPayloadFromClient, field, []byte("hello")))
	require.Equal(t, append([]byte{0x10, 0x00}, hello[1:]...), out.Bytes())

	w, _ = testWire(append(append([]byte(nil), hello...), 0x01, 0x03))
	id, data, err := w.readPacket()
	require.NoError(t, err)
	require.EqualValues(t, idPayloadFromClient, id)
	payload := fields{data: data}
	require.Equal(t, defaultDataChannel, payload.str())
	require.Equal(t, []byte("hello"), payload.data)
	id, data, err = w.readPacket()
	require.NoError(t, err)
	require.EqualValues(t, idLoginAcknowledged, id)
	require.Empty(t, data)
	// The end of the stream between two packets is a plain EOF.
	_, _, err = w.readPacket()
	require.Equal(t, io.EOF, err)

	frame := func(length int, body ...byte) []byte {
		return append(appendVarint(nil, int32(length)), append(body, make([]byte, length-len(body))...)...)
	}
	deflated := func(claim int32, body []byte) []byte {
		var packed bytes.Buffer
		z := zlib.NewWriter(&packed)
		_, _ = z.Write(body)
		_ = z.Close()
		return appendPrefixed(nil, string(append(appendVarint(nil, claim), packed.Bytes()...)))
	}
	large := append([]byte{0x01}, make([]byte, maxPacketData)...)
	for name, test := range map[string]struct {
		compressed bool
		stream     []byte
		size       int // of the data, -1 for an error
	}{
		"largest data":         {false, frame(1+maxPacketData, 0x01), maxPacketData},
		"data too large":       {false, frame(2+maxPacketData, 0x01), -1},
		"largest body":         {false, frame(maxPacketBody, 0xff, 0xff, 0xff, 0xff, 0x07), maxPacketData},
		"body too large":       {false, frame(maxPacketBody+1, 0xff, 0xff, 0xff, 0xff, 0x07), -1},
		"empty body":           {false, []byte{0x00, 0x00}, -1},
		"negative length":      {false, unhex(t, "ffffffff0f"), -1},
		"non-canonical length": {false, []byte{0x81, 0x00, 0x03}, -1},
		"truncated ID":         {false, []byte{0x01, 0x80}, -1},
		"truncated length":     {false, []byte{0x80}, -1},
		"truncated body":       {false, []byte{0x05, 0x01, 0x02}, -1},

		"not compressed":         {true, []byte{0x04, 0x00, 0x01, 0x02, 0x03}, 2},
		"compressed":             {true, deflated(3, []byte{0x01, 0x02, 0x03}), 2},
		"largest compressed":     {true, deflated(int32(len(large)), large), maxPacketData},
		"claims less":            {true, deflated(2, []byte{0x01, 0x02, 0x03}), 1},
		"claims more":            {true, deflated(4, []byte{0x01, 0x02, 0x03}), -1},
		"claims too much":        {true, deflated(maxPacketBody+1, make([]byte, maxPacketBody+1)), -1},
		"claims less than none":  {true, deflated(-1, []byte{0x01}), -1},
		"not zlib":               {true, []byte{0x04, 0x02, 0x01, 0x02, 0x03}, -1},
		"no uncompressed length": {true, []byte{0x01, 0x80}, -1},
		"no body":                {true, []byte{0x01, 0x00}, -1},
		"compressed too large":   {true, unhex(t, "80808001 00"), -1},
	} {
		w, _ := testWire(test.stream)
		w.compressed = test.compressed
		_, data, err := w.readPacket()
		if test.size >= 0 {
			require.NoError(t, err, name)
			require.Len(t, data, test.size, name)
		} else {
			require.Error(t, err, name)
			require.NotEqual(t, io.EOF, err, name)
		}
	}
}

// slowReader gives the stream away in pieces, with a failure after each.
type slowReader struct {
	data  []byte
	piece int
	fail  bool
}

func (r *slowReader) Read(p []byte) (int, error) {
	if r.fail = !r.fail; !r.fail {
		return 0, os.ErrDeadlineExceeded
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data[:min(r.piece, len(r.data))])
	r.data = r.data[n:]
	return n, nil
}

// A read that failed in the middle of a packet goes on where it stopped, and
// what arrived ahead of the encryption is decrypted when that is turned on.
func TestReadPacketResumes(t *testing.T) {
	secret := []byte("0123456789abcdef")
	peer, out := testWire(nil)
	require.NoError(t, peer.writePacket(idEncryption, []byte("plain")))
	require.NoError(t, peer.encrypt(secret))
	sizes := []int{10, 0, 70_000, 3, 200_000, 40_000, 1}
	for i, size := range sizes {
		require.NoError(t, peer.writePacket(int32(i), bytes.Repeat([]byte{byte(i)}, size)))
	}
	stream := out.Bytes()
	for _, piece := range []int{7, 5000, len(stream)} {
		w := &wire{r: &slowReader{data: stream, piece: piece}}
		next := func() (int32, []byte) {
			for {
				id, data, err := w.readPacket()
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					require.NoError(t, err)
					return id, data
				}
			}
		}
		id, data := next()
		require.EqualValues(t, idEncryption, id)
		require.Equal(t, "plain", string(data))
		require.NoError(t, w.encrypt(secret))
		for i, size := range sizes {
			id, data = next()
			require.EqualValues(t, i, id)
			require.True(t, bytes.Equal(bytes.Repeat([]byte{byte(i)}, size), data), i)
		}
		for i := 0; i < 2; i++ {
			_, _, err := w.readPacket()
			if err != io.EOF {
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			}
		}
		require.LessOrEqual(t, len(w.in), maxKeptBuffer, "a large buffer is not kept")
	}
}

func TestFields(t *testing.T) {
	var data []byte
	data = appendVarint(data, 775)
	data = appendPrefixed(data, "host")
	data = append(data, 0x63, 0xdd, 1, 0)
	data = appendPrefixed(data, strings.Repeat("s", maxString))
	data = appendPrefixed(data, strings.Repeat("b", maxByteArray))
	f := fields{data: data}
	require.EqualValues(t, 775, f.varint())
	require.Equal(t, "host", f.str())
	require.Equal(t, []byte{0x63, 0xdd}, f.take(2))
	require.True(t, f.boolean())
	require.False(t, f.boolean())
	require.Len(t, f.str(), maxString)
	require.Len(t, f.bytes(), maxByteArray)
	require.NoError(t, f.err)
	require.Empty(t, f.data)
	f.varint()
	require.Error(t, f.err)

	for name, read := range map[string]func(f *fields){
		"long string":      func(f *fields) { f.data = appendPrefixed(nil, strings.Repeat("s", maxString+1)); f.str() },
		"long byte array":  func(f *fields) { f.data = appendPrefixed(nil, strings.Repeat("b", maxByteArray+1)); f.bytes() },
		"negative length":  func(f *fields) { f.data = unhex(t, "ffffffff0f"); f.str() },
		"truncated string": func(f *fields) { f.data = []byte{0x05, 'a', 'b'}; f.str() },
		"bad boolean":      func(f *fields) { f.data = []byte{0x02}; f.boolean() },
		"short take":       func(f *fields) { f.data = make([]byte, 15); f.take(16) },
	} {
		var f fields
		read(&f)
		require.Error(t, f.err, name)
		// nothing is read after a failure
		f.data = []byte{0x01}
		require.EqualValues(t, 0, f.varint(), name)
	}
}

func sumOf(numbers []int) int {
	total := 0
	for _, n := range numbers {
		total += n
	}
	return total
}

// The preset as Xray-core's client sends it.
func TestPresetTurns(t *testing.T) {
	regular := [][2]int{
		{6, 44}, {6, 45}, {2, 50}, {6, 45}, {2, 44}, {2, 19}, {2, 19}, {8, 24}, {2, 19},
		{6, 19}, {6, 19}, {2, 19}, {6, 19}, {8, 43}, {2, 19}, {5, 19}, {6, 19},
	}
	bursts := map[int]int{}
	for round := 0; round < 300; round++ {
		turns := presetTurns()
		require.Len(t, turns, 20)
		require.Equal(t, []int{26, 16}, turns[0].split(loginAcknowledgedSize))
		require.Equal(t, []int{25}, turns[1].split(0))
		require.Equal(t, []int{2}, turns[2].split(0))
		long := 0
		for i := range turns[3:] {
			tn := &turns[3+i]
			require.True(t, tn.fromClient)
			require.Equal(t, milliseconds(1, 30), tn.delay)
			if tn.min > 800 {
				long++
				bursts[i]++
			} else {
				require.Equal(t, regular[i], [2]int{tn.min, tn.max})
			}
			length := sumOf(tn.split(0))
			require.True(t, length >= tn.min && length <= tn.max)
		}
		require.Equal(t, 1, long, "bursts in a connection")
	}
	require.Equal(t, 300, bursts[0]+bursts[1]+bursts[5])
	require.Greater(t, bursts[0], bursts[1]+bursts[5])

	delay := milliseconds(2, 22)
	seen := map[int64]bool{}
	for i := 0; i < 100; i++ {
		d := delay.rand()
		require.GreaterOrEqual(t, d, delay.min)
		require.LessOrEqual(t, d, delay.max)
		seen[d.Milliseconds()] = true
	}
	require.Greater(t, len(seen), 5)
	require.Zero(t, delayRange{}.rand())
}

func TestSplitTurn(t *testing.T) {
	require.Equal(t, []int{98}, (&turn{min: 100, max: 100}).split(2))
	require.Equal(t, []int{paddingChunk, paddingChunk, 5}, (&turn{min: 2*paddingChunk + 5, max: 2*paddingChunk + 5}).split(0))
}

func TestPlanMessages(t *testing.T) {
	// on "xmc:pad" a packet without data takes 10 bytes
	require.Equal(t, []int{16}, planMessages(7, 26))
	require.Equal(t, []int{6}, planMessages(7, 16))
	require.Equal(t, []int{0}, planMessages(7, 2), "rounded up to the smallest packet")
	require.Equal(t, []int{118}, planMessages(7, 128))
	require.Equal(t, []int{109, 0}, planMessages(7, 129), "no single packet has 129 bytes")
	require.Equal(t, []int{119}, planMessages(7, 130))

	for _, channel := range []int{3, 7, 60, 127, 128} {
		smallest := messageSize(channel, 0)
		for size := 1; size < 60_000; size += 1 + size/50 {
			total := 0
			for _, data := range planMessages(channel, size) {
				require.True(t, data >= 0 && data <= maxPluginMessage)
				total += messageSize(channel, data)
			}
			if size < smallest {
				require.Equal(t, smallest, total)
			} else {
				require.True(t, total >= size && total <= size+smallest, "channel %d size %d total %d", channel, size, total)
			}
			if channel <= 7 && size >= 2*smallest {
				require.Equal(t, size, total)
			}
		}
	}

	// messageSize is what a packet takes.
	for _, data := range []int{0, 117, 118, 119, 16373, 16374, 16375, maxPluginMessage} {
		w, out := testWire(nil)
		require.NoError(t, w.writePacket(idPayloadFromClient, appendPrefixed(nil, defaultPaddingChannel), zeros[:data]))
		require.Equal(t, out.Len(), messageSize(len(defaultPaddingChannel), data))
	}
}
