package xraytest

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// trVlessEnc returns a decryption/encryption pair of VLESS Encryption, which
// the xdrive transport requires.
func trVlessEnc(t *testing.T) (decryption, encryption string) {
	t.Helper()
	out := trXrayTool(t, "vlessenc")
	dec := regexp.MustCompile(`"decryption": "([^"]+)"`).FindStringSubmatch(out)
	enc := regexp.MustCompile(`"encryption": "([^"]+)"`).FindStringSubmatch(out)
	require.NotNil(t, dec, out)
	require.NotNil(t, enc, out)
	return dec[1], enc[1]
}

// trXDriveServer starts an Xray inbound on the xdrive transport with the given
// xdriveSettings.
func trXDriveServer(t *testing.T, settings obj) (encryption string) {
	t.Helper()
	decryption, encryption := trVlessEnc(t)
	startXray(t, obj{
		"listen": "127.0.0.1", "port": freePort(t), "protocol": "vless",
		"settings":       obj{"clients": []obj{{"id": userUUID}}, "decryption": decryption},
		"streamSettings": obj{"network": "xdrive", "xdriveSettings": settings},
	})
	return encryption
}

func trXDriveProxy(t *testing.T, encryption string, opts obj) C.Proxy {
	t.Helper()
	proxy, err := adapter.ParseProxy(map[string]any{
		"name": "xray", "type": "vless", "uuid": userUUID, "encryption": encryption,
		"server": "storage.invalid", "port": 443, // not dialed
		"network": "xdrive", "xdrive-opts": map[string]any(opts),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

// trXDriveCheck pushes streams through the storage: one after another and
// several at once, in Mux.Cool, which the client turns on by itself.
func trXDriveCheck(t *testing.T, proxy C.Proxy, tg targets) {
	t.Helper()
	require.NoError(t, trRoundTrip(proxy, tg, 16, 30*time.Second))
	require.NoError(t, trRoundTrip(proxy, tg, 3<<20, 60*time.Second))
	errs := make(chan error, 4)
	for i := 0; i < cap(errs); i++ {
		go func() { errs <- trRoundTrip(proxy, tg, 256<<10, 60*time.Second) }()
	}
	for i := 0; i < cap(errs); i++ {
		require.NoError(t, <-errs)
	}
}

// The local service: client and server share a directory. All connections
// share one session in it.
func TestTransportXDriveLocal(t *testing.T) {
	tg := startTargets(t)
	folder := t.TempDir()
	encryption := trXDriveServer(t, obj{"service": "local", "remoteFolder": folder})
	proxy := trXDriveProxy(t, encryption, obj{"service": "local", "remote-folder": folder})
	trXDriveCheck(t, proxy, tg)
	checkTLS(t, proxy, tg)
	require.False(t, proxy.SupportUDP(), "no udp: true, no UDP")

	streams, err := os.ReadDir(folder + "/streams")
	require.NoError(t, err)
	require.Len(t, streams, 1, "sessions in the storage")

	// the server deletes the announcements it has seen
	time.Sleep(time.Second)
	entries, err := os.ReadDir(folder + "/sessions")
	require.NoError(t, err)
	require.Empty(t, entries, "announcements left behind")
}

// UDP goes in Mux.Cool as well, on the connection of TCP or on its own.
func TestTransportXDriveUDP(t *testing.T) {
	tg := startTargets(t)
	for name, test := range map[string]struct {
		mux      map[string]any
		sessions int
	}{
		"shared": {nil, 1},
		"own":    {map[string]any{"enabled": true, "concurrency": 1, "xudp-concurrency": 1}, 2}, // 1 is raised to 128
	} {
		t.Run(name, func(t *testing.T) {
			folder := t.TempDir()
			encryption := trXDriveServer(t, obj{"service": "local", "remoteFolder": folder})
			mapping := map[string]any{
				"name": "xray", "type": "vless", "uuid": userUUID, "encryption": encryption,
				"server": "storage.invalid", "port": 443, "udp": true, "network": "xdrive",
				"xdrive-opts": map[string]any{"service": "local", "remote-folder": folder},
			}
			if test.mux != nil {
				mapping["mux"] = test.mux
			}
			proxy, err := adapter.ParseProxy(mapping)
			require.NoError(t, err)
			defer proxy.Close()
			require.True(t, proxy.SupportUDP())
			parallel(t, 4, func(t *testing.T) {
				checkTCP(t, proxy, tg)
				checkUDP(t, proxy, tg)
			})
			checkUDPFullCone(t, proxy, tg)
			streams, err := os.ReadDir(folder + "/streams")
			require.NoError(t, err)
			require.Len(t, streams, test.sessions, "sessions in the storage")
		})
	}
}

// The other request an inbound on xdrive takes: the connection of a reverse
// proxy bridge.
func TestTransportXDriveReverse(t *testing.T) {
	tg := startTargets(t)
	folder := t.TempDir()
	decryption, encryption := trVlessEnc(t)
	socksPort := freePort(t)
	socks := inbound("socks", socksPort, obj{"auth": "noauth"}, nil)
	socks["tag"] = "socks-in"
	x := startXrayConfig(t, obj{
		"log": obj{"loglevel": "debug"},
		"inbounds": []obj{
			inbound("vless", freePort(t), obj{"clients": []obj{{"id": userUUID, "reverse": obj{"tag": "rvs"}}}, "decryption": decryption},
				obj{"network": "xdrive", "xdriveSettings": obj{"service": "local", "remoteFolder": folder}}),
			socks,
		},
		"outbounds": []obj{freedom("direct")},
		"routing":   obj{"rules": []obj{{"inboundTag": []string{"socks-in"}, "outboundTag": "rvs"}}},
	})
	tunnel := &directTunnel{}
	defer tunnel.close()
	bridge, err := adapter.ParseProxy(map[string]any{
		"name": "bridge", "type": "vless", "uuid": userUUID, "encryption": encryption,
		"server": "storage.invalid", "port": 443, "reverse": map[string]any{"tag": "from-server"},
		"network": "xdrive", "xdrive-opts": map[string]any{"service": "local", "remote-folder": folder},
	}, adapter.WithTunnelForAPI(tunnel))
	require.NoError(t, err)
	defer bridge.Close()
	x.waitCount(t, "tcp:v1.rvs.cool", 1)
	time.Sleep(time.Second) // the server registers the reverse outbound
	user := newProxy(t, obj{"type": "socks5", "port": socksPort})
	require.NoError(t, trRoundTrip(user, tg, 256<<10, 30*time.Second))
}

func TestTransportXDriveNeedsEncryption(t *testing.T) {
	_, err := adapter.ParseProxy(map[string]any{
		"name": "xray", "type": "vless", "uuid": userUUID, "server": "storage.invalid", "port": 443,
		"network": "xdrive", "xdrive-opts": map[string]any{"service": "local", "remote-folder": t.TempDir()},
	})
	require.ErrorContains(t, err, "encryption")
}

// trObjects is the content of a fake storage service.
type trObjects struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
	failed  []string // requests the service refused
}

func (o *trObjects) refuse(w http.ResponseWriter, status int, why string) {
	o.mu.Lock()
	o.failed = append(o.failed, why)
	o.mu.Unlock()
	http.Error(w, why, status)
}

func trServe(t *testing.T, handler http.Handler) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	return "http://" + l.Addr().String()
}

const (
	trS3AccessKey = "AKIAXRAYTEST"
	trS3SecretKey = "secret/key+of=the-test"
	trS3Region    = "eu-test-1"
)

// trS3Signature recomputes the AWS Signature Version 4 of a request from what
// was sent, the way an S3 service checks it.
func trS3Signature(r *http.Request, signedHeaders string) string {
	mac := func(key []byte, value string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(value))
		return h.Sum(nil)
	}
	hash := func(value string) string {
		sum := sha256.Sum256([]byte(value))
		return hex.EncodeToString(sum[:])
	}
	var headers strings.Builder
	for _, name := range strings.Split(signedHeaders, ";") {
		value := r.Header.Get(name)
		if name == "host" {
			value = r.Host
		}
		headers.WriteString(name + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	stamp := r.Header.Get("X-Amz-Date")
	canonical := r.Method + "\n" + r.URL.EscapedPath() + "\n" + r.URL.RawQuery + "\n" +
		headers.String() + "\n" + signedHeaders + "\n" + r.Header.Get("X-Amz-Content-Sha256")
	scope := stamp[:8] + "/" + trS3Region + "/s3/aws4_request"
	key := mac(mac(mac(mac([]byte("AWS4"+trS3SecretKey), stamp[:8]), trS3Region), "s3"), "aws4_request")
	return hex.EncodeToString(mac(key, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hash(canonical)))
}

// trS3 is a path-style S3 service: PUT, GET and DELETE of objects and
// ListObjectsV2 with a delimiter, all behind a checked signature.
func trS3(t *testing.T, bucket string) (endpoint string, store *trObjects) {
	store = &trObjects{objects: map[string][]byte{}}
	authorization := regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=([^/]+)/\S+, SignedHeaders=(\S+), Signature=([0-9a-f]+)$`)
	endpoint = trServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		m := authorization.FindStringSubmatch(r.Header.Get("Authorization"))
		sum := sha256.Sum256(body)
		switch {
		case m == nil || m[1] != trS3AccessKey:
			store.refuse(w, http.StatusForbidden, "no credential: "+r.Header.Get("Authorization"))
			return
		case hex.EncodeToString(sum[:]) != r.Header.Get("X-Amz-Content-Sha256"):
			store.refuse(w, http.StatusBadRequest, "payload hash")
			return
		case trS3Signature(r, m[2]) != m[3]:
			store.refuse(w, http.StatusForbidden, "signature of "+r.Method+" "+r.URL.String())
			return
		}
		key, ok := strings.CutPrefix(r.URL.Path, "/"+bucket+"/")
		if !ok {
			store.refuse(w, http.StatusNotFound, "bucket: "+r.URL.Path)
			return
		}
		store.mu.Lock()
		defer store.mu.Unlock()
		switch {
		case r.Method == http.MethodPut:
			store.objects[key] = body
			store.puts++
		case r.Method == http.MethodDelete:
			delete(store.objects, key)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2":
			prefix, delimiter := r.URL.Query().Get("prefix"), r.URL.Query().Get("delimiter")
			var keys, prefixes []string
			seen := map[string]bool{}
			for name := range store.objects {
				rest, ok := strings.CutPrefix(name, prefix)
				if !ok {
					continue
				}
				if i := strings.Index(rest, delimiter); delimiter != "" && i >= 0 {
					if common := prefix + rest[:i+1]; !seen[common] {
						seen[common] = true
						prefixes = append(prefixes, common)
					}
					continue
				}
				keys = append(keys, name)
			}
			var out strings.Builder
			out.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>`)
			for _, name := range keys {
				out.WriteString("<Contents><Key>" + name + "</Key></Contents>")
			}
			for _, name := range prefixes {
				out.WriteString("<CommonPrefixes><Prefix>" + name + "</Prefix></CommonPrefixes>")
			}
			out.WriteString("</ListBucketResult>")
			_, _ = w.Write([]byte(out.String()))
		case r.Method == http.MethodGet:
			data, ok := store.objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`<Error><Code>NoSuchKey</Code></Error>`))
				return
			}
			_, _ = w.Write(data)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	return endpoint, store
}

// The s3 service: both sides sign their requests to an S3-compatible storage.
func TestTransportXDriveS3(t *testing.T) {
	tg := startTargets(t)
	endpoint, store := trS3(t, "bucket")
	secrets := []string{trS3AccessKey, trS3SecretKey}
	encryption := trXDriveServer(t, obj{
		"service": "s3", "remoteFolder": "tunnel/a b", "secrets": secrets,
		"s3": obj{"endpoint": endpoint, "region": trS3Region, "bucket": "bucket"},
	})
	proxy := trXDriveProxy(t, encryption, obj{
		"service": "s3", "remote-folder": "tunnel/a b", "secrets": secrets,
		"s3": obj{"endpoint": endpoint, "region": trS3Region, "bucket": "bucket"},
	})
	trXDriveCheck(t, proxy, tg)

	store.mu.Lock()
	defer store.mu.Unlock()
	require.Empty(t, store.failed, "requests the storage refused")
	require.Greater(t, store.puts, 10)
}

// The template service: a storage with an HTTP API of its own, here one that
// has no folders (flatten) and wants a token in a header.
func TestTransportXDriveTemplate(t *testing.T) {
	tg := startTargets(t)
	store := &trObjects{objects: map[string][]byte{}}
	base := trServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != "the-token" {
			store.refuse(w, http.StatusUnauthorized, "token of "+r.Method+" "+r.URL.String())
			return
		}
		store.mu.Lock()
		defer store.mu.Unlock()
		if r.URL.Path == "/list" {
			var out strings.Builder
			out.WriteString(`{"items":[`)
			first := true
			for name := range store.objects {
				if strings.HasPrefix(name, r.URL.Query().Get("prefix")) {
					if !first {
						out.WriteString(",")
					}
					first = false
					out.WriteString(`{"name":"` + name + `"}`)
				}
			}
			out.WriteString("]}")
			_, _ = w.Write([]byte(out.String()))
			return
		}
		name, ok := strings.CutPrefix(r.URL.Path, "/o/")
		if !ok || strings.Contains(name, "/") {
			store.refuse(w, http.StatusBadRequest, "name: "+r.URL.Path)
			return
		}
		switch r.Method {
		case http.MethodPut:
			store.objects[name], _ = io.ReadAll(r.Body)
			store.puts++
		case http.MethodDelete:
			delete(store.objects, name)
		case http.MethodGet:
			data, ok := store.objects[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		}
	}))
	template := obj{
		"flatten": true,
		"auth":    obj{"type": "static", "header": obj{"X-Token": "{secret0}"}},
		"put":     obj{"method": "PUT", "url": base + "/o/{name}"},
		"get":     obj{"url": base + "/o/{name}"},
		"delete":  obj{"method": "DELETE", "url": base + "/o/{name}"},
		"list":    obj{"url": base + "/list?prefix={prefix}", "namesRegex": `"name":"([^"]+)"`},
	}
	encryption := trXDriveServer(t, obj{"service": "template", "remoteFolder": "unused", "secrets": []string{"the-token"}, "template": template})
	proxy := trXDriveProxy(t, encryption, obj{"service": "template", "remote-folder": "unused", "secrets": []string{"the-token"}, "template": map[string]any(template)})
	trXDriveCheck(t, proxy, tg)

	store.mu.Lock()
	defer store.mu.Unlock()
	require.Empty(t, store.failed, "requests the storage refused")
	require.Greater(t, store.puts, 10)
}

// trMinIO runs MinIO, a real S3 implementation, over HTTPS with the
// certificate of the key material and one bucket. MINIO_BIN names its binary:
//
//	docker create --name m cgr.dev/chainguard/minio && docker cp m:/usr/bin/minio /tmp/minio && docker rm m
func trMinIO(t *testing.T, bucket string) (endpoint string) {
	t.Helper()
	bin := os.Getenv("MINIO_BIN")
	if bin == "" {
		t.Skip("MINIO_BIN is not set, skip the check against a real S3 service")
	}
	m := trGetMaterial(t)
	dir := t.TempDir()
	certs, data := filepath.Join(dir, "certs"), filepath.Join(dir, "data")
	require.NoError(t, os.MkdirAll(certs, 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(data, bucket), 0o700)) // a folder of the data dir is a bucket
	for from, to := range map[string]string{m.certFile: "public.crt", m.keyFile: "private.key"} {
		content, err := os.ReadFile(from)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(certs, to), content, 0o600))
	}

	ports := freePorts(t, 2)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[0]))
	cmd := exec.Command(bin, "server", "--quiet", "--address", addr,
		"--console-address", net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[1])), "--certs-dir", certs, data)
	cmd.Env = append(os.Environ(), "MINIO_ROOT_USER="+trS3AccessKey, "MINIO_ROOT_PASSWORD="+trS3SecretKey, "MINIO_REGION=us-east-1", "HOME="+dir)
	log := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if t.Failed() {
			t.Logf("minio log:\n%s", log.String())
		}
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("minio did not start:\n%s", log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "https://" + addr
}

// A real S3 service over HTTPS: MinIO checks the signatures of both sides,
// which reach one bucket; Xray-core pins its certificate, the client pins it
// too or looks like a browser doing so.
func TestTransportXDriveMinIO(t *testing.T) {
	tg := startTargets(t)
	endpoint := trMinIO(t, "tunnel")
	pin := trGetMaterial(t).certSHA256
	secrets := []string{trS3AccessKey, trS3SecretKey}
	s3 := obj{"endpoint": endpoint, "region": "us-east-1", "bucket": "tunnel"}

	decryption, encryption := trVlessEnc(t)
	startXray(t, obj{
		"listen": "127.0.0.1", "port": freePort(t), "protocol": "vless",
		"settings": obj{"clients": []obj{{"id": userUUID}}, "decryption": decryption},
		"streamSettings": obj{
			"network": "xdrive", "security": "tls",
			"tlsSettings":    obj{"pinnedPeerCertSha256": pin},
			"xdriveSettings": obj{"service": "s3", "remoteFolder": "sessions of xray", "secrets": secrets, "s3": s3},
		},
	})

	for name, tlsOptions := range map[string]map[string]any{
		"pinned":           {"fingerprint": pin},
		"skip-cert-verify": {"skip-cert-verify": true},
		"chrome":           {"fingerprint": pin, "client-fingerprint": "chrome"},
	} {
		t.Run(name, func(t *testing.T) {
			mapping := map[string]any{
				"name": "xray", "type": "vless", "uuid": userUUID, "encryption": encryption,
				"server": "storage.invalid", "port": 443,
				"network": "xdrive",
				"xdrive-opts": map[string]any{
					"service": "s3", "remote-folder": "sessions of xray", "secrets": secrets, "s3": map[string]any(s3),
				},
			}
			for k, v := range tlsOptions {
				mapping[k] = v
			}
			proxy, err := adapter.ParseProxy(mapping)
			require.NoError(t, err)
			defer proxy.Close()
			trXDriveCheck(t, proxy, tg)
		})
	}

	// without a way to trust the certificate the client does not get through
	proxy, err := adapter.ParseProxy(map[string]any{
		"name": "xray", "type": "vless", "uuid": userUUID, "encryption": encryption,
		"server": "storage.invalid", "port": 443, "network": "xdrive",
		"xdrive-opts": map[string]any{"service": "s3", "remote-folder": "sessions of xray", "secrets": secrets, "s3": map[string]any(s3)},
	})
	require.NoError(t, err)
	defer proxy.Close()
	require.Error(t, trRoundTrip(proxy, tg, 16, 10*time.Second))

	// nor with the wrong secret key
	proxy, err = adapter.ParseProxy(map[string]any{
		"name": "xray", "type": "vless", "uuid": userUUID, "encryption": encryption, "fingerprint": pin,
		"server": "storage.invalid", "port": 443, "network": "xdrive",
		"xdrive-opts": map[string]any{"service": "s3", "remote-folder": "sessions of xray", "secrets": []string{trS3AccessKey, "wrong"}, "s3": map[string]any(s3)},
	})
	require.NoError(t, err)
	defer proxy.Close()
	require.ErrorContains(t, trRoundTrip(proxy, tg, 16, 10*time.Second), "SignatureDoesNotMatch")
}
