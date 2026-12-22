package xdrive

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// roundTripper answers the requests of a template storage without a network.
type roundTripper func(req *http.Request) (int, string)

func (f roundTripper) Do(req *http.Request) (*http.Response, error) {
	if req.Body == nil {
		req.Body = http.NoBody
	}
	status, body := f(req)
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func testTemplate(t *testing.T, change func(map[string]any), answer roundTripper) (*templateStorage, error) {
	t.Helper()
	template := map[string]any{
		"flatten": true,
		"put":     map[string]any{"method": "PUT", "url": "http://x/o/{name}"},
		"get":     map[string]any{"url": "http://x/o/{name}"},
		"delete":  map[string]any{"method": "DELETE", "url": "http://x/o/{name}"},
		"list":    map[string]any{"url": "http://x/list?page={pageToken}", "namesRegex": `"n":"([^"]+)"`, "nextPagePath": "meta.next"},
	}
	if change != nil {
		change(template)
	}
	encoded, err := json.Marshal(template)
	require.NoError(t, err)
	storage, err := newTemplateStorage(&Config{Template: string(encoded), Secrets: []string{"a&b"}, HTTPClient: answer})
	if err != nil {
		return nil, err
	}
	return storage.(*templateStorage), nil
}

func TestTemplateListPages(t *testing.T) {
	pages := map[string]string{
		"":      `{"items":[{"n":"s~x~1.seg"},{"n":"s~y~1.seg"}],"meta":{"next":"a/b+c"}}`,
		"a/b+c": `{"items":[{"n":"s~x~2.seg"},{"n":"s~x~1.seg"}],"meta":{}}`,
	}
	storage, err := testTemplate(t, nil, func(req *http.Request) (int, string) {
		return 200, pages[req.URL.Query().Get("page")]
	})
	require.NoError(t, err)
	entries, err := storage.List(context.Background(), "s/x")
	require.NoError(t, err)
	assert.Equal(t, []Entry{{Name: "1.seg"}, {Name: "2.seg"}}, entries)

	pages["a/b+c"] = pages[""] // the same page for ever
	_, err = storage.List(context.Background(), "s/x")
	require.ErrorContains(t, err, "did not advance")

	_, err = testTemplate(t, func(m map[string]any) { m["list"].(map[string]any)["url"] = "http://x/list" }, nil)
	require.ErrorContains(t, err, "{pageToken}")
}

func TestTemplateToken(t *testing.T) {
	requests, status := 0, 200
	storage, err := testTemplate(t, func(m map[string]any) {
		m["auth"] = map[string]any{
			"type": "oauth2", "tokenUrl": "http://x/token", "form": map[string]any{"key": "{secret0}"},
			"header": map[string]any{"Authorization": "Bearer {token}"},
		}
	}, func(req *http.Request) (int, string) {
		if req.URL.Path == "/token" {
			requests++
			body, _ := io.ReadAll(req.Body)
			assert.Equal(t, "key=a%26b", string(body))
			return status, `{"access_token":"tok"}`
		}
		assert.Equal(t, "Bearer tok", req.Header.Get("Authorization"))
		return 200, "data"
	})
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		_, err = storage.Get(context.Background(), "a", 10)
		require.NoError(t, err)
	}
	require.Equal(t, 1, requests)

	// refused credentials are not tried again
	storage.token, status = "", 400
	_, err = storage.Get(context.Background(), "a", 10)
	require.ErrorContains(t, err, "answered 400")
	require.Equal(t, 2, requests)
}

func TestTemplateLimits(t *testing.T) {
	storage, err := testTemplate(t, nil, func(*http.Request) (int, string) { return 200, "12345" })
	require.NoError(t, err)
	_, err = storage.Get(context.Background(), "a", 5)
	require.NoError(t, err)
	_, err = storage.Get(context.Background(), "a", 4)
	require.ErrorIs(t, err, errTooLarge)
}

// A segment of a template storage counts once its commit object matches it,
// and a segment that never gets there ends the session.
func TestTemplateCommit(t *testing.T) {
	var mu sync.Mutex
	objects := map[string]string{}
	set := func(name, data string) {
		mu.Lock()
		objects["s~"+name] = data
		mu.Unlock()
	}
	storage, err := testTemplate(t, func(m map[string]any) { delete(m["list"].(map[string]any), "nextPagePath") }, func(req *http.Request) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		if req.URL.Path == "/list" {
			var out strings.Builder
			for name := range objects {
				fmt.Fprintf(&out, `{"n":"%s"}`, name)
			}
			return 200, out.String()
		}
		name := strings.TrimPrefix(req.URL.Path, "/o/")
		if req.Method == http.MethodPut {
			data, _ := io.ReadAll(req.Body)
			objects[name] = string(data)
			return 200, ""
		}
		if data, ok := objects[name]; ok {
			return 200, data
		}
		return 404, ""
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := paramsFromConfig(&Config{PollIntervalMs: 5, HoleTimeoutMs: 400})
	reader := newWALReader(ctx, storage, "s", p)
	none := func() {
		t.Helper()
		select {
		case data := <-reader.ch:
			t.Fatalf("got %q", data)
		case <-time.After(60 * time.Millisecond):
		}
	}
	set("000000000.seg", "hel")
	none() // no commit
	set("000000000.commit", string(encodeCommit([]byte("hello"))))
	none() // a part of the segment
	set("000000000.seg", "hello")
	require.Equal(t, "hello", string(<-reader.ch))

	// the writer stores what the reader takes
	writer := newWALWriter(ctx, storage, "w", p)
	_, err = writer.writeUntil([]byte("hello"), nil, nil)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	assert.Equal(t, "hello", objects["w~000000000.seg"])
	assert.Equal(t, objects["s~000000000.commit"], objects["w~000000000.commit"])
	assert.Contains(t, objects, "w~000000001.end")

	set("000000001.commit", string(encodeCommit([]byte("lost"))))
	select {
	case _, ok := <-reader.ch:
		require.False(t, ok)
		require.ErrorContains(t, reader.Err(), "segment 1")
	case <-time.After(5 * time.Second):
		t.Fatal("the reader waits for ever")
	}
}
