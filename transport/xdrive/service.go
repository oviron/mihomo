package xdrive

import (
	"errors"
	"io"
	"strings"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/randv2"
)

// HTTPDoer sends the requests of the remote services. When it also has
// CloseIdleConnections, Close of the client calls it.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

func closeIdle(client HTTPDoer) {
	if c, ok := client.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// The retry policy of the remote services, as in Xray-core.
const (
	serviceMaxAttempts    = 8
	serviceInitialBackoff = 200 * time.Millisecond
	serviceMaxInflight    = 64
	serviceMaxBackoff     = 8 * time.Second
	serviceTokenTimeout   = time.Minute
)

// What is read of a response at most; an object has the limit of its reader.
const (
	maxListResponse     = 32 << 20
	maxMetadataResponse = 1 << 20
	maxErrorResponse    = 64 << 10
)

var errTooLarge = errors.New("the content exceeds the size limit")

// readLimited reads all of r, or fails with errTooLarge.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(data)) > limit {
		return nil, errTooLarge
	}
	return data, err
}

// jitter returns a delay between half of backoff and backoff.
func jitter(backoff time.Duration) time.Duration {
	half := backoff / 2
	if half <= 0 {
		return backoff
	}
	return half + time.Duration(randv2.Int64N(int64(half)))
}

func retryableStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// S3Config is the s3 block of xdriveSettings.
type S3Config struct {
	Endpoint  string
	Region    string
	Bucket    string
	PathStyle bool
}

// flatten turns a path into one name for a storage without folders; both
// sides have to do it the same way.
const flatSeparator = "~"

func flatten(name string) string {
	return strings.ReplaceAll(name, "/", flatSeparator)
}
