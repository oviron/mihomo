package xdrive

// The "template" service: any storage with an HTTP API, described by four
// operations (put, get, list, delete) with {name}, {prefix}, {folder},
// {secretN}, {data} and {token} filled in. Ported from Xray-core
// (transport/internet/xdrive/template.go); the template itself is the JSON of
// xdriveSettings.template, the same on both sides.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	neturl "net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/http"
)

type authTemplate struct {
	Type       string            `json:"type"`
	Header     map[string]string `json:"header"`
	Username   string            `json:"username"`
	Password   string            `json:"password"`
	TokenURL   string            `json:"tokenUrl"`
	Form       map[string]string `json:"form"`
	TokenPath  string            `json:"tokenPath"`
	ExpiryPath string            `json:"expiryPath"`
}

type opTemplate struct {
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	NamesRegex string            `json:"namesRegex"`

	// NextPagePath is where the JSON answer of a listing has the token of the next page, which
	// replaces {pageToken} in the URL of the next request, query-escaped. It is empty at first.
	NextPagePath string `json:"nextPagePath"`

	// HrefPath makes the operation two-step, as in the Yandex Disk REST API: the first request
	// answers with a JSON body, the URL found at HrefPath is then called with HrefMethod (GET by
	// default), carrying the payload. The URL is used as given, with neither auth nor headers.
	HrefPath   string `json:"hrefPath"`
	HrefMethod string `json:"hrefMethod"`

	presigned bool
}

type retryTemplate struct {
	Status     []int  `json:"status"`
	RateReason string `json:"rateReason"`
}

type storageTemplate struct {
	Flatten     bool          `json:"flatten"`
	Concurrency int           `json:"concurrency"`
	Auth        authTemplate  `json:"auth"`
	Put         opTemplate    `json:"put"`
	Get         opTemplate    `json:"get"`
	Delete      opTemplate    `json:"delete"`
	List        opTemplate    `json:"list"`
	Retry       retryTemplate `json:"retry"`

	names *regexp.Regexp
}

type templateStorage struct {
	client   HTTPDoer
	inflight chan struct{}
	tmpl     *storageTemplate
	folder   string
	secrets  []string

	tokenLock   chan struct{} // held while the token is used or fetched
	token       string
	tokenExpiry time.Time
}

func newTemplateStorage(config *Config) (Storage, error) {
	if config.HTTPClient == nil {
		return nil, errors.New("xdrive: no HTTP client for the template service")
	}
	tmpl := &storageTemplate{}
	if err := json.Unmarshal([]byte(config.Template), tmpl); err != nil {
		return nil, fmt.Errorf("xdrive: invalid template: %w", err)
	}
	if tmpl.Put.URL == "" || tmpl.Get.URL == "" || tmpl.List.URL == "" || tmpl.Delete.URL == "" {
		return nil, errors.New("xdrive: template needs put, get, list and delete operations")
	}
	if tmpl.List.NamesRegex == "" {
		return nil, errors.New("xdrive: template list needs a namesRegex")
	}
	if tmpl.List.NextPagePath != "" && !strings.Contains(tmpl.List.URL, "{pageToken}") {
		return nil, errors.New("xdrive: a template list with nextPagePath needs {pageToken} in its URL")
	}
	re, err := regexp.Compile(tmpl.List.NamesRegex)
	if err != nil {
		return nil, fmt.Errorf("xdrive: bad namesRegex: %w", err)
	}
	if re.NumSubexp() < 1 {
		return nil, errors.New("xdrive: namesRegex needs one capture group")
	}
	tmpl.names = re

	conc := tmpl.Concurrency
	if conc <= 0 {
		conc = serviceMaxInflight
	}
	if conc > maxTemplateConcurrency {
		conc = maxTemplateConcurrency
	}
	return &templateStorage{
		client:   config.HTTPClient,
		inflight: make(chan struct{}, conc),
		tmpl:     tmpl,
		folder:   config.RemoteFolder,
		secrets:  config.Secrets,

		tokenLock: make(chan struct{}, 1),
	}, nil
}

const maxTemplateConcurrency = 256

func (s *templateStorage) baseVars() map[string]string {
	vars := map[string]string{"folder": s.folder}
	for i, secret := range s.secrets {
		vars["secret"+strconv.Itoa(i)] = secret
	}
	return vars
}

func subst(tmpl string, vars map[string]string) string {
	if tmpl == "" || !strings.ContainsRune(tmpl, '{') {
		return tmpl
	}
	out := tmpl
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{"+k+"}", v)
	}
	return out
}

func (s *templateStorage) storedName(name string) string {
	if s.tmpl.Flatten {
		return flatten(name)
	}
	return name
}

func (s *templateStorage) retryable(status int, payload []byte) bool {
	for _, code := range s.tmpl.Retry.Status {
		if status == code {
			return true
		}
	}
	if status == http.StatusForbidden && s.tmpl.Retry.RateReason != "" {
		if reason := jsonString(payload, s.tmpl.Retry.RateReason); reason != "" {
			return true
		}
	}
	return false
}

func (s *templateStorage) authHeaders(ctx context.Context, vars map[string]string) (map[string]string, error) {
	switch s.tmpl.Auth.Type {
	case "", "none":
		return nil, nil
	case "static", "oauth2":
		if s.tmpl.Auth.Type == "oauth2" {
			token, err := s.accessToken(ctx)
			if err != nil {
				return nil, err
			}
			vars["token"] = token
		}
		headers := make(map[string]string, len(s.tmpl.Auth.Header))
		for k, v := range s.tmpl.Auth.Header {
			headers[k] = subst(v, vars)
		}
		return headers, nil
	case "basic":
		user := subst(s.tmpl.Auth.Username, vars)
		pass := subst(s.tmpl.Auth.Password, vars)
		enc := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		return map[string]string{"Authorization": "Basic " + enc}, nil
	default:
		return nil, permanentError{fmt.Errorf("unsupported auth type: %v", s.tmpl.Auth.Type)}
	}
}

// permanentError is one that another attempt would only repeat.
type permanentError struct{ error }

func (e permanentError) Unwrap() error { return e.error }

func (s *templateStorage) accessToken(ctx context.Context) (string, error) {
	select {
	case s.tokenLock <- struct{}{}:
		defer func() { <-s.tokenLock }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if s.token != "" && time.Now().Before(s.tokenExpiry) {
		return s.token, nil
	}
	ctx, cancel := context.WithTimeout(ctx, serviceTokenTimeout)
	defer cancel()

	form := make(neturl.Values, len(s.tmpl.Auth.Form))
	vars := s.baseVars()
	for k, v := range s.tmpl.Auth.Form {
		form.Set(k, subst(v, vars))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tmpl.Auth.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", permanentError{fmt.Errorf("failed to build the token request: %w", withoutURL(err))}
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" || req.URL.Host == "" {
		return "", permanentError{errors.New("tokenUrl must be an http(s) URL with a host")}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to fetch the token: %w", withoutURL(err))
	}
	defer resp.Body.Close()
	if status := resp.StatusCode; status != http.StatusOK {
		err := fmt.Errorf("the token endpoint answered %v", status) // not what it said, that may quote a secret
		if status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests {
			err = permanentError{err}
		}
		return "", err
	}
	payload, err := readLimited(resp.Body, maxMetadataResponse)
	if err != nil {
		return "", fmt.Errorf("failed to read the token response: %w", err)
	}

	path := s.tmpl.Auth.TokenPath
	if path == "" {
		path = "access_token"
	}
	token := jsonString(payload, path)
	if token == "" {
		return "", permanentError{fmt.Errorf("the token response has no token at %v", path)}
	}

	lifetime := int64(3600)
	if s.tmpl.Auth.ExpiryPath != "" {
		if n := jsonNumber(payload, s.tmpl.Auth.ExpiryPath); n > 0 {
			lifetime = n
		}
	}
	lifetime = min(lifetime, 365*24*60*60)
	if lifetime > 60 {
		lifetime -= 60
	}
	s.token = token
	s.tokenExpiry = time.Now().Add(time.Duration(lifetime) * time.Second)
	return s.token, nil
}

// invalidateToken drops a token the service refused, unless there is a newer one.
func (s *templateStorage) invalidateToken(ctx context.Context, token string) {
	select {
	case s.tokenLock <- struct{}{}:
		if s.token == token {
			s.token = ""
		}
		<-s.tokenLock
	case <-ctx.Done():
	}
}

// do sends one request and reads at most limit of a successful answer.
func (s *templateStorage) do(ctx context.Context, op *opTemplate, vars map[string]string, body []byte, limit int64) (int, []byte, error) {
	backoff := serviceInitialBackoff
	var lastErr error

	url := op.URL
	if !op.presigned {
		url = subst(url, vars)
	}

	for attempt := 0; attempt < serviceMaxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return 0, nil, ctx.Err()
			case <-time.After(jitter(backoff)):
			}
			backoff = min(backoff*2, serviceMaxBackoff)
		}

		var authHeaders map[string]string
		if !op.presigned {
			headers, err := s.authHeaders(ctx, vars)
			if err != nil {
				if ctx.Err() != nil {
					return 0, nil, ctx.Err()
				}
				if errors.As(err, new(permanentError)) {
					return 0, nil, err
				}
				lastErr = err
				continue
			}
			authHeaders = headers
		}

		method := op.Method
		if method == "" {
			method = http.MethodGet
		}

		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, reader)
		if err != nil {
			return 0, nil, fmt.Errorf("failed to build request: %w", withoutURL(err))
		}
		for k, v := range authHeaders {
			req.Header.Set(k, v)
		}
		for k, v := range op.Headers {
			req.Header.Set(k, subst(v, vars))
		}

		select {
		case s.inflight <- struct{}{}:
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		}
		status, payload, err := s.roundTrip(req, limit)
		<-s.inflight
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		if errors.Is(err, errTooLarge) {
			return 0, nil, err
		}
		if err != nil {
			lastErr = err
			continue
		}

		if status == http.StatusUnauthorized && s.tmpl.Auth.Type == "oauth2" && !op.presigned {
			s.invalidateToken(ctx, vars["token"])
			lastErr = errors.New("the service rejected the token")
			continue
		}
		if s.retryable(status, payload) {
			lastErr = fmt.Errorf("the service answered %v", status)
			continue
		}
		return status, payload, nil
	}
	return 0, nil, lastErr
}

func (s *templateStorage) roundTrip(req *http.Request, limit int64) (int, []byte, error) {
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("request failed: %w", withoutURL(err))
	}
	defer resp.Body.Close()
	var payload []byte
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		payload, err = readLimited(resp.Body, limit)
	} else { // an error page counts by its status, however long it is
		payload, err = io.ReadAll(io.LimitReader(resp.Body, maxErrorResponse))
	}
	if err != nil {
		return 0, nil, fmt.Errorf("failed to read response: %w", err)
	}
	return resp.StatusCode, payload, nil
}

// withoutURL drops the URL from an error of the HTTP client or of the URL
// parser: it may carry a signature or a token in its query.
func withoutURL(err error) error {
	var urlErr *neturl.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	// the HTTP client quotes a Location header it can't parse
	if err != nil && strings.Contains(err.Error(), "Location") {
		return errors.New("the service sent a redirect that can't be followed")
	}
	return err
}

// run performs op, following its href when the operation is two-step.
func (s *templateStorage) run(ctx context.Context, op *opTemplate, vars map[string]string, body []byte, limit int64) (int, []byte, error) {
	if op.HrefPath == "" {
		return s.do(ctx, op, vars, body, limit)
	}
	status, payload, err := s.do(ctx, op, vars, nil, maxMetadataResponse)
	if err != nil || status < 200 || status >= 300 {
		return status, payload, err
	}
	href := jsonString(payload, op.HrefPath)
	if href == "" {
		return 0, nil, fmt.Errorf("the response has no href at %v", op.HrefPath)
	}
	return s.do(ctx, &opTemplate{Method: op.HrefMethod, URL: href, presigned: true}, vars, body, limit)
}

func (s *templateStorage) Put(ctx context.Context, name string, data []byte) error {
	vars := s.baseVars()
	vars["name"] = s.storedName(name)

	body := data
	if s.tmpl.Put.Body != "" {
		vars["data"] = base64.StdEncoding.EncodeToString(data)
		body = []byte(subst(s.tmpl.Put.Body, vars))
	}

	status, payload, err := s.run(ctx, &s.tmpl.Put, vars, body, maxMetadataResponse)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("put of %v answered %v: %v", name, status, string(payload))
	}
	return nil
}

func (s *templateStorage) Get(ctx context.Context, name string, limit int64) ([]byte, error) {
	vars := s.baseVars()
	vars["name"] = s.storedName(name)

	status, payload, err := s.run(ctx, &s.tmpl.Get, vars, nil, limit)
	if err != nil {
		return nil, err
	}
	switch {
	case status >= 200 && status < 300:
		return payload, nil
	case status == http.StatusNotFound:
		return nil, errNotFound
	default:
		return nil, fmt.Errorf("get of %v answered %v: %v", name, status, string(payload))
	}
}

// listStoredNames calls visit with every name the service lists for prefix.
func (s *templateStorage) listStoredNames(ctx context.Context, prefix string, visit func(string)) error {
	vars := s.baseVars()
	vars["prefix"] = prefix
	vars["pageToken"] = ""
	seen := make(map[string]bool)
	for {
		status, payload, err := s.run(ctx, &s.tmpl.List, vars, nil, maxListResponse)
		if err != nil {
			return err
		}
		if status == http.StatusNotFound && vars["pageToken"] == "" {
			return nil
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("list of %v answered %v: %v", prefix, status, string(payload))
		}
		token := ""
		if s.tmpl.List.NextPagePath != "" {
			if !json.Valid(payload) {
				return errors.New("invalid JSON in a paginated list")
			}
			if node := jsonWalk(payload, s.tmpl.List.NextPagePath); node != nil {
				var ok bool
				if token, ok = node.(string); !ok {
					return errors.New("the token of the next list page is not a string")
				}
			}
			if seen[token] {
				return errors.New("list pagination did not advance")
			}
		}
		for _, match := range s.tmpl.names.FindAllStringSubmatch(string(payload), -1) {
			visit(match[1])
		}
		if token == "" {
			return nil
		}
		seen[token] = true
		vars["pageToken"] = neturl.QueryEscape(token)
	}
}

func (s *templateStorage) List(ctx context.Context, prefix string) ([]Entry, error) {
	flat := s.storedName(prefix)
	seen := make(map[string]bool)
	var entries []Entry
	err := s.listStoredNames(ctx, flat, func(name string) {
		if s.tmpl.Flatten {
			rest, ok := strings.CutPrefix(name, flat+flatSeparator)
			if !ok {
				return
			}
			name, _, _ = strings.Cut(rest, flatSeparator)
		}
		if name != "" && !seen[name] {
			seen[name] = true
			entries = append(entries, Entry{Name: name})
		}
	})
	return entries, err
}

func (s *templateStorage) Close() error {
	closeIdle(s.client)
	return nil
}
