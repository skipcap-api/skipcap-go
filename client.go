// Package skipcap is the Go client of the SkipCap CAPTCHA solving API.
//
// One call per CAPTCHA returns the answer as soon as it is ready:
//
//	client, err := skipcap.NewClient() // reads SKIPCAP_API_KEY
//	solution, err := client.Image(ctx, skipcap.ImageTask{ImagePath: "captcha.png"})
//
// Every network method takes a context.Context first. Its deadline, if it has
// one, is the deadline of the whole call; otherwise the deadline comes from
// Timeouts. Cancelling the context ends the call at once.
package skipcap

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Version of this package.
const Version = "0.4.0"

const (
	minLongRequest = 10 * time.Second
	defaultBaseURL = "https://api.skipcap.io"
	userAgent      = "skipcap-go/" + Version
)

// Timeouts limit single requests; deadlines limit whole calls, with every
// request and pause in them. A zero field keeps the current value.
//
// A deadline from the context of a call replaces ImageDeadline, TokenDeadline
// and PollDeadline. If a deadline is shorter than the time the task needs,
// the task may still finish after the call has given up; Result shows it.
type Timeouts struct {
	// Connect limits connecting to the API, 5 s. It applies to the HTTP client
	// that NewClient makes, so it is set in NewClient only: a call with another
	// Connect fails before any request. Set your own on a client given with
	// WithHTTPClient.
	Connect time.Duration
	// LongRequest limits POST /api/solve and GET /api/result with a wait, 75 s.
	LongRequest time.Duration
	// Request limits every other request, 30 s.
	Request time.Duration
	// ImageDeadline limits Solve of image, text and grid tasks, 70 s.
	ImageDeadline time.Duration
	// TokenDeadline limits Solve of reCAPTCHA, Turnstile, AWS WAF, hCaptcha and
	// Akamai Web tasks, and Wait without an interval, 300 s.
	TokenDeadline time.Duration
	// PollDeadline limits Wait with an interval, 180 s.
	PollDeadline time.Duration
}

var defaultTimeouts = Timeouts{
	Connect:       5 * time.Second,
	LongRequest:   75 * time.Second,
	Request:       30 * time.Second,
	ImageDeadline: 70 * time.Second,
	TokenDeadline: 300 * time.Second,
	PollDeadline:  180 * time.Second,
}

func (t Timeouts) merge(other Timeouts) Timeouts {
	pick := func(current, given time.Duration) time.Duration {
		if given != 0 {
			return given
		}
		return current
	}
	return Timeouts{
		Connect:       pick(t.Connect, other.Connect),
		LongRequest:   pick(t.LongRequest, other.LongRequest),
		Request:       pick(t.Request, other.Request),
		ImageDeadline: pick(t.ImageDeadline, other.ImageDeadline),
		TokenDeadline: pick(t.TokenDeadline, other.TokenDeadline),
		PollDeadline:  pick(t.PollDeadline, other.PollDeadline),
	}
}

// Solution is the answer of a solved task.
type Solution struct {
	TaskID string
	// Answer is the text for image and text tasks, the tiles such as
	// "click:1/4/7" for grid, the token for reCAPTCHA, Turnstile, AWS WAF
	// and hCaptcha, and the JSON result payload for Akamai Web.
	Answer string
	// SolveTime is how long solving took, or 0 when the API did not say.
	SolveTime time.Duration
	// UserAgent comes with Turnstile, AWS WAF and hCaptcha: use the same
	// User-Agent with the token.
	UserAgent string
	// RespKey is the optional hCaptcha Enterprise response key returned
	// alongside the token.
	RespKey string
	// RequestID is the X-Request-ID of the answer; quote it when you contact
	// support.
	RequestID string
	// Metadata holds every metadata field of the answer, as sent.
	Metadata map[string]json.RawMessage
	// Billing says whether the task was charged; nil when the API did not say.
	Billing *Billing
}

// Billing says whether a finished task was charged.
type Billing struct {
	Charged bool
	// Reason is empty for an ordinary task. "client_proxy_failure" means the
	// proxy you passed did not work, so the task is free;
	// "client_proxy_failure_limit" means it did not work, but its free
	// failures are used up, so the task is charged.
	// "client_page_failure" and "client_page_failure_limit" mean the same for
	// the page you passed when it turned out wrong once opened (its site key
	// was not found or did not match, or it led to another host).
	Reason string
}

// Verdict tells Report whether the answer worked.
type Verdict string

const (
	Good Verdict = "good"
	Bad  Verdict = "bad"
)

type settings struct {
	apiKey         string
	baseURL        string
	httpClient     *http.Client
	timeouts       Timeouts
	attempts       int
	idempotency    bool
	idempotencyKey string
	// taskProxy and extraSecrets of the task of one call, kept out of errors.
	taskProxy    *TaskProxy
	extraSecrets []string
}

// Option configures a client in NewClient, or one call when passed to a
// method; the options of a call apply on top of those of the client.
type Option func(*settings)

// WithAPIKey sets the API key. Default: the SKIPCAP_API_KEY environment
// variable.
func WithAPIKey(key string) Option { return func(s *settings) { s.apiKey = key } }

// WithBaseURL sets the address of the API. Default: the SKIPCAP_BASE_URL
// environment variable, then https://api.skipcap.io.
func WithBaseURL(baseURL string) Option { return func(s *settings) { s.baseURL = baseURL } }

// WithHTTPClient sets the HTTP client, for your own proxy, TLS settings or
// connection limits. The client is used as given and never changed: its
// limits, such as MaxIdleConnsPerHost of its transport, and its redirect
// policy are yours to set.
func WithHTTPClient(client *http.Client) Option {
	return func(s *settings) { s.httpClient = client }
}

// WithTimeouts sets timeouts and deadlines; zero fields keep their values.
func WithTimeouts(timeouts Timeouts) Option {
	return func(s *settings) { s.timeouts = s.timeouts.merge(timeouts) }
}

// WithAttempts sets how many tasks Solve may send when a task fails for a
// reason where a new task may help. Default 2; 1 sends one task only.
func WithAttempts(attempts int) Option { return func(s *settings) { s.attempts = attempts } }

// WithIdempotency turns the Idempotency-Key of Solve and Submit on or off.
// With it, which is the default, a repeated request never creates a second
// task.
func WithIdempotency(on bool) Option { return func(s *settings) { s.idempotency = on } }

// WithIdempotencyKey sends your own Idempotency-Key with one Solve or Submit
// call. It is sent unchanged in every repeat, and Solve then sends no new
// task after a failed one. It is not an option of NewClient.
func WithIdempotencyKey(key string) Option {
	return func(s *settings) { s.idempotencyKey = key }
}

// Client of the SkipCap API. A Client is safe for concurrent use by multiple
// goroutines and puts no cap on how many calls run at once; make one and
// share it.
type Client struct {
	s       settings
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	secrets *taskSecretCache
}

// NewClient makes a client. Without WithAPIKey it reads SKIPCAP_API_KEY and
// fails when there is no key.
func NewClient(opts ...Option) (*Client, error) {
	s := settings{
		apiKey:      os.Getenv("SKIPCAP_API_KEY"),
		baseURL:     os.Getenv("SKIPCAP_BASE_URL"),
		timeouts:    defaultTimeouts,
		attempts:    2,
		idempotency: true,
	}
	if s.baseURL == "" {
		s.baseURL = defaultBaseURL
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&s)
		}
	}
	if s.idempotencyKey != "" {
		return nil, errors.New("skipcap: WithIdempotencyKey is an option of one call, not of NewClient")
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	if s.httpClient == nil {
		s.httpClient = newHTTPClient(s.timeouts.Connect)
	}
	return &Client{
		s:       s,
		now:     time.Now,
		sleep:   sleep,
		secrets: newTaskSecretCache(maxTrackedTaskSecrets),
	}, nil
}

func (s *settings) check() error {
	if s.apiKey == "" {
		return errors.New("skipcap: no API key: pass WithAPIKey or set SKIPCAP_API_KEY")
	}
	if s.attempts < 1 {
		return errors.New("skipcap: attempts must be at least 1")
	}
	t := s.timeouts
	for _, d := range []time.Duration{t.Connect, t.LongRequest, t.Request, t.ImageDeadline, t.TokenDeadline, t.PollDeadline} {
		if d <= 0 {
			return errors.New("skipcap: timeouts and deadlines must be positive")
		}
	}
	// A shorter waiting request would leave the API no time to wait.
	if t.LongRequest < minLongRequest {
		return fmt.Errorf("skipcap: Timeouts.LongRequest must be at least %s", minLongRequest)
	}
	base, err := url.Parse(s.baseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return fmt.Errorf("skipcap: base URL %q is not an http or https URL", s.baseURL)
	}
	return nil
}

func newHTTPClient(connect time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: connect, KeepAlive: 30 * time.Second}
	return &http.Client{
		// A redirect comes back as an unexpected answer, not followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			DialContext:       dialer.DialContext,
			ForceAttemptHTTP2: true,
			// With the default of 2 idle connections per host, most parallel calls
			// would open a new connection.
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   connect,
			ExpectContinueTimeout: time.Second,
		},
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) settings(opts []Option) (settings, error) {
	s := c.s
	for _, opt := range opts {
		if opt != nil {
			opt(&s)
		}
	}
	if err := s.check(); err != nil {
		return settings{}, err
	}
	if s.timeouts.Connect != c.s.timeouts.Connect {
		return settings{}, errors.New("skipcap: Timeouts.Connect is an option of NewClient, not of one call")
	}
	if s.httpClient == nil {
		s.httpClient = c.s.httpClient
	}
	return s, nil
}

const (
	maxTrackedTaskSecrets     = 1024
	maxTrackedTaskSecretBytes = 4 * 1024 * 1024
)

type taskSecretKey struct {
	baseURL      string
	apiKeyDigest [32]byte
	taskID       string
}

type trackedTaskSecrets struct {
	proxy *TaskProxy
	extra []string
	bytes int
}

func (e trackedTaskSecrets) byteSize() int {
	total := 0
	if e.proxy != nil {
		total += len(e.proxy.Login) + len(e.proxy.Password)
	}
	for _, s := range e.extra {
		total += len(s)
	}
	return total
}

type taskSecretCache struct {
	mu         sync.Mutex
	max        int
	maxBytes   int
	totalBytes int
	order      []taskSecretKey
	byID       map[taskSecretKey]trackedTaskSecrets
}

func newTaskSecretCache(max int) *taskSecretCache {
	return &taskSecretCache{
		max:      max,
		maxBytes: maxTrackedTaskSecretBytes,
		byID:     make(map[taskSecretKey]trackedTaskSecrets),
	}
}

func (c *Client) taskSecretKey(taskID string, s *settings) taskSecretKey {
	base := c.s.baseURL
	key := c.s.apiKey
	if s != nil {
		if s.baseURL != "" {
			base = s.baseURL
		}
		if s.apiKey != "" {
			key = s.apiKey
		}
	}
	return taskSecretKey{
		baseURL:      strings.TrimRight(base, "/"),
		apiKeyDigest: sha256.Sum256([]byte(key)),
		taskID:       taskID,
	}
}

func (c *Client) settingsForTask(taskID string, opts []Option) (settings, error) {
	s, err := c.settings(opts)
	if err != nil {
		return settings{}, err
	}
	c.applyTaskSecrets(taskID, &s)
	return s, nil
}

func (c *Client) rememberTaskSecrets(taskID string, s *settings) {
	if c == nil || c.secrets == nil || taskID == "" || s == nil {
		return
	}
	var entry trackedTaskSecrets
	if s.taskProxy != nil && s.taskProxy.Login != "" && s.taskProxy.Password != "" {
		proxyCopy := *s.taskProxy
		entry.proxy = &proxyCopy
	}
	for _, extra := range s.extraSecrets {
		if extra != "" {
			entry.extra = append(entry.extra, extra)
		}
	}
	if entry.proxy == nil && len(entry.extra) == 0 {
		return
	}
	entry.bytes = entry.byteSize()
	c.secrets.remember(c.taskSecretKey(taskID, s), entry)
}

func (c *Client) applyTaskSecrets(taskID string, s *settings) {
	if c == nil || c.secrets == nil || taskID == "" || s == nil {
		return
	}
	entry, ok := c.secrets.lookup(c.taskSecretKey(taskID, s))
	if !ok {
		return
	}
	if s.taskProxy == nil && entry.proxy != nil {
		proxyCopy := *entry.proxy
		s.taskProxy = &proxyCopy
	}
	if len(entry.extra) > 0 {
		combined := make([]string, 0, len(s.extraSecrets)+len(entry.extra))
		combined = append(combined, s.extraSecrets...)
		combined = append(combined, entry.extra...)
		s.extraSecrets = combined
	}
}

func (tc *taskSecretCache) remember(key taskSecretKey, entry trackedTaskSecrets) {
	if tc == nil || tc.max <= 0 || key.taskID == "" {
		return
	}
	if entry.bytes <= 0 {
		entry.bytes = entry.byteSize()
	}
	if tc.maxBytes > 0 && entry.bytes > tc.maxBytes {
		return
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.byID == nil {
		tc.byID = make(map[taskSecretKey]trackedTaskSecrets)
	}
	if prev, exists := tc.byID[key]; exists {
		tc.totalBytes -= prev.bytes
		if idx := slices.Index(tc.order, key); idx >= 0 {
			tc.order = slices.Delete(tc.order, idx, idx+1)
		}
		delete(tc.byID, key)
	}
	for len(tc.order) > 0 && (len(tc.order) >= tc.max || (tc.maxBytes > 0 && tc.totalBytes+entry.bytes > tc.maxBytes)) {
		oldestKey := tc.order[0]
		copy(tc.order, tc.order[1:])
		tc.order[len(tc.order)-1] = taskSecretKey{}
		tc.order = tc.order[:len(tc.order)-1]
		if oldEntry, ok := tc.byID[oldestKey]; ok {
			tc.totalBytes -= oldEntry.bytes
			delete(tc.byID, oldestKey)
		}
	}
	tc.order = append(tc.order, key)
	tc.byID[key] = entry
	tc.totalBytes += entry.bytes
}

func (tc *taskSecretCache) lookup(key taskSecretKey) (trackedTaskSecrets, bool) {
	if tc == nil || key.taskID == "" {
		return trackedTaskSecrets{}, false
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	entry, ok := tc.byID[key]
	if ok {
		if idx := slices.Index(tc.order, key); idx >= 0 {
			tc.order = slices.Delete(tc.order, idx, idx+1)
			tc.order = append(tc.order, key)
		}
	}
	return entry, ok
}

// end returns the deadline of a call: that of ctx, else now plus limit. A zero
// limit means no deadline.
func (c *Client) end(ctx context.Context, limit time.Duration) time.Time {
	return c.endFrom(ctx, c.now(), limit)
}

func (c *Client) endFrom(ctx context.Context, start time.Time, limit time.Duration) time.Time {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline
	}
	if limit == 0 {
		return time.Time{}
	}
	return start.Add(limit)
}

func (s *settings) newKey() string {
	if s.idempotencyKey != "" {
		return s.idempotencyKey
	}
	if !s.idempotency {
		return ""
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
