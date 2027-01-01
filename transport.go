package skipcap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxRetries     = 2
	maxRetryAfter  = 120 * time.Second
	rateLimitPause = 15 * time.Second
)

type request struct {
	method         string
	path           string
	query          url.Values
	body           []byte
	idempotencyKey string
	timeout        time.Duration
}

func (r request) target() string { return r.method + " " + r.path }

type reply struct {
	status int
	header http.Header
	body   []byte
}

// failure is a request that got no HTTP answer.
type failure struct {
	err error
	// sent: the request may have reached the API.
	sent    bool
	timeout bool
}

// send makes one HTTP request. The caller checks ctx after a failure: a
// failure may also be the end of ctx.
func (c *Client) send(ctx context.Context, s *settings, r request, timeout time.Duration) (*reply, *failure) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	target := strings.TrimRight(s.baseURL, "/") + r.path
	if len(r.query) > 0 {
		target += "?" + r.query.Encode()
	}
	var body io.Reader
	if r.body != nil {
		body = bytes.NewReader(r.body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, target, body)
	if err != nil {
		return nil, &failure{err: err}
	}
	req.Header.Set("Authorization", "Bearer "+s.apiKey)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	if r.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", r.idempotencyKey)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, &failure{err: err, sent: !beforeSend(err), timeout: timedOut(ctx, err)}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		// A 402 or 429 is acted on by its status and headers even without its
		// body: a repeat after a 402 could create a paid task once money is there,
		// and a repeat inside the limit window only meets the same limit.
		if resp.StatusCode == http.StatusPaymentRequired || resp.StatusCode == http.StatusTooManyRequests {
			return &reply{status: resp.StatusCode, header: resp.Header}, nil
		}
		return nil, &failure{err: err, sent: true, timeout: timedOut(ctx, err)}
	}
	return &reply{status: resp.StatusCode, header: resp.Header, body: data}, nil
}

// beforeSend reports a failure to connect, when no byte of the request left.
func beforeSend(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return true
	}
	var op *net.OpError
	return errors.As(err, &op) && (op.Op == "dial" || op.Op == "proxyconnect")
}

func timedOut(ctx context.Context, err error) bool {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

type errorFields struct {
	Error struct {
		Code          string         `json:"code"`
		Message       string         `json:"message"`
		AkamaiFailure *AkamaiFailure `json:"akamai_failure,omitempty"`
	} `json:"error"`
	Status  json.RawMessage `json:"status"`
	Request string          `json:"request"`
}

func errorAkamaiFailure(body []byte) *AkamaiFailure {
	var fields errorFields
	if json.Unmarshal(body, &fields) != nil {
		return nil
	}
	return fields.Error.AkamaiFailure
}

func redactAkamaiFailure(s *settings, failure *AkamaiFailure) *AkamaiFailure {
	if failure == nil {
		return nil
	}
	copyFailure := *failure
	copyFailure.Code = s.replaceSecretsString(copyFailure.Code)
	copyFailure.Disposition = s.replaceSecretsString(copyFailure.Disposition)
	return &copyFailure
}

// errorCode returns the code and message of an error answer. Too many
// requests may also come as plain text or as {"status":0,"request":...}.
func errorCode(body []byte) (code, message string) {
	var fields errorFields
	if json.Unmarshal(body, &fields) == nil {
		if fields.Error.Code == "" && string(fields.Status) == "0" && fields.Request != "" {
			return fields.Request, ""
		}
		return fields.Error.Code, fields.Error.Message
	}
	if strings.TrimSpace(string(body)) == CodeErrorRateLimit {
		return CodeErrorRateLimit, ""
	}
	return "", ""
}

// errorKind needs the status and the code together.
func errorKind(status int, code string) Kind {
	switch {
	case status >= 500:
		return KindServer
	case status == http.StatusUnauthorized:
		return KindAuthentication
	case status == http.StatusTooManyRequests && code == CodeErrorRateLimit:
		return KindRateLimit
	case status == http.StatusTooManyRequests && code == CodeQuotaExceeded:
		return KindQuotaExceeded
	case status == http.StatusPaymentRequired && (code == CodeInsufficientBalance || code == ""):
		return KindInsufficientBalance
	case status == http.StatusBadRequest, status == http.StatusUnprocessableEntity,
		status == http.StatusConflict && code == CodeIdempotencyConflict:
		return KindInvalidRequest
	case status == http.StatusNotFound:
		return KindNotFound
	}
	return KindAPI
}

const redacted = "[redacted]"

// minSecret: shorter values would match ordinary text such as task IDs.
// Counted in Unicode code points, as in every SDK.
const minSecret = 8

// redact removes the API key and the login and password of the task proxy from the stored copy of text
// the API sent back. The task_id field is kept as is; the client never acts
// on this copy.
func (s *settings) redact(text []byte) []byte {
	if len(s.secrets()) == 0 && len(s.exactFieldSecrets()) == 0 {
		return text
	}
	clean, changed, ok := s.redactJSONValue(text, true)
	if !ok {
		return s.replaceSecrets(text)
	}
	if !changed {
		return text
	}
	return clean
}

func isSensitiveCredentialField(name string) bool {
	switch strings.ToLower(name) {
	case "password", "proxy_password", "proxypassword", "login", "proxy_login", "proxylogin":
		return true
	default:
		return false
	}
}

func (s *settings) secretCandidates() []string {
	var candidates []string
	if s.apiKey != "" {
		candidates = append(candidates, s.apiKey)
	}
	if p := s.taskProxy; p != nil && p.Login != "" && p.Password != "" {
		candidates = append(candidates, p.Login+":"+p.Password, p.Password, p.Login)
	}
	for _, extra := range s.extraSecrets {
		if extra != "" {
			candidates = append(candidates, extra)
		}
	}
	return candidates
}

func (s *settings) exactFieldSecrets() []string {
	return s.secretCandidates()
}

func (s *settings) redactJSONValue(raw json.RawMessage, skipTaskID bool) (json.RawMessage, bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, false
	}
	switch trimmed[0] {
	case '{':
		var fields map[string]json.RawMessage
		if json.Unmarshal(trimmed, &fields) != nil || fields == nil {
			return nil, false, false
		}
		changed := false
		exact := s.exactFieldSecrets()
		for name, value := range fields {
			if skipTaskID && name == "task_id" {
				continue
			}
			if isSensitiveCredentialField(name) && len(exact) > 0 {
				var str string
				if json.Unmarshal(bytes.TrimSpace(value), &str) == nil {
					matched := false
					for _, secret := range exact {
						if str == secret {
							matched = true
							break
						}
					}
					if matched {
						encoded, err := json.Marshal(redacted)
						if err != nil {
							return nil, false, false
						}
						fields[name], changed = encoded, true
						continue
					}
				}
			}
			clean, childChanged, ok := s.redactJSONValue(value, false)
			if !ok {
				return nil, false, false
			}
			if childChanged {
				fields[name], changed = clean, true
			}
		}
		if !changed {
			return raw, false, true
		}
		body, err := json.Marshal(fields)
		if err != nil {
			return nil, false, false
		}
		return body, true, true
	case '[':
		var items []json.RawMessage
		if json.Unmarshal(trimmed, &items) != nil || items == nil {
			return nil, false, false
		}
		changed := false
		for i, item := range items {
			clean, childChanged, ok := s.redactJSONValue(item, false)
			if !ok {
				return nil, false, false
			}
			if childChanged {
				items[i], changed = clean, true
			}
		}
		if !changed {
			return raw, false, true
		}
		body, err := json.Marshal(items)
		if err != nil {
			return nil, false, false
		}
		return body, true, true
	case '"':
		var str string
		if json.Unmarshal(trimmed, &str) != nil {
			return nil, false, false
		}
		clean := s.replaceSecretsString(str)
		if clean == str {
			return raw, false, true
		}
		body, err := json.Marshal(clean)
		if err != nil {
			return nil, false, false
		}
		return body, true, true
	default:
		if !json.Valid(trimmed) {
			return nil, false, false
		}
		return raw, false, true
	}
}

func (s *settings) replaceSecrets(text []byte) []byte {
	for _, secret := range s.secrets() {
		text = bytes.ReplaceAll(text, []byte(secret), []byte(redacted))
	}
	return text
}

func (s *settings) replaceSecretsString(text string) string {
	for _, secret := range s.secrets() {
		text = strings.ReplaceAll(text, secret, redacted)
	}
	return text
}

func (s *settings) secrets() []string {
	var secrets []string
	seen := make(map[string]struct{})
	for _, value := range s.secretCandidates() {
		if _, ok := seen[value]; ok {
			continue
		}
		if utf8.RuneCountInString(value) >= minSecret {
			seen[value] = struct{}{}
			secrets = append(secrets, value)
		}
	}
	// Replace longer secrets before shorter prefixes so overlaps are never partially revealed.
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	return secrets
}

func apiError(s *settings, rep *reply, message string) *Error {
	code, serverMessage := errorCode(rep.body)
	if code == "" && rep.status == http.StatusPaymentRequired {
		code = CodeInsufficientBalance
	}
	if message == "" {
		message = serverMessage
	}
	if message == "" {
		message = "the API returned an error"
	}
	wait, _ := retryAfter(rep.header.Get("Retry-After"))
	if wait == 0 && rep.status == http.StatusTooManyRequests && code == CodeErrorRateLimit {
		wait = rateLimitPause
	}
	redactedBody := s.redact(rep.body)
	return &Error{
		Kind:          errorKind(rep.status, code),
		Status:        rep.status,
		Code:          s.replaceSecretsString(code),
		Message:       string(s.redact([]byte(message))),
		RequestID:     s.replaceSecretsString(rep.header.Get("X-Request-ID")),
		Body:          redactedBody,
		AkamaiFailure: redactAkamaiFailure(s, errorAkamaiFailure(redactedBody)),
		pause:         wait,
	}
}

// unexpected is an answer the client cannot use. A 2xx body may hold an
// answer; it is not kept.
func unexpected(s *settings, rep *reply) *Error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(rep.body, &fields) == nil {
		if _, ok := fields["answer"]; ok {
			delete(fields, "answer")
			if body, err := json.Marshal(fields); err == nil {
				rep = &reply{status: rep.status, header: rep.header, body: body}
			}
		}
	}
	return apiError(s, rep, "unexpected response")
}

func connectionError(r request, f *failure, timeout time.Duration) *Error {
	kind := KindConnection
	if f.timeout {
		kind = KindTimeout
	}
	cause := f.err
	// The network error itself, without the request around it.
	var wrapped *url.Error
	if errors.As(cause, &wrapped) {
		cause = wrapped.Err
	}
	return &Error{Kind: kind, Cause: cause, target: r.target(), timeout: timeout}
}

// retryable is the retry matrix: safe requests cannot create a second task.
func retryable(r request, rep *reply, f *failure, safe bool) bool {
	if f != nil {
		return safe || !f.sent
	}
	code, _ := errorCode(rep.body)
	switch {
	case rep.status == http.StatusTooManyRequests:
		// A balance 429 whose body broke off is still the limit; balanceLimited
		// then keeps it to a Retry-After the answer gave.
		return code == CodeErrorRateLimit || (len(rep.body) == 0 && r.path == "/api/balance")
	case rep.status == http.StatusServiceUnavailable && (code == CodeNoSlotAvailable || code == CodeQuotaUnavailable):
		return true
	case rep.status == http.StatusServiceUnavailable && code == CodeIdempotencyUnavailable:
		return r.idempotencyKey != ""
	}
	return safe && rep.status >= 500 &&
		(code == "" || code == CodeInternalError || code == CodeUnknownStatus || code == CodeBalanceUnavailable)
}

// pause returns the time before the next retry, or false when the API asks
// for more than maxRetryAfter.
func pause(rep *reply, retry int) (time.Duration, bool) {
	if rep != nil {
		if wait, ok := retryAfter(rep.header.Get("Retry-After")); ok {
			return wait, wait <= maxRetryAfter
		}
		if code, _ := errorCode(rep.body); rep.status == http.StatusTooManyRequests && code == CodeErrorRateLimit {
			return rateLimitPause, true
		}
	}
	return backoff(retry), true
}

// backoff is min(0.5 s * 2^retry, 8 s), shortened at random by up to 25 %.
func backoff(retry int) time.Duration {
	seconds := math.Min(0.5*math.Pow(2, float64(min(retry, 4))), 8)
	return time.Duration(seconds * (1 - rand.Float64()*0.25) * float64(time.Second))
}

// retryAfter reads Retry-After in seconds, as every SDK does; below 0 is 0,
// anything else counts as absent.
func retryAfter(value string) (time.Duration, bool) {
	seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0, false
	}
	return time.Duration(min(max(seconds, 0), 1<<20)) * time.Second, true
}
