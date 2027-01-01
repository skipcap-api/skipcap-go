package skipcap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	resendPause = 10 * time.Second
	maxWait     = 60
)

// stopped is the error of a call whose ctx has ended: a deadline is
// KindDeadlineExceeded, a cancellation is the cause given to ctx.
func stopped(ctx context.Context, taskID string, last error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return deadlineError(taskID, last)
	}
	return context.Cause(ctx)
}

// call makes one HTTP call with its retries and returns a 2xx reply. A zero
// end means no deadline of its own.
func (c *Client) call(ctx context.Context, s *settings, r request, safe bool, end time.Time, taskID string) (*reply, error) {
	var last error
	for retry := 0; ; retry++ {
		timeout := r.timeout
		if !end.IsZero() {
			left := end.Sub(c.now())
			if left <= 0 {
				return nil, deadlineError(taskID, last)
			}
			timeout = min(timeout, left)
		}
		// An answer counts even when ctx ends just as it arrives.
		rep, fail := c.send(ctx, s, r, timeout)
		var err *Error
		if fail == nil {
			if rep.status >= 200 && rep.status < 300 {
				return rep, nil
			}
			if r.path == "/api/solve" && solveTimeoutTask(rep) != "" {
				return rep, nil
			}
			err = apiError(s, rep, "")
		} else {
			err = connectionError(r, fail, timeout)
			if ctx.Err() != nil {
				return nil, stopped(ctx, taskID, err)
			}
			if !end.IsZero() && !c.now().Before(end) {
				return nil, deadlineError(taskID, err)
			}
		}
		last = err
		if retry >= maxRetries || !retryable(r, rep, fail, safe) {
			return nil, err
		}
		wait, ok := pause(rep, retry)
		if !ok || balanceLimited(r, rep) {
			return nil, err
		}
		if !end.IsZero() && !c.now().Add(wait).Before(end) {
			return nil, deadlineError(taskID, err)
		}
		if c.sleep(ctx, wait) != nil {
			return nil, stopped(ctx, taskID, err)
		}
	}
}

// solveTimeoutTask returns the task_id of a 504 solve_timeout answer of
// POST /api/solve.
func solveTimeoutTask(rep *reply) string {
	if rep.status != http.StatusGatewayTimeout {
		return ""
	}
	var body struct {
		TaskID string `json:"task_id"`
	}
	if code, _ := errorCode(rep.body); code != CodeSolveTimeout || json.Unmarshal(rep.body, &body) != nil {
		return ""
	}
	return body.TaskID
}

type taskBody struct {
	TaskID   string          `json:"task_id"`
	Status   string          `json:"status"`
	Answer   *string         `json:"answer"`
	Metadata json.RawMessage `json:"metadata"`
	Billing  json.RawMessage `json:"billing"`
	Error    struct {
		Code          string         `json:"code"`
		Message       string         `json:"message"`
		AkamaiFailure *AkamaiFailure `json:"akamai_failure,omitempty"`
	} `json:"error"`
}

// taskState returns the task_id and the Solution of a task result; the
// Solution is nil while the task is processing. A processing answer without a
// task_id is about the requested task.
func taskState(s *settings, rep *reply, requested string) (string, *Solution, error) {
	var body taskBody
	if json.Unmarshal(rep.body, &body) != nil {
		return "", nil, unexpected(s, rep)
	}
	if body.Status == "processing" && body.TaskID == "" {
		body.TaskID = requested
	}
	switch {
	case body.TaskID == "":
	case body.Status == "processing":
		return body.TaskID, nil, nil
	case body.Status == "completed" && body.Answer != nil:
		return body.TaskID, solution(body, rep), nil
	case body.Status == "failed" && body.Error.Code != "":
		code := body.Error.Code
		// Every CAPTCHA task fails with solver_error; message names the reason.
		if code == "solver_error" && body.Error.Message != "" {
			code = body.Error.Message
		}
		billing := redactBilling(s, billingOf(body.Billing))
		failure := redactAkamaiFailure(s, errorAkamaiFailure(s.redact(rep.body)))
		if failure == nil {
			failure = redactAkamaiFailure(s, body.Error.AkamaiFailure)
		}
		return body.TaskID, nil, taskFailedAkamaiError(
			body.TaskID,
			s.replaceSecretsString(code),
			billing,
			failure,
		)
	}
	return "", nil, unexpected(s, rep)
}

func solution(body taskBody, rep *reply) *Solution {
	var metadata map[string]json.RawMessage
	if json.Unmarshal(body.Metadata, &metadata) != nil || metadata == nil {
		metadata = map[string]json.RawMessage{}
	}
	var solveTimeMs int64
	var userAgent string
	var respKey string
	_ = json.Unmarshal(metadata["solve_time_ms"], &solveTimeMs)
	_ = json.Unmarshal(metadata["user_agent"], &userAgent)
	_ = json.Unmarshal(metadata["resp_key"], &respKey)
	return &Solution{
		TaskID:    body.TaskID,
		Answer:    *body.Answer,
		SolveTime: time.Duration(solveTimeMs) * time.Millisecond,
		UserAgent: userAgent,
		RespKey:   respKey,
		RequestID: rep.header.Get("X-Request-ID"),
		Metadata:  metadata,
		Billing:   billingOf(body.Billing),
	}
}

// billingOf returns nil when billing is missing or malformed; a reason that is
// not a string is left out.
func billingOf(raw json.RawMessage) *Billing {
	var body struct {
		Charged *bool           `json:"charged"`
		Reason  json.RawMessage `json:"reason"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Charged == nil {
		return nil
	}
	var reason string
	_ = json.Unmarshal(body.Reason, &reason)
	return &Billing{Charged: *body.Charged, Reason: reason}
}

func redactBilling(s *settings, b *Billing) *Billing {
	if b == nil {
		return nil
	}
	copyBilling := *b
	copyBilling.Reason = s.replaceSecretsString(copyBilling.Reason)
	return &copyBilling
}

// keepsWaiting: any 5xx and a 429 other than quota_exceeded do not end a long
// wait; the task keeps being solved on the server.
func keepsWaiting(rep *reply) bool {
	if rep.status >= 500 {
		return true
	}
	code, _ := errorCode(rep.body)
	return rep.status == http.StatusTooManyRequests && code != CodeQuotaExceeded
}

// longPoll asks GET /api/result?wait=… until the task finishes or end passes.
// Temporary failures do not end the wait; the deadline does.
func (c *Client) longPoll(ctx context.Context, s *settings, taskID string, end time.Time) (*Solution, error) {
	var last error
	retry := 0
	for {
		left := end.Sub(c.now())
		if left < time.Second {
			return nil, deadlineError(taskID, last)
		}
		// The API answers within wait; 5 s are left for the answer to arrive.
		wait := min(maxWait, int(left/time.Second), int((s.timeouts.LongRequest-5*time.Second)/time.Second))
		r := request{
			method:  http.MethodGet,
			path:    "/api/result",
			query:   url.Values{"task_id": {taskID}, "wait": {strconv.Itoa(wait)}},
			timeout: min(s.timeouts.LongRequest, left),
		}
		// An answer counts even when ctx ends just as it arrives.
		rep, fail := c.send(ctx, s, r, r.timeout)
		if fail == nil && rep.status >= 200 && rep.status < 300 {
			_, sol, err := taskState(s, rep, taskID)
			if err != nil || sol != nil {
				return sol, err
			}
			retry, last = 0, nil
			if ctx.Err() != nil {
				return nil, stopped(ctx, taskID, nil)
			}
			continue
		}
		if fail != nil {
			last = connectionError(r, fail, r.timeout)
			if ctx.Err() != nil {
				return nil, stopped(ctx, taskID, last)
			}
		} else {
			last = apiError(s, rep, "")
			if !keepsWaiting(rep) {
				return nil, last
			}
		}
		pauseFor, ok := pause(rep, retry)
		if !ok {
			pauseFor = maxRetryAfter
		}
		if !c.now().Add(pauseFor).Before(end) {
			return nil, deadlineError(taskID, last)
		}
		if c.sleep(ctx, pauseFor) != nil {
			return nil, stopped(ctx, taskID, last)
		}
		retry++
	}
}

// poll asks GET /api/result now and then every interval until the task
// finishes. Temporary failures do not end it, even when the retries of one
// request are used up; the deadline does. After such a failure the next
// request also waits as long as the last answer asked for.
func (c *Client) poll(ctx context.Context, s *settings, taskID string, interval time.Duration, end time.Time) (*Solution, error) {
	for {
		r := request{
			method:  http.MethodGet,
			path:    "/api/result",
			query:   url.Values{"task_id": {taskID}},
			timeout: s.timeouts.Request,
		}
		rep, err := c.call(ctx, s, r, true, end, taskID)
		wait := interval
		if err != nil {
			e := pollAgain(err)
			if e == nil {
				return nil, err
			}
			wait = max(interval, min(e.pause, maxRetryAfter))
		} else if _, sol, err := taskState(s, rep, taskID); err != nil || sol != nil {
			return sol, err
		}
		if !c.now().Add(wait).Before(end) {
			return nil, deadlineError(taskID, err)
		}
		if c.sleep(ctx, wait) != nil {
			return nil, stopped(ctx, taskID, err)
		}
	}
}

// pollAgain returns the error when it does not end polling: a lost
// connection, a timeout, any 5xx and a 429 other than quota_exceeded.
func pollAgain(err error) *Error {
	var e *Error
	if !errors.As(err, &e) {
		return nil
	}
	// The outer Kind only: a deadline error with a connection error as its
	// Cause ends polling.
	switch {
	case e.Kind == KindConnection, e.Kind == KindTimeout, e.Kind == KindServer:
		return e
	case e.Status == http.StatusTooManyRequests && e.Code != CodeQuotaExceeded:
		return e
	}
	return nil
}

func (c *Client) solveOnce(ctx context.Context, s *settings, body []byte, key string, end time.Time) (*Solution, error) {
	r := request{
		method:         http.MethodPost,
		path:           "/api/solve",
		body:           body,
		idempotencyKey: key,
		timeout:        s.timeouts.LongRequest,
	}
	rep, err := c.call(ctx, s, r, key != "", end, "")
	if err != nil {
		return nil, err
	}
	taskID := solveTimeoutTask(rep)
	if taskID == "" {
		var sol *Solution
		if taskID, sol, err = taskState(s, rep, ""); err != nil || sol != nil {
			c.rememberTaskSecrets(taskID, s)
			return sol, err
		}
	}
	c.rememberTaskSecrets(taskID, s)
	// The API stopped waiting; the same task is waited for, not a new one.
	return c.longPoll(ctx, s, taskID, end)
}

// balanceLimited: the balance limit is counted per minute, so a repeat without
// a Retry-After of the API would only be refused again.
func balanceLimited(r request, rep *reply) bool {
	if r.path != "/api/balance" || rep == nil || rep.status != http.StatusTooManyRequests {
		return false
	}
	_, given := retryAfter(rep.header.Get("Retry-After"))
	return !given
}
