package skipcap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Solve solves a task of any kind and returns its Solution.
//
// It sends one request that returns the answer as soon as it is ready. If the
// answer is not ready within that request, Solve keeps waiting for the same
// task until the deadline; it never creates a second task for it. When a task
// fails for a reason where a new task may help, Solve sends one more after
// 10 seconds (see WithAttempts).
//
// Errors are *Error: KindTaskFailed when the task is not solved and
// KindDeadlineExceeded when the deadline passes first.
func (c *Client) Solve(ctx context.Context, task Task, opts ...Option) (*Solution, error) {
	start := c.now()
	s, err := c.settings(opts)
	if err != nil {
		return nil, err
	}
	limit := s.timeouts.TokenDeadline
	if task.quick() {
		limit = s.timeouts.ImageDeadline
	}
	end := c.endFrom(ctx, start, limit)
	body, err := c.prepare(ctx, &s, task, end)
	if err != nil {
		return nil, err
	}
	attempts := s.attempts
	// A new task needs a new key, and a key given by the caller is never replaced.
	if s.idempotencyKey != "" || !task.resendable() {
		attempts = 1
	}
	for attempt := 1; ; attempt++ {
		sol, err := c.solveOnce(ctx, &s, body, s.newKey(), end)
		var failed *Error
		if !errors.As(err, &failed) || failed.Kind != KindTaskFailed || attempt >= attempts || !resendCodes[failed.Code] {
			return sol, err
		}
		if !c.now().Add(resendPause).Before(end) {
			return nil, deadlineError(failed.TaskID, failed)
		}
		if c.sleep(ctx, resendPause) != nil {
			return nil, stopped(ctx, failed.TaskID, err)
		}
	}
}

// prepare encodes the task within the deadline of the call: reading an image
// file counts towards it.
func (c *Client) prepare(ctx context.Context, s *settings, task Task, end time.Time) ([]byte, error) {
	s.taskProxy = task.proxy()
	if st, ok := task.(secretTask); ok {
		s.extraSecrets = st.taskSecrets()
	} else {
		s.extraSecrets = nil
	}
	body, err := task.encode()
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, stopped(ctx, "", nil)
	}
	if !end.IsZero() && !c.now().Before(end) {
		return nil, deadlineError("", nil)
	}
	return body, nil
}

// Image reads the text in an image.
func (c *Client) Image(ctx context.Context, task ImageTask, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// Text answers a question given as text.
func (c *Client) Text(ctx context.Context, task TextTask, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// Grid selects the matching tiles of a grid image.
func (c *Client) Grid(ctx context.Context, task GridTask, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// RecaptchaV2 gets a reCAPTCHA v2 token.
func (c *Client) RecaptchaV2(ctx context.Context, task RecaptchaV2Task, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// RecaptchaV3 gets a reCAPTCHA v3 token.
func (c *Client) RecaptchaV3(ctx context.Context, task RecaptchaV3Task, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// Turnstile gets a Cloudflare Turnstile token, for a widget or a challenge page.
func (c *Client) Turnstile(ctx context.Context, task TurnstileTask, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// AwsWaf gets an AWS WAF token.
func (c *Client) AwsWaf(ctx context.Context, task AwsWafTask, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// HCaptcha gets an hCaptcha token.
func (c *Client) HCaptcha(ctx context.Context, task HCaptchaTask, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// AkamaiWeb generates an Akamai Web challenge payload.
func (c *Client) AkamaiWeb(ctx context.Context, task AkamaiWebTask, opts ...Option) (*Solution, error) {
	return c.Solve(ctx, task, opts...)
}

// Submit creates a task and returns its task ID at once. Collect the answer
// with Wait or Result.
//
// Submit remembers task-bound secrets in memory for up to 1,024 recent task
// IDs on this client so Result, Wait and Report continue to redact them on
// error.
func (c *Client) Submit(ctx context.Context, task Task, opts ...Option) (string, error) {
	s, err := c.settings(opts)
	if err != nil {
		return "", err
	}
	end := c.end(ctx, 0)
	body, err := c.prepare(ctx, &s, task, end)
	if err != nil {
		return "", err
	}
	key := s.newKey()
	r := request{
		method:         http.MethodPost,
		path:           "/api/submit",
		body:           body,
		idempotencyKey: key,
		timeout:        s.timeouts.Request,
	}
	rep, err := c.call(ctx, &s, r, key != "", end, "")
	if err != nil {
		return "", err
	}
	var created struct {
		TaskID string `json:"task_id"`
	}
	if json.Unmarshal(rep.body, &created) != nil || created.TaskID == "" {
		return "", unexpected(&s, rep)
	}
	c.rememberTaskSecrets(created.TaskID, &s)
	return created.TaskID, nil
}

// Result looks at the task once. It returns the Solution, or nil while the
// task is being solved, and a KindTaskFailed error when the task failed.
// With a wait of up to 60 seconds, in whole seconds, the API answers as soon
// as the task finishes, or after the wait if it is still being solved.
// Errors redact the API key and secrets from up to 1,024 recent task IDs
// tracked by this client.
func (c *Client) Result(ctx context.Context, taskID string, wait time.Duration, opts ...Option) (*Solution, error) {
	if wait < 0 || wait > maxWait*time.Second || wait%time.Second != 0 {
		return nil, fmt.Errorf("skipcap: wait must be from 0 to %d seconds in whole seconds", maxWait)
	}
	s, err := c.settingsForTask(taskID, opts)
	if err != nil {
		return nil, err
	}
	r := request{
		method:  http.MethodGet,
		path:    "/api/result",
		query:   url.Values{"task_id": {taskID}},
		timeout: s.timeouts.Request,
	}
	if seconds := int(wait / time.Second); seconds > 0 {
		r.query.Set("wait", strconv.Itoa(seconds))
		r.timeout = s.timeouts.LongRequest
	}
	rep, err := c.call(ctx, &s, r, true, c.end(ctx, 0), taskID)
	if err != nil {
		return nil, err
	}
	_, sol, err := taskState(&s, rep, taskID)
	return sol, err
}

// Wait waits until the task finishes and returns its Solution, with the same
// errors as Solve.
//
// With a zero interval each request waits on the API until the task finishes,
// for up to Timeouts.TokenDeadline. With an interval the client asks every
// interval instead, for up to Timeouts.PollDeadline.
// Errors redact the API key and secrets from up to 1,024 recent task IDs
// tracked by this client.
func (c *Client) Wait(ctx context.Context, taskID string, interval time.Duration, opts ...Option) (*Solution, error) {
	if interval < 0 {
		return nil, errors.New("skipcap: interval must not be negative")
	}
	s, err := c.settingsForTask(taskID, opts)
	if err != nil {
		return nil, err
	}
	if interval == 0 {
		return c.longPoll(ctx, &s, taskID, c.end(ctx, s.timeouts.TokenDeadline))
	}
	return c.poll(ctx, &s, taskID, interval, c.end(ctx, s.timeouts.PollDeadline))
}

// Report tells whether the answer worked on the target site, Good or Bad.
// Send it within 5 minutes after the task is solved; a new report replaces
// the previous one. The client never sends a report by itself.
// Errors redact the API key and secrets from up to 1,024 recent task IDs
// tracked by this client.
func (c *Client) Report(ctx context.Context, taskID string, verdict Verdict, opts ...Option) error {
	if verdict != Good && verdict != Bad {
		return fmt.Errorf("skipcap: verdict must be %q or %q", Good, Bad)
	}
	s, err := c.settingsForTask(taskID, opts)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]string{"task_id": taskID, "result": string(verdict)})
	if err != nil {
		return err
	}
	r := request{method: http.MethodPost, path: "/api/report", body: body, timeout: s.timeouts.Request}
	_, err = c.call(ctx, &s, r, true, c.end(ctx, 0), taskID)
	return err
}
