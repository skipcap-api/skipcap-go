# SkipCap for Go

The official Go client of the [SkipCap](https://skipcap.io) API: image and
text CAPTCHAs, image grids, reCAPTCHA v2 and v3, Cloudflare Turnstile, the
Cloudflare challenge page, AWS WAF, hCaptcha and Akamai Web.

- One call per CAPTCHA, no polling loop to write.
- Typed results and one error type with stable codes.
- No dependencies: only the standard library (`net/http`).

## Install

```sh
go get github.com/skipcap-api/skipcap-go
```

Go 1.26 or newer.

## Quick start

Get an API key in your [dashboard](https://skipcap.io) and put it in the
`SKIPCAP_API_KEY` environment variable.

```go
package main

import (
	"context"
	"fmt"
	"log"

	skipcap "github.com/skipcap-api/skipcap-go"
)

func main() {
	client, err := skipcap.NewClient() // reads SKIPCAP_API_KEY
	if err != nil {
		log.Fatal(err)
	}
	solution, err := client.Image(context.Background(), skipcap.ImageTask{ImagePath: "captcha.png"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(solution.Answer)
}
```

The examples below use this `client` and a `ctx context.Context`.

## CAPTCHA kinds

Each method sends one task and returns a `*Solution` once the answer is ready.
Every network method takes a `context.Context` first.

### Image

Pass the image in exactly one way: `Image` (bytes), `ImagePath` (a file) or
`ImageBase64` (a Base64 string).

```go
data, err := os.ReadFile("captcha.png")
if err != nil {
	log.Fatal(err)
}
fromBytes, err := client.Image(ctx, skipcap.ImageTask{Image: data})
if err != nil {
	log.Fatal(err)
}
fromFile, err := client.Image(ctx, skipcap.ImageTask{ImagePath: "captcha.png", CaseSensitive: true})
if err != nil {
	log.Fatal(err)
}
// A math CAPTCHA such as "7 + 3 = ?": the answer is the result.
math, err := client.Image(ctx, skipcap.ImageTask{ImageBase64: "iVBORw0KGgoAAAANSUhEUgAA...", Calc: true})
if err != nil {
	log.Fatal(err)
}
fmt.Println(fromBytes.Answer, fromFile.Answer, math.Answer)
```

Hints for `ImageTask` and `TextTask`: `CaseSensitive`, `Numeric` (`0` any
characters, `1` digits only, `2` letters only, `3` only digits or only letters,
`4` both), `Phrase` (several words), `Calc` (a math expression),
`Instructions` (up to 140 characters) and `Language` (such as `"en"`).

### Text

```go
solution, err := client.Text(ctx, skipcap.TextTask{Text: "How many legs does a cat have?", Language: "en"})
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer) // "4"
```

### Image grid

`Instructions` is required and describes what to select (up to 140 characters).
The answer lists the tiles to select, such as `click:1/4/7`, or is
`click:none`.

```go
solution, err := client.Grid(ctx, skipcap.GridTask{
	ImagePath:    "grid.png",
	Instructions: "Select all images with a bus",
	Rows:         4,
	Cols:         4,
})
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer)
```

### reCAPTCHA v2

reCAPTCHA Enterprise checkbox keys work the same way.

```go
solution, err := client.RecaptchaV2(ctx, skipcap.RecaptchaV2Task{
	SiteKey: "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
	PageURL: "https://example.com/login",
})
if err != nil {
	log.Fatal(err)
}
// Put the token in the g-recaptcha-response field of the form.
fmt.Println(solution.Answer)
```

Some sites do not show the check to every address or country. If the task does
not find the widget on a page that opens for you, pass your own proxy:

```go
solution, err := client.RecaptchaV2(ctx, skipcap.RecaptchaV2Task{
	SiteKey: "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
	PageURL: "https://example.com/login",
	TaskProxy: &skipcap.TaskProxy{
		Type:     "http",
		Host:     "203.0.113.7",
		Port:     8080,
		Login:    "user",
		Password: "pass",
	},
})
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer)
```

`TaskProxy` takes `Type` (`"http"`, `"https"`, `"socks4"` or `"socks5"`),
`Host`, `Port` (1 to 65535) and, if the proxy needs them, `Login` and
`Password` together. A wrong type, port or a login without a password is an
error returned before anything is sent. The API refuses a proxy it cannot use
with `KindInvalidRequest` and code `CodeInvalidProxy`; if the proxy does not
work for the task, the task fails with `KindTaskFailed` and code
`CodeProxyUnreachable` and the SDK does not resubmit it. Check the
`Billing` field of the error (`Charged` and `Reason`) to see whether it was charged. `TaskProxy` is a
parameter of the task; the connection of the client itself is set with your
own `*http.Client` (see [Configuration](#configuration)).

### reCAPTCHA v3

reCAPTCHA Enterprise score keys work the same way. `Action` is the action the
page passes to `grecaptcha.execute`. The token does not guarantee a minimum
score.

```go
solution, err := client.RecaptchaV3(ctx, skipcap.RecaptchaV3Task{
	SiteKey: "YOUR_V3_SITE_KEY",
	PageURL: "https://example.com/login",
	Action:  "login",
})
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer)
```

### Cloudflare Turnstile

```go
solution, err := client.Turnstile(ctx, skipcap.TurnstileTask{
	SiteKey: "1x00000000000000000000AA",
	PageURL: "https://example.com/signup",
})
if err != nil {
	log.Fatal(err)
}
// Put the token in the cf-turnstile-response field of the form.
fmt.Println(solution.Answer)
```

Optional: `Action` and `Data` (the `cData` of the widget), `UserAgent` (does
not change the User-Agent the token is obtained with; use
`solution.UserAgent` if you need a matching one) and `TaskProxy`: your proxy,
the same `*skipcap.TaskProxy` as for [reCAPTCHA v2](#recaptcha-v2).

### Cloudflare challenge page

Capture `chlPageData`, `action` and `cData` of the challenge in your own browser
(for example with Playwright). `UserAgent` is optional and does not change the
User-Agent the token is obtained with; use `solution.UserAgent` if you need a
matching one.

```go
solution, err := client.Turnstile(ctx, skipcap.TurnstileTask{
	SiteKey:   "1x00000000000000000000AA",
	PageURL:   "https://example.com/",
	PageData:  "8b6e4a71c2d94f03a5e6b7c8d9e0f1a2",
	Action:    "managed",
	Data:      "3f1c9d2a5b7e4c10",
	UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
})
if err != nil {
	log.Fatal(err)
}
// Apply the token in the same browser, with this User-Agent.
fmt.Println(solution.Answer, solution.UserAgent)
```

The parameters of a challenge page are good for one try: the client never
sends such a task twice.

### AWS WAF

`WebsiteURL` and `TaskProxy` are required. Optional challenge parameters
(`Key`, `IV` and `Context`) must all be provided together or all omitted; when
set, a failed task is never retried as a new task (transport retries for the
initial request reuse the same `Idempotency-Key` so at most one task is
created). `ChallengeScript`, `CaptchaScript` and `UserAgent` are optional.
Unlike Turnstile, `UserAgent` is applied when obtaining the token; use
`solution.UserAgent` for the effective User-Agent.

```go
solution, err := client.AwsWaf(ctx, skipcap.AwsWafTask{
	WebsiteURL: "https://example.com/",
	TaskProxy: &skipcap.TaskProxy{
		Type:     "http",
		Host:     "203.0.113.7",
		Port:     8080,
		Login:    "user",
		Password: "pass",
	},
})
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer, solution.UserAgent)
```

### hCaptcha

`SiteKey` (a UUID) and `WebsiteURL` are required; hash fragments in
`WebsiteURL` are ignored by the API. `TaskProxy` is optional: without it the
token is obtained directly; passing one is recommended for Enterprise `rqdata`
tasks. Set `IsInvisible` to `true` for invisible widgets. Pass an
`HCaptchaEnterprisePayload` in `EnterprisePayload` to enable Enterprise mode
(`RqData` is optional). `Domain`, `UserAgent` (applied when obtaining the
token) and `FallbackToActualUA` (defaults to `true` on the API) are optional.
Use `solution.UserAgent` for the effective User-Agent and `solution.RespKey`
for the optional Enterprise response key.

```go
fallback := false
solution, err := client.HCaptcha(ctx, skipcap.HCaptchaTask{
	SiteKey:            "10000000-ffff-ffff-ffff-000000000001",
	WebsiteURL:         "https://example.com/register",
	IsInvisible:        true,
	EnterprisePayload:  &skipcap.HCaptchaEnterprisePayload{RqData: "rqdata-value"},
	Domain:             "hcaptcha.com",
	UserAgent:          "Mozilla/5.0",
	FallbackToActualUA: &fallback,
	TaskProxy: &skipcap.TaskProxy{
		Type:     "http",
		Host:     "203.0.113.7",
		Port:     8080,
		Login:    "user",
		Password: "pass",
	},
})
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer, solution.UserAgent, solution.RespKey)
```

### Akamai Web

Pass `PageURL`, `UserAgent`, `AcceptLanguage`, `Cookies` and `Material`
(`Family`, `ScriptURL`, `Script`, `ScriptUnits`, `XhrOverrides`, or
`SecCptChallenge` and `SecCptCookie` for `sec_cpt`). When `Material.Context` or
`Material.SecCptChallenge` is set, a failed task is not sent again
automatically.

```go
solution, err := client.AkamaiWeb(ctx, skipcap.AkamaiWebTask{
	PageURL:        "https://example.com/",
	UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
	AcceptLanguage: "en-US,en;q=0.9",
	Material: &skipcap.AkamaiMaterial{
		Family:    skipcap.AkamaiFamilySensorV3,
		Profile:   "mac154",
		ScriptURL: "https://example.com/sensor.js",
		Script:    "window._example = 1;",
	},
})
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer)
```

### Any kind

`Solve` takes a task of any kind; the methods above call it.

```go
solution, err := client.Solve(ctx, skipcap.TextTask{Text: "What is 5 + 3?"})
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer)
```

## The result

```go
solution, err := client.Text(ctx, skipcap.TextTask{Text: "What is 5 + 3?"})
if err != nil {
	log.Fatal(err)
}
fmt.Println(
	solution.TaskID,    // the task ID, for Report
	solution.Answer,    // the text, the tiles or the token
	solution.SolveTime, // how long solving took, 0 when unknown
	solution.UserAgent, // Turnstile, AWS WAF and hCaptcha: the User-Agent to use with the token
	solution.RespKey,   // hCaptcha Enterprise: optional response key returned with the token
	solution.RequestID, // the X-Request-ID; quote it when you contact support
	solution.Metadata,  // every metadata field of the answer, as sent
	solution.Billing,   // whether the task was charged; nil when the API did not say
)
```

`Billing.Charged` says whether the task was charged. `Billing.Reason` is empty
for an ordinary task; `"client_proxy_failure"` means the proxy you passed did
not work, so the task is free; `"client_proxy_failure_limit"` means it did not
work, but its free failures are used up, so the task is charged.
`"client_page_failure"` and `"client_page_failure_limit"` mean the same for
the page you passed when it turned out wrong once opened (its site key
was not found or did not match, or it led to another host). A reason this
version does not know yet still comes through as a plain string.

## How waiting works

`Solve` and the methods of each kind send one request that returns the answer
as soon as it is ready. If the answer is not ready within that request, the
client keeps waiting for the same task until the deadline of the call: it
never creates a second task for it.

An image, text or grid task that is not ready in time fails with the code
`solve_timeout`.

## Polling, if you want it

To send a task now and collect the answer later, use `Submit`, then `Wait` or
`Result`.

```go
taskID, err := client.Submit(ctx, skipcap.RecaptchaV2Task{
	SiteKey: "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
	PageURL: "https://example.com/login",
})
if err != nil {
	log.Fatal(err)
}
// Ask now and then every 5 seconds, for up to 180 seconds.
solution, err := client.Wait(ctx, taskID, 5*time.Second)
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer)
```

With an interval of 0, `Wait` waits on the API, like `Solve`. `Result` looks
once:

```go
taskID, err := client.Submit(ctx, skipcap.TextTask{Text: "What is 5 + 3?"})
if err != nil {
	log.Fatal(err)
}
// The Solution, or nil while the task is still being solved. With a wait,
// the API holds the request for up to that long (0 to 60 s, whole seconds).
solution, err := client.Result(ctx, taskID, 10*time.Second)
if err != nil {
	log.Fatal(err)
}
if solution == nil {
	fmt.Println("not ready yet")
} else {
	fmt.Println(solution.Answer)
}
```

`Wait` and `Result` return the same errors as `Solve`. While polling, a lost
connection, a timeout or a temporary API error does not end `Wait`: it keeps
asking until its deadline.

## Report whether the answer worked

Tell us whether the target site accepted the answer, within 5 minutes after
the task is solved. The client never sends a report by itself.

```go
solution, err := client.RecaptchaV2(ctx, skipcap.RecaptchaV2Task{
	SiteKey: "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
	PageURL: "https://example.com/login",
})
if err != nil {
	log.Fatal(err)
}
page, err := http.PostForm("https://example.com/login", url.Values{
	"username":             {"demo"},
	"g-recaptcha-response": {solution.Answer},
})
if err != nil {
	log.Fatal(err)
}
page.Body.Close()
verdict := skipcap.Bad
if page.StatusCode == http.StatusOK {
	verdict = skipcap.Good
}
if err := client.Report(ctx, solution.TaskID, verdict); err != nil {
	log.Fatal(err)
}
```

A new report for the same task replaces the previous one.

## Balance

`Balance` reads the balance of your account in US dollars. It is free and
creates no task.

```go
balance, err := client.Balance(ctx)
if err != nil {
	log.Fatal(err)
}
if !balance.Limited {
	fmt.Println("the account is not limited by a balance")
} else {
	fmt.Println(
		balance.Available,      // what new tasks may cost, such as "10.0700"
		balance.Real,           // the money you paid in
		balance.Bonus,          // bonus money, spent after Real
		balance.Frozen,         // the part of Real set aside for a refund you asked for
		balance.BonusExpiresAt, // when the bonus that expires first expires (RFC 3339), "" without a bonus
		balance.BonusExpiring,  // the unused remainder of the bonus with the nearest expiry, "" without a bonus
	)
}
```

Sums are decimal strings with four fraction digits, exactly as the API sent
them. Parse them with a decimal type, never a float. A task is created when
its price is not above `Available`; when it is, `Solve` and `Submit` return a
`KindInsufficientBalance` error. An account that a balance does not limit has
`Limited` false and every sum field `""`. A key without the right to read the
balance gets a `KindAPI` error with HTTP 403 `insufficient_scope`. Too many
balance reads from one address in a minute are refused with a
`KindRateLimit` error; `Balance` returns it at once, without a repeat, unless
the API names a pause in `Retry-After`.

## Errors

Every error of a call that reached the network is a `*skipcap.Error`. Its
`Kind` says what went wrong:

| Kind | When | Fields |
|---|---|---|
| `KindConnection` | the request did not reach the API, or its answer did not come back | `Cause` |
| `KindTimeout` | a `KindConnection`: no answer within the request timeout | `Cause` |
| `KindAPI` | the API answered with an error | `Status`, `Code`, `Message`, `RequestID`, `Body` |
| `KindAuthentication` | a `KindAPI` with HTTP 401: a missing or wrong API key | |
| `KindRateLimit` | a `KindAPI`: too many requests (`ERROR_RATE_LIMIT`) | |
| `KindQuotaExceeded` | a `KindAPI`: the request limit of the account is used up (`quota_exceeded`) | |
| `KindInsufficientBalance` | a `KindAPI` with HTTP 402: the balance is too low for this task (`insufficient_balance`); top up the balance in the dashboard | |
| `KindInvalidRequest` | a `KindAPI` with HTTP 400 or 422, or 409 `idempotency_conflict`: fix the request | |
| `KindNotFound` | a `KindAPI` with HTTP 404, such as an unknown task ID | |
| `KindServer` | a `KindAPI` with HTTP 5xx | |
| `KindTaskFailed` | the task finished without an answer | `TaskID`, `Code`, `Billing` (as in the result) |
| `KindDeadlineExceeded` | the deadline of the call passed | `TaskID`, `Cause` (the last error while waiting, if any) |

A `Kind` is also a target for `errors.Is`, which follows the tree of the table:
`errors.Is(err, skipcap.KindConnection)` holds for a timeout too, and
`errors.Is(err, skipcap.KindAPI)` for every error the API answered with. A
`KindDeadlineExceeded` error also matches `context.DeadlineExceeded`. As
`errors.Is` also looks at the `Cause` of a deadline error, check `Kind` to
tell a deadline from the failure before it. When you
cancel the context, the call returns the cause of the cancellation, such as
`context.Canceled`, not a `*skipcap.Error`. A task that is still being solved is never an error.

```go
solution, err := client.Turnstile(ctx, skipcap.TurnstileTask{
	SiteKey: "1x00000000000000000000AA",
	PageURL: "https://example.com/signup",
})
var e *skipcap.Error
switch {
case err == nil:
	fmt.Println(solution.Answer)
case !errors.As(err, &e):
	log.Fatal(err) // the context was cancelled
case e.Kind == skipcap.KindTaskFailed:
	// Such as ERROR_CAPTCHA_UNSOLVABLE: send a new task later, or give up.
	fmt.Printf("task %s failed: %s\n", e.TaskID, e.Code)
case e.Kind == skipcap.KindDeadlineExceeded:
	fmt.Printf("task %s was not ready in time\n", e.TaskID)
case e.Kind == skipcap.KindQuotaExceeded:
	fmt.Println("the request limit of the account is used up")
case e.Kind == skipcap.KindInsufficientBalance:
	fmt.Println("top up the balance in the dashboard")
case errors.Is(e, skipcap.KindAPI):
	fmt.Println(e.Status, e.Code, e.RequestID)
case errors.Is(e, skipcap.KindConnection):
	fmt.Println("could not reach the API:", e.Cause)
}
```

`Code` is a string. The codes the client knows are the `Code...` constants,
such as `skipcap.CodeErrorCaptchaUnsolvable`; a code the API adds later still
comes as a plain string. The meaning of each code is on the
[error codes page](https://skipcap.io/en/docs/troubleshooting).

Error messages never contain your API key, the image, the login and password
of the task proxy or the answer. Tasks, solutions, errors and the client print a summary without them
with any `fmt` verb and in `log/slog`. A wrong argument, such as two image sources in one task, is a plain
error returned before anything is sent.

### What the client repeats by itself

- A request is sent again after a dropped connection, a timeout, a temporary
  API error or too many requests, at most twice per request, with a short
  pause. After `ERROR_RATE_LIMIT` the pause is 15 seconds, unless the API names
  another one in `Retry-After`. Every repeat of `Solve` and `Submit` carries
  the same `Idempotency-Key`, so it never creates a second task.
- While the client waits for a task that already exists (`Solve`, or `Wait`),
  a dropped connection, a timeout, a temporary API error or too many requests
  do not end the wait: it keeps asking about the same task, with pauses, until
  the deadline. An unknown task, a wrong request or key, `quota_exceeded`, a
  failed task and the end of your context end it at once.
- When a task fails with a code where a new task may help
  (`ERROR_CAPTCHA_UNSOLVABLE`, `ERROR_TURNSTILE_TIMEOUT`, `ERROR_INTERNAL_ERROR`,
  `ERROR_NO_SLOT_AVAILABLE`), `Solve` sends one new task after 10 seconds. If
  the deadline leaves no room for that pause, the call ends at once with a
  `KindDeadlineExceeded` error whose `Cause` is the failed task. Pass
  `skipcap.WithAttempts(1)` to turn this off.
- Never repeated: `quota_exceeded`, `insufficient_balance`, invalid requests,
  a challenge page task.

If you run many tasks at once from one address, spread them out: too many
requests in a short time are refused with `ERROR_RATE_LIMIT`.

## Configuration

```go
client, err := skipcap.NewClient(
	skipcap.WithAPIKey(os.Getenv("MY_SKIPCAP_KEY")), // default: SKIPCAP_API_KEY
	skipcap.WithBaseURL("https://api.skipcap.io"),   // default: SKIPCAP_BASE_URL, then this
	skipcap.WithTimeouts(skipcap.Timeouts{
		Request:       30 * time.Second,  // a request that does not wait for an answer
		LongRequest:   75 * time.Second,  // a request that waits for an answer
		TokenDeadline: 120 * time.Second, // a whole Solve call of a token task
	}),
)
if err != nil {
	log.Fatal(err)
}
fmt.Println(client)
```

| Option | Default | |
|---|---|---|
| `WithAPIKey` | `SKIPCAP_API_KEY` | the API key; `NewClient` fails without one |
| `WithBaseURL` | `SKIPCAP_BASE_URL`, then `https://api.skipcap.io` | |
| `WithHTTPClient` | a client of its own | your own `*http.Client`, used as given |
| `WithTimeouts` | see below | zero fields keep their values |
| `WithAttempts` | 2 | tasks `Solve` may send when a new task may help |
| `WithIdempotency` | `true` | send an `Idempotency-Key` with `Solve` and `Submit` |
| `WithIdempotencyKey` | none | your own key for one `Solve` or `Submit` call |

`Timeouts`:

| Field | Default | Limits |
|---|---|---|
| `Connect` | 5 s | connecting to the API, with the HTTP client of `NewClient`; set in `NewClient` only |
| `LongRequest` | 75 s | one `Solve` request, or `Result` with a wait; at least 10 s |
| `Request` | 30 s | every other request |
| `ImageDeadline` | 70 s | a whole `Solve` of an image, text or grid task |
| `TokenDeadline` | 300 s | a whole `Solve` of a reCAPTCHA, Turnstile, AWS WAF, hCaptcha or Akamai Web task, and `Wait` with interval 0 |
| `PollDeadline` | 180 s | a whole `Wait` with an interval |

Keep `LongRequest` at 65–75 s: the API holds such a request for up to 60 s.
A deadline or timeout that is not positive, or a `LongRequest` below 10 s, is
an error before anything is sent.

The HTTP client of `NewClient` does not follow redirects: a redirect comes
back as a `KindAPI` error.

To reach the API through a proxy of your own, or to change connection
settings, pass an `*http.Client` with your transport. The client never
changes it, nor `http.DefaultClient`: its connect timeout and connection
limits, such as `MaxIdleConnsPerHost`, and its redirect policy are yours to
set. For many calls at
once, keep `MaxIdleConnsPerHost` at least as high as the number of parallel
calls; the default of `net/http` is 2.

The client sends `User-Agent: skipcap-go/<version>` and nothing else about
your machine. It has no telemetry, no logging and no global state.

### Many calls at once

A `*Client` is safe for concurrent use by multiple goroutines, like an
`*http.Client`, and puts no cap on how many calls run at once. Make one client
and share it: its own HTTP client keeps up to 100 idle connections to the API
and reuses them, and opens more when more calls run in parallel.

```go
answers := make([]string, 3)
var wg sync.WaitGroup
for i, question := range []string{"What is 5 + 3?", "What is 2 + 2?", "What is 7 - 1?"} {
	wg.Go(func() {
		solution, err := client.Text(ctx, skipcap.TextTask{Text: question})
		if err != nil {
			log.Print(err)
			return
		}
		answers[i] = solution.Answer
	})
}
wg.Wait()
fmt.Println(answers)
```

### Per call

Every option can also be passed to a single call, on top of the options of
the client, except `Timeouts.Connect`. The deadline of a call is the deadline of its context, if it has
one.

```go
callCtx, cancel := context.WithTimeout(ctx, 2*time.Minute) // the whole call
defer cancel()

solution, err := client.RecaptchaV2(callCtx,
	skipcap.RecaptchaV2Task{
		SiteKey: "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
		PageURL: "https://example.com/login",
	},
	skipcap.WithAttempts(1), // no new task after a failed one
	skipcap.WithIdempotencyKey("order-42-captcha"),
)
if err != nil {
	log.Fatal(err)
}
fmt.Println(solution.Answer)
```

Your own `WithIdempotencyKey` also turns off new tasks after a failed one.

## Timeouts and deadlines

- A **timeout** limits one HTTP request, from start to the end of the answer.
- A **deadline** limits a whole call, including waiting for the task and a new
  task after a failed one. When it passes, the call returns a
  `KindDeadlineExceeded` error. The deadline of the context of a call, if it
  has one, replaces the deadline from `Timeouts`.

A token task can take several minutes. If your deadline is shorter than that,
the task may still finish after the client has stopped waiting for it; you can
collect it later with `client.Result(ctx, taskID, 0)`.

## License

MIT
