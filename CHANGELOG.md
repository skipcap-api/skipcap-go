# Changelog

## 0.4.0

Akamai Web support.

- Add `AkamaiWebTask`, `AkamaiMaterial`, `AkamaiScriptUnit`,
  `AkamaiXhrOverride`, `AkamaiSecCptChallenge`, and `Client.AkamaiWeb()` for
  Akamai Web payload generation tasks (`type: "akamai_web"`), supporting
  `sensor_v2`, `sensor_v3`, `sbsd`, `interstitial`, and `sec_cpt` flows.
- Add `AkamaiFailure`, `Error.AkamaiFailure`, and Akamai error codes
  (`CodeMissingAkamaiParams`, `CodeUnsupportedFlowFamily`,
  `CodeAkamaiNotConfigured`, `CodeAkamaiError`, `CodeAkamaiContextExpired`,
  `CodeAkamaiContextInvalid`, `CodeAkamaiScriptUnavailable`,
  `CodeRuntimeFailed`, `CodeSolverDeadlineExceeded`).
- Redact sensitive Akamai session cookies, script sources, `xhr_overrides`
  entries, `context`, and `sec_cpt` inputs in `fmt`, `log/slog`, and error
  bodies.

## 0.3.0

hCaptcha support.

- Add `HCaptchaTask`, `HCaptchaEnterprisePayload` and `Client.HCaptcha` for
  hCaptcha token tasks (`type: "hcaptcha"`), with required `SiteKey` (UUID) and
  `WebsiteURL`, optional `TaskProxy` (no proxy needed by default),
  `IsInvisible`, `EnterprisePayload` (`RqData`), `Domain`, `UserAgent` and
  `FallbackToActualUA`.
- Add `Solution.RespKey` for the optional hCaptcha Enterprise response key
  (`metadata.resp_key`).
- Add `CodeHcaptchaNotConfigured` (`hcaptcha_not_configured`).

## 0.2.0

AWS WAF support and security hardening.

- Add `AwsWafTask` and `Client.AwsWaf` for AWS WAF (`type: "aws_waf"`), with
  required `WebsiteURL` and `TaskProxy`, optional `Key`/`IV`/`Context`
  (all-or-nothing, single-attempt when set), `ChallengeScript`,
  `CaptchaScript`, and `UserAgent` (applied when obtaining the token).
- Add `CodeAwsWafNotConfigured` (`aws_waf_not_configured`) and
  `CodeInvalidParams` (`invalid_params`).
- Redact structured JSON credential fields (`password`, `proxy_password`,
  `login`, etc.) in error messages regardless of secret length.

## 0.1.1

Contract alignment and reliability fixes.

- Require a non-empty `Instructions` string on `GridTask` / `Grid()` to match
  the API requirement.
- Redact secrets recursively over decoded JSON string values (including
  escaped characters such as `\"`, `\\`, and `\u0026`) and fall back to raw
  byte redaction on marshal/unmarshal errors.
- Reject non-whole-second `wait` durations in `Client.Result` instead of
  silently truncating down.
- Guard `NewClient` and call options against `nil` option values.
- Align `client_page_failure*` billing reasons and HTTP 504 handling without
  `task_id`.

## 0.1.0

First release.

- `TaskProxy` is a `*skipcap.TaskProxy`
  (`Type`, `Host`, `Port`, `Login`, `Password`) and no longer a string. It is a
  field of `RecaptchaV2Task` and `TurnstileTask`; `RecaptchaV3Task` has no
  proxy. A wrong type, a port outside 1–65535 or a login without a password is
  an error before any request. The login and password are kept out of errors,
  `fmt` and `log/slog`.
- Error code `CodeProxyUnreachable` (`proxy_unreachable`): the task proxy did
  not work. The task is not sent again.
- `Solution.Billing` and `Error.Billing` of a failed task: a `*Billing` with
  `Charged` and `Reason`, nil when the API did not say.
- `Balance` reads the balance of the account (`GET /api/balance`): a
  `*Balance` with `Limited`, `Real`, `Bonus`, `Frozen`, `Available`,
  `BonusExpiresAt` and `BonusExpiring`; sums are decimal strings as sent, so no
  digit is lost. A balance too low for a task is a `KindInsufficientBalance`
  error (HTTP 402 `insufficient_balance`), never repeated. Codes
  `CodeInsufficientBalance`, `CodeBalanceUnavailable` (a balance read is
  repeated after it), `CodeInsufficientScope` and `CodeIPNotAllowed`.
- `Balance` returns too many balance reads (`ERROR_RATE_LIMIT`) at once, with
  no repeat, unless the answer has `Retry-After`. An HTTP 402 is final even
  when its body breaks off: never repeated, code `insufficient_balance`.

- `Image`, `Text`, `Grid`, `RecaptchaV2`, `RecaptchaV3`, `Turnstile` and `Solve`:
  one call per CAPTCHA, waiting for the same task until the deadline.
- `Submit`, `Result` and `Wait` for polling on request; `Report`.
- `context.Context` first in every network method: its deadline is the
  deadline of the call, its cancellation ends the call at once.
- A `*Client` is safe for concurrent use and puts no cap on parallel calls; its
  own HTTP client keeps up to 100 idle connections to the API. An HTTP client
  given with `WithHTTPClient` keeps its own settings.
- One error type `*skipcap.Error` with a `Kind`; kinds work with `errors.Is`.
- Waiting for an existing task goes on through transient failures until the
  deadline; the deadline error keeps the last error as its `Cause`. Polling
  with an interval asks at once, then every interval, and goes on through
  transient failures too.
- Idempotency codes `invalid_idempotency_key`, `idempotency_conflict`,
  `idempotency_unavailable`; 409 `idempotency_conflict` is a
  `KindInvalidRequest`, other 409s stay a `KindAPI`.
- Error kinds need both the status and the code; the API key and the task
  proxy are removed from error messages and bodies; tasks, solutions, errors
  and the client print without secrets in `fmt` and `log/slog`.
- The HTTP client of `NewClient` does not follow redirects.
- Durations are checked before any request; `Timeouts.LongRequest` is at
  least 10 s.
- Defaults: connect 5 s, request timeout 30 s, waiting request 75 s, deadline
  70 s for image, text and grid and 300 s for reCAPTCHA, Turnstile and `Wait`
  without an interval, polling for up to 180 s, at most 2 repeats per request,
  2 attempts after a failed task.
