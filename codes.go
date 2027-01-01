package skipcap

// Error codes of the SkipCap API. Error.Code holds one of these, or a code
// unknown to this version as a plain string. The meaning of each code is on
// https://skipcap.io/en/docs/troubleshooting.
const (
	// Access
	CodeMissingAuth       = "missing_auth"
	CodeInvalidAuthFormat = "invalid_auth_format"
	CodeInvalidAPIKey     = "invalid_api_key"
	CodeIPNotAllowed      = "ip_not_allowed"
	CodeInsufficientScope = "insufficient_scope"

	// Request
	CodeInvalidJSON                   = "invalid_json"
	CodeMissingType                   = "missing_type"
	CodeInvalidType                   = "invalid_type"
	CodeUnsupportedType               = "unsupported_type"
	CodeEmptyImage                    = "empty_image"
	CodeEmptyText                     = "empty_text"
	CodeInvalidImage                  = "invalid_image"
	CodeImageTooLarge                 = "image_too_large"
	CodeMissingRecaptchaParams        = "missing_recaptcha_params"
	CodeInvalidRecaptchaAction        = "invalid_recaptcha_action"
	CodeInvalidRecaptchaParams        = "invalid_recaptcha_params"
	CodeInvalidPageURL                = "invalid_page_url"
	CodeUnsupportedRecaptchaOption    = "unsupported_recaptcha_option"
	CodeMissingTurnstileParams        = "missing_turnstile_params"
	CodeInvalidTurnstileParams        = "invalid_turnstile_params"
	CodeForbiddenTurnstileDestination = "forbidden_turnstile_destination"
	CodeInvalidParams                 = "invalid_params"
	CodeInvalidProxy                  = "invalid_proxy"
	CodeMissingAkamaiParams           = "missing_akamai_params"
	CodeMissingTaskID                 = "missing_task_id"
	CodeInvalidWait                   = "invalid_wait"
	CodeInvalidIdempotencyKey         = "invalid_idempotency_key"
	CodeIdempotencyConflict           = "idempotency_conflict"
	CodeInvalidReportResult           = "invalid_report_result"
	CodeUnsupportedFlowFamily         = "unsupported_flow_family"
	CodeErrorRecaptchaParams          = "ERROR_RECAPTCHA_PARAMS"
	CodeErrorTurnstileParams          = "ERROR_TURNSTILE_PARAMS"

	// Task
	CodeTaskNotFound                          = "task_not_found"
	CodeSolveTimeout                          = "solve_timeout"
	CodeErrorCaptchaUnsolvable                = "ERROR_CAPTCHA_UNSOLVABLE"
	CodeErrorTurnstileTimeout                 = "ERROR_TURNSTILE_TIMEOUT"
	CodeErrorBadProxy                         = "ERROR_BAD_PROXY"
	CodeProxyUnreachable                      = "proxy_unreachable"
	CodeErrorTurnstileChallengeParamsRequired = "ERROR_TURNSTILE_CHALLENGE_PARAMS_REQUIRED"
	CodeTaskNotCompleted                      = "task_not_completed"
	CodeReportWindowExpired                   = "report_window_expired"
	CodeAkamaiError                           = "akamai_error"
	CodeAkamaiContextExpired                  = "akamai_context_expired"
	CodeAkamaiContextInvalid                  = "akamai_context_invalid"
	CodeAkamaiScriptUnavailable               = "akamai_script_unavailable"
	CodeRuntimeFailed                         = "runtime_failed"
	CodeSolverDeadlineExceeded                = "solver_deadline_exceeded"

	// Limits
	CodeQuotaExceeded       = "quota_exceeded"
	CodeInsufficientBalance = "insufficient_balance"
	CodeErrorRateLimit      = "ERROR_RATE_LIMIT"
	CodeQuotaUnavailable    = "quota_unavailable"

	// Availability
	CodeNoSlotAvailable        = "no_slot_available"
	CodeIdempotencyUnavailable = "idempotency_unavailable"
	CodeBalanceUnavailable     = "balance_unavailable"
	CodeInternalError          = "internal_error"
	CodeUnknownStatus          = "unknown_status"
	CodeSolverNotConfigured    = "solver_not_configured"
	CodeRecaptchaNotConfigured = "recaptcha_not_configured"
	CodeTurnstileNotConfigured = "turnstile_not_configured"
	CodeAwsWafNotConfigured    = "aws_waf_not_configured"
	CodeHcaptchaNotConfigured  = "hcaptcha_not_configured"
	CodeAkamaiNotConfigured    = "akamai_not_configured"
	CodeErrorNoSlotAvailable   = "ERROR_NO_SLOT_AVAILABLE"
	CodeErrorInternalError     = "ERROR_INTERNAL_ERROR"
)

// A new task is sent after a task failed with one of these codes.
var resendCodes = codeSet(
	CodeErrorCaptchaUnsolvable,
	CodeErrorTurnstileTimeout,
	CodeErrorInternalError,
	CodeErrorNoSlotAvailable,
	CodeRuntimeFailed,
	CodeSolverDeadlineExceeded,
)

func codeSet(codes ...string) map[string]bool {
	set := make(map[string]bool, len(codes))
	for _, code := range codes {
		set[code] = true
	}
	return set
}
