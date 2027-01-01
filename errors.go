package skipcap

import (
	"context"
	"fmt"
	"time"
)

// Kind says what went wrong. Every error of a call that reached the network
// is an *Error with one of these kinds:
//
//	KindConnection            the request did not reach the API
//	  KindTimeout             no answer within the request timeout
//	KindAPI                   the API answered with an error
//	  KindAuthentication      401
//	  KindRateLimit           429 ERROR_RATE_LIMIT
//	  KindQuotaExceeded       429 quota_exceeded (not a KindRateLimit)
//	  KindInsufficientBalance 402 insufficient_balance
//	  KindInvalidRequest      400, 422, 409 idempotency_conflict
//	  KindNotFound            404
//	  KindServer              5xx
//	KindTaskFailed            the task finished without an answer
//	KindDeadlineExceeded      the deadline of the call passed
//
// A Kind is also an error value for errors.Is, which follows the tree above:
// errors.Is(err, skipcap.KindConnection) is true for a timeout as well, and
// errors.Is(err, skipcap.KindAPI) for every error the API answered with.
type Kind int

const (
	KindConnection Kind = iota + 1
	KindTimeout
	KindAPI
	KindAuthentication
	KindRateLimit
	KindQuotaExceeded
	KindInvalidRequest
	KindNotFound
	KindServer
	KindTaskFailed
	KindDeadlineExceeded
	// Added after the others, so the values of the earlier kinds stay.
	KindInsufficientBalance
)

var kindNames = map[Kind]string{
	KindConnection:          "connection",
	KindTimeout:             "timeout",
	KindAPI:                 "api",
	KindAuthentication:      "authentication",
	KindRateLimit:           "rate_limit",
	KindQuotaExceeded:       "quota_exceeded",
	KindInsufficientBalance: "insufficient_balance",
	KindInvalidRequest:      "invalid_request",
	KindNotFound:            "not_found",
	KindServer:              "server",
	KindTaskFailed:          "task_failed",
	KindDeadlineExceeded:    "deadline_exceeded",
}

func (k Kind) String() string {
	if name, ok := kindNames[k]; ok {
		return name
	}
	return fmt.Sprintf("Kind(%d)", int(k))
}

// Error makes a Kind usable as the target of errors.Is.
func (k Kind) Error() string { return "skipcap: " + k.String() + " error" }

func (k Kind) parent() Kind {
	switch k {
	case KindTimeout:
		return KindConnection
	case KindAuthentication, KindRateLimit, KindQuotaExceeded, KindInsufficientBalance, KindInvalidRequest, KindNotFound, KindServer:
		return KindAPI
	}
	return 0
}

// AkamaiFailure carries structured failure details for Akamai tasks.
type AkamaiFailure struct {
	Code        string `json:"code"`
	Disposition string `json:"disposition"`
	Retryable   bool   `json:"retryable"`
}

// Error is the error of every call that reached the network. The API key and
// the task proxy are replaced with "[redacted]" in Message and Body, the
// answer is left out of the Body of an unexpected answer, and the request
// itself is not kept, so no field carries the key, the image, the task proxy
// or the answer. Printed with fmt or slog, an Error shows its text only.
type Error struct {
	Kind Kind
	// Status is the HTTP status of an API error.
	Status int
	// Code is the error code of an API error or the reason of a failed task:
	// one of the Code constants, or a code unknown to this version as is.
	Code string
	// Message is the message of the API, if it sent one.
	Message string
	// RequestID is the X-Request-ID of the answer; quote it when you contact
	// support.
	RequestID string
	// Body is the raw body of an API error: JSON, or text when it was not JSON.
	Body []byte
	// TaskID is set for KindTaskFailed and, once the API has named the task,
	// for KindDeadlineExceeded. The task may still finish after the deadline;
	// Result shows it.
	TaskID string
	// Billing says whether the task of KindTaskFailed was charged; nil when
	// the API did not say.
	Billing *Billing
	// AkamaiFailure holds structured failure taxonomy details for Akamai tasks,
	// when provided by the API.
	AkamaiFailure *AkamaiFailure
	// Cause is the network error of KindConnection and KindTimeout, and the
	// last error while waiting for KindDeadlineExceeded, if there was one.
	Cause error

	// target names the request of a connection error, such as "POST /api/solve".
	target  string
	timeout time.Duration
	// pause is what the answer asked to wait before the next request.
	pause time.Duration
}

func (e *Error) Error() string {
	switch {
	case e.Kind == KindTaskFailed:
		return fmt.Sprintf("skipcap: task %s failed: %s", e.TaskID, e.Code)
	case e.Kind == KindDeadlineExceeded && e.TaskID != "":
		return fmt.Sprintf("skipcap: task %s did not finish before the deadline", e.TaskID)
	case e.Kind == KindDeadlineExceeded:
		return "skipcap: the deadline passed before the API returned a task ID"
	case e.Kind == KindTimeout:
		return fmt.Sprintf("skipcap: %s: no answer from the API within %s", e.target, e.timeout)
	case e.Kind == KindConnection:
		return fmt.Sprintf("skipcap: %s: could not reach the API", e.target)
	}
	text := fmt.Sprintf("skipcap: HTTP %d", e.Status)
	if e.Code != "" {
		text += " " + e.Code
	}
	text += ": " + e.Message
	if e.RequestID != "" {
		text += " (request ID " + e.RequestID + ")"
	}
	return text
}

func (e *Error) Unwrap() error { return e.Cause }

// Is reports whether the error is of the target Kind or below it, and makes a
// KindDeadlineExceeded error match context.DeadlineExceeded.
func (e *Error) Is(target error) bool {
	if kind, ok := target.(Kind); ok {
		return e.Kind == kind || e.Kind.parent() == kind
	}
	return target == context.DeadlineExceeded && e.Kind == KindDeadlineExceeded
}

func deadlineError(taskID string, cause error) *Error {
	return &Error{Kind: KindDeadlineExceeded, TaskID: taskID, Cause: cause}
}

func taskFailedError(taskID, code string, billing *Billing) *Error {
	return &Error{Kind: KindTaskFailed, TaskID: taskID, Code: code, Billing: billing}
}

func taskFailedAkamaiError(taskID, code string, billing *Billing, akamaiFailure *AkamaiFailure) *Error {
	return &Error{Kind: KindTaskFailed, TaskID: taskID, Code: code, Billing: billing, AkamaiFailure: akamaiFailure}
}
