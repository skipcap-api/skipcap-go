package skipcap

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Task is a task for Solve and Submit: ImageTask, TextTask, GridTask,
// RecaptchaV2Task, RecaptchaV3Task, TurnstileTask, AwsWafTask or HCaptchaTask.
type Task interface {
	// encode returns the JSON body of POST /api/solve and /api/submit.
	encode() ([]byte, error)
	// quick tasks get Timeouts.ImageDeadline instead of TokenDeadline.
	quick() bool
	// resendable says whether a new task may be sent after this one failed.
	resendable() bool
	// proxy is the task proxy, kept out of errors.
	proxy() *TaskProxy
}

// TaskProxy is a proxy to solve a task through. It is not the proxy of the
// client itself: set that on the *http.Client given with WithHTTPClient.
type TaskProxy struct {
	// Type is "http", "https", "socks4" or "socks5".
	Type string
	Host string
	// Port is 1 to 65535.
	Port int
	// Login and Password, if the proxy needs them, come together.
	Login    string
	Password string
}

type proxyWire struct {
	Type     string `json:"type"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Login    string `json:"login,omitempty"`
	Password string `json:"password,omitempty"`
}

// wire checks only what is cheap to check here; the API checks the rest.
func (p *TaskProxy) wire() (*proxyWire, error) {
	if p == nil {
		return nil, nil
	}
	switch p.Type {
	case "http", "https", "socks4", "socks5":
	default:
		return nil, errors.New(`skipcap: TaskProxy.Type must be "http", "https", "socks4" or "socks5"`)
	}
	if p.Port < 1 || p.Port > 65535 {
		return nil, fmt.Errorf("skipcap: TaskProxy.Port must be from 1 to 65535, not %d", p.Port)
	}
	if (p.Login == "") != (p.Password == "") {
		return nil, errors.New("skipcap: TaskProxy needs both Login and Password, or neither")
	}
	return &proxyWire{Type: p.Type, Host: p.Host, Port: p.Port, Login: p.Login, Password: p.Password}, nil
}

// ImageTask reads the text in an image. Give the image as exactly one of
// Image (bytes), ImagePath (a file) or ImageBase64 (a Base64 string).
type ImageTask struct {
	Image       []byte
	ImagePath   string
	ImageBase64 string
	// CaseSensitive: the answer is case-sensitive.
	CaseSensitive bool
	// Numeric: 0 any characters, 1 digits only, 2 letters only, 3 only digits
	// or only letters, 4 both digits and letters.
	Numeric int
	// Phrase: the answer may have several words.
	Phrase bool
	// Calc: the CAPTCHA is a math expression; the answer is its result.
	Calc bool
	// Instructions: an extra instruction, up to 140 characters.
	Instructions string
	// Language of the CAPTCHA, such as "en".
	Language string
}

// TextTask answers a question given as text.
type TextTask struct {
	Text          string
	CaseSensitive bool
	Numeric       int
	Phrase        bool
	Calc          bool
	Instructions  string
	Language      string
}

// GridTask selects the tiles of a grid image that match Instructions. The
// answer lists the tiles, such as "click:1/4/7", or is "click:none". Give the
// image as exactly one of Image, ImagePath or ImageBase64.
type GridTask struct {
	Image       []byte
	ImagePath   string
	ImageBase64 string
	// Instructions: what to select, such as "Select all images with a bus" (required).
	Instructions string
	Rows         int
	Cols         int
	Language     string
}

// RecaptchaV2Task gets a reCAPTCHA v2 token, reCAPTCHA Enterprise checkbox
// keys included.
type RecaptchaV2Task struct {
	SiteKey string
	PageURL string
	// TaskProxy is your proxy to solve the task through, if any.
	TaskProxy *TaskProxy
}

// RecaptchaV3Task gets a reCAPTCHA v3 token for Action, reCAPTCHA Enterprise
// score keys included.
type RecaptchaV3Task struct {
	SiteKey string
	PageURL string
	// Action is the action the page passes to grecaptcha.execute.
	Action string
}

// TurnstileTask gets a Cloudflare Turnstile token, for a widget or for a
// challenge page. For a challenge page pass PageData (chlPageData), Data
// (cData), Action and UserAgent from that page. A non-empty PageData makes
// the task a challenge page task, which is never sent twice; an empty one
// means a widget.
type TurnstileTask struct {
	SiteKey string
	PageURL string
	Action  string
	// Data is the cData of the widget.
	Data string
	// PageData is the chlPageData of a challenge page.
	PageData string
	// UserAgent is optional and does not change the User-Agent the token is
	// obtained with. The answer returns that one in UserAgent; use it if you
	// need a matching User-Agent.
	UserAgent string
	// TaskProxy is your proxy to solve the task through, if any.
	TaskProxy *TaskProxy
}

// AwsWafTask gets an AWS WAF token. WebsiteURL and TaskProxy are required.
// Key, IV and Context are optional challenge parameters: pass all three
// together or omit all three. When Key, IV and Context are set, the task is
// valid for one attempt only and is never sent twice. Unlike Turnstile,
// UserAgent is applied when obtaining the token; the effective User-Agent is
// returned in Solution.UserAgent.
type AwsWafTask struct {
	WebsiteURL      string
	TaskProxy       *TaskProxy
	Key             string
	IV              string
	Context         string
	ChallengeScript string
	CaptchaScript   string
	UserAgent       string
}

// HCaptchaEnterprisePayload holds optional hCaptcha Enterprise parameters.
// Passing a non-nil payload on HCaptchaTask enables Enterprise mode; RqData is
// optional.
type HCaptchaEnterprisePayload struct {
	RqData string
}

// HCaptchaTask gets an hCaptcha token for a standard, invisible or Enterprise
// widget. SiteKey (a UUID) and WebsiteURL are required; hash fragments in
// WebsiteURL are ignored by the API. TaskProxy is optional: without it the
// token is obtained directly; passing one is recommended for Enterprise rqdata
// tasks. Passing EnterprisePayload enables Enterprise mode. UserAgent is
// applied when obtaining the token; the effective User-Agent is returned in
// Solution.UserAgent.
type HCaptchaTask struct {
	SiteKey            string
	WebsiteURL         string
	TaskProxy          *TaskProxy
	IsInvisible        bool
	EnterprisePayload  *HCaptchaEnterprisePayload
	Domain             string
	UserAgent          string
	FallbackToActualUA *bool
}

type hcaptchaEnterprisePayloadWire struct {
	RqData string `json:"rqdata,omitempty"`
}

type wireOptions struct {
	CaseSensitive      bool                           `json:"case_sensitive,omitempty"`
	Numeric            int                            `json:"numeric,omitempty"`
	Phrase             bool                           `json:"phrase,omitempty"`
	Calc               bool                           `json:"calc,omitempty"`
	Instructions       string                         `json:"instructions,omitempty"`
	Language           string                         `json:"language,omitempty"`
	Rows               int                            `json:"rows,omitempty"`
	Cols               int                            `json:"cols,omitempty"`
	Action             string                         `json:"action,omitempty"`
	Data               string                         `json:"data,omitempty"`
	PageData           string                         `json:"page_data,omitempty"`
	Key                string                         `json:"key,omitempty"`
	IV                 string                         `json:"iv,omitempty"`
	Context            string                         `json:"context,omitempty"`
	ChallengeScript    string                         `json:"challenge_script,omitempty"`
	CaptchaScript      string                         `json:"captcha_script,omitempty"`
	IsInvisible        bool                           `json:"is_invisible,omitempty"`
	EnterprisePayload  *hcaptchaEnterprisePayloadWire `json:"enterprise_payload,omitempty"`
	Domain             string                         `json:"domain,omitempty"`
	UserAgent          string                         `json:"user_agent,omitempty"`
	FallbackToActualUA *bool                          `json:"fallback_to_actual_ua,omitempty"`
	Proxy              *proxyWire                     `json:"proxy,omitempty"`
}

type imageWire struct {
	Type    string       `json:"type"`
	Image   string       `json:"image"`
	Options *wireOptions `json:"options,omitempty"`
}

type textWire struct {
	Type    string       `json:"type"`
	Text    string       `json:"text"`
	Options *wireOptions `json:"options,omitempty"`
}

type siteWire struct {
	Type    string       `json:"type"`
	SiteKey string       `json:"site_key"`
	PageURL string       `json:"page_url"`
	Options *wireOptions `json:"options,omitempty"`
}

type awsWafWire struct {
	Type       string       `json:"type"`
	WebsiteURL string       `json:"website_url"`
	Options    *wireOptions `json:"options,omitempty"`
}

type hcaptchaWire struct {
	Type       string       `json:"type"`
	SiteKey    string       `json:"site_key"`
	WebsiteURL string       `json:"website_url"`
	Options    *wireOptions `json:"options,omitempty"`
}

func optional(options wireOptions) *wireOptions {
	if options == (wireOptions{}) {
		return nil
	}
	return &options
}

func encodeImage(image []byte, path, b64 string) (string, error) {
	given := 0
	for _, set := range []bool{image != nil, path != "", b64 != ""} {
		if set {
			given++
		}
	}
	if given != 1 {
		return "", errors.New("skipcap: pass exactly one of Image, ImagePath or ImageBase64")
	}
	if b64 != "" {
		return b64, nil
	}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		image = data
	}
	return base64.StdEncoding.EncodeToString(image), nil
}

func (t ImageTask) encode() ([]byte, error) {
	image, err := encodeImage(t.Image, t.ImagePath, t.ImageBase64)
	if err != nil {
		return nil, err
	}
	return json.Marshal(imageWire{Type: "image", Image: image, Options: optional(wireOptions{
		CaseSensitive: t.CaseSensitive,
		Numeric:       t.Numeric,
		Phrase:        t.Phrase,
		Calc:          t.Calc,
		Instructions:  t.Instructions,
		Language:      t.Language,
	})})
}

func (t TextTask) encode() ([]byte, error) {
	return json.Marshal(textWire{Type: "text", Text: t.Text, Options: optional(wireOptions{
		CaseSensitive: t.CaseSensitive,
		Numeric:       t.Numeric,
		Phrase:        t.Phrase,
		Calc:          t.Calc,
		Instructions:  t.Instructions,
		Language:      t.Language,
	})})
}

func (t GridTask) encode() ([]byte, error) {
	if strings.TrimSpace(t.Instructions) == "" {
		return nil, errors.New("skipcap: GridTask.Instructions must not be empty")
	}
	image, err := encodeImage(t.Image, t.ImagePath, t.ImageBase64)
	if err != nil {
		return nil, err
	}
	return json.Marshal(imageWire{Type: "grid", Image: image, Options: optional(wireOptions{
		Instructions: t.Instructions,
		Rows:         t.Rows,
		Cols:         t.Cols,
		Language:     t.Language,
	})})
}

func (t RecaptchaV2Task) encode() ([]byte, error) {
	proxy, err := t.TaskProxy.wire()
	if err != nil {
		return nil, err
	}
	return json.Marshal(siteWire{
		Type:    "recaptcha_v2",
		SiteKey: t.SiteKey,
		PageURL: t.PageURL,
		Options: optional(wireOptions{Proxy: proxy}),
	})
}

func (t RecaptchaV3Task) encode() ([]byte, error) {
	return json.Marshal(siteWire{
		Type:    "recaptcha_v3",
		SiteKey: t.SiteKey,
		PageURL: t.PageURL,
		Options: optional(wireOptions{Action: t.Action}),
	})
}

func (t TurnstileTask) encode() ([]byte, error) {
	proxy, err := t.TaskProxy.wire()
	if err != nil {
		return nil, err
	}
	return json.Marshal(siteWire{
		Type:    "turnstile",
		SiteKey: t.SiteKey,
		PageURL: t.PageURL,
		Options: optional(wireOptions{
			Action:    t.Action,
			Data:      t.Data,
			PageData:  t.PageData,
			UserAgent: t.UserAgent,
			Proxy:     proxy,
		}),
	})
}

func (t AwsWafTask) encode() ([]byte, error) {
	websiteURL := strings.TrimSpace(t.WebsiteURL)
	if websiteURL == "" {
		return nil, errors.New("skipcap: AwsWafTask.WebsiteURL must not be empty")
	}
	if t.TaskProxy == nil {
		return nil, errors.New("skipcap: AwsWafTask.TaskProxy is required")
	}
	proxy, err := t.TaskProxy.wire()
	if err != nil {
		return nil, err
	}
	key := strings.TrimSpace(t.Key)
	iv := strings.TrimSpace(t.IV)
	context := strings.TrimSpace(t.Context)
	set := 0
	for _, value := range []string{key, iv, context} {
		if value != "" {
			set++
		}
	}
	if set != 0 && set != 3 {
		return nil, errors.New("skipcap: AwsWafTask Key, IV and Context must all be set or all be empty")
	}
	return json.Marshal(awsWafWire{
		Type:       "aws_waf",
		WebsiteURL: websiteURL,
		Options: optional(wireOptions{
			Proxy:           proxy,
			Key:             key,
			IV:              iv,
			Context:         context,
			ChallengeScript: strings.TrimSpace(t.ChallengeScript),
			CaptchaScript:   strings.TrimSpace(t.CaptchaScript),
			UserAgent:       strings.TrimSpace(t.UserAgent),
		}),
	})
}

func (t HCaptchaTask) encode() ([]byte, error) {
	siteKey := strings.TrimSpace(t.SiteKey)
	if siteKey == "" {
		return nil, errors.New("skipcap: HCaptchaTask.SiteKey must not be empty")
	}
	websiteURL := strings.TrimSpace(t.WebsiteURL)
	if websiteURL == "" {
		return nil, errors.New("skipcap: HCaptchaTask.WebsiteURL must not be empty")
	}
	proxy, err := t.TaskProxy.wire()
	if err != nil {
		return nil, err
	}
	var enterprise *hcaptchaEnterprisePayloadWire
	if t.EnterprisePayload != nil {
		enterprise = &hcaptchaEnterprisePayloadWire{
			RqData: strings.TrimSpace(t.EnterprisePayload.RqData),
		}
	}
	return json.Marshal(hcaptchaWire{
		Type:       "hcaptcha",
		SiteKey:    siteKey,
		WebsiteURL: websiteURL,
		Options: optional(wireOptions{
			Proxy:              proxy,
			IsInvisible:        t.IsInvisible,
			EnterprisePayload:  enterprise,
			Domain:             strings.TrimSpace(t.Domain),
			UserAgent:          strings.TrimSpace(t.UserAgent),
			FallbackToActualUA: t.FallbackToActualUA,
		}),
	})
}

func (ImageTask) quick() bool       { return true }
func (TextTask) quick() bool        { return true }
func (GridTask) quick() bool        { return true }
func (RecaptchaV2Task) quick() bool { return false }
func (RecaptchaV3Task) quick() bool { return false }
func (TurnstileTask) quick() bool   { return false }
func (AwsWafTask) quick() bool      { return false }
func (HCaptchaTask) quick() bool    { return false }

func (ImageTask) resendable() bool       { return true }
func (TextTask) resendable() bool        { return true }
func (GridTask) resendable() bool        { return true }
func (RecaptchaV2Task) resendable() bool { return true }
func (RecaptchaV3Task) resendable() bool { return true }

// The parameters of a challenge page are valid for one attempt only.
func (t TurnstileTask) resendable() bool { return t.PageData == "" }

// Challenge parameters (Key, IV, Context) are valid for one attempt only.
func (t AwsWafTask) resendable() bool {
	return strings.TrimSpace(t.Key) == "" &&
		strings.TrimSpace(t.IV) == "" &&
		strings.TrimSpace(t.Context) == ""
}

func (HCaptchaTask) resendable() bool { return true }

func (ImageTask) proxy() *TaskProxy         { return nil }
func (TextTask) proxy() *TaskProxy          { return nil }
func (GridTask) proxy() *TaskProxy          { return nil }
func (t RecaptchaV2Task) proxy() *TaskProxy { return t.TaskProxy }
func (RecaptchaV3Task) proxy() *TaskProxy   { return nil }
func (t TurnstileTask) proxy() *TaskProxy   { return t.TaskProxy }
func (t AwsWafTask) proxy() *TaskProxy      { return t.TaskProxy }
func (t HCaptchaTask) proxy() *TaskProxy    { return t.TaskProxy }
