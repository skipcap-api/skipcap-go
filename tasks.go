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
// RecaptchaV2Task, RecaptchaV3Task, TurnstileTask, AwsWafTask, HCaptchaTask or
// AkamaiWebTask.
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

type secretTask interface {
	taskSecrets() []string
}

// Akamai Web flow family constants accepted in AkamaiMaterial.Family.
const (
	AkamaiFamilySensorV2     = "sensor_v2"
	AkamaiFamilySensorV3     = "sensor_v3"
	AkamaiFamilySBSD         = "sbsd"
	AkamaiFamilyInterstitial = "interstitial"
	AkamaiFamilySecCpt       = "sec_cpt"
)

// AkamaiScriptUnit is an inline or external challenge script unit executed sequentially.
type AkamaiScriptUnit struct {
	Src  string
	Code string
}

// AkamaiXhrOverride is a synthetic XHR or fetch response served during script execution.
// Status must be between 100 and 599. ContentType defaults to "application/json" on the API.
type AkamaiXhrOverride struct {
	URLContains string
	Status      int
	Body        string
	ContentType string
}

// AkamaiSecCptChallenge carries structured sec_cpt proof-of-work challenge parameters.
type AkamaiSecCptChallenge struct {
	Token       string
	Timestamp   int64
	Nonce       string
	Difficulty  int
	Count       int
	TimeoutMs   *int
	DurationSec *int
	CPU         *bool
}

// AkamaiMaterial holds client-supplied challenge inputs for Akamai Web payload generation.
//
// Pointer cookie fields (Abck, Bmsz, SbsdO, UUID) distinguish an omitted field
// (nil) from an explicit empty string (""), which signals cookie removal.
type AkamaiMaterial struct {
	Family            string
	Profile           string
	ScriptURL         string
	ClientIP          string
	Abck              *string
	Bmsz              *string
	SbsdO             *string
	UUID              *string
	Script            string
	ScriptHash        string
	Context           string
	ScriptUnits       []AkamaiScriptUnit
	XhrOverrides      []AkamaiXhrOverride
	SecCptChallenge   *AkamaiSecCptChallenge
	SecCptCookie      string
	TimerTicks        *int
	MouseRounds       *int
	InteractionRounds *int
	CaptureAuxXHR     *bool
	EmitJudgeProbe    *bool
}

// AkamaiWebTask generates a step payload for an Akamai Web challenge flow.
//
// PageURL is required for non-sec_cpt flows. Material and Material.Family are
// always required. When Material.Context or Material.SecCptChallenge is set, the
// task is not automatically sent a second time after a failure.
type AkamaiWebTask struct {
	PageURL        string
	Material       *AkamaiMaterial
	UserAgent      string
	AcceptLanguage string
	Cookies        map[string]string
}

type akamaiScriptUnitWire struct {
	Src  string `json:"src"`
	Code string `json:"code"`
}

type akamaiXhrOverrideWire struct {
	URLContains string `json:"url_contains"`
	Status      int    `json:"status"`
	Body        string `json:"body"`
	ContentType string `json:"content_type,omitempty"`
}

type akamaiSecCptChallengeWire struct {
	Token       string `json:"token"`
	Timestamp   int64  `json:"timestamp"`
	Nonce       string `json:"nonce"`
	Difficulty  int    `json:"difficulty"`
	Count       int    `json:"count"`
	TimeoutMs   *int   `json:"timeout_ms,omitempty"`
	DurationSec *int   `json:"duration_sec,omitempty"`
	CPU         *bool  `json:"cpu,omitempty"`
}

type akamaiMaterialWire struct {
	Family            string                     `json:"family"`
	Profile           string                     `json:"profile,omitempty"`
	ScriptURL         string                     `json:"script_url,omitempty"`
	ClientIP          string                     `json:"client_ip,omitempty"`
	Abck              *string                    `json:"abck,omitempty"`
	Bmsz              *string                    `json:"bmsz,omitempty"`
	SbsdO             *string                    `json:"sbsd_o,omitempty"`
	UUID              *string                    `json:"uuid,omitempty"`
	Script            string                     `json:"script,omitempty"`
	ScriptHash        string                     `json:"script_hash,omitempty"`
	Context           string                     `json:"context,omitempty"`
	ScriptUnits       []akamaiScriptUnitWire     `json:"script_units,omitempty"`
	XhrOverrides      []akamaiXhrOverrideWire    `json:"xhr_overrides,omitempty"`
	SecCptChallenge   *akamaiSecCptChallengeWire `json:"sec_cpt_challenge,omitempty"`
	SecCptCookie      string                     `json:"sec_cpt_cookie,omitempty"`
	TimerTicks        *int                       `json:"timer_ticks,omitempty"`
	MouseRounds       *int                       `json:"mouse_rounds,omitempty"`
	InteractionRounds *int                       `json:"interaction_rounds,omitempty"`
	CaptureAuxXHR     *bool                      `json:"capture_aux_xhr,omitempty"`
	EmitJudgeProbe    *bool                      `json:"emit_judge_probe,omitempty"`
}

type akamaiWebWire struct {
	Type           string             `json:"type"`
	PageURL        string             `json:"page_url,omitempty"`
	UserAgent      string             `json:"user_agent,omitempty"`
	AcceptLanguage string             `json:"accept_language,omitempty"`
	Cookies        map[string]string  `json:"cookies,omitempty"`
	Material       akamaiMaterialWire `json:"material"`
}

func (t AkamaiWebTask) encode() ([]byte, error) {
	if t.Material == nil {
		return nil, errors.New("skipcap: AkamaiWebTask.Material must not be nil")
	}
	family := strings.TrimSpace(t.Material.Family)
	if family == "" {
		return nil, errors.New("skipcap: AkamaiWebTask.Material.Family must not be empty")
	}
	pageURL := strings.TrimSpace(t.PageURL)
	if family != AkamaiFamilySecCpt && pageURL == "" {
		return nil, errors.New("skipcap: AkamaiWebTask.PageURL must not be empty")
	}
	mat := t.Material
	for _, field := range []struct {
		name string
		val  *int
	}{
		{"TimerTicks", mat.TimerTicks},
		{"MouseRounds", mat.MouseRounds},
		{"InteractionRounds", mat.InteractionRounds},
	} {
		if field.val != nil && *field.val < 0 {
			return nil, fmt.Errorf("skipcap: AkamaiWebTask.Material.%s must not be negative", field.name)
		}
	}
	if len(mat.ScriptUnits) > 32 {
		return nil, errors.New("skipcap: AkamaiWebTask.Material.ScriptUnits allows at most 32 items")
	}
	var scriptUnits []akamaiScriptUnitWire
	if len(mat.ScriptUnits) > 0 {
		scriptUnits = make([]akamaiScriptUnitWire, 0, len(mat.ScriptUnits))
		for i, unit := range mat.ScriptUnits {
			src := strings.TrimSpace(unit.Src)
			if strings.TrimSpace(unit.Code) == "" {
				return nil, fmt.Errorf("skipcap: AkamaiWebTask.Material.ScriptUnits[%d] requires non-empty code", i)
			}
			scriptUnits = append(scriptUnits, akamaiScriptUnitWire{Src: src, Code: unit.Code})
		}
	}
	if len(mat.XhrOverrides) > 32 {
		return nil, errors.New("skipcap: AkamaiWebTask.Material.XhrOverrides allows at most 32 items")
	}
	var xhrOverrides []akamaiXhrOverrideWire
	if len(mat.XhrOverrides) > 0 {
		xhrOverrides = make([]akamaiXhrOverrideWire, 0, len(mat.XhrOverrides))
		for i, ov := range mat.XhrOverrides {
			urlContains := strings.TrimSpace(ov.URLContains)
			if urlContains == "" {
				return nil, fmt.Errorf("skipcap: AkamaiWebTask.Material.XhrOverrides[%d].URLContains must not be empty", i)
			}
			if ov.Status < 100 || ov.Status > 599 {
				return nil, fmt.Errorf("skipcap: AkamaiWebTask.Material.XhrOverrides[%d].Status must be 100 to 599", i)
			}
			xhrOverrides = append(xhrOverrides, akamaiXhrOverrideWire{
				URLContains: urlContains,
				Status:      ov.Status,
				Body:        ov.Body,
				ContentType: strings.TrimSpace(ov.ContentType),
			})
		}
	}
	var secCpt *akamaiSecCptChallengeWire
	if mat.SecCptChallenge != nil {
		ch := mat.SecCptChallenge
		token := strings.TrimSpace(ch.Token)
		nonce := strings.TrimSpace(ch.Nonce)
		if token == "" || nonce == "" {
			return nil, errors.New("skipcap: AkamaiSecCptChallenge requires token and nonce")
		}
		if ch.Timestamp < 1 || ch.Difficulty < 1 || ch.Difficulty > 50000 || ch.Count < 1 || ch.Count > 4 {
			return nil, errors.New("skipcap: AkamaiSecCptChallenge parameters are out of range")
		}
		if ch.TimeoutMs != nil && (*ch.TimeoutMs < 0 || *ch.TimeoutMs > 5000) {
			return nil, errors.New("skipcap: AkamaiSecCptChallenge.TimeoutMs must be 0 to 5000")
		}
		if ch.DurationSec != nil && (*ch.DurationSec < 0 || *ch.DurationSec > 30) {
			return nil, errors.New("skipcap: AkamaiSecCptChallenge.DurationSec must be 0 to 30")
		}
		secCpt = &akamaiSecCptChallengeWire{
			Token:       token,
			Timestamp:   ch.Timestamp,
			Nonce:       nonce,
			Difficulty:  ch.Difficulty,
			Count:       ch.Count,
			TimeoutMs:   ch.TimeoutMs,
			DurationSec: ch.DurationSec,
			CPU:         ch.CPU,
		}
	}
	if family == AkamaiFamilySecCpt && (secCpt == nil || strings.TrimSpace(mat.SecCptCookie) == "") {
		return nil, errors.New("skipcap: AkamaiWebTask sec_cpt family requires SecCptChallenge and SecCptCookie")
	}
	var cookies map[string]string
	for k, v := range t.Cookies {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			continue
		}
		if cookies == nil {
			cookies = make(map[string]string, len(t.Cookies))
		}
		cookies[trimmed] = v
	}
	return json.Marshal(akamaiWebWire{
		Type:           "akamai_web",
		PageURL:        pageURL,
		UserAgent:      strings.TrimSpace(t.UserAgent),
		AcceptLanguage: strings.TrimSpace(t.AcceptLanguage),
		Cookies:        cookies,
		Material: akamaiMaterialWire{
			Family:            family,
			Profile:           strings.TrimSpace(mat.Profile),
			ScriptURL:         strings.TrimSpace(mat.ScriptURL),
			ClientIP:          strings.TrimSpace(mat.ClientIP),
			Abck:              cloneStringPtr(mat.Abck),
			Bmsz:              cloneStringPtr(mat.Bmsz),
			SbsdO:             cloneStringPtr(mat.SbsdO),
			UUID:              cloneStringPtr(mat.UUID),
			Script:            mat.Script,
			ScriptHash:        strings.TrimSpace(mat.ScriptHash),
			Context:           strings.TrimSpace(mat.Context),
			ScriptUnits:       scriptUnits,
			XhrOverrides:      xhrOverrides,
			SecCptChallenge:   secCpt,
			SecCptCookie:      strings.TrimSpace(mat.SecCptCookie),
			TimerTicks:        mat.TimerTicks,
			MouseRounds:       mat.MouseRounds,
			InteractionRounds: mat.InteractionRounds,
			CaptureAuxXHR:     mat.CaptureAuxXHR,
			EmitJudgeProbe:    mat.EmitJudgeProbe,
		},
	})
}

func cloneStringPtr(value *string) *string {
	if value == nil {
		return nil
	}
	copyVal := *value
	return &copyVal
}

func (AkamaiWebTask) quick() bool { return false }

func (t AkamaiWebTask) resendable() bool {
	return t.Material == nil ||
		(strings.TrimSpace(t.Material.Context) == "" && t.Material.SecCptChallenge == nil)
}

func (AkamaiWebTask) proxy() *TaskProxy { return nil }

func appendTrimmedSecret(out *[]string, value string) {
	if value == "" {
		return
	}
	*out = append(*out, value)
	if trimmed := strings.TrimSpace(value); trimmed != "" && trimmed != value {
		*out = append(*out, trimmed)
	}
}

func (t AkamaiWebTask) taskSecrets() []string {
	var out []string
	for _, v := range t.Cookies {
		if v != "" {
			out = append(out, v)
		}
	}
	if m := t.Material; m != nil {
		for _, v := range []*string{m.Abck, m.Bmsz, m.SbsdO, m.UUID} {
			if v != nil && *v != "" {
				out = append(out, *v)
			}
		}
		appendTrimmedSecret(&out, m.Context)
		appendTrimmedSecret(&out, m.SecCptCookie)
		if m.SecCptChallenge != nil {
			appendTrimmedSecret(&out, m.SecCptChallenge.Token)
			appendTrimmedSecret(&out, m.SecCptChallenge.Nonce)
		}
		for _, ov := range m.XhrOverrides {
			appendTrimmedSecret(&out, ov.URLContains)
		}
	}
	return out
}
