package skipcap

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"
)

// The types below hold secrets: the API key, images, the login and password
// of the task proxy or the answer. With any fmt verb and in slog they print a summary without them.

func describe(name string, pairs ...string) string {
	var b strings.Builder
	b.WriteString("skipcap." + name + "{")
	sep := ""
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			continue
		}
		b.WriteString(sep + pairs[i] + ": " + pairs[i+1])
		sep = ", "
	}
	b.WriteString("}")
	return b.String()
}

func quoted(value string) string {
	if value == "" {
		return ""
	}
	return fmt.Sprintf("%q", value)
}

func hidden(set bool) string {
	if set {
		return redacted
	}
	return ""
}

func (t ImageTask) describe() string {
	return describe("ImageTask", "ImagePath", quoted(t.ImagePath),
		"Image", hidden(t.Image != nil), "ImageBase64", hidden(t.ImageBase64 != ""))
}

func (t GridTask) describe() string {
	return describe("GridTask", "ImagePath", quoted(t.ImagePath),
		"Image", hidden(t.Image != nil), "ImageBase64", hidden(t.ImageBase64 != ""),
		"Instructions", quoted(t.Instructions))
}

func (t TurnstileTask) describe() string {
	return describe("TurnstileTask", "SiteKey", quoted(t.SiteKey), "PageURL", quoted(t.PageURL),
		"PageData", hidden(t.PageData != ""), "TaskProxy", t.TaskProxy.summary())
}

func (t RecaptchaV2Task) describe() string {
	return describe("RecaptchaV2Task", "SiteKey", quoted(t.SiteKey), "PageURL", quoted(t.PageURL),
		"TaskProxy", t.TaskProxy.summary())
}

func (t AwsWafTask) describe() string {
	return describe("AwsWafTask", "WebsiteURL", quoted(t.WebsiteURL),
		"Key", hidden(t.Key != ""), "IV", hidden(t.IV != ""), "Context", hidden(t.Context != ""),
		"TaskProxy", t.TaskProxy.summary())
}

func (p HCaptchaEnterprisePayload) describe() string {
	return describe("HCaptchaEnterprisePayload", "RqData", hidden(strings.TrimSpace(p.RqData) != ""))
}

func (t HCaptchaTask) describe() string {
	enterprise := ""
	if t.EnterprisePayload != nil {
		enterprise = t.EnterprisePayload.describe()
	}
	return describe("HCaptchaTask", "SiteKey", quoted(t.SiteKey), "WebsiteURL", quoted(t.WebsiteURL),
		"EnterprisePayload", enterprise, "TaskProxy", t.TaskProxy.summary())
}

func (u AkamaiScriptUnit) describe() string {
	return describe("AkamaiScriptUnit", "Src", quoted(u.Src), "Code", hidden(u.Code != ""))
}

func (o AkamaiXhrOverride) describe() string {
	return describe("AkamaiXhrOverride", "URLContains", hidden(o.URLContains != ""),
		"Status", strconv.Itoa(o.Status), "Body", hidden(o.Body != ""),
		"ContentType", quoted(o.ContentType))
}

func (c AkamaiSecCptChallenge) describe() string {
	return describe("AkamaiSecCptChallenge", "Token", hidden(c.Token != ""),
		"Timestamp", strconv.FormatInt(c.Timestamp, 10), "Nonce", hidden(c.Nonce != ""),
		"Difficulty", strconv.Itoa(c.Difficulty), "Count", strconv.Itoa(c.Count))
}

func (m AkamaiMaterial) describe() string {
	return describe("AkamaiMaterial",
		"Family", quoted(m.Family),
		"Profile", quoted(m.Profile),
		"ScriptURL", quoted(m.ScriptURL),
		"ClientIP", quoted(m.ClientIP),
		"Abck", hidden(m.Abck != nil),
		"Bmsz", hidden(m.Bmsz != nil),
		"SbsdO", hidden(m.SbsdO != nil),
		"UUID", hidden(m.UUID != nil),
		"Script", hidden(m.Script != ""),
		"ScriptHash", quoted(m.ScriptHash),
		"Context", hidden(m.Context != ""),
		"ScriptUnits", strconv.Itoa(len(m.ScriptUnits)),
		"XhrOverrides", strconv.Itoa(len(m.XhrOverrides)),
		"SecCptCookie", hidden(m.SecCptCookie != ""))
}

func (t AkamaiWebTask) describe() string {
	mat := ""
	if t.Material != nil {
		mat = t.Material.describe()
	}
	return describe("AkamaiWebTask", "PageURL", quoted(t.PageURL),
		"UserAgent", quoted(t.UserAgent), "Cookies", strconv.Itoa(len(t.Cookies)),
		"Material", mat)
}

func (p *TaskProxy) summary() string {
	if p == nil {
		return ""
	}
	return describe("TaskProxy", "Type", quoted(p.Type), "Host", quoted(p.Host), "Port", strconv.Itoa(p.Port),
		"Login", hidden(p.Login != ""), "Password", hidden(p.Password != ""))
}

func (s Solution) describe() string {
	return describe("Solution", "TaskID", quoted(s.TaskID), "Answer", hidden(true),
		"SolveTime", s.SolveTime.String(), "RequestID", quoted(s.RequestID))
}

func (c Client) describe() string {
	return describe("Client", "BaseURL", quoted(c.s.baseURL), "APIKey", hidden(true))
}

func (t ImageTask) Format(f fmt.State, _ rune)                 { fmt.Fprint(f, t.describe()) }
func (t GridTask) Format(f fmt.State, _ rune)                  { fmt.Fprint(f, t.describe()) }
func (t TurnstileTask) Format(f fmt.State, _ rune)             { fmt.Fprint(f, t.describe()) }
func (t AwsWafTask) Format(f fmt.State, _ rune)                { fmt.Fprint(f, t.describe()) }
func (p HCaptchaEnterprisePayload) Format(f fmt.State, _ rune) { fmt.Fprint(f, p.describe()) }
func (t HCaptchaTask) Format(f fmt.State, _ rune)              { fmt.Fprint(f, t.describe()) }
func (t AkamaiScriptUnit) Format(f fmt.State, _ rune)          { fmt.Fprint(f, t.describe()) }
func (t AkamaiXhrOverride) Format(f fmt.State, _ rune)         { fmt.Fprint(f, t.describe()) }
func (t AkamaiSecCptChallenge) Format(f fmt.State, _ rune)     { fmt.Fprint(f, t.describe()) }
func (t AkamaiMaterial) Format(f fmt.State, _ rune)            { fmt.Fprint(f, t.describe()) }
func (t AkamaiWebTask) Format(f fmt.State, _ rune)             { fmt.Fprint(f, t.describe()) }
func (t RecaptchaV2Task) Format(f fmt.State, _ rune)           { fmt.Fprint(f, t.describe()) }
func (p TaskProxy) Format(f fmt.State, _ rune)                 { fmt.Fprint(f, p.summary()) }
func (s Solution) Format(f fmt.State, _ rune)                  { fmt.Fprint(f, s.describe()) }
func (c Client) Format(f fmt.State, _ rune)                    { fmt.Fprint(f, c.describe()) }
func (e Error) Format(f fmt.State, _ rune)                     { fmt.Fprint(f, e.Error()) }

func (t ImageTask) LogValue() slog.Value                 { return slog.StringValue(t.describe()) }
func (t GridTask) LogValue() slog.Value                  { return slog.StringValue(t.describe()) }
func (t TurnstileTask) LogValue() slog.Value             { return slog.StringValue(t.describe()) }
func (t AwsWafTask) LogValue() slog.Value                { return slog.StringValue(t.describe()) }
func (p HCaptchaEnterprisePayload) LogValue() slog.Value { return slog.StringValue(p.describe()) }
func (t HCaptchaTask) LogValue() slog.Value              { return slog.StringValue(t.describe()) }
func (t AkamaiScriptUnit) LogValue() slog.Value          { return slog.StringValue(t.describe()) }
func (t AkamaiXhrOverride) LogValue() slog.Value         { return slog.StringValue(t.describe()) }
func (t AkamaiSecCptChallenge) LogValue() slog.Value     { return slog.StringValue(t.describe()) }
func (t AkamaiMaterial) LogValue() slog.Value            { return slog.StringValue(t.describe()) }
func (t AkamaiWebTask) LogValue() slog.Value             { return slog.StringValue(t.describe()) }
func (t RecaptchaV2Task) LogValue() slog.Value           { return slog.StringValue(t.describe()) }
func (p TaskProxy) LogValue() slog.Value                 { return slog.StringValue(p.summary()) }
func (s Solution) LogValue() slog.Value                  { return slog.StringValue(s.describe()) }
func (c Client) LogValue() slog.Value                    { return slog.StringValue(c.describe()) }
func (e Error) LogValue() slog.Value                     { return slog.StringValue(e.Error()) }
