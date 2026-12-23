package skipcap

// The client against the API contract and the error catalog of the SkipCap
// repository (../../backend and ../../web). Where those files are absent, as
// in the published module, these tests are skipped.

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	openAPIPath     = filepath.Join("..", "..", "backend", "contracts", "openapi", "public-v1.yaml")
	catalogPath     = filepath.Join("..", "..", "web", "src", "content", "error-codes", "catalog.ts")
	taskFailurePath = filepath.Join("..", "..", "web", "src", "contracts", "public-error-codes.ts")
	guideRetryPath  = filepath.Join("..", "..", "web", "src", "contracts", "guide-retry.ts")
)

var fullTasks = []Task{
	ImageTask{Image: []byte("\x89PNG"), CaseSensitive: true, Numeric: 4, Phrase: true, Calc: true, Instructions: "read it", Language: "en"},
	TextTask{Text: "2 + 2", CaseSensitive: true, Numeric: 1, Phrase: true, Calc: true, Instructions: "digits", Language: "en"},
	GridTask{Image: []byte("\x89PNG"), Instructions: "cars", Rows: 4, Cols: 4, Language: "en"},
	RecaptchaV2Task{SiteKey: "key", PageURL: "https://example.com/", TaskProxy: &TaskProxy{Type: "socks5", Host: "h", Port: 1, Login: "l", Password: "p"}},
	RecaptchaV3Task{SiteKey: "key", PageURL: "https://example.com/", Action: "login"},
	TurnstileTask{SiteKey: "key", PageURL: "https://example.com/", Action: "managed", Data: "c", PageData: "p", UserAgent: "UA", TaskProxy: &TaskProxy{Type: "http", Host: "h", Port: 1}},
}

func need(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("%s is not available outside the SkipCap repository", filepath.Base(path))
	}
	return string(data)
}

func openAPI(t *testing.T) *yamlNode {
	t.Helper()
	doc, err := parseYAML(need(t, openAPIPath))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func resolve(t *testing.T, doc, node *yamlNode) *yamlNode {
	t.Helper()
	ref := node.get("$ref")
	if ref == nil {
		return node
	}
	target := doc.get(strings.Split(strings.TrimPrefix(ref.scalar, "#/"), "/")...)
	if target == nil {
		t.Fatalf("no %s", ref.scalar)
	}
	return target
}

// properties of a schema with its $ref and allOf parts; later parts win.
func properties(t *testing.T, doc, node *yamlNode) map[string]*yamlNode {
	node = resolve(t, doc, node)
	found := map[string]*yamlNode{}
	for _, part := range node.get("allOf").itemsOrNil() {
		maps.Copy(found, properties(t, doc, part))
	}
	maps.Copy(found, node.get("properties").fieldsOrNil())
	return found
}

func required(t *testing.T, doc, node *yamlNode) []string {
	node = resolve(t, doc, node)
	var names []string
	for _, item := range node.get("required").itemsOrNil() {
		names = append(names, item.scalar)
	}
	for _, part := range node.get("allOf").itemsOrNil() {
		names = append(names, required(t, doc, part)...)
	}
	return names
}

func (n *yamlNode) itemsOrNil() []*yamlNode {
	if n == nil {
		return nil
	}
	return n.items
}

func (n *yamlNode) fieldsOrNil() map[string]*yamlNode {
	if n == nil {
		return nil
	}
	return n.fields
}

func scalars(n *yamlNode) []string {
	var values []string
	for _, item := range n.itemsOrNil() {
		values = append(values, item.scalar)
	}
	return values
}

func schemaOf(t *testing.T, doc *yamlNode, name string) *yamlNode {
	t.Helper()
	node := doc.get("components", "schemas", name)
	if node == nil {
		t.Fatalf("no schema %s", name)
	}
	return node
}

func operation(t *testing.T, doc *yamlNode, method, path string) *yamlNode {
	t.Helper()
	node := doc.get("paths", path, method)
	if node == nil {
		t.Fatalf("no %s %s", method, path)
	}
	return node
}

func parameter(t *testing.T, doc *yamlNode, method, path, name string) *yamlNode {
	t.Helper()
	for _, item := range operation(t, doc, method, path).get("parameters").itemsOrNil() {
		if param := resolve(t, doc, item); param.get("name") != nil && param.get("name").scalar == name {
			return param
		}
	}
	return nil
}

func operationCodes(t *testing.T, doc *yamlNode, method, path string) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	for _, entry := range operation(t, doc, method, path).get("x-skipcap-error-codes").itemsOrNil() {
		found[entry.get("status").scalar+" "+entry.get("error_code").scalar] = true
	}
	return found
}

func wireFields(t *testing.T, task Task) map[string]json.RawMessage {
	t.Helper()
	body, err := task.encode()
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func wireType(t *testing.T, task Task) string {
	var kind string
	if err := json.Unmarshal(wireFields(t, task)["type"], &kind); err != nil {
		t.Fatal(err)
	}
	return kind
}

func TestContractNativePaths(t *testing.T) {
	doc := openAPI(t)
	for _, op := range [][2]string{{"post", "/api/submit"}, {"post", "/api/solve"}, {"get", "/api/result"}, {"post", "/api/report"}, {"get", "/api/balance"}} {
		security := operation(t, doc, op[0], op[1]).get("security").itemsOrNil()
		if len(security) == 0 || !security[0].has("NativeBearer") {
			t.Fatalf("%s %s is not under NativeBearer", op[0], op[1])
		}
	}
}

func TestContractTaskKinds(t *testing.T) {
	doc := openAPI(t)
	mapping := schemaOf(t, doc, "NativeSubmitRequest").get("discriminator", "mapping")
	seen := map[string]bool{}
	for _, task := range fullTasks {
		kind := wireType(t, task)
		if !mapping.has(kind) {
			t.Fatalf("kind %s is not in the contract", kind)
		}
		seen[kind] = true
	}
	if len(seen) != 6 {
		t.Fatalf("the test covers %d kinds, not 6", len(seen))
	}
}

func TestContractTaskFields(t *testing.T) {
	doc := openAPI(t)
	mapping := schemaOf(t, doc, "NativeSubmitRequest").get("discriminator", "mapping")
	for _, task := range fullTasks {
		kind := wireType(t, task)
		variant := &yamlNode{fields: map[string]*yamlNode{"$ref": mapping.get(kind)}}
		allowed := properties(t, doc, variant)
		sent := wireFields(t, task)
		for name := range sent {
			if allowed[name] == nil {
				t.Fatalf("%s.%s is not in the contract", kind, name)
			}
		}
		for _, name := range required(t, doc, variant) {
			if _, ok := sent[name]; !ok {
				t.Fatalf("%s needs %s", kind, name)
			}
		}
		if got := allowed["type"].get("const"); got == nil || got.scalar != kind {
			t.Fatalf("%s: type const %v", kind, got)
		}
		var options map[string]json.RawMessage
		if raw, ok := sent["options"]; ok {
			if err := json.Unmarshal(raw, &options); err != nil {
				t.Fatal(err)
			}
		}
		known := properties(t, doc, allowed["options"])
		for name := range options {
			option := known[name]
			if option == nil || option.get("deprecated") != nil && option.get("deprecated").scalar == "true" {
				t.Fatalf("%s.options.%s is unknown or deprecated", kind, name)
			}
		}
		if _, ok := options["callback_url"]; ok {
			t.Fatal("callback_url is not part of the client")
		}
	}
}

func TestContractTaskProxy(t *testing.T) {
	doc := openAPI(t)
	schema := schemaOf(t, doc, "ClientProxy")
	allowed := properties(t, doc, schema)
	body, err := TurnstileTask{TaskProxy: &TaskProxy{Type: "socks5", Host: "h", Port: 1, Login: "l", Password: "p"}}.encode()
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Options struct {
			Proxy map[string]json.RawMessage `json:"proxy"`
		} `json:"options"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	if len(wire.Options.Proxy) != len(allowed) {
		t.Fatalf("sent %v, contract %v", wire.Options.Proxy, slices.Collect(maps.Keys(allowed)))
	}
	for name := range wire.Options.Proxy {
		if allowed[name] == nil {
			t.Fatalf("proxy.%s is not in the contract", name)
		}
	}
	if got := required(t, doc, schema); !slices.Equal(slices.Sorted(slices.Values(got)), []string{"host", "port", "type"}) {
		t.Fatalf("required %v", got)
	}
	if got := scalars(allowed["type"].get("enum")); !slices.Equal(got, []string{"http", "https", "socks4", "socks5"}) {
		t.Fatalf("types %v", got)
	}
	if allowed["port"].get("minimum").scalar != "1" || allowed["port"].get("maximum").scalar != "65535" {
		t.Fatal("port range changed")
	}
}

func TestContractAnswers(t *testing.T) {
	doc := openAPI(t)
	result := schemaOf(t, doc, "NativeResultResponse").get("discriminator", "mapping")
	if got := slices.Sorted(maps.Keys(result.fieldsOrNil())); !slices.Equal(got, []string{"completed", "failed", "processing"}) {
		t.Fatalf("result statuses %v", got)
	}
	has := map[string][]string{
		"NativeSubmitResponse":    {"task_id", "status"},
		"NativeProcessingResult":  {"task_id", "status"},
		"NativeCompletedResult":   {"task_id", "status", "answer", "metadata", "billing"},
		"NativeFailedResult":      {"task_id", "status", "error", "billing"},
		"NativeBilling":           {"charged", "reason"},
		"NativeTaskResultError":   {"code", "message"},
		"NativeMetadata":          {"solve_time_ms", "user_agent"},
		"NativeTaskErrorEnvelope": {"task_id", "error"},
		"NativeErrorEnvelope":     {"error"},
		"NativeReportRequest":     {"task_id", "result"},
	}
	for name, keys := range has {
		props := properties(t, doc, schemaOf(t, doc, name))
		for _, key := range keys {
			if props[key] == nil {
				t.Fatalf("%s.%s is missing", name, key)
			}
		}
	}
	metadata := properties(t, doc, schemaOf(t, doc, "NativeMetadata"))
	for _, key := range []string{"solve_time_ms", "user_agent"} {
		if metadata[key].has("deprecated") {
			t.Fatalf("NativeMetadata.%s is deprecated", key)
		}
	}
	failure := properties(t, doc, schemaOf(t, doc, "NativeTaskResultError"))
	if !slices.Contains(scalars(failure["code"].get("enum")), "solver_error") {
		t.Fatal("solver_error is not a code of a failed task")
	}
	report := properties(t, doc, schemaOf(t, doc, "NativeReportRequest"))
	if got := slices.Sorted(slices.Values(scalars(report["result"].get("enum")))); !slices.Equal(got, []string{string(Bad), string(Good)}) {
		t.Fatalf("report results %v", got)
	}
}

func TestContractCodesTheClientActsOn(t *testing.T) {
	doc := openAPI(t)
	want := map[[2]string][]string{
		{"post", "/api/solve"}: {
			"504 " + CodeSolveTimeout, "429 " + CodeErrorRateLimit, "429 " + CodeQuotaExceeded,
			"500 " + CodeInternalError, "503 " + CodeNoSlotAvailable, "503 " + CodeQuotaUnavailable,
			"503 " + CodeIdempotencyUnavailable, "409 " + CodeIdempotencyConflict, "400 " + CodeInvalidIdempotencyKey,
			"402 " + CodeInsufficientBalance,
		},
		{"post", "/api/submit"}: {"429 " + CodeErrorRateLimit, "429 " + CodeQuotaExceeded, "409 " + CodeIdempotencyConflict,
			"402 " + CodeInsufficientBalance},
		{"get", "/api/balance"}: {"503 " + CodeBalanceUnavailable, "429 " + CodeErrorRateLimit, "403 " + CodeInsufficientScope},
		{"get", "/api/result"}:  {"500 " + CodeInternalError, "404 " + CodeTaskNotFound, "400 " + CodeInvalidWait},
		{"post", "/api/report"}: {"409 " + CodeTaskNotCompleted, "409 " + CodeReportWindowExpired},
	}
	for op, codes := range want {
		found := operationCodes(t, doc, op[0], op[1])
		for _, code := range codes {
			if !found[code] {
				t.Fatalf("%s %s does not list %s", op[0], op[1], code)
			}
		}
	}
}

func TestContractBalance(t *testing.T) {
	doc := openAPI(t)
	schema := operation(t, doc, "get", "/api/balance").get("responses", "200", "content", "application/json", "schema")
	if schema == nil || schema.get("$ref").scalar != "#/components/schemas/NativeBalanceResponse" {
		t.Fatal("GET /api/balance does not answer NativeBalanceResponse")
	}
	props := properties(t, doc, schema)
	if got := slices.Sorted(maps.Keys(props)); !slices.Equal(got, []string{"available", "bonus", "bonus_expires_at",
		"bonus_expiring", "currency", "frozen", "limited", "real"}) {
		t.Fatalf("balance fields %v", got)
	}
	if got := slices.Sorted(slices.Values(required(t, doc, schema))); !slices.Equal(got, []string{"currency", "limited"}) {
		t.Fatalf("required %v", got)
	}
	if props["currency"].get("const").scalar != "USD" {
		t.Fatal("the currency is no longer USD")
	}
	for _, name := range []string{"real", "bonus", "frozen", "available", "bonus_expiring"} {
		if got := props[name].get("pattern").scalar; got != sumFormat.String() {
			t.Fatalf("%s pattern %s, the client checks %s", name, got, sumFormat)
		}
	}
}

func TestContractResultWait(t *testing.T) {
	doc := openAPI(t)
	wait := parameter(t, doc, "get", "/api/result", "wait")
	if wait == nil || wait.get("in").scalar != "query" {
		t.Fatal("GET /api/result has no wait query parameter")
	}
	schema := wait.get("schema")
	if schema.get("type").scalar != "integer" || schema.get("minimum").scalar != "0" ||
		schema.get("maximum").scalar != strconv.Itoa(maxWait) {
		t.Fatalf("wait schema %+v", schema.fields)
	}
}

func TestContractIdempotencyKey(t *testing.T) {
	doc := openAPI(t)
	for _, path := range []string{"/api/solve", "/api/submit"} {
		key := parameter(t, doc, "post", path, "Idempotency-Key")
		if key == nil || key.get("in").scalar != "header" {
			t.Fatalf("POST %s has no Idempotency-Key header", path)
		}
		if limit := key.get("schema", "maxLength"); limit != nil {
			if n, _ := strconv.Atoi(limit.scalar); n < 36 {
				t.Fatalf("a UUID does not fit into %d characters", n)
			}
		}
	}
}

// catalog returns code -> retry rule of ERROR_CODE_CATALOG.
func catalog(t *testing.T) map[string]string {
	t.Helper()
	source := need(t, catalogPath)
	_, block, ok := strings.Cut(source, "ERROR_CODE_CATALOG")
	block, _, _ = strings.Cut(block, "\n};")
	rules := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\s*(\w+):\s*\{[^}]*retry:\s*"(\w+)"`).FindAllStringSubmatch(block, -1) {
		rules[m[1]] = m[2]
	}
	if !ok || len(rules) == 0 {
		t.Fatal("the catalog format changed")
	}
	return rules
}

// clientCodes returns the values of the Code constants in codes.go.
func clientCodes(t *testing.T) map[string]bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "codes.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if lit, ok := spec.Values[i].(*ast.BasicLit); ok && strings.HasPrefix(name.Name, "Code") {
				value, _ := strconv.Unquote(lit.Value)
				codes[value] = true
			}
		}
		return true
	})
	return codes
}

func TestContractCodesMatchTheCatalog(t *testing.T) {
	site := catalog(t)
	client := clientCodes(t)
	for code := range site {
		if !client[code] {
			t.Errorf("catalog code %s is unknown to the client", code)
		}
	}
	for code := range client {
		if _, ok := site[code]; !ok {
			t.Errorf("client code %s is not in the catalog", code)
		}
	}
}

func tsList(t *testing.T, source, name string) []string {
	t.Helper()
	m := regexp.MustCompile(name + `\s*=\s*\[([^\]]*)\]`).FindStringSubmatch(source)
	if m == nil {
		t.Fatalf("%s not found", name)
	}
	var list []string
	for _, q := range regexp.MustCompile(`"(\w+)"`).FindAllStringSubmatch(m[1], -1) {
		list = append(list, q[1])
	}
	return list
}

func TestContractNewTaskCodesFollowTheCatalog(t *testing.T) {
	rules := catalog(t)
	var want []string
	for _, code := range tsList(t, need(t, taskFailurePath), "TASK_FAILURE_CODES") {
		if rules[code] == "later" || rules[code] == "resend" {
			want = append(want, code)
		}
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(resendCodes)); !slices.Equal(got, want) {
		t.Fatalf("resend codes %v, want %v", got, want)
	}
}

// The guides ask GET /api/result again after POLL_AGAIN_CODES; the client
// does so after any 5xx and a 429 ERROR_RATE_LIMIT, which must cover them.
func TestContractPollAgainCodesFollowTheGuides(t *testing.T) {
	doc := openAPI(t)
	statuses := map[string][]int{}
	for entry := range operationCodes(t, doc, "get", "/api/result") {
		status, code, _ := strings.Cut(entry, " ")
		n, _ := strconv.Atoi(status)
		statuses[code] = append(statuses[code], n)
	}
	for _, code := range tsList(t, need(t, guideRetryPath), "POLL_AGAIN_CODES") {
		if len(statuses[code]) == 0 {
			t.Fatalf("GET /api/result does not list %s", code)
		}
		for _, status := range statuses[code] {
			if status < 500 && (status != 429 || code != CodeErrorRateLimit) {
				t.Fatalf("%s comes with %d: the client would stop polling", code, status)
			}
		}
	}
}
