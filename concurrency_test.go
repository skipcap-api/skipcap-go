package skipcap

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// echoAPI answers each task with an answer of its own: task "q-7" becomes
// task_id "task-7" with the answer "a-7". It holds every request until
// `together` requests are in flight at once, which proves there is no cap
// below that number.
type echoAPI struct {
	server   *httptest.Server
	together int
	// timeoutEven: even tasks answer 504 first and are read with result?wait.
	timeoutEven bool

	newConns atomic.Int64
	reads    atomic.Int64
	mu       sync.Mutex
	inFlight int
	gate     chan struct{}
	tasks    map[string]int
	keys     map[string]bool
}

func newEchoAPI(t *testing.T, together int, timeoutEven bool) *echoAPI {
	api := &echoAPI{together: together, timeoutEven: timeoutEven, gate: make(chan struct{}),
		tasks: map[string]int{}, keys: map[string]bool{}}
	api.server = httptest.NewUnstartedServer(api)
	api.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			api.newConns.Add(1)
		}
	}
	api.server.Start()
	t.Cleanup(api.server.Close)
	return api
}

// burst starts a new round of `together` requests held at the gate.
func (api *echoAPI) burst() {
	api.mu.Lock()
	api.inFlight = 0
	api.gate = make(chan struct{})
	api.mu.Unlock()
}

func (api *echoAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/result" {
		api.reads.Add(1)
		id := r.URL.Query().Get("task_id")
		fmt.Fprintf(w, `{"task_id":%q,"status":"completed","answer":%q}`, id, "a-"+strings.TrimPrefix(id, "task-"))
		return
	}
	var body struct {
		Text string `json:"text"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	n := strings.TrimPrefix(body.Text, "q-")

	api.mu.Lock()
	api.tasks["task-"+n]++
	api.keys[r.Header.Get("Idempotency-Key")] = true
	api.inFlight++
	gate := api.gate
	if api.inFlight == api.together {
		close(gate)
	}
	api.mu.Unlock()
	select {
	case <-gate:
	case <-time.After(10 * time.Second):
		http.Error(w, `{"error":{"code":"internal_error","message":"not all requests arrived"}}`, 500)
		return
	}

	var number int
	_, _ = fmt.Sscan(n, &number)
	if api.timeoutEven && number%2 == 0 {
		w.WriteHeader(http.StatusGatewayTimeout)
		fmt.Fprintf(w, `{"task_id":"task-%s","error":{"code":"solve_timeout","message":"not ready"}}`, n)
		return
	}
	fmt.Fprintf(w, `{"task_id":"task-%s","status":"completed","answer":"a-%s"}`, n, n)
}

// solveAll runs n Solve calls at once on one client and checks that each
// gets the answer of its own task.
func solveAll(t *testing.T, client *Client, n int) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			sol, err := client.Text(context.Background(), TextTask{Text: fmt.Sprintf("q-%d", i)})
			switch {
			case err != nil:
				errs <- err
			case sol.TaskID != fmt.Sprintf("task-%d", i) || sol.Answer != fmt.Sprintf("a-%d", i):
				errs <- fmt.Errorf("call %d got %s %s", i, sol.TaskID, sol.Answer)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func ownClient(t *testing.T, api *echoAPI, opts ...Option) *Client {
	t.Helper()
	client, err := NewClient(append([]Option{WithAPIKey(testKey), WithBaseURL(api.server.URL)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (api *echoAPI) check(t *testing.T, tasks int) {
	t.Helper()
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.tasks) != tasks || len(api.keys) != tasks {
		t.Fatalf("%d tasks with %d keys, want %d", len(api.tasks), len(api.keys), tasks)
	}
	for id, count := range api.tasks {
		if count != 1 {
			t.Fatalf("%s created %d times", id, count)
		}
	}
}

func TestHundredParallelCallsReuseConnections(t *testing.T) {
	api := newEchoAPI(t, 100, false)
	client := ownClient(t, api)
	solveAll(t, client, 100)
	api.check(t, 100)
	first := api.newConns.Load()
	if first > 100 {
		t.Fatalf("%d connections for 100 parallel calls", first)
	}

	api.burst()
	api.tasks, api.keys = map[string]int{}, map[string]bool{}
	solveAll(t, client, 100)
	if again := api.newConns.Load(); again != first {
		t.Fatalf("the second burst opened %d new connections", again-first)
	}
}

func TestParallelCallsThroughTheLongWait(t *testing.T) {
	api := newEchoAPI(t, 100, true)
	solveAll(t, ownClient(t, api), 100)
	api.check(t, 100)
	if reads := api.reads.Load(); reads != 50 {
		t.Fatalf("%d reads of a result, want 50", reads)
	}
}

func TestNoCapOnParallelCalls(t *testing.T) {
	api := newEchoAPI(t, 200, false)
	solveAll(t, ownClient(t, api), 200)
	api.check(t, 200)
}

// "k" is in every task ID of echoAPI; a short key must not change any of them.
func TestParallelCallsWithAShortKey(t *testing.T) {
	api := newEchoAPI(t, 100, true)
	solveAll(t, ownClient(t, api, WithAPIKey("k")), 100)
	api.check(t, 100)
}
