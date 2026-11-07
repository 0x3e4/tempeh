package openapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/url"
	"sync"
	"testing"
	"time"
)

// memStore is a Store in memory, as Redis would hold it.
type memStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memStore) Save(node string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[node] = data
	return nil
}

func (s *memStore) Load() (map[string][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.m), nil
}

func worker(t *testing.T, st Store, node string, apis []API) *Set {
	t.Helper()
	set := NewSet(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	set.Configure(apis)
	if err := set.Persist(st, node); err != nil {
		t.Fatal(err)
	}
	return set
}

func call(set *Set, method, p, route, query, body string) {
	b := set.For("api.example.com", p)
	q, _ := url.ParseQuery(query)
	set.Learn(b, &Seen{Method: method, Path: b.Path, Route: route, Query: q, ContentType: "application/json",
		HasBody: body != "", BodyKnown: true, Body: []byte(body), Status: 200, Time: time.Now()})
}

func endpoints(t *testing.T, set *Set) map[string]Endpoint {
	t.Helper()
	eps, ok := set.Endpoints("orders")
	if !ok {
		t.Fatal("no such API")
	}
	out := map[string]Endpoint{}
	for _, e := range eps {
		out[e.Method+" "+e.Path] = e
	}
	return out
}

func TestPersist(t *testing.T) {
	apis := []API{{Name: "orders", Host: "api.example.com", Spec: "none"}}
	if err := Prepare(apis); err != nil {
		t.Fatal(err)
	}
	st := &memStore{}

	// Two workers learn their own share of the traffic, and each one sees
	// both shares once they synced.
	a, b := worker(t, st, "a", apis), worker(t, st, "b", apis)
	for range 3 {
		call(a, "GET", "/orders/1", "/orders/:id", "expand=items", "")
	}
	call(b, "GET", "/orders/2", "/orders/:id", "page=1", "")
	call(b, "POST", "/orders", "/orders", "", `{"sku":"x","qty":1}`)
	if got := endpoints(t, a); len(got) != 1 {
		t.Fatalf("before syncing, a sees %v", got)
	}
	for _, w := range []*Set{a, b, a} {
		if err := w.Sync(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for name, w := range map[string]*Set{"a": a, "b": b} {
		got := endpoints(t, w)
		e := got["GET /orders/{id}"]
		if len(got) != 2 || e.Calls != 4 || len(e.Query) != 2 || got["POST /orders"].Calls != 1 {
			t.Errorf("%s sees %+v", name, got)
		}
		if st := w.Status()[0]; st.Learned != 2 {
			t.Errorf("%s status %+v", name, st)
		}
	}
	// What a worker learned itself is not counted twice: its own snapshot
	// is not among the others.
	call(a, "GET", "/orders/3", "/orders/:id", "", "")
	if e := endpoints(t, a)["GET /orders/{id}"]; e.Calls != 5 {
		t.Errorf("a after one more call: %d calls", e.Calls)
	}
	raw, _ := a.Draft("orders", time.Now())
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || len(doc["paths"].(map[string]any)) != 2 {
		t.Errorf("draft %s", raw)
	}

	// A restarted worker carries on from what it had learned.
	if err := a.Sync(time.Now()); err != nil {
		t.Fatal(err)
	}
	a2 := worker(t, st, "a", apis)
	call(a2, "GET", "/orders/4", "/orders/:id", "", "")
	if e := endpoints(t, a2)["GET /orders/{id}"]; e.Calls != 6 { // 4 of a's, 1 more, plus b's 1
		t.Errorf("after a restart: %d calls", e.Calls)
	}

	// Other settings for the API: it learns anew, and the others' share of
	// the old settings is not mixed in.
	moved := []API{{Name: "orders", Host: "api.example.com", Path: "/v2", Spec: "none"}}
	if err := Prepare(moved); err != nil {
		t.Fatal(err)
	}
	a2.Configure(moved)
	if got := endpoints(t, a2); len(got) != 0 {
		t.Errorf("after moving the API: %v", got)
	}
	a3 := worker(t, st, "a", moved)
	if got := endpoints(t, a3); len(got) != 0 {
		t.Errorf("restarted with other settings: %v", got)
	}
}

// A snapshot that is not one tempeh wrote is skipped, not trusted.
func TestPersistBadSnapshot(t *testing.T) {
	apis := []API{{Name: "orders", Host: "api.example.com", Spec: "none"}}
	_ = Prepare(apis)
	st := &memStore{m: map[string][]byte{
		"a": []byte("not json"),
		"b": []byte(`{"apis":{"orders":{"key":"` + apis[0].key() + `","endpoints":[null,{"method":"GET","path":"/{y","calls":1},{"method":"get","path":"/z","calls":1},{"method":"GET","path":"/x","calls":1,
			"body":{"n":1,"t":-1,"f":"<script>","p":{"a":{"n":1,"p":{"b":{"n":1}}}}}}]}}}`),
	}}
	a := worker(t, st, "a", apis)
	got := endpoints(t, a)
	if len(got) != 1 || got["GET /x"].Calls != 1 {
		t.Fatalf("got %v", got)
	}
	raw, ok := a.Draft("orders", time.Now())
	if !ok {
		t.Fatal("no draft")
	}
	if _, err := Load(raw); err != nil {
		t.Errorf("draft from a strange snapshot does not load: %v\n%s", err, raw)
	}
}
