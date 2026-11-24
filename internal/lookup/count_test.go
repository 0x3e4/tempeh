package lookup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The day's count is the lookups asked: a lookup refused at the limit
// takes none, on a worker that just started too, and every worker shows
// the cluster's count, also one that has looked nothing up yet.
func TestDailyCount(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"seen":true}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	day := "test:day:" + time.Now().UTC().Format("2006-01-02")
	ask := func(c *Client[answer], i int) error {
		_, err := c.Lookup(ctx, addr(fmt.Sprintf("203.0.113.%d", i)))
		return err
	}

	sh := &memShared{m: map[string]string{}, n: map[string]int64{}}
	a := client(t, srv, Options{Enabled: true, DailyLimit: 3}, sh)
	for i := 1; i <= 3; i++ {
		if err := ask(a, i); err != nil {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	if err := ask(a, 4); !errors.Is(err, ErrFull) {
		t.Fatalf("past the limit: %v", err)
	}
	// A worker that starts now (a restart, a rollout) shows the count and
	// is refused without counting.
	b := client(t, srv, Options{Enabled: true, DailyLimit: 3}, sh)
	if st := b.Status(); st.Lookups != 3 || !st.Full {
		t.Errorf("a new worker's status: %d, full %v", st.Lookups, st.Full)
	}
	for i := 5; i <= 7; i++ {
		if err := ask(b, i); !errors.Is(err, ErrFull) {
			t.Fatalf("a new worker past the limit: %v", err)
		}
	}
	if sh.n[day] != 3 {
		t.Errorf("refused lookups counted: %d", sh.n[day])
	}
	// What an older version counted past the limit shows as the limit.
	sh.n[day] = 105
	if st := b.Status(); st.Lookups != 3 || !st.Full {
		t.Errorf("an old count: %d, full %v", st.Lookups, st.Full)
	}
	// A limit raised counts on from the cluster's count.
	sh.n[day] = 3
	b.Configure(Options{Enabled: true, DailyLimit: 4, Endpoint: srv.URL + "/v3/community/"})
	if st := b.Status(); st.Lookups != 3 || st.Full {
		t.Errorf("a raised limit: %d, full %v", st.Lookups, st.Full)
	}
	if err := ask(b, 8); err != nil {
		t.Fatalf("under the raised limit: %v", err)
	}
	if err := ask(b, 9); !errors.Is(err, ErrFull) || sh.n[day] != 4 {
		t.Fatalf("the raised limit: %v, count %d", err, sh.n[day])
	}

	// Without Redis, the worker's own count.
	c := client(t, srv, Options{Enabled: true, DailyLimit: 2}, nil)
	for i := 1; i <= 4; i++ {
		err := ask(c, 20+i)
		if (i <= 2) != (err == nil) {
			t.Fatalf("lookup %d of 2: %v", i, err)
		}
	}
	if st := c.Status(); st.Lookups != 2 || !st.Full {
		t.Errorf("without Redis: %d, full %v", st.Lookups, st.Full)
	}
}
