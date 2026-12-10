package agentsearch

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/flock"
	"github.com/0x3e4/tempeh/internal/markdown"
)

// Path is where agents search a host's content.
const Path = "/.well-known/search"

// Service keeps the index of each host that offers search, crawls each
// again when its index is older than Every, and answers searches. Workers
// that share the data directory crawl a host once between them (a lock
// beside its index) and each read the index the one that crawled wrote.
type Service struct {
	Dir string // where the indexes are kept
	Get Getter
	Log *slog.Logger

	mu       sync.Mutex
	hosts    map[string]*hostIndex
	opts     Options
	every    time.Duration
	scheme   string
	running  bool               // a crawl is under way (one at a time)
	crawling string             // the host it crawls
	stop     context.CancelFunc // ends it: Configure let its host go
}

type hostIndex struct {
	ix      *Index
	loaded  time.Time // the file's modification time when it was read
	report  Report
	crawled time.Time
	asked   bool      // crawl now (the admin API, the dashboard)
	tried   time.Time // a crawl that read nothing: when
	loadErr string    // why its index file did not read
}

// Status is a host's search, as the dashboard shows it.
type Status struct {
	Host    string    `json:"host"`
	Chunks  int       `json:"chunks"`
	Pages   int       `json:"pages"`
	Built   time.Time `json:"built,omitzero"` // when its index was written
	Crawled time.Time `json:"crawled,omitzero"`
	Report  Report    `json:"report"`
	Running bool      `json:"running,omitempty"`
	// LoadError says why the index file did not read (the host answers
	// 503 until a crawl writes one that does).
	LoadError string `json:"load_error,omitempty"`
}

// Configure sets the hosts that offer search (names, normalized), how a
// crawl is bounded, how often each is crawled again, and the scheme
// visitors reach them by. A host no longer named is let go of.
func (s *Service) Configure(hosts []string, o Options, every time.Duration, scheme string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hosts == nil {
		s.hosts = map[string]*hostIndex{}
	}
	keep := map[string]bool{}
	for _, h := range hosts {
		keep[h] = true
		if s.hosts[h] == nil {
			s.hosts[h] = &hostIndex{}
		}
	}
	for h := range s.hosts {
		if !keep[h] {
			delete(s.hosts, h)
		}
	}
	if s.running && !keep[s.crawling] && s.stop != nil {
		s.stop() // a host let go of (agent_search.hosts, features.agent_search off) is crawled no further, nor its index written
	}
	s.opts, s.every, s.scheme = o.withDefaults(), every, scheme
	if s.every <= 0 {
		s.every = 24 * time.Hour
	}
	if s.scheme == "" {
		s.scheme = "https"
	}
}

// Serves reports whether host offers search.
func (s *Service) Serves(host string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[host] != nil
}

func (s *Service) file(host string) string {
	return filepath.Join(s.Dir, strings.ReplaceAll(host, ":", "_")+".jsonl.gz")
}

// Run keeps the indexes: each minute it reads one another worker wrote,
// and crawls a host whose index is older than Every (or asked for).
func (s *Service) Run(ctx context.Context) {
	for {
		s.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

func (s *Service) tick(ctx context.Context) {
	s.mu.Lock()
	hosts := make([]string, 0, len(s.hosts))
	for h := range s.hosts {
		hosts = append(hosts, h)
	}
	s.mu.Unlock()
	sort.Strings(hosts)
	for _, h := range hosts {
		s.reload(h)
		if s.due(h) {
			s.crawl(ctx, h)
		}
	}
}

// reload reads a host's index when its file is newer than what is held.
func (s *Service) reload(host string) {
	st, err := os.Stat(s.file(host))
	if err != nil {
		return
	}
	s.mu.Lock()
	hi := s.hosts[host]
	fresh := hi != nil && st.ModTime().After(hi.loaded)
	s.mu.Unlock()
	if !fresh {
		return
	}
	chunks, err := Load(s.file(host))
	var ix *Index
	if err == nil {
		ix = Build(chunks)
	} else {
		s.logf("search index not read", "host", host, "err", err)
	}
	s.mu.Lock()
	if hi := s.hosts[host]; hi != nil {
		hi.loaded = st.ModTime() // read once, also when it does not read: not again each minute
		hi.loadErr = ""
		if err != nil {
			hi.loadErr = err.Error()
		} else {
			hi.ix = ix
		}
	}
	s.mu.Unlock()
}

// retry is how long a crawl that read nothing waits for the next.
const retry = time.Hour

// due says whether a host's index is to be built again: none yet, older
// than Every, or asked for; a crawl that read nothing is tried again
// after an hour (at most Every), not each minute.
func (s *Service) due(host string) bool {
	s.mu.Lock()
	hi := s.hosts[host]
	if hi == nil || s.running {
		s.mu.Unlock()
		return false
	}
	asked, tried, every := hi.asked, hi.tried, s.every
	s.mu.Unlock()
	if asked {
		return true
	}
	if !tried.IsZero() && time.Since(tried) < min(every, retry) {
		return false
	}
	st, err := os.Stat(s.file(host))
	return err != nil || time.Since(st.ModTime()) > every
}

// crawl builds a host's index: under its lock, as one worker of those on
// the data directory; another that holds it is crawling already.
func (s *Service) crawl(ctx context.Context, host string) {
	if err := os.MkdirAll(s.Dir, 0o750); err != nil {
		s.logf("search index not built", "host", host, "err", err)
		return
	}
	unlock, err := flock.TryLock(s.file(host)+".lock", 0)
	if err != nil {
		return // another worker crawls it
	}
	defer unlock()
	s.mu.Lock()
	hi := s.hosts[host]
	if hi == nil || s.running {
		s.mu.Unlock()
		return
	}
	asked := hi.asked
	hi.asked = false
	s.running, s.crawling = true, host
	ctx, cancel := context.WithCancel(ctx)
	s.stop = cancel
	o, scheme, every := s.opts, s.scheme, s.every
	s.mu.Unlock()
	if strings.HasSuffix(host, ".onion") {
		scheme = "http" // an onion service is reached without TLS
	}
	defer func() {
		cancel()
		s.mu.Lock()
		s.running, s.crawling, s.stop = false, "", nil
		s.mu.Unlock()
	}()
	// Another worker may have built it while this one waited.
	if st, err := os.Stat(s.file(host)); !asked && err == nil && time.Since(st.ModTime()) <= every {
		return
	}
	chunks, rep := Crawl(ctx, s.Get, scheme, host, o)
	s.mu.Lock()
	hi = s.hosts[host]
	if hi != nil {
		hi.report, hi.crawled = rep, time.Now()
		hi.tried = time.Time{}
		if rep.Pages == 0 && ctx.Err() == nil {
			hi.tried = hi.crawled // tried again after an hour, not each minute
		}
	}
	s.mu.Unlock()
	if ctx.Err() != nil || hi == nil {
		return // stopped, or the host let go of meanwhile: its index stays as it was
	}
	if rep.Pages == 0 {
		// Nothing read (the upstream down, everything disallowed): the
		// index there was stays.
		s.logf("search crawl read no page; the index stays as it was", "host", host, "fetched", rep.Fetched, "failed", rep.Failed)
		return
	}
	if err := Save(s.file(host), chunks); err != nil {
		s.logf("search index not saved", "host", host, "err", err)
		return
	}
	s.reload(host)
	if s.Log != nil {
		s.Log.Info("search index built", "host", host, "pages", rep.Pages, "chunks", rep.Chunks, "took", rep.Took)
	}
}

// Crawl asks for a host's index to be built again at the next tick.
func (s *Service) CrawlNow(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	hi := s.hosts[host]
	if hi == nil {
		return false
	}
	hi.asked = true
	return true
}

// Statuses are the hosts' searches.
func (s *Service) Statuses() []Status {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, 0, len(s.hosts))
	for h, hi := range s.hosts {
		st := Status{Host: h, Built: hi.loaded, Crawled: hi.crawled, Report: hi.report, Running: s.crawling == h, LoadError: hi.loadErr}
		if hi.ix != nil {
			st.Chunks = len(hi.ix.Chunks)
			seen := map[string]bool{}
			for _, c := range hi.ix.Chunks {
				seen[c.URL] = true
			}
			st.Pages = len(seen)
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func (s *Service) index(host string) *Index {
	s.mu.Lock()
	defer s.mu.Unlock()
	if hi := s.hosts[host]; hi != nil {
		return hi.ix
	}
	return nil
}

func (s *Service) logf(msg string, kv ...any) {
	if s.Log != nil {
		s.Log.Warn(msg, kv...)
	}
}

// Answer is a search's answer as JSON.
type Answer struct {
	Query   string `json:"query"`
	Results []Hit  `json:"results"`
}

// Serve answers a search of host: the query in ?q= (GET), or as the body
// of a QUERY or POST, plain text or {"q": "..."}. Without a query it says
// how to search. The answer is Markdown, or JSON when asked for it, of the
// pages allow lets the asker read (Index.SearchFor; nil: every one): the
// crawl read them as an anonymous visitor, and what the site's rules
// keep from this client (its network, its country, a challenge) must not
// reach it through a search.
func (s *Service) Serve(w http.ResponseWriter, r *http.Request, host string, allow func(page string) bool) {
	q := r.URL.Query().Get("q")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case "QUERY", http.MethodPost:
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
		if err != nil {
			http.Error(w, "the query is longer than a search takes", http.StatusRequestEntityTooLarge)
			return
		}
		mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mt == "application/json" {
			var in struct {
				Q string `json:"q"`
			}
			if err := json.Unmarshal(body, &in); err != nil {
				http.Error(w, "the body is not {\"q\": \"...\"}", http.StatusBadRequest)
				return
			}
			q = in.Q
		} else {
			q = string(body)
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, QUERY, POST")
		http.Error(w, "search with GET ?q=, or QUERY or POST", http.StatusMethodNotAllowed)
		return
	}
	q = strings.TrimSpace(q)
	asJSON := wantsJSON(r.Header.Get("Accept"))
	h := w.Header()
	h.Set("Vary", "Accept")
	h.Set("Cache-Control", "private, max-age=300")
	h.Set("X-Content-Type-Options", "nosniff")
	if q == "" {
		s.howTo(w, host, asJSON)
		return
	}
	ix := s.index(host)
	if ix == nil {
		h.Set("Retry-After", "3600")
		http.Error(w, "the search of this site is being built: try again later", http.StatusServiceUnavailable)
		return
	}
	n := MaxHits
	if v, err := strconv.Atoi(r.URL.Query().Get("n")); err == nil && v > 0 {
		n = min(v, MaxHits)
	}
	hits := ix.SearchFor(q, n, allow)
	if hits == nil {
		hits = []Hit{}
	}
	if asJSON {
		h.Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Answer{Query: q, Results: hits})
		return
	}
	h.Set("Content-Type", "text/markdown; charset=utf-8")
	io.WriteString(w, resultsMarkdown(q, hits))
}

// wantsJSON reports whether an Accept asks for JSON over Markdown.
func wantsJSON(accept string) bool {
	a := strings.ToLower(accept)
	return strings.Contains(a, "application/json") && !strings.Contains(a, "text/markdown")
}

// resultsMarkdown writes the hits as Markdown: each with its page and
// where on it, and its text.
func resultsMarkdown(q string, hits []Hit) string {
	var b strings.Builder
	b.WriteString(markdown.FrontMatter(markdown.Meta{}, [][2]any{{"query", q}, {"results", strconv.Itoa(len(hits))}}))
	if len(hits) == 0 {
		b.WriteString("\nNothing on this site matches.\n")
		return b.String()
	}
	for i, h := range hits {
		name := h.Title
		if h.Heading != "" {
			name = strings.TrimSpace(name + " › " + h.Heading)
		}
		if name == "" {
			name = h.URL
		}
		name = strings.NewReplacer("[", "(", "]", ")", "\n", " ").Replace(name)
		b.WriteString("\n## " + strconv.Itoa(i+1) + ". [" + name + "](" + h.URL + ")\n\n")
		b.WriteString(h.Text)
		b.WriteString("\n")
	}
	return b.String()
}

// howTo says how to search a host, to an agent that asked without a query.
func (s *Service) howTo(w http.ResponseWriter, host string, asJSON bool) {
	s.mu.Lock()
	scheme := s.scheme
	s.mu.Unlock()
	endpoint := scheme + "://" + host + Path + "?q={query}"
	if asJSON {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"endpoint": endpoint, "method": "GET",
			"instructions": "Search this site's content: GET with q, or QUERY or POST with the query as the body (plain text or {\"q\": \"...\"}). Answers are Markdown, or JSON with Accept: application/json; n= takes up to 10 results."})
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	io.WriteString(w, markdown.FrontMatter(markdown.Meta{Title: "Search " + host}, [][2]any{{"agent", [][2]string{{"endpoint", endpoint}, {"method", "GET"}}}})+
		"\nSearch this site's content: `GET "+Path+"?q=your+question`, or `QUERY`/`POST` with the query as the body (plain text, or `{\"q\": \"...\"}`).\n\n"+
		"Each result is a piece of a page, as Markdown, with its address, the best first. `Accept: application/json` answers JSON; `n=` takes up to 10 results.\n")
}

// Refresh reads the indexes other workers wrote, and crawls the hosts
// whose index is due, now: what Run does each minute.
func (s *Service) Refresh(ctx context.Context) { s.tick(ctx) }
