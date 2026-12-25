package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

const userAgent = "tempeh (+https://github.com/0x3e4/tempeh)"

// Source is a list of the addresses a bot operator says its bots use, in
// the format Google, Bing, OpenAI, Anthropic and Perplexity share:
// {"prefixes": [{"ipv4Prefix": "..."}, {"ipv6Prefix": "..."}]}.
type Source struct {
	URL  string   `yaml:"url" json:"url"`
	Bots []string `yaml:"bots" json:"bots"` // bot names as the classify package reports them
}

// DefaultSources are the lists the operators publish themselves.
var DefaultSources = []Source{
	{URL: "https://openai.com/gptbot.json", Bots: []string{"GPTBot"}},
	{URL: "https://openai.com/searchbot.json", Bots: []string{"OAI-SearchBot"}},
	{URL: "https://openai.com/chatgpt-user.json", Bots: []string{"ChatGPT-User"}},
	{URL: "https://claude.com/crawling/bots.json", Bots: []string{"ClaudeBot", "Claude-User", "Claude-SearchBot", "anthropic-ai"}},
	{URL: "https://www.perplexity.ai/perplexitybot.json", Bots: []string{"PerplexityBot"}},
	{URL: "https://www.perplexity.ai/perplexity-user.json", Bots: []string{"Perplexity-User"}},
	{URL: "https://index.commoncrawl.org/ccbot.json", Bots: []string{"CCBot"}},
	{URL: "https://duckduckgo.com/duckduckbot.json", Bots: []string{"DuckDuckBot"}},
	{URL: "https://developers.google.com/static/crawling/ipranges/common-crawlers.json", Bots: []string{"Googlebot"}},
	{URL: "https://www.bing.com/toolbox/bingbot.json", Bots: []string{"Bingbot"}},
	{URL: "https://search.developer.apple.com/applebot.json", Bots: []string{"Applebot", "Applebot-Extended"}},
	{URL: "https://duckduckgo.com/duckassistbot.json", Bots: []string{"DuckAssistBot"}},
	{URL: "https://api.ahrefs.com/v3/public/crawler-ip-ranges", Bots: []string{"AhrefsBot"}},
	{URL: "https://mistral.ai/mistralai-user-ips.json", Bots: []string{"MistralAI-User"}},
	// A page with the list in it, not a file of its own (parsePrefixes).
	{URL: "https://developer.amazon.com/amazonbot/ip-addresses/", Bots: []string{"Amazonbot"}},
}

// BuiltInRanges are addresses an operator documents on a page rather than
// in a list file, kept here and updated with tempeh's releases. They count
// whatever the sources are; only a match counts: without a list for the
// bot, an address outside them proves nothing.
var BuiltInRanges = map[string][]netip.Prefix{
	// Anthropic's outbound addresses (platform.claude.com/docs/en/api/ip-addresses):
	// what Claude fetches for a person, MCP tool calls included, comes from
	// them, and bots.json does not list them.
	"Claude-User": {netip.MustParsePrefix("160.79.104.0/21"), netip.MustParsePrefix("153.61.208.0/20")},
}

// Ranges answers "is this address one of this bot's?" from the published
// lists. It keeps the last good copy of each list in a cache file, so a
// restart can verify before the next download, and keeps an old copy when
// a download fails.
type Ranges struct {
	sources []Source
	cache   string
	client  *http.Client

	mu     sync.RWMutex
	lists  map[string]cachedList // by URL
	byBot  map[string][]netip.Prefix
	loaded time.Time
	failed []string // the last download's failures
}

type cachedList struct {
	Fetched  time.Time      `json:"fetched"`
	Prefixes []netip.Prefix `json:"prefixes"`
}

// NewRanges returns ranges for the sources; cacheFile may be "".
func NewRanges(sources []Source, cacheFile string) *Ranges {
	return &Ranges{sources: sources, cache: cacheFile, lists: map[string]cachedList{},
		client: &http.Client{Timeout: 30 * time.Second}}
}

// Contains reports whether addr is in the bot's published ranges. known is
// false when tempeh has no list for the bot (none configured, or none
// downloaded yet).
func (r *Ranges) Contains(bot string, addr netip.Addr) (ok, known bool) {
	addr = addr.Unmap()
	for _, p := range BuiltInRanges[bot] {
		if p.Contains(addr) {
			return true, true
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	ps, known := r.byBot[bot]
	for _, p := range ps {
		if p.Contains(addr) {
			return true, true
		}
	}
	return false, known
}

// listAge is how old a list may be to say that an address is not a bot's.
// tempeh downloads them twice a day (bots.ranges.refresh); one much older is
// one it cannot get, and the operator may have new addresses since.
const listAge = 7 * 24 * time.Hour

// Current reports whether tempeh has every list that names the bot (one at
// least), fresh enough that an address in none of them is not the bot's.
func (r *Ranges) Current(bot string, now time.Time) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	named := false
	for _, s := range r.sources {
		if slices.Contains(s.Bots, bot) {
			if l, ok := r.lists[s.URL]; !ok || now.Sub(l.Fetched) >= listAge {
				return false
			}
			named = true
		}
	}
	return named
}

// Status describes the lists for the admin API.
type Status struct {
	Sources int       `json:"sources"`
	Loaded  int       `json:"loaded"`
	Updated time.Time `json:"updated,omitzero"`
	// Failed are the lists the last download did not get, with why; a
	// list that failed keeps its previous copy.
	Failed []string `json:"failed,omitempty"`
}

// Status reports how many lists are loaded.
func (r *Ranges) Status() Status {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return Status{Sources: len(r.sources), Loaded: len(r.lists), Updated: r.loaded, Failed: r.failed}
}

// Load reads the cache file.
func (r *Ranges) Load() error {
	if r.cache == "" {
		return nil
	}
	data, err := os.ReadFile(r.cache)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	lists := map[string]cachedList{}
	if err := json.Unmarshal(data, &lists); err != nil {
		return fmt.Errorf("%s: %w", r.cache, err)
	}
	r.mu.Lock()
	for _, s := range r.sources {
		if l, ok := lists[s.URL]; ok {
			r.lists[s.URL] = l
		}
	}
	r.index()
	r.mu.Unlock()
	return nil
}

// Refresh downloads every list. A list that fails keeps its last copy.
func (r *Ranges) Refresh(ctx context.Context) error {
	var errs []error
	fresh := map[string]cachedList{}
	for _, s := range r.sources {
		ps, err := r.download(ctx, s.URL)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.URL, err))
			continue
		}
		fresh[s.URL] = cachedList{Fetched: time.Now().UTC(), Prefixes: ps}
	}
	r.mu.Lock()
	for u, l := range fresh {
		r.lists[u] = l
	}
	r.failed = r.failed[:0]
	for _, err := range errs {
		r.failed = append(r.failed, err.Error())
	}
	r.index()
	snapshot := make(map[string]cachedList, len(r.lists))
	for u, l := range r.lists {
		snapshot[u] = l
	}
	r.mu.Unlock()
	if r.cache != "" && len(fresh) > 0 {
		data, _ := json.Marshal(snapshot)
		if err := state.WriteFileAtomic(r.cache, data, 0o640); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Run refreshes the lists every interval until ctx ends.
func (r *Ranges) Run(ctx context.Context, every time.Duration, log *slog.Logger) {
	refresh := func() {
		if err := r.Refresh(ctx); err != nil && ctx.Err() == nil {
			log.Warn("bot address lists only partly updated; the previous copies stay in use", "err", err)
		}
		st := r.Status()
		log.Debug("bot address lists", "loaded", st.Loaded, "sources", st.Sources)
	}
	refresh()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			refresh()
		}
	}
}

// index rebuilds byBot; caller holds mu.
func (r *Ranges) index() {
	r.byBot = map[string][]netip.Prefix{}
	for _, s := range r.sources {
		l, ok := r.lists[s.URL]
		if !ok {
			continue
		}
		for _, b := range s.Bots {
			r.byBot[b] = append(r.byBot[b], l.Prefixes...)
		}
		if l.Fetched.After(r.loaded) {
			r.loaded = l.Fetched
		}
	}
}

func (r *Ranges) download(ctx context.Context, url string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return parsePrefixes(data)
}

// parsePrefixes collects every address prefix in a JSON document. Prefixes
// wider than /16 (IPv4) or /32 (IPv6) are dropped: no bot crawls from a
// network that size, and a broken or tampered list must not verify half
// the internet.
func parsePrefixes(data []byte) ([]netip.Prefix, error) {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		if doc = embeddedList(data); doc == nil {
			return nil, err
		}
	}
	var out []netip.Prefix
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, x := range v {
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		case string:
			p, err := netip.ParsePrefix(v)
			if err != nil {
				a, aerr := netip.ParseAddr(v)
				if aerr != nil {
					return
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-(p.Addr().BitLen()-p.Addr().Unmap().BitLen())).Masked()
			if p.Addr().Is4() && p.Bits() >= 16 || p.Addr().Is6() && p.Bits() >= 32 {
				out = append(out, p)
			}
		}
	}
	walk(doc)
	if len(out) == 0 {
		return nil, errors.New("no address prefixes in the list")
	}
	return out, nil
}

// embeddedList is the JSON list a web page shows (Amazon publishes its
// lists so): the object around its first "prefixes"; nil if there is none.
func embeddedList(page []byte) any {
	i := bytes.Index(page, []byte(`"prefixes"`))
	if i < 0 {
		return nil
	}
	j := bytes.LastIndexByte(page[:i], '{')
	if j < 0 {
		return nil
	}
	var doc any
	if json.NewDecoder(bytes.NewReader(page[j:])).Decode(&doc) != nil {
		return nil
	}
	return doc
}
