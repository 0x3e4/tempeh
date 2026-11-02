package sigma

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// DefaultArchive is the SigmaHQ repository at its newest commit.
const DefaultArchive = "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.tar.gz"

// ErrNotModified is returned by Download when the server says the archive
// has not changed since the ETag passed in.
var ErrNotModified = errors.New("archive not modified")

// Bounds on an archive, which a compromised source could make a bomb of:
// what it unpacks to, and what is kept of it. SigmaHQ unpacks to a small
// fraction of the first and keeps a few hundred rules.
const (
	maxArchiveBytes = 1 << 30
	maxKeptBytes    = 64 << 20
	maxKeptFiles    = 5000
)

// webRule recognises Sigma rules for HTTP traffic without parsing YAML.
var webRule = regexp.MustCompile(`(?m)^\s+category:\s*(webserver|proxy)\s*$`)

// Fetched describes a downloaded rule set.
type Fetched struct {
	Rules  int    // rule files written
	ETag   string // of the archive, for the next If-None-Match
	Digest string // over the files written: equal digests, equal rules
}

// Download fetches a SigmaHQ repository archive (.tar.gz) and writes its
// webserver and proxy rules, and the LICENSE, into dir. etag, if set, is
// sent as If-None-Match.
func Download(ctx context.Context, client *http.Client, url, etag, dir string) (*Fetched, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *neturl.Error
		if errors.As(err, &ue) { // without the URL: it may carry a key, and the error is shown
			return nil, fmt.Errorf("download: %s: %w", ue.Op, ue.Err)
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, ErrNotModified
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, err
	}

	f := &Fetched{ETag: resp.Header.Get("ETag")}
	files := map[string][]byte{}
	tr := tar.NewReader(io.LimitReader(gz, maxArchiveBytes))
	kept := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		// Strip the "sigma-master/" prefix.
		_, rel, ok := strings.Cut(h.Name, "/")
		if !ok || strings.Contains(rel, "..") {
			continue
		}
		keep := rel == "LICENSE" ||
			(strings.HasPrefix(rel, "rules") && strings.HasSuffix(rel, ".yml"))
		if !keep || h.Size > 1<<20 {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		if rel != "LICENSE" && !webRule.Match(data) {
			continue
		}
		if kept += len(data); kept > maxKeptBytes || len(files) >= maxKeptFiles {
			return nil, fmt.Errorf("archive keeps more than %d rules or %d MiB", maxKeptFiles, maxKeptBytes>>20)
		}
		files[rel] = data
	}
	names := make([]string, 0, len(files))
	for rel := range files {
		names = append(names, rel)
		if rel != "LICENSE" {
			f.Rules++
		}
	}
	if f.Rules == 0 {
		return nil, errors.New("archive contained no webserver/proxy rules")
	}
	sort.Strings(names)
	sum := sha256.New()
	for _, rel := range names {
		out := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(out, files[rel], 0o644); err != nil {
			return nil, err
		}
		fmt.Fprintf(sum, "%s\x00%d\x00", rel, len(files[rel]))
		sum.Write(files[rel])
	}
	f.Digest = hex.EncodeToString(sum.Sum(nil))
	return f, nil
}

// Merge adds the rules of a lower-priority report: a rule whose id r
// already loaded or skipped is left out silently, so a newer copy of a
// rule replaces every other one. If the newer copy failed to compile, an
// older one that works still runs.
func (r *Report) Merge(lower *Report) {
	seen := map[string]bool{}
	for _, x := range r.Loaded {
		seen[x.Meta().ID] = true
	}
	for _, is := range r.Skipped {
		if is.ID != "" {
			seen[is.ID] = true
		}
	}
	for _, x := range lower.Loaded {
		if !seen[x.Meta().ID] {
			r.Loaded = append(r.Loaded, x)
		}
	}
	for _, is := range lower.Skipped {
		if is.ID == "" || !seen[is.ID] {
			r.Skipped = append(r.Skipped, is)
		}
	}
	for _, is := range lower.Failed {
		if is.ID == "" || !seen[is.ID] {
			r.Failed = append(r.Failed, is)
		}
	}
}
