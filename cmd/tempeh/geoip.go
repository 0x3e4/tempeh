package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/0x3e4/tempeh/internal/geo"
)

func cmdGeoIP(args []string) error {
	if len(args) == 0 || args[0] != "sync" {
		return errors.New("usage: tempeh geoip sync [-dest file] [-asn-dest file] [-url URL]")
	}
	fs := flag.NewFlagSet("geoip sync", flag.ExitOnError)
	dest := fs.String("dest", "/data/dbip-country-lite.mmdb", "database file to write (replaced atomically)")
	asnDest := fs.String("asn-dest", "/data/dbip-asn-lite.mmdb", "network database to write; empty: none")
	src := fs.String("url", "", "download URL of a .mmdb or .mmdb.gz file (default: DB-IP's free country and network databases)")
	fs.Parse(args[1:])

	if err := geoipSync(*src, "country", *dest); err != nil {
		return err
	}
	if *src != "" || *asnDest == "" {
		return nil
	}
	return geoipSync("", "asn", *asnDest)
}

// geoipSync downloads a database: from src, or DB-IP's free one of kind.
func geoipSync(src, kind, dest string) error {
	urls := []string{src}
	if src == "" {
		urls = dbipURLs(kind, time.Now().UTC())
	}
	var err error
	for _, u := range urls {
		var info string
		if info, err = geoipDownload(u, dest); err == nil {
			fmt.Printf("wrote %s (%s)\n", dest, info)
			if src == "" {
				fmt.Println("IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0")
			}
			return nil
		}
		if !errors.Is(err, errNotPublished) {
			break
		}
	}
	return err
}

var errNotPublished = errors.New("not published (yet)")

// dbipURLs returns DB-IP's free database of kind (country or asn) for this
// month and the previous one: a month's file appears a little after the
// month starts.
func dbipURLs(kind string, now time.Time) []string {
	base := "https://download.db-ip.com/free/dbip-" + kind + "-lite-%s.mmdb.gz"
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	return []string{fmt.Sprintf(base, month.Format("2006-01")), fmt.Sprintf(base, month.AddDate(0, -1, 0).Format("2006-01"))}
}

// maxGeoIP bounds the download and the decompressed database (country
// databases are under 20 MB, city databases under 150 MB).
const maxGeoIP = 256 << 20

// geoipDownload fetches a database, checks that it is one and replaces dest
// with it in one rename, so a running tempeh never reads half a file.
func geoipDownload(url, dest string) (string, error) {
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return "", fmt.Errorf("download %s: %w", url, errNotPublished)
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}
	data, err := readLimited(resp.Body)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", url, err)
	}
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return "", err
		}
		if data, err = readLimited(gz); err != nil {
			return "", fmt.Errorf("decompress %s: %w", url, err)
		}
	}
	info, err := geo.Check(data)
	if err != nil {
		return "", fmt.Errorf("%s is not a MaxMind-format database: %w", url, err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(dest), ".geoip-*.mmdb")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name()) // a no-op after the rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return "", err
	}
	return info, os.Rename(tmp.Name(), dest)
}

func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxGeoIP+1))
	if err == nil && len(data) > maxGeoIP {
		err = fmt.Errorf("larger than %d MB", maxGeoIP>>20)
	}
	return data, err
}
