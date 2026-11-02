package sigma

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An archive is bounded by what it keeps, however small it is packed.
func TestDownloadBounds(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	rule := "title: x\nid: %d\nlogsource:\n  category: webserver\ndetection: {sel: {cs-uri-query|contains: x}, condition: sel}\n"
	for i := range maxKeptFiles + 1 {
		data := fmt.Sprintf(rule, i)
		tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("sigma-master/rules/web/%d.yml", i), Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		tw.Write([]byte(data))
	}
	tw.Close()
	gz.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(buf.Bytes()) }))
	defer srv.Close()
	_, err := Download(context.Background(), srv.Client(), srv.URL, "", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("an archive of %d rules: %v", maxKeptFiles+1, err)
	}
}
