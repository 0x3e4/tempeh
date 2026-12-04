package edge

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"syscall"
	"testing"
	"time"
)

func TestUpstreamFailure(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{errNoServer, "no_server"},
		{fmt.Errorf("pool: %w", errNoServer), "no_server"},
		{&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, "connect"},
		{&url.Error{Op: "Get", URL: "http://upstream", Err: &net.OpError{Op: "dial", Err: errors.New("i/o timeout")}}, "connect"},
		{errResponseTimeout{time.Second}, "timeout"},
		{&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, "closed"},
		{fmt.Errorf("readLoop: %w", io.EOF), "closed"},
		{io.ErrUnexpectedEOF, "closed"},
		{tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, "tls"},
		{&tls.CertificateVerificationError{Err: errors.New("x509: certificate signed by unknown authority")}, "tls"},
		{&net.OpError{Op: "remote error", Err: tls.AlertError(40)}, "tls"},
		{errors.New("something else"), "other"},
	} {
		if got := upstreamFailure(c.err); got != c.want {
			t.Errorf("upstreamFailure(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// A connection opened for a request is timed, its TLS handshake too; one
// kept open from a request before has no times of its own.
func TestConnTimes(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	rt := srv.Client().Transport
	try := func() (bool, time.Duration, time.Duration) {
		t.Helper()
		var c connTimes
		tg := &target{}
		req, _ := http.NewRequest("GET", srv.URL, nil)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), c.trace(tg)))
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return c.got()
	}
	opened, connect, handshake := try()
	if !opened || connect <= 0 || handshake <= 0 {
		t.Errorf("first: opened %v, connect %v, tls %v", opened, connect, handshake)
	}
	if opened, connect, handshake := try(); opened || connect != 0 || handshake != 0 {
		t.Errorf("reused: opened %v, connect %v, tls %v", opened, connect, handshake)
	}
}

// The event of a forwarded request says what the upstream took, and the
// connection opened for the first one; one the upstream could not answer
// says why.
func TestUpstreamInEvent(t *testing.T) {
	h := newHarness(t, "")
	browser := map[string]string{"User-Agent": browserUA, "Accept-Language": "de"}
	_, ev := h.get("/heavy", browser) // the upstream works 30 ms on it
	if ev.Upstream.MS < 30 || ev.Upstream.Error != "" {
		t.Errorf("answered: %+v", ev.Upstream)
	}
	if !ev.Upstream.Opened || ev.Upstream.ConnectMS <= 0 || ev.Upstream.TLSMS != 0 {
		t.Errorf("first request, plain HTTP: %+v", ev.Upstream)
	}
	if o := Observation(&ev); o.UpstreamMS != ev.Upstream.MS || !o.UpstreamOpened {
		t.Errorf("observation %v %v", o.UpstreamMS, o.UpstreamOpened)
	}
	if _, ev = h.get("/page", browser); ev.Upstream.MS <= 0 || ev.Upstream.Opened {
		t.Errorf("second request, connection kept open: %+v", ev.Upstream)
	}
	h.upstream.Close()
	if _, ev = h.get("/page", browser); ev.Upstream.Error != "connect" || ev.Upstream.MS != 0 {
		t.Errorf("upstream gone: %+v (status %d)", ev.Upstream, ev.Request.Status)
	}
}
