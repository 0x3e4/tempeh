package kernel

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestKernelDrop proves packets are really dropped: a client in a network
// namespace (10.99.0.2) talks to servers in the host namespace. Blocking it
// must cut off the protected port only, and deleting the table must restore
// access. Needs root, iproute2 and curl; enable with TEMPEH_NETNS_TEST=1.
func TestKernelDrop(t *testing.T) {
	if os.Getenv("TEMPEH_NETNS_TEST") != "1" {
		t.Skip("set TEMPEH_NETNS_TEST=1 (needs root, ip, curl)")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	exec.Command("ip", "netns", "del", "tempehtest").Run()
	exec.Command("ip", "link", "del", "tpth0").Run()
	run("ip", "netns", "add", "tempehtest")
	t.Cleanup(func() {
		exec.Command("ip", "netns", "del", "tempehtest").Run()
		exec.Command("ip", "link", "del", "tpth0").Run()
	})
	run("ip", "link", "add", "tpth0", "type", "veth", "peer", "name", "tpth1")
	run("ip", "link", "set", "tpth1", "netns", "tempehtest")
	run("ip", "addr", "add", "10.99.0.1/24", "dev", "tpth0")
	run("ip", "link", "set", "tpth0", "up")
	run("ip", "netns", "exec", "tempehtest", "ip", "addr", "add", "10.99.0.2/24", "dev", "tpth1")
	run("ip", "netns", "exec", "tempehtest", "ip", "link", "set", "tpth1", "up")

	serve := func(addr string) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })}
		go srv.Serve(ln)
		t.Cleanup(func() { srv.Close() })
	}
	serve("10.99.0.1:18555") // protected
	serve("10.99.0.1:18556") // not protected (think: SSH)

	reachable := func(port string) bool {
		err := exec.Command("ip", "netns", "exec", "tempehtest", "curl", "-s", "-o", "/dev/null",
			"--max-time", "1", "http://10.99.0.1:"+port+"/").Run()
		return err == nil
	}
	if !reachable("18555") || !reachable("18556") {
		t.Fatal("test network not working before blocking")
	}

	o := Options{Table: "tempeh_netns_test", Ports: []uint16{18555}}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	e := &Enforcer{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	e.init()
	ctx := context.Background()
	t.Cleanup(func() { e.runNFT(ctx, o.DeleteScript()) })
	script, _ := o.Script([]Entry{{pfx("10.99.0.2/32"), time.Now().Add(time.Minute)}}, time.Now(), true)
	if err := e.runNFT(ctx, script); err != nil {
		t.Fatal(err)
	}
	if reachable("18555") {
		t.Error("blocked client still reaches the protected port")
	}
	if !reachable("18556") {
		t.Error("blocking must not affect other ports")
	}

	// Unblocking (empty set) restores access without touching the chain.
	script, _ = o.Script(nil, time.Now(), false)
	if err := e.runNFT(ctx, script); err != nil {
		t.Fatal(err)
	}
	if !reachable("18555") {
		t.Error("client still blocked after the set was emptied")
	}

	// Short timeouts expire on their own, without the enforcer.
	script, _ = o.Script([]Entry{{pfx("10.99.0.2/32"), time.Now().Add(1500 * time.Millisecond)}}, time.Now(), false)
	e.runNFT(ctx, script)
	if reachable("18555") {
		t.Error("block not applied")
	}
	time.Sleep(2 * time.Second)
	if !reachable("18555") {
		t.Error("block did not expire by itself")
	}
}
