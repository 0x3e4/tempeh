package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// An admin's client proposes a new waiting-room event; it is written when
// the admin confirms it, as on the waiting rooms page. Never one that is
// there, never for a *.domain, never more inside or in a minute than the
// room lets, and never over another event of the host.
func TestMCPProposeRoomEvent(t *testing.T) {
	dir := t.TempDir()
	e := setupMCPWith(t, proposeYAML+"policies_dir: "+dir+"/policies\n"+
		"waiting_room:\n  active: 1000\n  new_per_minute: 0\n  hosts:\n    shop.example.com: {active: 300, new_per_minute: 60}\n")
	path := withConfigFile(t, e.env)

	day := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Hour)
	at := func(h int) string { return day.Add(time.Duration(h) * time.Hour).Format(time.RFC3339) }
	args := func(name, host string, from, to int, extra string) string {
		return `{"name":"` + name + `","host":"` + host + `","start":"` + at(from) + `","end":"` + at(to) + `","reason":"the launch"` + extra + `}`
	}

	_, opAccess, _ := e.signInTicked("ada", "ops", "tempeh:read tempeh:propose", "propose")
	if text, _, isErr := e.callTool(opAccess, "tempeh_propose_room_event", args("launch", "shop.example.com", 0, 2, "")); !isErr ||
		!strings.Contains(text, "admin role") {
		t.Fatalf("an operator's client: %s", text)
	}
	if text, _, isErr := e.callTool(opAccess, "tempeh_waiting_rooms", `{}`); isErr || !strings.Contains(text, `shop.example.com`) {
		t.Fatalf("reading them: %s", text)
	}

	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:propose", "propose")
	text, sc, isErr := e.callTool(access, "tempeh_propose_room_event", args("launch", "Shop.Example.com", 0, 2, `,"prequeue_minutes":30,"shuffle":true,"active":200,"queue":"random"`))
	if isErr {
		t.Fatalf("propose: %s", text)
	}
	launch, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	pr, _ := e.a.MCP.Proposal(launch)
	var kept RoomEvent
	if json.Unmarshal([]byte(pr.Value), &kept) != nil || kept.Host != "shop.example.com" || kept.Prequeue != "30m" || !kept.Shuffle || kept.Active != 200 || pr.Base != ruleNew {
		t.Fatalf("kept: %+v", pr)
	}
	fileLacks(t, path, "launch")

	for _, bad := range []struct{ args, why string }{
		{args("big", "shop.example.com", 0, 2, `,"active":301`), "at most the room's 300"},
		{args("big", "shop.example.com", 0, 2, `,"new_per_minute":61`), "at most the room's 60"},
		{args("big", "shop.example.com", 0, 2, `,"new_per_minute":-1`), "at least 1"},
		{args("big", "*.example.com", 0, 2, ""), "host:"},
		{args("big", "shop.example.com", 2, 1, ""), "end before start"},
		{args("big", "shop.example.com", -72, -60, ""), "in the past"},
		{args("big", "shop.example.com", 0, 200, ""), "7 days"},
		{args("big", "shop.example.com", 0, 2, `,"shuffle":true`), "needs a prequeue"},
		{args("big", "shop.example.com", 0, 2, `,"room":"nope"`), "nope"},
		{args("Big", "shop.example.com", 0, 2, ""), "lower-case"},
	} {
		if text, _, isErr := e.callTool(access, "tempeh_propose_room_event", bad.args); !isErr || !strings.Contains(text, bad.why) {
			t.Fatalf("%s: %s", bad.args, text)
		}
	}
	// Where the room has no bound of its own, any.
	if text, _, isErr := e.callTool(access, "tempeh_propose_room_event", args("blog", "blog.example.net", 0, 2, `,"active":900,"new_per_minute":5000`)); isErr {
		t.Fatalf("under every host's numbers: %s", text)
	}

	if code, page := e.decide(launch, "confirm", "carol", "admins", fromPage); code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	fileHas(t, path, "name: launch")
	if evs := e.a.Config().WaitingRoom.Events; len(evs) != 1 || evs[0].Name != "launch" || evs[0].Active != 200 || evs[0].Prequeue != 30*time.Minute {
		t.Fatalf("running: %+v", evs)
	}
	// A second of the same name, or one over it on the same host.
	if text, _, isErr := e.callTool(access, "tempeh_propose_room_event", args("launch", "shop.example.com", 5, 6, "")); !isErr || !strings.Contains(text, "there already") {
		t.Fatalf("the same name: %s", text)
	}
	if text, _, isErr := e.callTool(access, "tempeh_propose_room_event", args("sale", "shop.example.com", 1, 3, "")); !isErr || !strings.Contains(text, "at the same time") {
		t.Fatalf("over another: %s", text)
	}

	// The room's numbers go down between proposal and confirmation: the
	// event would let more in than the room now does.
	_, sc, _ = e.callTool(access, "tempeh_propose_room_event", args("drop", "shop.example.com", 10, 11, `,"active":250`))
	drop, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	if code := e.call("PUT", "/v1/rooms/settings", "admin", []byte(`{"host":"shop.example.com","active":100,"new_per_minute":60}`), nil); code != 200 {
		t.Fatalf("room settings: %d", code)
	}
	pr, _ = e.a.MCP.Proposal(drop)
	mw := &memWriter{h: http.Header{}}
	proposalKinds["room_event"].apply(e.a, mw, httptest.NewRequest("POST", "/api/mcp/proposals/"+drop+"/confirm", nil), pr)
	if mw.code != 409 || !strings.Contains(mw.buf.String(), "at most the room's 100") {
		t.Fatalf("applied over the room's numbers: %d %s", mw.code, mw.buf.String())
	}
	if code, page := e.decide(drop, "confirm", "carol", "admins", fromPage); code != 409 || !strings.Contains(page, "at most the room's 100") {
		t.Fatalf("confirmed over the room's numbers: %d %s", code, page)
	}
	fileLacks(t, path, "name: drop")
}

// An event of a *.domain over the host holds the room at its time: one of
// the host is not proposed over it. And a name tempeh.yaml holds, loaded or
// not yet, is never written over.
func TestMCPRoomEventBesideOthers(t *testing.T) {
	day := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Hour)
	at := func(h int) string { return day.Add(time.Duration(h) * time.Hour).Format(time.RFC3339) }
	dir := t.TempDir()
	e := setupMCPWith(t, proposeYAML+"policies_dir: "+dir+"/policies\n"+
		"waiting_room:\n  events:\n    - {name: wide, host: \"*.example.com\", start: \""+at(20)+"\", end: \""+at(22)+"\"}\n")
	path := withConfigFile(t, e.env)
	var sent [][]ConfigOp
	e.a.ShareConfig = func(ops []ConfigOp) { sent = append(sent, ops) }
	args := func(name, host string, from, to int) string {
		return `{"name":"` + name + `","host":"` + host + `","start":"` + at(from) + `","end":"` + at(to) + `","reason":"the launch"}`
	}
	_, access, _ := e.signInTicked("carol", "admins", "tempeh:read tempeh:propose", "propose")

	if text, _, isErr := e.callTool(access, "tempeh_propose_room_event", args("under", "shop.example.com", 21, 23)); !isErr ||
		!strings.Contains(text, "wide of *.example.com holds the room then") {
		t.Fatalf("over the domain's: %s", text)
	}
	var after string
	for _, ok := range []string{args("after", "shop.example.com", 22, 23), args("elsewhere", "shop.example.net", 21, 23)} {
		text, sc, isErr := e.callTool(access, "tempeh_propose_room_event", ok)
		if isErr {
			t.Fatalf("%s: %s", ok, text)
		}
		if after == "" {
			after, _ = sc["untrusted"].(map[string]any)["proposal"].(string)
		}
	}

	// ghost is written into tempeh.yaml by hand, not yet loaded: a proposal
	// of it passes, and its confirmation leaves the file's own alone.
	_, sc, isErr := e.callTool(access, "tempeh_propose_room_event", args("ghost", "shop.example.com", 30, 31))
	if isErr {
		t.Fatalf("propose: %v", sc)
	}
	ghost, _ := sc["untrusted"].(map[string]any)["proposal"].(string)
	b, _ := os.ReadFile(path)
	hand := strings.Replace(string(b), "  events:\n", "  events:\n    - {name: ghost, host: other.example.org, start: \""+at(40)+"\", end: \""+at(41)+"\"}\n", 1)
	if hand == string(b) {
		t.Fatalf("no events list in:\n%s", b)
	}
	if err := os.WriteFile(path, []byte(hand), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, page := e.decide(ghost, "confirm", "carol", "admins", fromPage); code != 409 || !strings.Contains(page, "has an event named ghost already") {
		t.Fatalf("over the file's own: %d %s", code, page)
	}
	fileHas(t, path, "other.example.org")
	if b, _ := os.ReadFile(path); strings.Count(string(b), "ghost") != 1 {
		t.Fatalf("written twice:\n%s", b)
	}
	// Refused here, so passed on to no other worker; one made is.
	if len(sent) != 0 {
		t.Fatalf("passed on: %+v", sent)
	}
	if code, page := e.decide(after, "confirm", "carol", "admins", fromPage); code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	if len(sent) != 1 || len(sent[0]) != 1 || sent[0][0].Named != "after" {
		t.Fatalf("not passed on: %+v", sent)
	}
}

// What a proposal holds is the event as tempeh writes it, and nothing
// else: past the tool, a value in the shared table is checked whole.
func TestProposedRoomEvent(t *testing.T) {
	e := setupMCPWith(t, proposeYAML)
	start := time.Now().Add(time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	end := time.Now().Add(3 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	good, _ := json.Marshal(RoomEvent{Name: "x", Host: "shop.example.com", Start: start, End: end})
	if _, err := e.a.proposedRoomEvent("x", string(good)); err != nil {
		t.Fatalf("a good one: %v", err)
	}
	pre := func(d string) string {
		v, _ := json.Marshal(RoomEvent{Name: "x", Host: "shop.example.com", Start: start, End: end, Prequeue: d})
		return string(v)
	}
	if _, err := e.a.proposedRoomEvent("x", pre("1h30m")); err != nil {
		t.Fatalf("a pre-queue: %v", err)
	}
	bad := map[string]string{
		"pre-queue unwritten": pre("90m"),
		"pre-queue in ns":     pre("5400000000000ns"),
		"pre-queue a half":    pre("0.5h"),
		"another name":        string(good),
		"unknown field":       strings.Replace(string(good), `{`, `{"always":true,`, 1),
		"not canonical":       strings.Replace(string(good), `,"host"`, ` ,"host"`, 1),
		"two values":          string(good) + string(good),
		"listed state":        strings.Replace(string(good), `}`, `,"state":"on"}`, 1),
		"host unwritten":      strings.Replace(string(good), "shop.example.com", "Shop.Example.com", 1),
		"no bound":            strings.Replace(string(good), `}`, `,"new_per_minute":-1}`, 1),
	}
	for why, v := range bad {
		name := "x"
		if why == "another name" {
			name = "y"
		}
		if _, err := e.a.proposedRoomEvent(name, v); err == nil {
			t.Errorf("%s passed: %s", why, v)
		}
	}
}
