package audit

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/logship"
)

// Handler sits in front of the logger's handler (the console and log
// shipping): every record on the audit stream gets who acted, what kind
// of record it is and how it ended (actor, actor_type, audit_kind,
// outcome), which the log systems receive with it, and goes to l when
// there is one. Every other record passes as it came.
func Handler(next slog.Handler, l *Log) slog.Handler {
	return &handler{next: next, log: l}
}

type handler struct {
	next  slog.Handler
	log   *Log
	attrs []slog.Attr // from WithAttrs, outside any group
	audit bool        // WithAttrs named the audit stream
	group bool        // inside WithGroup: audit records are never there
}

// Enabled lets every audit record through: the console's level and the
// outputs' do not decide what the audit file keeps. The stream is only
// known in Handle, so that is every Info record or more.
func (h *handler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l) || l >= slog.LevelInfo && !h.group
}

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	audit := h.audit
	if !h.group {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == logship.StreamKey && a.Value.String() == logship.StreamAudit {
				audit = true
				return false
			}
			return true
		})
	}
	if !audit {
		if h.next.Enabled(ctx, r.Level) {
			return h.next.Handle(ctx, r)
		}
		return nil
	}
	e := entryOf(r, h.attrs)
	h.log.Add(e)
	if !h.next.Enabled(ctx, r.Level) {
		return nil
	}
	given := map[string]bool{}
	for _, a := range h.attrs {
		given[a.Key] = true
	}
	r.Attrs(func(a slog.Attr) bool { given[a.Key] = true; return true })
	out := r.Clone()
	var add []slog.Attr
	for k, v := range map[string]string{"actor": e.Actor, "actor_type": e.ActorType, "audit_kind": e.Kind, "outcome": e.Outcome} {
		if !given[k] {
			add = append(add, slog.String(k, v))
		}
	}
	sortAttrs(add)
	out.AddAttrs(add...)
	return h.next.Handle(ctx, out)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	c := *h
	c.next = h.next.WithAttrs(attrs)
	if !h.group {
		c.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
		for _, a := range attrs {
			if a.Key == logship.StreamKey && a.Value.String() == logship.StreamAudit {
				c.audit = true
			}
		}
	}
	return &c
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.next = h.next.WithGroup(name)
	c.group = true
	return &c
}

func sortAttrs(a []slog.Attr) {
	order := map[string]int{"actor": 0, "actor_type": 1, "audit_kind": 2, "outcome": 3}
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && order[a[j].Key] < order[a[j-1].Key]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// entryOf makes the record an Entry: the route, status and peer in their
// own fields, the rest as they came, and who acted, its kind and its
// outcome worked out.
func entryOf(r slog.Record, with []slog.Attr) Entry {
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	e := Entry{Time: t.UTC(), Message: r.Message, Level: "info", Fields: map[string]any{}}
	if r.Level >= slog.LevelWarn {
		e.Level = "warning"
	}
	take := func(a slog.Attr) bool {
		switch a.Key {
		case logship.StreamKey:
		case "node":
			e.Node = a.Value.String()
		case "action":
			if e.Action == "" {
				e.Action = a.Value.String()
			} else {
				e.Fields["action"] = value(a.Value)
			}
		case "status":
			if n, ok := a.Value.Resolve().Any().(int64); ok && e.Status == 0 {
				e.Status = int(n)
			} else {
				e.Fields["status"] = value(a.Value)
			}
		case "remote":
			e.Remote = a.Value.String()
		default:
			e.Fields[a.Key] = value(a.Value)
		}
		return true
	}
	for _, a := range with {
		take(a)
	}
	r.Attrs(take)
	classify(&e, r.Level)
	if len(e.Fields) == 0 {
		e.Fields = nil
	}
	return e
}

// classify works out who acted, how it ended and what kind of record it
// is, where the record does not say so itself (actor_type, actor,
// outcome, audit_kind): a dashboard user, else an API token, else nobody
// known for a request that came with no token, else tempeh itself.
func classify(e *Entry, level slog.Level) {
	str := func(k string) string {
		s, _ := e.Fields[k].(string)
		return s
	}
	switch {
	case str("actor_type") != "":
		e.ActorType, e.Actor = str("actor_type"), str("actor")
		delete(e.Fields, "actor_type")
		delete(e.Fields, "actor")
	case str("user") != "":
		e.ActorType, e.Actor = ActorUser, str("user")
	case str("token") != "":
		e.ActorType, e.Actor = ActorToken, str("token")
	case e.Status == 401 || e.Remote != "":
		e.ActorType = ActorAnonymous
	default:
		e.ActorType = ActorSystem
	}
	if e.Actor == "" {
		e.Actor = map[string]string{ActorSystem: "tempeh", ActorAnonymous: "anonymous"}[e.ActorType]
	}
	switch o := str("outcome"); {
	case o != "":
		e.Outcome = o
		delete(e.Fields, "outcome")
	case e.Status == 401 || e.Status == 403:
		e.Outcome = OutcomeDenied
	case e.Status >= 400:
		e.Outcome = OutcomeFailure
	case e.Status == 0 && e.ActorType != ActorSystem && level >= slog.LevelWarn:
		e.Outcome = OutcomeFailure
	default:
		e.Outcome = OutcomeSuccess
	}
	switch k := str("audit_kind"); {
	case k != "":
		e.Kind = k
		delete(e.Fields, "audit_kind")
	case e.ActorType == ActorSystem:
		e.Kind = KindAutomatic
	case strings.HasPrefix(e.Message, "dashboard sign-in") || e.Action == "POST /auth/logout":
		e.Kind = KindSignIn
	case e.Outcome == OutcomeDenied:
		e.Kind = KindRefused
	default:
		e.Kind = KindChange
	}
}

// value is an attribute's value as JSON holds it.
func value(v slog.Value) any {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().UTC().Format(time.RFC3339Nano)
	case slog.KindGroup:
		m := map[string]any{}
		for _, a := range v.Group() {
			m[a.Key] = value(a.Value)
		}
		return m
	}
	switch x := v.Any().(type) {
	case error:
		return x.Error()
	case fmt.Stringer:
		return x.String()
	case []string, []int, []any, map[string]any, map[string]string:
		return x
	default:
		return fmt.Sprint(x)
	}
}
