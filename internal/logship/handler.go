package logship

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// handler passes every record to the console handler and, if an output
// wants it, ships it.
type handler struct {
	base   slog.Handler
	s      *Shipper
	fields []Field // from WithAttrs, keys already prefixed with their group
	prefix string  // current group, "a.b."
	stream string
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.base.Enabled(ctx, l) || l >= h.s.minLevel
}

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	var err error
	if h.base.Enabled(ctx, r.Level) {
		err = h.base.Handle(ctx, r)
	}
	stream := h.stream
	if stream == "" {
		stream = StreamApp
	}
	var fields []Field
	r.Attrs(func(a slog.Attr) bool {
		if h.prefix == "" && a.Key == StreamKey {
			if s := a.Value.String(); s == StreamAudit || s == StreamApp {
				stream = s
			}
			return true
		}
		fields = appendAttr(fields, h.prefix, a)
		return true
	})
	if !h.s.wants(stream, r.Level) {
		return err
	}
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	all := make([]Field, 0, len(h.fields)+len(fields))
	h.s.ship(&Record{Time: t, Stream: stream, Level: r.Level, Message: r.Message,
		Fields: append(append(all, h.fields...), fields...)})
	return err
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	c := *h
	c.base = h.base.WithAttrs(attrs)
	c.fields = append([]Field(nil), h.fields...)
	for _, a := range attrs {
		if h.prefix == "" && a.Key == StreamKey {
			if s := a.Value.String(); s == StreamAudit || s == StreamApp {
				c.stream = s
			}
			continue
		}
		c.fields = appendAttr(c.fields, h.prefix, a)
	}
	return &c
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.base = h.base.WithGroup(name)
	c.prefix = h.prefix + name + "."
	return &c
}

// appendAttr flattens groups into dotted keys and converts values to the
// types records carry.
func appendAttr(fs []Field, prefix string, a slog.Attr) []Field {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p += a.Key + "."
		}
		for _, g := range v.Group() {
			fs = appendAttr(fs, p, g)
		}
		return fs
	}
	if a.Key == "" {
		return fs
	}
	var val any
	switch v.Kind() {
	case slog.KindString:
		val = v.String()
	case slog.KindInt64:
		val = v.Int64()
	case slog.KindUint64:
		val = v.Uint64()
	case slog.KindFloat64:
		val = v.Float64()
	case slog.KindBool:
		val = v.Bool()
	case slog.KindDuration:
		val = v.Duration().String()
	case slog.KindTime:
		val = v.Time().UTC().Format(time.RFC3339Nano)
	default:
		switch x := v.Any().(type) {
		case error:
			val = x.Error()
		case []string, map[string]string:
			val = x
		case fmt.Stringer:
			val = x.String()
		default:
			val = fmt.Sprint(x)
		}
	}
	return append(fs, Field{prefix + a.Key, val})
}
