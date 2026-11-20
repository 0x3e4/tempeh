package logship

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// gelfEncoder renders GELF 1.1 messages for Graylog (and anything else that
// speaks GELF: Logstash, Fluent Bit, Vector, OpenSearch Data Prepper).
type gelfEncoder struct {
	host string
}

func newGELFEncoder(o *Output) *gelfEncoder {
	host := o.Hostname
	if host == "" {
		host, _ = os.Hostname()
	}
	return &gelfEncoder{host: host}
}

func (e *gelfEncoder) encode(r *Record) []byte {
	b := []byte(`{"version":"1.1","host":`)
	b = appendValue(b, e.host)
	b = append(b, `,"short_message":`...)
	b = appendValue(b, r.Message)
	if r.Full != "" {
		b = append(b, `,"full_message":`...)
		b = appendValue(b, r.Full)
	}
	b = fmt.Appendf(b, `,"timestamp":%.6f,"level":%d,"_app":"tempeh","_stream":`,
		float64(r.Time.UnixMicro())/1e6, severity(r.Level))
	b = appendValue(b, r.Stream)
	b = append(b, `,"_level_name":`...)
	b = appendValue(b, levelName(r.Level))
	for _, f := range r.Fields {
		b = append(b, ',')
		b = appendValue(b, gelfKey(f.Key))
		b = append(b, ':')
		b = appendValue(b, gelfValue(f.Value))
	}
	return append(b, '}')
}

// gelfKey: additional fields start with "_", use [\w.-] only, and "_id" is
// reserved.
func gelfKey(k string) string {
	k = strings.Map(func(r rune) rune {
		if r == '_' || r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, k)
	if k == "id" {
		k = "id_"
	}
	return "_" + k
}

// gelfValue: GELF fields are strings or numbers.
func gelfValue(v any) any {
	switch x := v.(type) {
	case string, int, int64, uint64, float64:
		return x
	case json.Number:
		return x // a number, written as it is (3.0 stays a float)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case []string:
		return strings.Join(x, ",")
	case []int64:
		parts := make([]string, len(x))
		for i, n := range x {
			parts[i] = strconv.FormatInt(n, 10)
		}
		return strings.Join(parts, ",")
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(b)
	}
}

// gelfPackets compresses a message and splits it into GELF UDP chunks:
// 0x1e 0x0f, an 8-byte message id, sequence number and count, then data.
// At most 128 chunks are allowed; bigger messages are dropped.
func gelfPackets(msg []byte, compress string, chunkSize int) ([][]byte, error) {
	var buf bytes.Buffer
	switch compress {
	case "gzip":
		w := gzip.NewWriter(&buf)
		w.Write(msg)
		w.Close()
		msg = buf.Bytes()
	case "zlib":
		w := zlib.NewWriter(&buf)
		w.Write(msg)
		w.Close()
		msg = buf.Bytes()
	}
	if len(msg) <= chunkSize {
		return [][]byte{msg}, nil
	}
	data := chunkSize - 12
	n := (len(msg) + data - 1) / data
	if n > 128 {
		return nil, fmt.Errorf("message too large for GELF UDP (%d bytes)", len(msg))
	}
	id := make([]byte, 8)
	rand.Read(id)
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		part := msg[i*data : min((i+1)*data, len(msg))]
		p := make([]byte, 0, 12+len(part))
		p = append(p, 0x1e, 0x0f)
		p = append(p, id...)
		p = append(p, byte(i), byte(n))
		out = append(out, append(p, part...))
	}
	return out, nil
}
