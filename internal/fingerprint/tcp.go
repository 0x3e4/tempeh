package fingerprint

import (
	"strconv"
	"strings"
)

// SYN is what a client's TCP SYN tells about its operating system: every
// stack sets a typical initial TTL, window and order of TCP options, and a
// User-Agent copied into a script on a Linux server doesn't change them.
type SYN struct {
	TTL        int    // as it arrived
	InitialTTL int    // the TTL the client most likely started with: 32, 64, 128 or 255
	Window     int    // the receive window
	Options    []byte // option kinds in order, up to the first end-of-list
	MSS        int    // -1 without the option
	WScale     int    // -1 without the option
}

// TCP option kinds.
const (
	optEOL    = 0
	optNOP    = 1
	optMSS    = 2
	optWScale = 3
	optSACKOK = 4
	optTS     = 8
)

// ParseSYN reads the IP and TCP headers of a SYN as Linux saves them
// (TCP_SAVED_SYN). It returns nil for anything else.
func ParseSYN(b []byte) *SYN {
	if len(b) < 1 {
		return nil
	}
	s := &SYN{MSS: -1, WScale: -1}
	var tcp []byte
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl+20 || b[9] != 6 {
			return nil
		}
		s.TTL, tcp = int(b[8]), b[ihl:]
	case 6:
		if len(b) < 40+20 || b[6] != 6 { // extension headers: not in a SYN we can read
			return nil
		}
		s.TTL, tcp = int(b[7]), b[40:]
	default:
		return nil
	}
	off := int(tcp[12]>>4) * 4
	if off < 20 || len(tcp) < off || tcp[13]&0x02 == 0 {
		return nil
	}
	s.Window = int(tcp[14])<<8 | int(tcp[15])
	for _, t := range []int{32, 64, 128, 255} {
		if s.TTL <= t {
			s.InitialTTL = t
			break
		}
	}
	opts := tcp[20:off]
	for i := 0; i < len(opts); {
		kind := opts[i]
		s.Options = append(s.Options, kind)
		if kind == optEOL {
			break
		}
		if kind == optNOP {
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 || i+int(opts[i+1]) > len(opts) {
			break // malformed: keep what was read
		}
		n := int(opts[i+1])
		switch {
		case kind == optMSS && n == 4:
			s.MSS = int(opts[i+2])<<8 | int(opts[i+3])
		case kind == optWScale && n == 3:
			s.WScale = int(opts[i+2])
		}
		i += n
	}
	return s
}

// Fingerprint is the SYN in one line: initial TTL, window, option kinds,
// MSS and window scale, e.g. "64_64240_2-4-8-1-3_1460_7". The MSS depends
// on the path (a VPN or PPPoE lowers it) and the window on the stack's
// tuning; the option order is what tells stacks apart.
func (s *SYN) Fingerprint() string {
	kinds := make([]string, len(s.Options))
	for i, k := range s.Options {
		kinds[i] = strconv.Itoa(int(k))
	}
	opt := func(v int) string {
		if v < 0 {
			return ""
		}
		return strconv.Itoa(v)
	}
	return strconv.Itoa(s.InitialTTL) + "_" + strconv.Itoa(s.Window) + "_" + strings.Join(kinds, "-") + "_" + opt(s.MSS) + "_" + opt(s.WScale)
}

// OS guesses the operating system family from the TTL and the option
// order of the common stacks: "linux" (Android and ChromeOS too),
// "windows" or "darwin" (macOS, iOS, iPadOS); "" if it is none of them.
func (s *SYN) OS() string {
	kinds := string(s.Options)
	switch {
	case s.InitialTTL == 64 && kinds == "\x02\x04\x08\x01\x03":
		return "linux" // MSS, SACK permitted, timestamps, NOP, window scale
	case s.InitialTTL == 64 && strings.HasPrefix(kinds, "\x02\x01\x03\x01\x01\x08\x04"):
		return "darwin" // MSS, NOP, window scale, NOP, NOP, timestamps, SACK permitted, end
	case s.InitialTTL == 128 && strings.HasPrefix(kinds, "\x02\x01\x03\x01\x01\x04"):
		return "windows" // MSS, NOP, window scale, NOP, NOP, SACK permitted
	}
	return ""
}
