package sitestyle

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// The color schemes a value can be read for.
const (
	ctxBase  = iota // what the site shows without asking
	ctxLight        // under prefers-color-scheme: light, or a light class
	ctxDark         // under prefers-color-scheme: dark, or a dark class
	nCtx
)

// color is a parsed CSS color, channels 0 to 1.
type color struct{ r, g, b, a float64 }

func (c color) hex() string {
	ch := func(v float64) int { return int(math.Round(math.Max(0, math.Min(1, v)) * 255)) }
	return fmt.Sprintf("#%02x%02x%02x", ch(c.r), ch(c.g), ch(c.b))
}

// over is c on an opaque bg.
func (c color) over(bg color) color {
	return color{c.r*c.a + bg.r*(1-c.a), c.g*c.a + bg.g*(1-c.a), c.b*c.a + bg.b*(1-c.a), 1}
}

var (
	white   = color{1, 1, 1, 1}
	nearBlk = color{0.07, 0.07, 0.07, 1}
)

// parseColor reads the first color in a CSS value (a background shorthand
// holds more than one), for scheme (light-dark() picks by it). Colors
// mostly transparent are none: what shows through is not known. A
// translucent one is put on white, or near-black in the dark scheme.
func parseColor(v string, scheme int) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "!important")))
	if v == "" || len(v) > 500 {
		return "", false
	}
	if m := bareHSL.FindStringSubmatch(v); m != nil { // "222 47% 11%": hsl(var(--x)) apart
		v = "hsl(" + v + ")"
	}
	for _, tok := range splitTop(v, " ,/") {
		c, ok := oneColor(tok, scheme)
		if !ok {
			continue
		}
		if c.a < 0.5 {
			return "", false
		}
		if c.a < 1 {
			bg := white
			if scheme == ctxDark {
				bg = nearBlk
			}
			c = c.over(bg)
		}
		return c.hex(), true
	}
	return "", false
}

var bareHSL = regexp.MustCompile(`^-?[\d.]+(?:deg)?\s+[\d.]+%\s+[\d.]+%$`)

func oneColor(s string, scheme int) (color, bool) {
	switch {
	case strings.HasPrefix(s, "#"):
		return hexColor(s[1:])
	case named[s] != "":
		return hexColor(named[s])
	}
	name, args, ok := fn(s)
	if !ok {
		return color{}, false
	}
	switch name {
	case "rgb", "rgba":
		return rgbFn(args)
	case "hsl", "hsla":
		return hslFn(args)
	case "oklch":
		return oklchFn(args)
	case "oklab":
		return oklabFn(args)
	case "light-dark":
		parts := splitTop(args, ",")
		if len(parts) != 2 {
			return color{}, false
		}
		p := parts[0]
		if scheme == ctxDark {
			p = parts[1]
		}
		return oneColor(strings.TrimSpace(p), scheme)
	}
	return color{}, false
}

// fn splits "name(args)".
func fn(s string) (name, args string, ok bool) {
	i := strings.IndexByte(s, '(')
	if i <= 0 || !strings.HasSuffix(s, ")") {
		return "", "", false
	}
	return s[:i], s[i+1 : len(s)-1], true
}

func hexColor(h string) (color, bool) {
	for _, r := range h {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return color{}, false
		}
	}
	switch len(h) {
	case 3, 4:
		var b strings.Builder
		for _, r := range h {
			b.WriteRune(r)
			b.WriteRune(r)
		}
		h = b.String()
	case 6, 8:
	default:
		return color{}, false
	}
	n, _ := strconv.ParseUint(h[:6], 16, 32)
	c := color{float64(n>>16&0xff) / 255, float64(n>>8&0xff) / 255, float64(n&0xff) / 255, 1}
	if len(h) == 8 {
		a, _ := strconv.ParseUint(h[6:], 16, 8)
		c.a = float64(a) / 255
	}
	return c, true
}

// numbers reads a color function's arguments, modern (space and slash)
// or legacy (commas): the channels, and alpha (1 without).
func numbers(args string) (ch []string, alpha float64, ok bool) {
	parts := splitTop(strings.ReplaceAll(args, "/", " / "), " ,")
	alpha = 1
	for i, p := range parts {
		if p == "/" {
			if i+1 >= len(parts) {
				return nil, 0, false
			}
			a, ok := num(parts[i+1], 1)
			if !ok {
				return nil, 0, false
			}
			alpha = a
			break
		}
		ch = append(ch, p)
	}
	if len(ch) == 4 { // rgba(r, g, b, a)
		a, ok := num(ch[3], 1)
		if !ok {
			return nil, 0, false
		}
		ch, alpha = ch[:3], a
	}
	return ch, math.Max(0, math.Min(1, alpha)), len(ch) == 3
}

// num reads a number, or a percentage of full.
func num(s string, full float64) (float64, bool) {
	if s == "none" {
		return 0, true
	}
	pct := strings.HasSuffix(s, "%")
	f, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	if pct {
		return f / 100 * full, true
	}
	return f, true
}

// hue reads an angle in degrees.
func hue(s string) (float64, bool) {
	mul := 1.0
	switch {
	case strings.HasSuffix(s, "deg"):
		s = strings.TrimSuffix(s, "deg")
	case strings.HasSuffix(s, "grad"):
		s, mul = strings.TrimSuffix(s, "grad"), 0.9
	case strings.HasSuffix(s, "rad"):
		s, mul = strings.TrimSuffix(s, "rad"), 180/math.Pi
	case strings.HasSuffix(s, "turn"):
		s, mul = strings.TrimSuffix(s, "turn"), 360
	}
	f, ok := num(s, 1)
	return f * mul, ok
}

func rgbFn(args string) (color, bool) {
	ch, a, ok := numbers(args)
	if !ok {
		return color{}, false
	}
	var v [3]float64
	for i, s := range ch {
		f, ok := num(s, 255)
		if !ok {
			return color{}, false
		}
		v[i] = math.Max(0, math.Min(255, f)) / 255
	}
	return color{v[0], v[1], v[2], a}, true
}

func hslFn(args string) (color, bool) {
	ch, a, ok := numbers(args)
	if !ok {
		return color{}, false
	}
	h, ok1 := hue(ch[0])
	s, ok2 := num(ch[1], 100)
	l, ok3 := num(ch[2], 100)
	if !ok1 || !ok2 || !ok3 {
		return color{}, false
	}
	s, l = math.Max(0, math.Min(1, s/100)), math.Max(0, math.Min(1, l/100))
	h = math.Mod(math.Mod(h, 360)+360, 360)
	f := func(n float64) float64 {
		k := math.Mod(n+h/30, 12)
		return l - s*math.Min(l, 1-l)*math.Max(-1, math.Min(k-3, math.Min(9-k, 1)))
	}
	return color{f(0), f(8), f(4), a}, true
}

func oklchFn(args string) (color, bool) {
	ch, a, ok := numbers(args)
	if !ok {
		return color{}, false
	}
	l, ok1 := num(ch[0], 1)
	c, ok2 := num(ch[1], 0.4)
	h, ok3 := hue(ch[2])
	if !ok1 || !ok2 || !ok3 {
		return color{}, false
	}
	r := h * math.Pi / 180
	return oklab(l, c*math.Cos(r), c*math.Sin(r), a), true
}

func oklabFn(args string) (color, bool) {
	ch, a, ok := numbers(args)
	if !ok {
		return color{}, false
	}
	l, ok1 := num(ch[0], 1)
	x, ok2 := num(ch[1], 0.4)
	y, ok3 := num(ch[2], 0.4)
	if !ok1 || !ok2 || !ok3 {
		return color{}, false
	}
	return oklab(l, x, y, a), true
}

// oklab converts OKLab to sRGB, clipped to its gamut.
func oklab(l, a, b, alpha float64) color {
	l_ := l + 0.3963377774*a + 0.2158037573*b
	m_ := l - 0.1055613458*a - 0.0638541728*b
	s_ := l - 0.0894841775*a - 1.2914855480*b
	L, M, S := l_*l_*l_, m_*m_*m_, s_*s_*s_
	gamma := func(v float64) float64 {
		if v <= 0.0031308 {
			return 12.92 * v
		}
		return 1.055*math.Pow(v, 1/2.4) - 0.055
	}
	return color{
		gamma(+4.0767416621*L - 3.3077115913*M + 0.2309699292*S),
		gamma(-1.2684380046*L + 2.6097574011*M - 0.3413193965*S),
		gamma(-0.0041960863*L - 0.7034186147*M + 1.7076147010*S),
		alpha,
	}
}

// splitTop splits s at any of seps outside parentheses and quotes,
// dropping empty parts.
func splitTop(s, seps string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth = max(0, depth-1)
		case depth == 0 && strings.IndexByte(seps, c) >= 0:
			if p := strings.TrimSpace(s[start:i]); p != "" {
				out = append(out, p)
			}
			start = i + 1
		}
	}
	if p := strings.TrimSpace(s[start:]); p != "" {
		out = append(out, p)
	}
	return out
}

// named are the CSS color names most sites use.
var named = map[string]string{
	"black": "000", "white": "fff", "red": "f00", "green": "008000", "blue": "00f", "yellow": "ff0",
	"orange": "ffa500", "purple": "800080", "gray": "808080", "grey": "808080", "silver": "c0c0c0",
	"navy": "000080", "teal": "008080", "maroon": "800000", "olive": "808000", "lime": "0f0", "aqua": "0ff",
	"fuchsia": "f0f", "whitesmoke": "f5f5f5", "ghostwhite": "f8f8ff", "snow": "fffafa", "ivory": "fffff0",
	"darkgray": "a9a9a9", "darkgrey": "a9a9a9", "dimgray": "696969", "dimgrey": "696969", "lightgray": "d3d3d3",
	"lightgrey": "d3d3d3", "gainsboro": "dcdcdc", "darkslategray": "2f4f4f", "darkslategrey": "2f4f4f",
	"slategray": "708090", "royalblue": "4169e1", "steelblue": "4682b4", "dodgerblue": "1e90ff",
	"darkblue": "00008b", "midnightblue": "191970", "crimson": "dc143c", "firebrick": "b22222",
	"darkred": "8b0000", "tomato": "ff6347", "coral": "ff7f50", "darkorange": "ff8c00", "gold": "ffd700",
	"darkgreen": "006400", "forestgreen": "228b22", "seagreen": "2e8b57", "indigo": "4b0082",
	"rebeccapurple": "663399", "darkviolet": "9400d3", "hotpink": "ff69b4", "deeppink": "ff1493",
	"beige": "f5f5dc", "linen": "faf0e6", "floralwhite": "fffaf0", "aliceblue": "f0f8ff", "azure": "f0ffff",
	"mintcream": "f5fffa", "honeydew": "f0fff0", "seashell": "fff5ee", "oldlace": "fdf5e6",
}
