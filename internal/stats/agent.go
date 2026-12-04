package stats

import (
	"mime"
	"strings"
)

// The keys of what a request's User-Agent claims, its protocol and the
// media type of its answer. The User-Agent is the client's to write: these
// say what it claims, never what it is, and every key is bounded, by a
// fixed set of names or by a cut, so a made-up value costs one counter of a
// top-N table at most.

// maxToken bounds the product name of a client that is no browser.
const maxToken = 40

// asciiLower lowers A to Z only, byte for byte: an index found in it
// holds in ua. strings.ToLower changes the length of some letters ("Ⱥ" has
// 2 bytes, "ⱥ" 3) and of invalid bytes, and an index of its result sliced
// the User-Agent past its end.
func asciiLower(ua string) string {
	b := []byte(ua)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Browser is the browser a User-Agent names ("Chrome", "Firefox"); for a
// client that is none, the product it names first ("curl",
// "python-requests", "Googlebot"); "none" without a User-Agent.
func Browser(ua string) string {
	if ua == "" {
		return "none"
	}
	l := asciiLower(ua)
	if !strings.HasPrefix(l, "mozilla/") {
		return token(ua)
	}
	switch {
	case strings.Contains(l, "edg/") || strings.Contains(l, "edga/") || strings.Contains(l, "edgios/"):
		return "Edge"
	case strings.Contains(l, "opr/") || strings.Contains(l, "opera"):
		return "Opera"
	case strings.Contains(l, "samsungbrowser/"):
		return "Samsung Internet"
	case strings.Contains(l, "yabrowser/"):
		return "Yandex Browser"
	case strings.Contains(l, "vivaldi/"):
		return "Vivaldi"
	case strings.Contains(l, "firefox/") || strings.Contains(l, "fxios/"):
		return "Firefox"
	case strings.Contains(l, "headlesschrome"):
		return "HeadlessChrome"
	case strings.Contains(l, "chrome/") || strings.Contains(l, "crios/") || strings.Contains(l, "chromium/"):
		return "Chrome"
	case strings.Contains(l, "safari/"):
		return "Safari"
	}
	// "Mozilla/5.0 (compatible; Googlebot/2.1; +http://...)": a crawler in
	// a browser's clothes, named after "compatible;".
	if i := strings.Index(l, "compatible;"); i >= 0 {
		if t := token(strings.TrimLeft(ua[i+len("compatible;"):], " ")); t != "other" {
			return t
		}
	}
	return "other"
}

// token is the product a User-Agent names first: up to the first "/",
// space, ";" or "(", only letters, digits, "-", "_" and "." of it, and
// cut; "other" when nothing is left.
func token(ua string) string {
	var b strings.Builder
	for _, c := range ua {
		if c == '/' || c == ' ' || c == ';' || c == '(' || b.Len() >= maxToken {
			break
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "other"
	}
	return b.String()
}

// OS is the operating system a User-Agent names ("Windows", "iOS"):
// "other" for one it does not, "none" without a User-Agent.
func OS(ua string) string {
	if ua == "" {
		return "none"
	}
	l := asciiLower(ua)
	switch {
	case strings.Contains(l, "windows phone"):
		return "Windows Phone"
	case strings.Contains(l, "windows"):
		return "Windows"
	case strings.Contains(l, "iphone") || strings.Contains(l, "ipod"):
		return "iOS"
	case strings.Contains(l, "ipad"):
		return "iPadOS"
	case strings.Contains(l, "cros "):
		return "ChromeOS"
	case strings.Contains(l, "android"):
		return "Android"
	case strings.Contains(l, "mac os x") || strings.Contains(l, "macintosh"):
		return "macOS"
	case strings.Contains(l, "freebsd") || strings.Contains(l, "openbsd") || strings.Contains(l, "netbsd"):
		return "BSD"
	case strings.Contains(l, "linux") || strings.Contains(l, "x11"):
		return "Linux"
	}
	return "other"
}

// Device is the kind of device a browser's User-Agent names: "mobile",
// "tablet" or "desktop"; "other" for a client that is no browser, or names
// none (a crawler); "none" without a User-Agent.
func Device(ua string) string {
	if ua == "" {
		return "none"
	}
	l := asciiLower(ua)
	if !strings.HasPrefix(l, "mozilla/") || strings.Contains(l, "bot") || strings.Contains(l, "crawler") || strings.Contains(l, "spider") {
		return "other"
	}
	android := strings.Contains(l, "android")
	switch {
	case strings.Contains(l, "ipad") || strings.Contains(l, "tablet") || android && !strings.Contains(l, "mobile"):
		return "tablet"
	case strings.Contains(l, "mobi") || strings.Contains(l, "iphone") || strings.Contains(l, "ipod") || android:
		return "mobile"
	case strings.Contains(l, "windows") || strings.Contains(l, "macintosh") || strings.Contains(l, "x11") || strings.Contains(l, "cros "):
		return "desktop"
	}
	return "other"
}

// userAgentKey is the User-Agent as its table counts it: "none" without
// one, control characters out (the cut is the caller's).
func userAgentKey(ua string) string {
	if ua == "" {
		return "none"
	}
	return strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, ua)
}

// ProtoName is a request's protocol as the tables name it: "HTTP/1.0",
// "HTTP/1.1", "HTTP/2" or "HTTP/3"; "other" for anything else.
func ProtoName(p string) string {
	switch p {
	case "":
		return ""
	case "HTTP/1.0", "HTTP/1.1":
		return p
	case "HTTP/2", "HTTP/2.0":
		return "HTTP/2"
	case "HTTP/3", "HTTP/3.0":
		return "HTTP/3"
	}
	return "other"
}

// kinds names the common media types as their files are known.
var kinds = map[string]string{
	"text/html": "html", "application/xhtml+xml": "html",
	"application/json": "json", "text/javascript": "js", "application/javascript": "js",
	"application/x-javascript": "js", "text/css": "css", "text/plain": "txt", "text/markdown": "markdown",
	"text/xml": "xml", "application/xml": "xml", "text/csv": "csv", "text/event-stream": "event-stream",
	"image/png": "png", "image/jpeg": "jpeg", "image/gif": "gif", "image/webp": "webp", "image/avif": "avif",
	"image/svg+xml": "svg", "image/x-icon": "ico", "image/vnd.microsoft.icon": "ico",
	"font/woff2": "woff2", "font/woff": "woff", "font/ttf": "ttf", "font/otf": "otf",
	"application/font-woff": "woff", "application/font-woff2": "woff2",
	"video/mp4": "mp4", "video/webm": "webm", "audio/mpeg": "mp3",
	"application/pdf": "pdf", "application/zip": "zip", "application/gzip": "gzip",
	"application/wasm": "wasm", "application/octet-stream": "binary",
	"application/x-www-form-urlencoded": "form", "application/grpc": "grpc",
}

// ContentKind is the kind of an answer by its Content-Type: "html",
// "json", "js", "png"; "empty" without one. Another media type is named by
// its subtype, a "+json" or "+xml" one by its suffix, and a type that does
// not parse is "other".
func ContentKind(ct string) string {
	if strings.TrimSpace(ct) == "" {
		return "empty"
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return "other"
	}
	if k, ok := kinds[mt]; ok {
		return k
	}
	_, sub, _ := strings.Cut(mt, "/")
	switch {
	case strings.HasSuffix(sub, "+json"):
		return "json"
	case strings.HasSuffix(sub, "+xml"):
		return "xml"
	}
	if t := token(sub); t != "other" && len(t) == len(sub) {
		return t
	}
	return "other"
}
