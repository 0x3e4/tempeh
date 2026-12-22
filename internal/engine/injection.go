package engine

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"unicode"

	"github.com/corazawaf/libinjection-go"
)

// Limits of what is read of a request's values for body.sqli, body.xss,
// req.sqli and req.xss: they bound the work a request can cause (some
// 15 ms for the worst values known, for a query and again for a body), since a compressed body of some hundred bytes
// can hold a buffer full of the values that cost the most.
const (
	maxInputValue = 4 << 10 // of one value; an attack behind that passes
	// MaxRawInput is how much of a value to collect while it is still
	// encoded, for maxInputValue decoded (\u0027 takes six bytes, %2527 five).
	MaxRawInput    = 6 * maxInputValue
	maxInputTotal  = 32 << 10 // of all values of a query, or of a body
	maxInputNames  = 8        // named per list; one is enough for a rule
	maxInputName   = 128      // bytes kept of a name, as of a field's
	unnamedInput   = "(unnamed)"
	noisySQLFinger = "sos" // see hasSQL
)

// Injections names the parameters or fields of a request whose values
// read as SQL that breaks out of a query, or as active HTML: a script, or
// what can carry one or restyle the page (style, iframe, svg, a doctype).
// Only names are kept, never a value. The zero value is ready.
type Injections struct {
	SQLi, XSS []string
	used      int
}

// Done says that no further value will be looked at.
func (j *Injections) Done() bool { return j.used >= maxInputTotal }

// Name checks a field's name, which a backend may put in a query or a
// page like its value.
func (j *Injections) Name(name string) {
	if name != "" && !j.Done() {
		j.used += 2 // the separators, so many tiny names and values count too
		j.check(name, name)
	}
}

// Value checks a value as its backend reads it.
func (j *Injections) Value(name, value string) {
	if value == "" || j.Done() {
		return
	}
	value = clip(value, maxInputValue)
	if j.Password(name) {
		j.used += len(value)
		return
	}
	j.check(name, value)
}

// Password tells whether name is a password's field, whose value is not
// looked at: a decision says nothing about anyone's password. Reading the
// name counts like reading a value, since a list has one name for all its
// values.
func (j *Injections) Password(name string) bool {
	if j.Done() {
		return true
	}
	name = clip(name, maxInputName)
	j.used += len(name) + 2
	return passwordName(name)
}

// Encoded checks a query parameter's or form field's value, decoded once
// as every backend does, and once more where that leaves escapes: some
// applications decode what they were given again.
func (j *Injections) Encoded(name, raw string) {
	if j.Done() {
		return
	}
	v := Decode(clip(raw, MaxRawInput))
	j.Value(name, v)
	if strings.Contains(v, "%") {
		if again := decode(v, false); again != v {
			j.Value(name, again)
		}
	}
}

func (j *Injections) check(name, value string) {
	value = clip(value, maxInputValue)
	j.used += len(value)
	if plainInput(value) {
		return
	}
	sql, html := inspectInput(value)
	if sql {
		j.SQLi = addInputName(j.SQLi, name)
	}
	if html {
		j.XSS = addInputName(j.XSS, name)
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func addInputName(l []string, name string) []string {
	if name = strings.ToValidUTF8(clip(name, maxInputName), ""); name == "" {
		name = unnamedInput
	}
	if len(l) < maxInputNames && !containsString(l, name) {
		l = append(l, name)
	}
	return l
}

// plainInput: letters, digits, "_" and "." alone are neither SQL that
// breaks out of anything nor HTML. Most values are that.
func plainInput(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

var inputPanic sync.Once

// inspectInput asks libinjection. Its parsers read what strangers send: a
// panic in one is no match, and logged once, without the value.
func inspectInput(v string) (sql, html bool) {
	defer func() {
		if p := recover(); p != nil {
			inputPanic.Do(func() {
				slog.Error("libinjection failed on a value; body.sqli, body.xss, req.sqli and req.xss may miss some", "err", fmt.Sprintf("%T", p))
			})
		}
	}()
	return hasSQL(v), libinjection.IsXSS(v)
}

// hasSQL leaves out the fingerprint of a string, an operator and a
// string: a third of the false hits on ordinary text and code (it's 5
// o'clock and I'm late). What it alone finds is short: '-', '=', x' = 'x.
func hasSQL(v string) bool {
	found, finger := libinjection.IsSQLi(v)
	return found && finger != noisySQLFinger
}

// passwordName tells a password's name in the languages of the sites we
// know of: a word in it (new_password, userPwd), a part of it (user[pass],
// pass1-text, mdp), or its end (dbpass).
func passwordName(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"passw", "passphrase", "passcode", "pwd", "kennwort", "contrase", "motdepasse", "mot_de_passe", "密码", "密碼", "パスワード"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	var b strings.Builder // the words of passConfirm apart, as those of pass_confirm
	lower := false
	for _, r := range name {
		if lower && unicode.IsUpper(r) {
			b.WriteByte(' ')
		}
		lower = !unicode.IsUpper(r)
		b.WriteRune(unicode.ToLower(r))
	}
	for _, part := range strings.FieldsFunc(b.String(), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		switch part = strings.TrimRight(part, "0123456789"); {
		case strings.HasSuffix(part, "pass") && part != "compass" && part != "bypass", part == "pw", part == "psw", part == "mdp", part == "senha":
			return true
		}
	}
	return false
}

// queryInjections checks the query's parameters.
func queryInjections(query string) Injections {
	var j Injections
	for _, pair := range strings.Split(query, "&") {
		name, v, _ := strings.Cut(pair, "=")
		name = Decode(clip(name, MaxRawInput))
		j.Name(name)
		j.Encoded(name, v)
		if j.Done() {
			break
		}
	}
	return j
}
