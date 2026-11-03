package explain

import "testing"

// What a client sent cannot steer the terminal, nor make one text read as
// another: a path with a right-to-left override shows its escape instead.
func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"/admin":                        "/admin",
		"/a\x1b[2Jb":                    `/a\x1b[2Jb`,
		"/x\u202egnp.exe":               `/x\u202egnp.exe`,
		"bot\u200bname":                 `bot\u200bname`,
		"\u2066rtl\u2069":               `\u2066rtl\u2069`,
		"so\u00adft":                    `so\u00adft`,
		"line\u2028break":               `line\u2028break`,
		"\ufeffbom":                     `\ufeffbom`,
		"bad\xffutf8":                   "bad\ufffdutf8",
		"Gr\u00fc\u00dfe, \u65e5\u672c": "Gr\u00fc\u00dfe, \u65e5\u672c", // text in any script stays as it is
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}
