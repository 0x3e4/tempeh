package edgepush

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// awsKey is an access key of AWS's, and of a temporary one the session token.
type awsKey struct{ id, secret, session string }

// keyOf reads a List's Token as ReadAWSCredentials writes it.
func keyOf(token string) awsKey {
	f := append(strings.Fields(token), "", "", "")
	return awsKey{id: f[0], secret: f[1], session: f[2]}
}

var (
	awsKeyIDForm   = regexp.MustCompile(`^A[KS]IA[A-Z0-9]{12,124}$`)
	awsSecretForm  = regexp.MustCompile(`^[A-Za-z0-9/+=]{30,128}$`)
	awsSessionForm = regexp.MustCompile(`^[A-Za-z0-9/+=_-]{16,}$`)
)

// ReadAWSCredentials reads the key out of a file as AWS's own tools keep it:
// the one of the profile called default, or of the only one there. It returns
// it as a List's Token. No error it gives names any of it.
func ReadAWSCredentials(text string) (token string, err error) {
	profiles, name := map[string]map[string]string{}, ""
	n := 0
	for line := range strings.Lines(strings.TrimPrefix(text, "\ufeff")) {
		n++
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && line[len(line)-1] == ']' {
			name = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return "", fmt.Errorf("line %d is neither [a profile] nor a setting = its value", n)
		}
		if profiles[name] == nil {
			profiles[name] = map[string]string{}
		}
		profiles[name][strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	p := profiles["default"]
	if p == nil && len(profiles) > 1 {
		return "", errors.New("several profiles, and none of them is [default]: leave the one for tempeh")
	}
	if p == nil {
		for _, only := range profiles {
			p = only
		}
	}
	k := awsKey{id: p["aws_access_key_id"], secret: p["aws_secret_access_key"], session: p["aws_session_token"]}
	if k.id == "" {
		for _, how := range []string{"role_arn", "credential_process", "sso_session", "sso_start_url", "web_identity_token_file"} {
			if p[how] != "" {
				return "", fmt.Errorf("%s: tempeh gets no key by itself: it takes aws_access_key_id and aws_secret_access_key", how)
			}
		}
	}
	switch {
	case !awsKeyIDForm.MatchString(k.id):
		return "", errors.New("aws_access_key_id is missing, or is not the id of an access key: AKIA or ASIA and 16 or more letters and digits")
	case !awsSecretForm.MatchString(k.secret):
		return "", errors.New("aws_secret_access_key is missing, or is not the secret of an access key")
	case k.session == "" && strings.HasPrefix(k.id, "ASIA"):
		return "", errors.New("aws_session_token is missing: a temporary key (ASIA) does not work without it")
	case k.session != "" && !awsSessionForm.MatchString(k.session):
		return "", errors.New("aws_session_token is not a session token")
	}
	return strings.TrimSpace(k.id + " " + k.secret + " " + k.session), nil
}

// signV4 signs r, a request with no query, and body as AWS wants it (Signature
// Version 4). Every header there is by then is signed, but for those a proxy
// may change on the way.
func signV4(r *http.Request, body []byte, k awsKey, region, service string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	r.Header.Set("X-Amz-Date", stamp)
	if k.session != "" {
		r.Header.Set("X-Amz-Security-Token", k.session)
	}
	values := map[string]string{"host": r.URL.Host}
	for name := range r.Header {
		switch name {
		case "Accept", "Authorization", "User-Agent":
		default:
			values[strings.ToLower(name)] = strings.Join(strings.Fields(r.Header.Get(name)), " ")
		}
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	slices.Sort(names)
	signed := strings.Join(names, ";")

	var c strings.Builder
	c.WriteString(r.Method + "\n" + r.URL.EscapedPath() + "\n\n")
	for _, name := range names {
		c.WriteString(name + ":" + values[name] + "\n")
	}
	c.WriteString("\n" + signed + "\n" + hexSum(body))

	scope := stamp[:8] + "/" + region + "/" + service + "/aws4_request"
	key := []byte("AWS4" + k.secret)
	for _, part := range strings.Split(scope, "/") {
		key = mac(key, part)
	}
	sum := mac(key, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hexSum([]byte(c.String())))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+k.id+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(sum))
}

func hexSum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}
