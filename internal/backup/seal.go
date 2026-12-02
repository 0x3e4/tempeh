package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

// An export may carry the secrets set on the dashboard, sealed with a
// passphrase: scrypt makes the key from it, AES-256-GCM seals them. Bound
// into the seal are the digest of the setup the archive holds, the
// snapshot they were sealed with and when: sealed secrets put into an
// archive of another setup do not open, and those put into another
// archive of the same setup still name where and when they were sealed.
// An archive has no signature: whoever can write it can rebuild its
// manifest, so the seal says what it is bound to, and show tells it.

// SecretsPath is where an export keeps its sealed secrets.
const SecretsPath = "secrets.enc"

// MinPassphrase is the fewest characters a passphrase may have.
const MinPassphrase = 12

// The cost of the key: 128 MiB and a fraction of a second, once per
// export or restore. Unseal takes no more than Seal makes, so a crafted
// archive cannot ask the gateway for more.
const (
	scryptN = 1 << 17
	scryptR = 8
	scryptP = 1
)

// sealed is the sealed secrets as an archive holds them.
type sealed struct {
	V     int       `json:"v"`
	KDF   string    `json:"kdf"` // scrypt
	N     int       `json:"n"`
	R     int       `json:"r"`
	P     int       `json:"p"`
	Of    string    `json:"of"` // the snapshot they were sealed with
	At    time.Time `json:"at"` // when
	Salt  []byte    `json:"salt"`
	Nonce []byte    `json:"nonce"`
	Data  []byte    `json:"data"` // AES-256-GCM, the tag at its end
}

// SealInfo is what a seal says of itself: the snapshot it was sealed with
// and when. Read without the passphrase it is what the archive claims;
// Unseal's is checked.
type SealInfo struct {
	Of string    `json:"of"`
	At time.Time `json:"at"`
}

// ErrPassphrase means the passphrase does not open the secrets (or they
// were changed, or belong to another setup).
var ErrPassphrase = errors.New("the passphrase does not open the secrets")

// CheckPassphrase says why a passphrase is too weak to seal with.
func CheckPassphrase(p string) error {
	if utf8.RuneCountInString(p) < MinPassphrase {
		return fmt.Errorf("a passphrase of %d characters at least", MinPassphrase)
	}
	return nil
}

// aad is what the seal is bound to.
func (s sealed) aad(digest string) []byte {
	return []byte("tempeh-backup-secrets-v1\x00" + digest + "\x00" + s.Of + "\x00" + s.At.UTC().Format(time.RFC3339Nano))
}

// Seal seals plain with passphrase, bound to the setup's digest and the
// snapshot of.
func Seal(plain []byte, passphrase, digest, of string) ([]byte, error) {
	if err := CheckPassphrase(passphrase); err != nil {
		return nil, err
	}
	s := sealed{V: 1, KDF: "scrypt", N: scryptN, R: scryptR, P: scryptP, Of: of, At: time.Now().UTC(), Salt: make([]byte, 16)}
	if _, err := rand.Read(s.Salt); err != nil {
		return nil, err
	}
	aead, err := s.aead(passphrase)
	if err != nil {
		return nil, err
	}
	s.Nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(s.Nonce); err != nil {
		return nil, err
	}
	s.Data = aead.Seal(nil, s.Nonce, plain, s.aad(digest))
	return json.Marshal(s)
}

// Info reads what a seal says of itself, without opening it.
func Info(data []byte) (SealInfo, error) {
	s, err := readSealed(data)
	if err != nil {
		return SealInfo{}, err
	}
	return SealInfo{Of: s.Of, At: s.At}, nil
}

func readSealed(data []byte) (sealed, error) {
	var s sealed
	if err := json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("the sealed secrets: %w", err)
	}
	if s.V != 1 || s.KDF != "scrypt" || s.N != scryptN || s.R != scryptR || s.P != scryptP || len(s.Salt) < 16 {
		return s, errors.New("the sealed secrets are not of a kind tempeh opens")
	}
	return s, nil
}

// Unseal opens what Seal sealed, with the same passphrase, in an archive
// of the same setup.
func Unseal(data []byte, passphrase, digest string) ([]byte, SealInfo, error) {
	s, err := readSealed(data)
	if err != nil {
		return nil, SealInfo{}, err
	}
	aead, err := s.aead(passphrase)
	if err != nil {
		return nil, SealInfo{}, err
	}
	if len(s.Nonce) != aead.NonceSize() {
		return nil, SealInfo{}, errors.New("the sealed secrets are not of a kind tempeh opens")
	}
	plain, err := aead.Open(nil, s.Nonce, s.Data, s.aad(digest))
	if err != nil {
		return nil, SealInfo{}, ErrPassphrase
	}
	return plain, SealInfo{Of: s.Of, At: s.At}, nil
}

func (s sealed) aead(passphrase string) (cipher.AEAD, error) {
	key, err := scrypt.Key([]byte(passphrase), s.Salt, s.N, s.R, s.P, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
