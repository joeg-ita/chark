package vulndb

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// A snapshot is signed with two algorithms, and both must verify: Ed25519, that a quantum
// computer would break, and ML-DSA-65, that is young.

const signContext = "chark vulndb snapshot v1"

// Keys of a snapshot, as written in their file.
type keyFile struct {
	Type    string `json:"type"` // private or public
	Ed25519 []byte `json:"ed25519"`
	MLDSA65 []byte `json:"mldsa65"`
}

const (
	privateKey = "chark-vulndb-private-key"
	publicKey  = "chark-vulndb-public-key"
)

// Signer signs snapshots.
type Signer struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

// Verifier checks the signature of a snapshot.
type Verifier struct {
	ed ed25519.PublicKey
	ml *mldsa.PublicKey
}

// GenerateKeys returns a new pair of keys, as the content of their files.
func GenerateKeys() (private, public []byte, err error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	ed := ed25519.NewKeyFromSeed(seed)
	if private, err = json.Marshal(keyFile{privateKey, seed, ml.Bytes()}); err != nil {
		return nil, nil, err
	}
	public, err = json.Marshal(keyFile{publicKey, ed.Public().(ed25519.PublicKey), ml.PublicKey().Bytes()})
	return private, public, err
}

func readKeys(b []byte, want string) (k keyFile, err error) {
	if err := json.Unmarshal(b, &k); err != nil {
		return k, errors.New("not a key made by chark-server vulndb keygen") // never the content
	}
	if k.Type != want {
		return k, fmt.Errorf("the file is not a %s", strings.ReplaceAll(strings.TrimPrefix(want, "chark-vulndb-"), "-", " "))
	}
	return k, nil
}

// NewSigner reads a private key.
func NewSigner(b []byte) (*Signer, error) {
	k, err := readKeys(b, privateKey)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), k.MLDSA65)
	if err != nil || len(k.Ed25519) != ed25519.SeedSize {
		return nil, errors.New("the private key is damaged")
	}
	return &Signer{ed25519.NewKeyFromSeed(k.Ed25519), ml}, nil
}

// NewVerifier reads a public key.
func NewVerifier(b []byte) (*Verifier, error) {
	k, err := readKeys(b, publicKey)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), k.MLDSA65)
	if err != nil || len(k.Ed25519) != ed25519.PublicKeySize {
		return nil, errors.New("the public key is damaged")
	}
	return &Verifier{k.Ed25519, ml}, nil
}

// ID names a public key, to compare it by eye.
func (v *Verifier) ID() string {
	h := sha256.New()
	h.Write(v.ed)
	h.Write(v.ml.Bytes())
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// message is what is signed: the digest of the file with what it is for.
func message(digest []byte) []byte {
	return []byte(signContext + "\nsha512:" + hex.EncodeToString(digest) + "\n")
}

type signature struct {
	Context string `json:"context"`
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

// Sign returns the content of the signature file for the SHA-512 of a snapshot.
func (s *Signer) Sign(digest []byte) ([]byte, error) {
	m := message(digest)
	ml, err := s.ml.Sign(nil, m, &mldsa.Options{Context: signContext})
	if err != nil {
		return nil, err
	}
	return json.Marshal(signature{signContext, base64.StdEncoding.EncodeToString(ed25519.Sign(s.ed, m)), base64.StdEncoding.EncodeToString(ml)})
}

// ErrSignature means that a snapshot is not what the owner of the key signed.
var ErrSignature = errors.New("the signature of the snapshot is not valid")

// Verify checks both signatures.
func (v *Verifier) Verify(digest, sig []byte) error {
	var s signature
	if err := json.Unmarshal(sig, &s); err != nil || s.Context != signContext {
		return fmt.Errorf("%w: not a signature of a snapshot", ErrSignature)
	}
	ed, err1 := base64.StdEncoding.DecodeString(s.Ed25519)
	ml, err2 := base64.StdEncoding.DecodeString(s.MLDSA65)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("%w: it is damaged", ErrSignature)
	}
	m := message(digest)
	if !ed25519.Verify(v.ed, m, ed) {
		return fmt.Errorf("%w (Ed25519)", ErrSignature)
	}
	if mldsa.Verify(v.ml, m, ml, &mldsa.Options{Context: signContext}) != nil {
		return fmt.Errorf("%w (ML-DSA-65)", ErrSignature)
	}
	return nil
}
