package authn

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

var cheap = Params{Memory: 64, Time: 1, Threads: 1}

func TestPasswordHash(t *testing.T) {
	h := newHasher(cheap, 2)
	const pw = "correct horse battery"
	a, err := h.hash(pw)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := h.hash(pw)
	if a == b || strings.Contains(a, pw) {
		t.Errorf("hashes not salted: %s, %s", a, b)
	}
	if ok, err := h.verify(pw, a); !ok || err != nil {
		t.Errorf("right password: %v, %v", ok, err)
	}
	for _, wrong := range []string{"", "correct horse batterY", strings.Repeat("x", MaxPassword+1)} {
		if ok, err := h.verify(wrong, a); ok || err != nil {
			t.Errorf("wrong password: %v, %v", ok, err)
		}
	}
	// A hash made with other costs stays valid after they change.
	if ok, err := newHasher(Params{Memory: 128, Time: 2, Threads: 1}, 1).verify(pw, a); !ok || err != nil {
		t.Errorf("after a change of costs: %v, %v", ok, err)
	}
}

func TestPasswordPolicy(t *testing.T) {
	h := newHasher(cheap, 1)
	for _, pw := range []string{"", "short", "àèìòùàèìòù1", strings.Repeat("x", MaxPassword+1)} {
		if _, err := h.hash(pw); !errors.Is(err, ErrWeakPassword) {
			t.Errorf("%q accepted: %v", pw, err)
		}
	}
	if _, err := h.hash("àèìòùàèìòù12"); err != nil { // 12 characters
		t.Error(err)
	}
}

func TestMalformedHash(t *testing.T) {
	h := newHasher(cheap, 1)
	good, _ := h.hash("a good password")
	p := strings.Split(good, "$")
	join := func(i int, v string) string {
		q := append([]string(nil), p...)
		q[i] = v
		return strings.Join(q, "$")
	}
	for _, bad := range []string{"", "plain", join(1, "argon2i"), join(2, "v=1"), join(3, "m=x"), join(3, "m=64,t=0,p=1"),
		join(4, "!"), join(5, "!"), join(5, "")} {
		if ok, err := h.verify("a good password", bad); ok || !errors.Is(err, errBadHash) {
			t.Errorf("%q: %v, %v", bad, ok, err)
		}
	}
}

func TestTokens(t *testing.T) {
	key, id, hash := newKeyToken()
	gotID, secret, ok := parseKeyToken(key)
	if !ok || gotID != id || !bytes.Equal(hashSecret(secret), hash) {
		t.Errorf("key %q parsed as %q %q %v", key, gotID, secret, ok)
	}
	sess, hash := newSessionToken()
	secret, ok = parseSessionToken(sess)
	if !ok || !bytes.Equal(hashSecret(secret), hash) {
		t.Errorf("session %q not parsed", sess)
	}
	if other, _, _ := newKeyToken(); other == key {
		t.Error("two equal tokens")
	}
	for _, bad := range []string{"", "chark_", key[:len(key)-1], key + "0", "x" + key, sess, strings.Replace(key, id, "zz", 1), key[:len(key)-1] + "g"} {
		if _, _, ok := parseKeyToken(bad); ok {
			t.Errorf("%q accepted as a key", bad)
		}
	}
	for _, bad := range []string{"", key, sess[:len(sess)-1], sess + "0"} {
		if _, ok := parseSessionToken(bad); ok {
			t.Errorf("%q accepted as a session", bad)
		}
	}
}
