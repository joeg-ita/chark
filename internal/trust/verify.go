package trust

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	_ "crypto/sha1" // of old authorities
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"

	"github.com/joeg-ita/chark/pkg/model"
)

var hashes = map[string]crypto.Hash{"SHA-1": crypto.SHA1, "SHA-256": crypto.SHA256, "SHA-384": crypto.SHA384, "SHA-512": crypto.SHA512}

// maxBits limits the cost of a signature: the keys come from the artifacts.
const maxBits = 8192

// signedBy checks whether the key of issuer made the signature of c. known is false if it cannot
// be said, because something is missing or the algorithm is not supported.
func signedBy(c, issuer model.CertificateProof) (ok, known bool) {
	h := hashes[c.Hash]
	if h == 0 || len(c.Digest) != h.Size() || len(c.Signature) == 0 || len(issuer.Key) == 0 {
		return false, false
	}
	key, err := x509.ParsePKIXPublicKey(issuer.Key)
	if err != nil {
		return false, false
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() > maxBits || k.N.BitLen() < 1024 { // Go refuses the shorter ones
			return false, false
		}
		switch c.Scheme {
		case "RSASSA-PKCS1":
			return rsa.VerifyPKCS1v15(k, h, c.Digest, c.Signature) == nil, true
		case "RSASSA-PSS":
			return rsa.VerifyPSS(k, h, c.Digest, c.Signature, nil) == nil, true
		}
		return false, c.Scheme != ""
	case *ecdsa.PublicKey:
		if c.Scheme != "ECDSA" {
			return false, c.Scheme != ""
		}
		return ecdsa.VerifyASN1(k, c.Digest, c.Signature), true
	}
	return false, false
}
