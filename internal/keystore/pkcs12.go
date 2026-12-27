package keystore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // required by the format
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // required by the format
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"unicode/utf16"
)

const (
	// maxIterations is far above what any tool uses: the file chooses how much work it wants.
	maxIterations = 1_000_000
	// maxContents limits the encrypted parts tried: a store has one or two.
	maxContents = 8
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}

	oidKeyBag      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidSecretBag   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 5}

	oidFriendlyName = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidLocalKeyID   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}

	oidPBE3DES   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidPBERC2128 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 5}
	oidPBERC240  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}
	oidPBES2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}

	oidHMACSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}

	oidAES128 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type algorithm struct {
	OID    asn1.ObjectIdentifier
	Params asn1.RawValue `asn1:"optional"`
}

type safeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue `asn1:"tag:0,explicit"`
	Attributes []attribute   `asn1:"set,optional"`
}

type attribute struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

var errPassword = errors.New("wrong password")

// bag is a safeBag with what links a key to its certificate.
type bag struct {
	Entry
	keyID string
}

func readPKCS12(ctx context.Context, b []byte, passwords []string) (*Store, error) {
	var pfx struct {
		Version  int
		AuthSafe contentInfo
		MAC      asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(b, &pfx); err != nil || pfx.Version != 3 || !pfx.AuthSafe.Type.Equal(oidData) {
		return nil, ErrFormat
	}
	var contents []contentInfo
	if err := unwrap(pfx.AuthSafe.Content.Bytes, &contents); err != nil {
		return nil, fmt.Errorf("PKCS#12 keystore: %w", err)
	}
	out := &Store{Format: PKCS12}
	var bags []bag
	encrypted := 0
	for _, c := range contents {
		switch {
		case c.Type.Equal(oidData):
			var data []byte
			if _, err := asn1.Unmarshal(c.Content.Bytes, &data); err != nil {
				return nil, fmt.Errorf("PKCS#12 keystore: %w", err)
			}
			more, err := parseBags(data)
			if err != nil {
				return nil, fmt.Errorf("PKCS#12 keystore: %w", err)
			}
			bags = append(bags, more...)
		case c.Type.Equal(oidEncryptedData):
			if encrypted++; encrypted > maxContents {
				return nil, errors.New("PKCS#12 keystore: too many encrypted parts")
			}
			more, password, err := decryptBags(ctx, c.Content.Bytes, passwords)
			if errors.Is(err, errPassword) {
				out.Locked = true
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("PKCS#12 keystore: %w", err)
			}
			out.Password = &password
			bags = append(bags, more...)
		default:
			out.Locked = true // encrypted for a public key
		}
	}
	for _, x := range bags {
		if x.Kind == PrivateKey && x.keyID != "" {
			for _, y := range bags {
				if y.Kind == Certificate && y.keyID == x.keyID {
					x.Certificate = y.Certificate
					break
				}
			}
		}
		out.Entries = append(out.Entries, x.Entry)
	}
	return out, nil
}

// unwrap reads a value from the octet string that holds it.
func unwrap(b []byte, out any) error {
	var data []byte
	if _, err := asn1.Unmarshal(b, &data); err != nil {
		return err
	}
	_, err := asn1.Unmarshal(data, out)
	return err
}

func parseBags(data []byte) ([]bag, error) {
	var safe []safeBag
	if rest, err := asn1.Unmarshal(data, &safe); err != nil || len(rest) > 0 {
		return nil, errors.New("damaged content")
	}
	if len(safe) > 1000 { // the keys are compared with the certificates
		return nil, errors.New("too many entries")
	}
	var out []bag
	for _, s := range safe {
		var b bag
		switch {
		case s.ID.Equal(oidKeyBag), s.ID.Equal(oidShroudedBag):
			b.Kind = PrivateKey
			b.Encrypted = s.ID.Equal(oidShroudedBag)
		case s.ID.Equal(oidSecretBag):
			b.Kind = SecretKey
			b.Encrypted = secretEncrypted(s.Value.Bytes)
		case s.ID.Equal(oidCertBag):
			var c struct {
				Type asn1.ObjectIdentifier
				Data []byte `asn1:"tag:0,explicit"`
			}
			if _, err := asn1.Unmarshal(s.Value.Bytes, &c); err != nil {
				return nil, errors.New("damaged certificate")
			}
			b.Certificate = c.Data
		default:
			continue
		}
		for _, a := range s.Attributes {
			var v asn1.RawValue
			if _, err := asn1.Unmarshal(a.Value.Bytes, &v); err != nil {
				continue
			}
			switch {
			case a.ID.Equal(oidFriendlyName) && v.Tag == asn1.TagBMPString:
				b.Alias = bmp(v.Bytes)
			case a.ID.Equal(oidLocalKeyID):
				b.keyID = string(v.Bytes)
			}
		}
		out = append(out, b)
	}
	return out, nil
}

// secretEncrypted reports whether a secret bag holds an encrypted key, as those of Java do.
func secretEncrypted(b []byte) bool {
	var s struct {
		Type asn1.ObjectIdentifier
	}
	_, err := asn1.Unmarshal(b, &s)
	return err == nil && s.Type.Equal(oidShroudedBag)
}

func bmp(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	return string(utf16.Decode(u))
}

// decryptBags opens an encrypted part. That the password is right is seen from the result.
func decryptBags(ctx context.Context, b []byte, passwords []string) ([]bag, string, error) {
	var enc struct {
		Version int
		Info    struct {
			Type asn1.ObjectIdentifier
			Alg  algorithm
			Data asn1.RawValue `asn1:"tag:0,optional"`
		}
	}
	if _, err := asn1.Unmarshal(b, &enc); err != nil {
		return nil, "", errors.New("damaged encrypted part")
	}
	for _, p := range passwords {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		plain, err := decrypt(enc.Info.Alg, enc.Info.Data.Bytes, p)
		if errors.Is(err, errPassword) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		if bags, err := parseBags(plain); err == nil {
			return bags, p, nil
		}
	}
	return nil, "", errPassword
}

func decrypt(alg algorithm, data []byte, password string) ([]byte, error) {
	block, iv, err := pbeCipher(alg, password)
	if err != nil {
		return nil, err
	}
	n := block.BlockSize()
	if len(data) == 0 || len(data)%n != 0 || len(iv) != n {
		return nil, errors.New("damaged encrypted part")
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > n || !bytes.Equal(out[len(out)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errPassword
	}
	return out[:len(out)-pad], nil
}

func checkIterations(n int) error {
	if n < 1 || n > maxIterations {
		return fmt.Errorf("%d iterations of the key derivation, over the limit of %d", n, maxIterations)
	}
	return nil
}

func pbeCipher(alg algorithm, password string) (cipher.Block, []byte, error) {
	if alg.OID.Equal(oidPBES2) {
		return pbes2(alg.Params.FullBytes, password)
	}
	var p struct {
		Salt       []byte
		Iterations int
	}
	if _, err := asn1.Unmarshal(alg.Params.FullBytes, &p); err != nil {
		return nil, nil, fmt.Errorf("unsupported encryption %s", alg.OID)
	}
	if err := checkIterations(p.Iterations); err != nil {
		return nil, nil, err
	}
	pw := append(utf16be(password), 0, 0)
	derive := func(id byte, size int) []byte { return pkcs12KDF(pw, p.Salt, p.Iterations, id, size) }
	var block cipher.Block
	var err error
	switch {
	case alg.OID.Equal(oidPBE3DES):
		block, err = des.NewTripleDESCipher(derive(1, 24)) //nolint:gosec
	case alg.OID.Equal(oidPBERC2128):
		block, err = newRC2(derive(1, 16), 128)
	case alg.OID.Equal(oidPBERC240):
		block, err = newRC2(derive(1, 5), 40)
	default:
		return nil, nil, fmt.Errorf("unsupported encryption %s", alg.OID)
	}
	return block, derive(2, 8), err
}

func pbes2(params []byte, password string) (cipher.Block, []byte, error) {
	var p struct{ KDF, Cipher algorithm }
	var k struct {
		Salt       []byte
		Iterations int
		KeyLength  int       `asn1:"optional"`
		PRF        algorithm `asn1:"optional"`
	}
	var iv []byte
	if _, err := asn1.Unmarshal(params, &p); err != nil || !p.KDF.OID.Equal(oidPBKDF2) {
		return nil, nil, errors.New("unsupported key derivation")
	}
	if _, err := asn1.Unmarshal(p.KDF.Params.FullBytes, &k); err != nil {
		return nil, nil, errors.New("damaged parameters of the key derivation")
	}
	if _, err := asn1.Unmarshal(p.Cipher.Params.FullBytes, &iv); err != nil {
		return nil, nil, errors.New("damaged parameters of the encryption")
	}
	if err := checkIterations(k.Iterations); err != nil {
		return nil, nil, err
	}
	var h func() hash.Hash
	switch oid := k.PRF.OID; {
	case len(oid) == 0, oid.Equal(oidHMACSHA1):
		h = sha1.New
	case oid.Equal(oidHMACSHA256):
		h = sha256.New
	case oid.Equal(oidHMACSHA384):
		h = sha512.New384
	case oid.Equal(oidHMACSHA512):
		h = sha512.New
	default:
		return nil, nil, fmt.Errorf("unsupported key derivation %s", oid)
	}
	size := 0
	switch oid := p.Cipher.OID; {
	case oid.Equal(oidAES128):
		size = 16
	case oid.Equal(oidAES192):
		size = 24
	case oid.Equal(oidAES256):
		size = 32
	default:
		return nil, nil, fmt.Errorf("unsupported encryption %s", oid)
	}
	key, err := pbkdf2.Key(h, password, k.Salt, k.Iterations, size)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key)
	return block, iv, err
}

// pkcs12KDF is the key derivation of RFC 7292, appendix B, with SHA-1.
func pkcs12KDF(password, salt []byte, iterations int, id byte, size int) []byte {
	const v = 64
	fill := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		n := (len(b) + v - 1) / v * v
		return bytes.Repeat(b, n/len(b)+1)[:n]
	}
	i := append(fill(salt), fill(password)...)
	d := bytes.Repeat([]byte{id}, v)
	var out []byte
	for {
		a := sha1.Sum(append(bytes.Clone(d), i...)) //nolint:gosec
		for range iterations - 1 {
			a = sha1.Sum(a[:]) //nolint:gosec
		}
		if out = append(out, a[:]...); len(out) >= size {
			return out[:size]
		}
		b := fill(a[:])[:v]
		for j := 0; j < len(i); j += v { // each block of i becomes i + b + 1
			carry := 1
			for k := v - 1; k >= 0; k-- {
				carry += int(i[j+k]) + int(b[k])
				i[j+k] = byte(carry)
				carry >>= 8
			}
		}
	}
}
