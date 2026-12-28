package kb

import (
	"regexp"
	"strings"
)

// The hashes, in the names of constants.
const constHash = `(md2|md4|md5|sha3(?:224|256|384|512)|sha512(?:224|256)|sha2?(?:224|256|384|512)|sha1|sha|ripemd160|rmd160|whirlpool|sm3|keccak256|tiger)`

// constNames are the names of constants and functions, in lower case and without separators:
// RSASSA_PSS_SHA_256, SigningAlgorithmSpecRsassaPssSha256, sha256Hex. More algorithms can be
// in one, with spaces between. The first that matches counts.
var constNames = forms(`^(?:get|pure)?(?:algoid|cryptokeyversionalgorithm)?(?:signature|mac|digest|blockcipher|keytransport|keyagreement|agreementmethod|keyderivation)?(?:notrecommended)?`, `$`,
	constHash+`(?:hex|hex16|digest|crypt|hash)?`, "$1",
	`(blake2b|blake2s|blake3|siphash)\w*`, "$1",
	`shake(128|256)(?:256|512|len|xof|digest|hex)*`, "SHAKE$1",
	`(?:prf)hmac`+constHash, "PBKDF2-HMAC-$1",
	`pbkdf2(?:with)?(?:hmac)?`+constHash, "PBKDF2-HMAC-$1",
	`hmac(?:with|notrecommended)?`+constHash+`(?:96)?(?:etm|openssh|hex|tag\d+\w*|prf)?`, "HMAC-$1",
	`hmac(224|256|384|512)`, "HMAC-SHA-$1",
	`hkdf`+constHash+`(?:prf)?|`+constHash+`hkdf`, "HKDF-$1$2",
	`ecdhhkdf`+constHash, "ECDH HKDF-$1",
	`hkdf`, "HKDF",
	`seed128`, "SEED",
	`(pbkdf2|bcrypt|scrypt|argon2)(?:id|i|check)?`, "$1",

	`(?:alg)?aes(128|192|256)(ctr|cbc)hmac`+constHash+`\w*`, "AES-$1-$2 HMAC-$3",
	`algaes(128|192|256)gcm(?:iv12tag16)?nokdf`, "AES-$1-GCM",
	`algaes(128|192|256)gcm(?:iv12tag16)?hkdf(sha\d{3})(?:commitkey)?`, "AES-$1-GCM HKDF-$2",
	`algaes(128|192|256)gcm(?:iv12tag16)?hkdf(sha\d{3})(?:commitkey)?ecdsap(\d{3})`, "AES-$1-GCM HKDF-$2 ECDSA-P-$3",
	`(?:alg|x)?aes(128|192|256)gcm(?:hkdf|iv|\d+bitnonce)\w*`, "AES-$1-GCM",
	`symmetricdefault|googlesymmetricencryption`, "AES-256-GCM",
	`(?:keywrap)?aes(128|192|256)?(?:kw|wrap|keywrap)|keywrapaes(128|192|256)`, "AES-$1$2-KW",
	`aes(128|192|256)?(?:kwp|wrappad|keywrappad|kwpad)`, "AES-$1-KWP",
	`aes\d*cmac\w*`, "AES-CMAC",
	`aes\d*gmac`, "AES-GMAC",
	`keywrap(?:tripledes|desede)|(?:tripledes|desede3?)(?:wrap|keywrap)`, "3DES",
	`(aes|camellia|aria|twofish|serpent|sm4|seed|idea|cast5|cast128|cast|blowfish|rc2|desede3|desede|des3|tripledes|3des|des)(128|192|256)?(cbc|ctr|gcmsiv|gcm|ccm|cfb8|cfb|ecb|ofb|ocb|eax|xts|siv)?(?:pad|openssh|opensshorg)*`, "$1-$2-$3",
	`pbesha1(?:3des|2des)`, "3DES-CBC",
	`pbesha1rc2\d+`, "RC2-CBC",
	`(?:pbesha1)?(?:rc4|arcfour)\d*`, "RC4",
	`(x?)chacha20poly1305(?:openssh)?`, "${1}ChaCha20-Poly1305",
	`cc20p1305openssh|chachapolyopenssh`, "ChaCha20-Poly1305",
	`zuc\d*`, "ZUC",

	// RSA. A number of three digits is that of the hash.
	`(?:rsassa|rsasign|rsa)?pkcs1(?:v15)?(?:\d{4})?(?:with)?`+constHash+`(?:f4)?(?:raw)?`, "RSASSA-PKCS1-$1",
	`(?:rsassa|rsasign|rsa)?pss(?:\d{4})?(?:using|with)?`+constHash+`(?:\d\d)?(?:f4)?(?:raw)?`, "RSASSA-PSS-$1",
	`rsa(256|384|512)pss`, "RSASSA-PSS-SHA-$1",
	`rsa(256|384|512)`, "RSASSA-PKCS1-SHA-$1",
	`rsa`+constHash+`mgf1|`+constHash+`withrsapss`, "RSASSA-PSS-$1$2",
	`rsa(?:using)?`+constHash+`(?:cert|v01)*|`+constHash+`withrsa`, "RSASSA-PKCS1-$1$2",
	`rsasignrawpkcs1\d{4}`, "RSASSA-PKCS1",
	`rsa(?:es|decrypt)?oaep(?:\d{4})?`+constHash+`?`, "RSAES-OAEP-$1",
	`rsaoaep(256|384|512)`, "RSAES-OAEP-SHA-$1",
	`rsaoaep11`, "RSAES-OAEP",
	`(?:rsassa|rsa)pss`, "RSASSA-PSS",
	`rsa(?:es)?(?:15|v1dot5|pkcs1v?15|pkcs15)`, "RSAES-PKCS1",
	`rsa(1024|2048|3072|4096|8192)`, "RSA-$1",
	`rsa(?:hsm|kem|general|encrypt|sign|encryptonly|signonly|none|ecb|ecbpkcs1|v01|cert)?`, "RSA",

	// Post-quantum.
	`mldsa(44|65|87)ed(25519|448)`, "ML-DSA-$1 Ed$2",
	`(?:pqsign)?mldsa(44|65|87)(?:withsha512|v01go|\w*mu)?`, "ML-DSA-$1",
	`mldsashake256`, "ML-DSA",
	`mlkem(768|1024)x(25519|448)(?:sha256)?|x(25519)mlkem(768)`, "ML-KEM-$1$4 X$2$3",
	`xwing|kemxwing`, "ML-KEM-768 X25519",
	`mlkem(768|1024)(?:nist)?p(256|384)|secp(256|384)r1mlkem(768|1024)`, "ML-KEM-$1$4 ECDH-P-$2$3",
	`mlkem(512|768|1024)`, "ML-KEM-$1",
	`(?:pqsign)?(?:hash)?(?:slhdsa)?(sha2|shake)(128|192|256)([sf])\w*`, "SLH-DSA-$1-$2$3",
	`x(25519)kyber768draft00`, "X$1 Kyber",
	`(?:legacy)?kyber(?:512|768|1024)\w{0,4}`, "Kyber",
	`dilithium[235]\w{0,4}`, "Dilithium",
	`falcon(?:512|1024)`, "Falcon",
	`sntrup761x25519\w*`, "Streamlined-NTRU-Prime-761 X25519",
	`sntrup761`, "Streamlined-NTRU-Prime-761",
	`(frodo|mceliece|hqc|bike)\w+`, "$1",
	`ntruh\w+`, "NTRU",

	// Elliptic curves.
	`(?:ecdsa|ecsign)(?:using|with)?p?256(?:curve)?(?:and)?(?:sha256)?(?:raw|v01)?`, "ECDSA-P-256-SHA-256",
	`(?:ecdsa|ecsign)(?:using|with)?p?384(?:curve)?(?:and)?(?:sha384)?(?:raw|v01)?`, "ECDSA-P-384-SHA-384",
	`(?:ecdsa|ecsign)(?:using|with)?p?(?:512|521)(?:curve)?(?:and)?(?:sha512)?(?:raw|v01)?`, "ECDSA-P-521-SHA-512",
	`(?:ecdsa|ecsign)p(256|384|521)`+constHash, "ECDSA-P-$1-$2",
	`(?:ecdsa|ecsign)(?:using)?secp256k1(?:curve)?(?:and)?(?:sha256)?`, "ECDSA-secp256k1-SHA-256",
	`ecdsa(?:with)?`+constHash, "ECDSA-$1",
	`(?:sk)?(?:ecdsasha2)?nistp256(?:cert)?|skecdsa256(?:v01)?`, "ECDSA-P-256-SHA-256",
	`(?:ecdsasha2)?nistp384(?:cert)?`, "ECDSA-P-384-SHA-384",
	`(?:ecdsasha2)?nistp521(?:cert)?`, "ECDSA-P-521-SHA-512",
	`(?:dsa|dss)(?:with)?`+constHash+`|`+constHash+`withdsa`, "DSA-$1$2",
	`(ecdsa|dsa|ecies|elgamal|hpke|sm9)(?:encrypt|general|cert|v01)*`, "$1",
	`(?:ecc)?(?:nist)?p(256|384|521)|curve(?:nist)?p(256|384|521)`, "EC-P-$1$2",
	`p256k|p256k1|secp256k1|eccsecgp256k1`, "EC-secp256k1",
	`(?:curve)?brainpoolp(256|384|512)(?:r1)?`, "EC-brainpoolP${1}r1",
	`(?:ecsign|eccnist|eddsa|sk|skssh)?ed(?:wards)?(25519|448)(?:phsha512|sha512|cert|v01|raw)*`, "Ed$1",
	`eddsa(?:legacy)?`, "Ed25519",
	`dhkemx25519\w+`, "X25519",
	`(?:dhkem)?(?:curve|x)(25519|448)(?:hkdf)?(?:sha\d+|libssh)?\w{0,12}`, "X$1",
	`(?:dhkem|ecdh)?p(256|384|521)hkdf\w+|ecdhp(256|384|521)`, "ECDH-P-$1$2",
	`ecdh(?:es)?|diffiehellmanec`, "ECDH",
	`eciesp256\w*|ecieshkdf\w+`, "ECIES",
	`dhg?1(?:sha1)?`, "DH-1024",
	`dhg?14(?:sha\d+|256)?`, "DH-2048",
	`dhg?15(?:sha512|512)?`, "DH-3072",
	`dhg?16(?:sha512|512)?`, "DH-4096",
	`dhg?17(?:sha512|512)?`, "DH-6144",
	`dhg?18(?:sha512|512)?`, "DH-8192",
	`dhgex(?:sha1|sha256|256)?|dh|diffiehellman|keyagreementdh`, "DH",
	`sm2(?:dsa|pke|withsm3)?`, "SM2",
	constHash+`withecdsa`, "ECDSA-$1",
	`nonewith(rsa|dsa|ecdsa)`, "$1",
	`(?:create)?a(128|192|256)(cbc|gcm)(?:pad|hs\d+)?(?:parameters)?`, "AES-$1-$2",
	`a(128|192|256)kw(p?)(?:ad)?`, "AES-$1-KW$2",
	`creatersa15parameters`, "RSAES-PKCS1",
	`creatersaoaep(?:parameters|(256)parameters)`, "RSAES-OAEP-SHA-$1",
	`ckmaeskeywrap`, "AES-KW",
	`ckmaeskeywrappad`, "AES-KWP",
	`ec(?:hsm)?`, "EC",
	`e?c?c?(?:dh|mqv)sha\d+kdf`, "ECDH",
	`(?:ext)?group1sha1`, "DH-1024",
	`group14sha\d+(?:atssh)?`, "DH-2048",
	`group15sha\d+(?:atssh)?`, "DH-3072",
	`group16sha\d+(?:atssh)?`, "DH-4096",
	`group17sha\d+(?:atssh)?`, "DH-6144",
	`group18sha\d+(?:atssh)?`, "DH-8192",
	`(?:sk)?ecdsa(?:sha)?nistp256(?:certv01)?`, "ECDSA-P-256-SHA-256",
	`ecdsashanistp384(?:certv01)?`, "ECDSA-P-384-SHA-384",
	`ecdsashanistp521(?:certv01)?`, "ECDSA-P-521-SHA-512",
	`(?:eddsa|sk(?:ssh)?ed)25519(?:certv01)?`, "Ed25519",
	`sshrsa(?:certv01)?`, "RSASSA-PKCS1-SHA-1",
	`sshds[as](?:certv01)?`, "DSA",
)

var constSeparators = strings.NewReplacer("-", "", "_", "", " ", "", ".", "", "/", "", "+", "")

// constant returns the algorithms of the name of a constant or of a function.
func constant(name string) []Algorithm {
	if len(name) > 100 {
		return nil
	}
	name = strings.ToLower(constSeparators.Replace(name))
	for _, t := range constNames {
		if m := t.re.FindStringSubmatchIndex(name); m != nil {
			var out []Algorithm
			for _, n := range strings.Fields(string(t.re.ExpandString(nil, t.alg, name, m))) {
				if a, ok := Find(dashes.ReplaceAllString(strings.Trim(n, "-"), "-")); ok {
					out = append(out, a)
				}
			}
			return out
		}
	}
	return nil
}

var dashes = regexp.MustCompile(`-+`)

// sodiumNames are the names that the wrappers of libsodium give to its functions, in lower
// case: cryptoSecretBoxEasy, CryptoAEADAES256GCMEncrypt.
var sodiumNames = forms(`^crypto`, `(?:\w*)$`,
	`(?:secretboxxchacha|secretstream|aeadxchacha)`, "XChaCha20-Poly1305",
	`secretbox`, "XSalsa20-Poly1305",
	`aeadchacha`, "ChaCha20-Poly1305",
	`aeadaes256gcm`, "AES-256-GCM",
	`(?:box|kx|scalarmult)`, "X25519",
	`sign`, "Ed25519",
	`pwhashscrypt`, "scrypt",
	`pwhash`, "Argon2",
	`(?:generichash|kdf)`, "BLAKE2b",
	`shorthash`, "SipHash",
	`authhmacsha256`, "HMAC-SHA-256",
	`auth`, "HMAC-SHA-512",
	`onetimeauth`, "Poly1305",
	`hashsha256`, "SHA-256",
	`hash`, "SHA-512",
	`stream(x?)chacha20`, "${1}ChaCha20",
	`stream`, "Salsa20",
)

// sizes are the functions of libsodium that only say how long something is.
var sizes = regexp.MustCompile(`(?:bytes|bytesmin|bytesmax|primitive|isavailable|ristretto\w*)$`)

func sodium(name string) (Algorithm, bool) {
	name = strings.ToLower(name)
	if sizes.MatchString(name) {
		return Algorithm{}, false
	}
	for _, t := range sodiumNames {
		if m := t.re.FindStringSubmatchIndex(name); m != nil {
			return Find(string(t.re.ExpandString(nil, t.alg, name, m)))
		}
	}
	return Algorithm{}, false
}
