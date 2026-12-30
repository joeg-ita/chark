package sourcecode

import "testing"

// The subjects that every language has: keys of the cloud services, WebAuthn, COSE, signed XML
// and PDF, one-time passwords, ACME, Noise and QUIC. The names are those of the published
// packages, read in December 2026.
func TestSharedSubjects(t *testing.T) {
	check(t, "a.py", `import boto3, hvac
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from fido2.cose import ES256
from cwt import COSEKey
from pycose.algorithms import Es256, HMAC256, A128GCM, EcdhEsHKDF256, AESCCM1664128
from pycose.keys.curves import P256
from saml2.xmldsig import SIG_RSA_SHA256, DIGEST_SHA256
from onelogin.saml2.constants import OneLogin_Saml2_Constants
from pyhanko.sign import signers
from endesive.pdf import cms
from azure.keyvault.keys import KeyClient, KeyCurveName
from azure.keyvault.keys.crypto import SignatureAlgorithm, EncryptionAlgorithm, KeyWrapAlgorithm
from google.cloud import kms
from aioquic.quic.configuration import QuicConfiguration
import josepy as jose
algs = [COSEAlgorithmIdentifier.ECDSA_SHA_256, COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256] # want: ECDSA-SHA-256, RSA-PKCS1-1.5-SHA-256
print(ES256) # want: ECDSA-P-256-SHA-256
COSEKey.generate_symmetric_key(alg="HS256", kid="01") # want: HMAC-SHA-256
print(Es256, HMAC256, A128GCM, EcdhEsHKDF256, AESCCM1664128) # want: AES-128-CCM, AES-128-GCM, ECDH, ECDSA-P-256-SHA-256, HKDF-SHA-256, HMAC-SHA-256
print(P256) # want: EC-P-256
print(SIG_RSA_SHA256, DIGEST_SHA256) # want: RSA-PKCS1-1.5-SHA-256, SHA-256
print(OneLogin_Saml2_Constants.RSA_SHA256) # want: RSA-PKCS1-1.5-SHA-256
meta = signers.PdfSignatureMetadata(field_name="S", md_algorithm="sha384") # want: SHA-384
cms.sign(data, d, key, cert, [], "sha256") # want: SHA-256
k = KeyClient(url, cred); k.create_rsa_key("a", size=2048); k.create_ec_key("b", curve=KeyCurveName.p_384) # want: EC-P-384, RSA
print(SignatureAlgorithm.es256_k, EncryptionAlgorithm.rsa_oaep_256) # want: ECDSA-secp256k1-SHA-256, RSA-OAEP-SHA-256
print(EncryptionAlgorithm.a256_cbcpad, KeyWrapAlgorithm.aes_256) # want: AES-256-CBC, AES-256-KW
x = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P384_SHA384 # want: ECDSA-P-384-SHA-384
QuicConfiguration(is_client=True) # want: TLS 1.3
jose.RS256 # want: RSA-PKCS1-1.5-SHA-256
boto3.client("kms").sign(KeyId=k, SigningAlgorithm="RSASSA_PSS_SHA_256") # want: RSA-PSS-SHA-256
boto3.client("kms").create_key(KeySpec="ECC_NIST_P384") # want: EC-P-384
hvac.Client().secrets.transit.create_key(name="a", key_type="ed25519") # want: Ed25519
hvac.Client().secrets.transit.create_key(name="b", key_type="aes256-gcm96") # want: AES-256-GCM
opts = {"pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}]} # want: ECDSA-P-256-SHA-256, RSA-PKCS1-1.5-SHA-256
`)
	check(t, "b.ts", `import { COSEALG } from '@simplewebauthn/server/helpers';
import { generateRegistrationOptions } from '@simplewebauthn/server';
import { SigningAlgorithmSpec, KMSClient } from '@aws-sdk/client-kms';
import { authenticator, generate } from 'otplib';
import * as acme from 'acme-client';
import { SignedData } from 'pkijs';
import { SAML } from '@node-saml/node-saml';
import { KnownSignatureAlgorithms, KeyClient } from '@azure/keyvault-keys';
const a = COSEALG.ES256; // want: ECDSA-P-256-SHA-256
generateRegistrationOptions({ rpID, supportedAlgorithmIDs: [-8, -257] }); // want: Ed25519, RSA-PKCS1-1.5-SHA-256
const s = SigningAlgorithmSpec.ECDSA_SHA_384; // want: ECDSA-SHA-384
authenticator.check(token, secret); // want: HMAC-SHA-1
generate({ secret, algorithm: 'sha256' }); // want: HMAC-SHA-256
acme.crypto.createPrivateEcdsaKey('P-384'); // want: EC-P-384
acme.crypto.createPrivateKey(); // want: RSA
await signedData.sign(key, 0, 'SHA-512'); // want: SHA-512
new SAML({ signatureAlgorithm: 'sha256', digestAlgorithm: 'sha512' }); // want: SHA-256, SHA-512
KnownSignatureAlgorithms.PS256; // want: RSA-PSS-SHA-256
navigator.credentials.create({ publicKey: { pubKeyCredParams: [{ type: 'public-key', alg: -35 }] } }); // want: ECDSA-P-384-SHA-384
const v = { alg: 7, offset: -7 };
`)
	check(t, "c.go", `package a
import (
  "github.com/go-webauthn/webauthn/protocol/webauthncose"
  "github.com/veraison/go-cose"
  "github.com/flynn/noise"
  "github.com/go-acme/lego/v4/certcrypto"
  "github.com/caddyserver/certmagic"
  "github.com/smallstep/pkcs7"
  pkcs12 "software.sslmate.com/src/go-pkcs12"
  "github.com/quic-go/quic-go"
)
var a = webauthncose.AlgES256 // want: ECDSA-P-256-SHA-256
var b = cose.AlgorithmPS256 // want: RSA-PSS-SHA-256
var c = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s) // want: BLAKE2s, ChaCha20-Poly1305, X25519
var d = certcrypto.EC384 // want: EC-P-384
var e = certmagic.ED25519 // want: Ed25519
var f = pkcs7.EncryptionAlgorithmAES256GCM // want: AES-256-GCM
var g = pkcs12.Modern2023 // want: AES-256-CBC, HMAC-SHA-256, PBKDF2-HMAC-SHA-256
var h = pkcs12.LegacyRC2 // want: 3DES-CBC, HMAC-SHA-1, RC2-CBC
var i, _ = quic.DialAddr(ctx, "a", nil, nil) // want: TLS 1.3
`)
	check(t, "d.rs", `use coset::iana;
use webauthn_rs_proto::COSEAlgorithm;
use aws_sdk_kms::types::{KeySpec, SigningAlgorithmSpec};
fn a() { let x = iana::Algorithm::ES256; let y = COSEAlgorithm::RS256; let z = SigningAlgorithmSpec::RsassaPssSha256; // want: ECDSA-P-256-SHA-256, RSA-PKCS1-1.5-SHA-256, RSA-PSS-SHA-256
 let k = KeySpec::EccNistP256; let q = KeySpec::SymmetricDefault; } // want: AES-256-GCM, EC-P-256
`)
	check(t, "e.cs", `using Fido2NetLib.Objects;
class A { void F() { var x = COSE.Algorithm.ES256; } } // want: ECDSA-P-256-SHA-256
`)
}

// The same names and numbers where they mean something else.
func TestSharedSubjectsLookAlikes(t *testing.T) {
	check(t, "a.js", `const layout = { alg: -7, supportedAlgorithmIDs: [-257] };
doc.sign(key, 0, 'SHA-512');
authenticator.check(token, secret);
`)
	check(t, "b.js", `// webauthn
const place = { align: -7, alg: 7, x: [-257], alg2: -8 };
const id = { alg: -1234 };
`)
	check(t, "a.py", `import shop
shop.create_key(name="a", key_type="ed25519")
shop.create_rsa_key("a")
dirs = ["ecdsa-p256", "ecdsa-p384"]
kinds = ["EC_SIGNAL", "SYMMETRIC", "ECC_MEMORY", "aes-gcm96"]
`)
	check(t, "vault.py", `vault.write("transit/keys/a", type="ecdsa-p384") # want: ECDSA-P-384
`)
	check(t, "a.go", `package a
import "github.com/caddyserver/certmagic"
var a = certmagic.Default
`)
}
