//! Pure-Rust private key handling for S/MIME.
//!
//! OpenSSL's `PKey` is gone, so the key material is modelled as an explicit
//! enum. Only the algorithms S/MIME actually needs are supported: RSA for
//! transport encryption and signatures, and ECDSA over P-256/P-384 for
//! signatures. Every variant keeps its secret bytes in a `Zeroizing` wrapper so
//! they are wiped when the key goes out of scope.
use der::Encode;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Sha256, Sha384, Sha512};
use signature::Signer;
use spki::{
    AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, SignatureAlgorithmIdentifier,
};
use zeroize::Zeroizing;

/// Digests usable for CMS message digests and signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    /// The algorithm identifier OID used in CMS `AlgorithmIdentifier` fields.
    pub(crate) const fn oid(self) -> const_oid::ObjectIdentifier {
        match self {
            Self::Sha256 => const_oid::db::rfc5912::ID_SHA_256,
            Self::Sha384 => const_oid::db::rfc5912::ID_SHA_384,
            Self::Sha512 => const_oid::db::rfc5912::ID_SHA_512,
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
            Self::Sha384 => "sha-384",
            Self::Sha512 => "sha-512",
        }
    }
}

/// A parsed private key.
#[derive(Clone)]
pub(crate) enum SmimePrivateKey {
    Rsa(Zeroizing<RsaPrivateKey>),
    EcdsaP256(Zeroizing<ecdsa::SigningKey<p256::NistP256>>),
    EcdsaP384(Zeroizing<ecdsa::SigningKey<p384::NistP384>>),
}

/// Reasons a private key could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyError {
    /// The key uses an algorithm this implementation does not support.
    Unsupported,
    /// The key bytes are malformed for their declared algorithm.
    Malformed,
}

impl SmimePrivateKey {
    /// Parses a PKCS#8 `PrivateKeyInfo` document.
    pub(crate) fn from_pkcs8(document: &pkcs8::PrivateKeyInfo<'_>) -> Result<Self, KeyError> {
        match document.algorithm.oid {
            const_oid::db::rfc5912::RSA_ENCRYPTION => RsaPrivateKey::try_from(document)
                .map(|key| Self::Rsa(Zeroizing::new(key)))
                .map_err(|_| KeyError::Malformed),
            const_oid::db::rfc5912::ID_EC_PUBLIC_KEY => {
                let curve = document
                    .algorithm
                    .parameters_oid()
                    .map_err(|_| KeyError::Malformed)?;
                match curve {
                    const_oid::db::rfc5912::SECP_256_R_1 => {
                        ecdsa::SigningKey::try_from(document)
                            .map(|key| Self::EcdsaP256(Zeroizing::new(key)))
                            .map_err(|_| KeyError::Malformed)
                    }
                    const_oid::db::rfc5912::SECP_384_R_1 => {
                        ecdsa::SigningKey::try_from(document)
                            .map(|key| Self::EcdsaP384(Zeroizing::new(key)))
                            .map_err(|_| KeyError::Malformed)
                    }
                    _ => Err(KeyError::Unsupported),
                }
            }
            _ => Err(KeyError::Unsupported),
        }
    }

    /// Serializes the key as an unencrypted PKCS#8 document.
    pub(crate) fn to_pkcs8(&self) -> Result<Vec<u8>, KeyError> {
        let document = match self {
            Self::Rsa(key) => pkcs8::EncodePrivateKey::to_pkcs8_der(key.as_ref()),
            Self::EcdsaP256(key) => pkcs8::EncodePrivateKey::to_pkcs8_der(key.as_ref()),
            Self::EcdsaP384(key) => pkcs8::EncodePrivateKey::to_pkcs8_der(key.as_ref()),
        };
        document
            .map(|document| document.as_bytes().to_vec())
            .map_err(|_| KeyError::Malformed)
    }

    /// Returns the public key as a `SubjectPublicKeyInfo` document.
    ///
    /// Comparing these encodings proves that a private key belongs to a
    /// certificate without depending on a concrete key type.
    pub(crate) fn public_key_der(&self) -> Result<Vec<u8>, KeyError> {
        use spki::EncodePublicKey;
        let document = match self {
            Self::Rsa(key) => RsaPublicKey::from(key.as_ref()).to_public_key_der(),
            Self::EcdsaP256(key) => key.verifying_key().to_public_key_der(),
            Self::EcdsaP384(key) => key.verifying_key().to_public_key_der(),
        };
        document
            .map(|document| document.as_bytes().to_vec())
            .map_err(|_| KeyError::Malformed)
    }
}

/// The signature produced by one of the supported algorithms.
///
/// CMS carries ECDSA signatures as a DER `SEQUENCE { r, s }`, which is what
/// the `ecdsa` crate already produces, so both variants are raw byte strings.
#[derive(Clone, Debug)]
pub(crate) struct SmimeSignature(pub(crate) Vec<u8>);

/// A signing key that the CMS builder can use directly.
///
/// The `cms` builder is generic over the key type, so RSA and ECDSA cannot be
/// passed to it side by side. This wrapper owns the concrete signing key and
/// implements the `signature` traits once, dispatching to the right algorithm.
/// Owning the key (rather than borrowing a temporary) is required because the
/// RSA signing key is constructed from the parsed private key on the fly.
pub(crate) enum SmimeSigner {
    RsaSha256(rsa::pkcs1v15::SigningKey<Sha256>),
    RsaSha384(rsa::pkcs1v15::SigningKey<Sha384>),
    RsaSha512(rsa::pkcs1v15::SigningKey<Sha512>),
    EcdsaP256(ecdsa::SigningKey<p256::NistP256>),
    EcdsaP384(ecdsa::SigningKey<p384::NistP384>),
}

impl SmimeSigner {
    /// Builds the signer for `key` and `digest`.
    pub(crate) fn new(key: &SmimePrivateKey, digest: DigestAlgorithm) -> Option<Self> {
        match (key, digest) {
            (SmimePrivateKey::Rsa(key), DigestAlgorithm::Sha256) => {
                Some(Self::RsaSha256(rsa::pkcs1v15::SigningKey::new(
                    key.as_ref().clone(),
                )))
            }
            (SmimePrivateKey::Rsa(key), DigestAlgorithm::Sha384) => {
                Some(Self::RsaSha384(rsa::pkcs1v15::SigningKey::new(
                    key.as_ref().clone(),
                )))
            }
            (SmimePrivateKey::Rsa(key), DigestAlgorithm::Sha512) => {
                Some(Self::RsaSha512(rsa::pkcs1v15::SigningKey::new(
                    key.as_ref().clone(),
                )))
            }
            (SmimePrivateKey::EcdsaP256(key), _) => {
                Some(Self::EcdsaP256(key.as_ref().clone()))
            }
            (SmimePrivateKey::EcdsaP384(key), _) => {
                Some(Self::EcdsaP384(key.as_ref().clone()))
            }
        }
    }
}

/// The verifying key that matches a [`SmimeSigner`].
#[derive(Clone, Debug)]
pub(crate) enum SmimeVerifyingKey {
    RsaSha256(rsa::pkcs1v15::VerifyingKey<Sha256>),
    RsaSha384(rsa::pkcs1v15::VerifyingKey<Sha384>),
    RsaSha512(rsa::pkcs1v15::VerifyingKey<Sha512>),
    EcdsaP256(p256::ecdsa::VerifyingKey),
    EcdsaP384(p384::ecdsa::VerifyingKey),
}

impl signature::Keypair for SmimeSigner {
    type VerifyingKey = SmimeVerifyingKey;

    fn verifying_key(&self) -> Self::VerifyingKey {
        match self {
            Self::RsaSha256(key) => SmimeVerifyingKey::RsaSha256(
                <rsa::pkcs1v15::SigningKey<Sha256> as signature::Keypair>::verifying_key(key),
            ),
            Self::RsaSha384(key) => SmimeVerifyingKey::RsaSha384(
                <rsa::pkcs1v15::SigningKey<Sha384> as signature::Keypair>::verifying_key(key),
            ),
            Self::RsaSha512(key) => SmimeVerifyingKey::RsaSha512(
                <rsa::pkcs1v15::SigningKey<Sha512> as signature::Keypair>::verifying_key(key),
            ),
            Self::EcdsaP256(key) => SmimeVerifyingKey::EcdsaP256(key.verifying_key().clone()),
            Self::EcdsaP384(key) => SmimeVerifyingKey::EcdsaP384(key.verifying_key().clone()),
        }
    }
}

impl Signer<SmimeSignature> for SmimeSigner {
    fn try_sign(&self, message: &[u8]) -> signature::Result<SmimeSignature> {
        let bytes = match self {
            Self::RsaSha256(key) => key.try_sign(message)?.to_vec(),
            Self::RsaSha384(key) => key.try_sign(message)?.to_vec(),
            Self::RsaSha512(key) => key.try_sign(message)?.to_vec(),
            Self::EcdsaP256(key) => key.try_sign(message)?.to_bytes().to_vec(),
            Self::EcdsaP384(key) => key.try_sign(message)?.to_bytes().to_vec(),
        };
        Ok(SmimeSignature(bytes))
    }
}

impl spki::SignatureBitStringEncoding for SmimeSignature {
    fn to_bitstring(&self) -> der::Result<der::asn1::BitString> {
        der::asn1::BitString::from_bytes(&self.0)
    }
}

impl DynSignatureAlgorithmIdentifier for SmimeSigner {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        Ok(match self {
            Self::RsaSha256(_) => AlgorithmIdentifierOwned {
                oid: const_oid::db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
                parameters: Some(der::Any::encode_from(&der::Null::new()?)?.into()),
            },
            Self::RsaSha384(_) => AlgorithmIdentifierOwned {
                oid: const_oid::db::rfc5912::SHA_384_WITH_RSA_ENCRYPTION,
                parameters: Some(der::Any::encode_from(&der::Null::new()?)?.into()),
            },
            Self::RsaSha512(_) => AlgorithmIdentifierOwned {
                oid: const_oid::db::rfc5912::SHA_512_WITH_RSA_ENCRYPTION,
                parameters: Some(der::Any::encode_from(&der::Null::new()?)?.into()),
            },
            Self::EcdsaP256(_) => AlgorithmIdentifierOwned {
                oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_256,
                parameters: None,
            },
            Self::EcdsaP384(_) => AlgorithmIdentifierOwned {
                oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_384,
                parameters: None,
            },
        })
    }
}

/// The digest used with a given key type.
pub(crate) fn digest_for(key: &SmimePrivateKey, requested: DigestAlgorithm) -> DigestAlgorithm {
    match key {
        SmimePrivateKey::EcdsaP256(_) => DigestAlgorithm::Sha256,
        SmimePrivateKey::EcdsaP384(_) => DigestAlgorithm::Sha384,
        SmimePrivateKey::Rsa(_) => requested,
    }
}

/// The `AlgorithmIdentifier` OID for the signature produced by `key`.
pub(crate) fn signature_algorithm_oid(
    key: &SmimePrivateKey,
    digest: DigestAlgorithm,
) -> const_oid::ObjectIdentifier {
    match key {
        SmimePrivateKey::Rsa(_) => match digest {
            DigestAlgorithm::Sha256 => const_oid::db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
            DigestAlgorithm::Sha384 => const_oid::db::rfc5912::SHA_384_WITH_RSA_ENCRYPTION,
            DigestAlgorithm::Sha512 => const_oid::db::rfc5912::SHA_512_WITH_RSA_ENCRYPTION,
        },
        SmimePrivateKey::EcdsaP256(_) => const_oid::db::rfc5912::ECDSA_WITH_SHA_256,
        SmimePrivateKey::EcdsaP384(_) => const_oid::db::rfc5912::ECDSA_WITH_SHA_384,
    }
}

// Keeps the unused-import lint quiet while the trait is only referenced
// through the blanket implementations above.
const _: () = {
    fn _assert<T: SignatureAlgorithmIdentifier>() {}
};
