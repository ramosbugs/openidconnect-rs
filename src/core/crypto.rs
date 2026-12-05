use crate::core::jwk::CoreJsonCurveType;
use crate::core::{CoreJsonWebKey, CoreJsonWebKeyType, CoreJwsSigningAlgorithm};
use crate::helpers::Base64UrlEncodedBytes;
use crate::{JsonWebKey, SignatureVerificationError};

use std::ops::Deref;

fn rsa_public_key(
    key: &CoreJsonWebKey,
) -> Result<(&Base64UrlEncodedBytes, &Base64UrlEncodedBytes), String> {
    if *key.key_type() != CoreJsonWebKeyType::RSA {
        Err("RSA key required".to_string())
    } else {
        let n = key
            .n
            .as_ref()
            .ok_or_else(|| "RSA modulus `n` is missing".to_string())?;
        let e = key
            .e
            .as_ref()
            .ok_or_else(|| "RSA exponent `e` is missing".to_string())?;
        Ok((n, e))
    }
}

fn ec_public_key(
    key: &CoreJsonWebKey,
) -> Result<
    (
        &Base64UrlEncodedBytes,
        &Base64UrlEncodedBytes,
        &CoreJsonCurveType,
    ),
    String,
> {
    if *key.key_type() != CoreJsonWebKeyType::EllipticCurve {
        Err("EC key required".to_string())
    } else {
        let x = key
            .x
            .as_ref()
            .ok_or_else(|| "EC `x` part is missing".to_string())?;
        let y = key
            .y
            .as_ref()
            .ok_or_else(|| "EC `y` part is missing".to_string())?;
        let crv = key
            .crv
            .as_ref()
            .ok_or_else(|| "EC `crv` part is missing".to_string())?;
        Ok((x, y, crv))
    }
}

fn ed_public_key(
    key: &CoreJsonWebKey,
) -> Result<(&Base64UrlEncodedBytes, &CoreJsonCurveType), String> {
    if *key.key_type() != CoreJsonWebKeyType::OctetKeyPair {
        Err("OKP key required".to_string())
    } else {
        let x = key
            .x
            .as_ref()
            .ok_or_else(|| "OKP `x` part is missing".to_string())?;
        let crv = key
            .crv
            .as_ref()
            .ok_or_else(|| "OKP `crv` part is missing".to_string())?;
        Ok((x, crv))
    }
}

pub fn verify_rsa_signature(
    key: &CoreJsonWebKey,
    padding: impl rsa::traits::SignatureScheme,
    msg: &[u8],
    signature: &[u8],
) -> Result<(), SignatureVerificationError> {
    let (n, e) = rsa_public_key(key).map_err(SignatureVerificationError::InvalidKey)?;
    // let's n and e as a big integers to prevent issues with leading zeros
    // according to https://datatracker.ietf.org/doc/html/rfc7518#section-6.3.1.1
    // `n` is always unsigned (hence has sign plus)

    let n_bigint = rsa::BoxedUint::from_be_slice_vartime(n.deref());
    let e_bigint = rsa::BoxedUint::from_be_slice_vartime(e.deref());
    let public_key = rsa::PublicKey::new(n_bigint, e_bigint)
        .map_err(|e| SignatureVerificationError::InvalidKey(e.to_string()))?;

    public_key
        .verify(padding, msg, signature)
        .map_err(|_| SignatureVerificationError::CryptoError("bad signature".to_string()))
}

/// According to RFC5480, Section-2.2 implementations of Elliptic Curve Cryptography MUST support the uncompressed form.
/// The first octet of the octet string indicates whether the uncompressed or compressed form is used. For the uncompressed
/// form, the first octet has to be 0x04.
/// According to https://briansmith.org/rustdoc/ring/signature/index.html#ecdsa__fixed-details-fixed-length-pkcs11-style-ecdsa-signatures,
/// to recover the X and Y coordinates from an octet string, the Octet-String-To-Elliptic-Curve-Point Conversion
/// is used (Section 2.3.4 of https://www.secg.org/sec1-v2.pdf).
pub fn verify_ec_signature(
    key: &CoreJsonWebKey,
    msg: &[u8],
    signature: &[u8],
) -> Result<(), SignatureVerificationError> {
    use p256::ecdsa::signature::Verifier;

    let (x, y, crv) = ec_public_key(key).map_err(SignatureVerificationError::InvalidKey)?;
    let mut pk = vec![0x04];
    pk.extend(x.deref());
    pk.extend(y.deref());
    match *crv {
        CoreJsonCurveType::P256 => {
            let public_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&pk)
                .map_err(|e| SignatureVerificationError::InvalidKey(e.to_string()))?;
            public_key
                .verify(
                    msg,
                    &p256::ecdsa::Signature::from_slice(signature).map_err(|_| {
                        SignatureVerificationError::CryptoError("Invalid signature".to_string())
                    })?,
                )
                .map_err(|_| {
                    SignatureVerificationError::CryptoError("EC Signature was wrong".to_string())
                })
        }
        CoreJsonCurveType::P384 => {
            let public_key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&pk)
                .map_err(|e| SignatureVerificationError::InvalidKey(e.to_string()))?;
            public_key
                .verify(
                    msg,
                    &p384::ecdsa::Signature::from_slice(signature).map_err(|_| {
                        SignatureVerificationError::CryptoError("Invalid signature".to_string())
                    })?,
                )
                .map_err(|_| {
                    SignatureVerificationError::CryptoError("EC Signature was wrong".to_string())
                })
        }
        CoreJsonCurveType::P521 => Err(SignatureVerificationError::UnsupportedAlg(
            "P521".to_string(),
        )),
        _ => Err(SignatureVerificationError::InvalidKey(format!(
            "unrecognized curve `{crv:?}`"
        ))),
    }
}

pub fn verify_ed_signature(
    key: &CoreJsonWebKey,
    msg: &[u8],
    signature: &[u8],
) -> Result<(), SignatureVerificationError> {
    use ed25519_dalek::Verifier;

    let (x, crv) = ed_public_key(key).map_err(SignatureVerificationError::InvalidKey)?;

    match *crv {
        CoreJsonCurveType::Ed25519 => {
            let public_key = ed25519_dalek::VerifyingKey::try_from(x.deref().as_slice())
                .map_err(|e| SignatureVerificationError::InvalidKey(e.to_string()))?;

            public_key
                .verify(
                    msg,
                    &ed25519_dalek::Signature::from_slice(signature).map_err(|_| {
                        SignatureVerificationError::CryptoError("invalid signature".to_string())
                    })?,
                )
                .map_err(|_| {
                    SignatureVerificationError::CryptoError("incorrect EdDSA signature".to_string())
                })
        }
        _ => Err(SignatureVerificationError::InvalidKey(format!(
            "unrecognized curve `{crv:?}`"
        ))),
    }
}

fn akp_public_key(key: &CoreJsonWebKey) -> Result<&Base64UrlEncodedBytes, String> {
    if *key.key_type() != CoreJsonWebKeyType::AlgorithmKeyPair {
        Err("AKP key required".to_string())
    } else if key.alg.is_none() {
        Err("AKP key must specify `alg`".to_string())
    } else {
        key.pub_key
            .as_ref()
            .ok_or_else(|| "AKP `pub` part is missing".to_string())
    }
}

fn verify_mldsa_param<P: ml_dsa::MlDsaParams>(
    raw_pk: &[u8],
    msg: &[u8],
    signature: &[u8],
    alg_name: &str,
) -> Result<(), SignatureVerificationError> {
    use ml_dsa::{EncodedVerifyingKey, Signature, Verifier, VerifyingKey};

    let enc_pk = EncodedVerifyingKey::<P>::try_from(raw_pk).map_err(|_| {
        SignatureVerificationError::InvalidKey(format!(
            "{alg_name} public key must be {} bytes, got {}",
            core::mem::size_of::<EncodedVerifyingKey<P>>(),
            raw_pk.len()
        ))
    })?;
    let public_key = VerifyingKey::<P>::decode(&enc_pk);
    let sig = Signature::<P>::try_from(signature).map_err(|_| {
        SignatureVerificationError::CryptoError(format!("invalid {alg_name} signature"))
    })?;

    public_key.verify(msg, &sig).map_err(|_| {
        SignatureVerificationError::CryptoError(format!("incorrect {alg_name} signature"))
    })
}

pub fn verify_mldsa_signature(
    key: &CoreJsonWebKey,
    alg: &CoreJwsSigningAlgorithm,
    msg: &[u8],
    signature: &[u8],
) -> Result<(), SignatureVerificationError> {
    let pub_bytes = akp_public_key(key).map_err(SignatureVerificationError::InvalidKey)?;
    let raw_pk = pub_bytes.deref().as_slice();

    match *alg {
        CoreJwsSigningAlgorithm::MlDsa44 => {
            verify_mldsa_param::<ml_dsa::MlDsa44>(raw_pk, msg, signature, "ML-DSA-44")
        }
        CoreJwsSigningAlgorithm::MlDsa65 => {
            verify_mldsa_param::<ml_dsa::MlDsa65>(raw_pk, msg, signature, "ML-DSA-65")
        }
        CoreJwsSigningAlgorithm::MlDsa87 => {
            verify_mldsa_param::<ml_dsa::MlDsa87>(raw_pk, msg, signature, "ML-DSA-87")
        }
        _ => Err(SignatureVerificationError::UnsupportedAlg(format!(
            "{alg:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use crate::core::crypto::{verify_mldsa_signature, verify_rsa_signature};
    use crate::core::{CoreJsonWebKey, CoreJwsSigningAlgorithm, CoreMlDsaPrivateSigningKey};
    use crate::{PrivateSigningKey, SignatureVerificationError};

    use base64::prelude::BASE64_URL_SAFE_NO_PAD;
    use base64::Engine;
    use sha2::Digest;

    #[test]
    fn test_leading_zeros_are_parsed_correctly() {
        // The message we signed
        let msg = "THIS IS A SIGNATURE TEST";
        let signature = BASE64_URL_SAFE_NO_PAD.decode("bg0ohqKwYHAiODeG6qkJ-6IhodN7LGPxAh4hbWeIoBdSXrXMt8Ft8U0BV7vANPvF56h20XB9C0021x2kt7iAbMgPNcZ7LCuXMPPq04DrBpMHafH5BXBwnyDKJKrzDm5sfr6OgEkcxSLHaSJ6gTWQ3waPt6_SeH2-Fi74rg13MHyX-0iqz7bZveoBbGIs5yQCwvXgrDS9zW5LUwUHozHfE6FuSi_Z92ioXeu7FHHDg1KFfg3hs8ZLx4wAX15Vw2GCQOzvyNdbItxXRLnrN1NPqxFquVNo5RGlx6ihR1Jfe7y_n0NSR2q2TuU4cIwR0LRwEaANy5SDqtleQPrTEn8nGQ").unwrap();
        // RSA pub key with leading 0
        let key : CoreJsonWebKey = serde_json::from_value(serde_json::json!(
            {
            "kty": "RSA",
            "e": "AQAB",
            "use": "sig",
            "kid": "TEST_KEY_ID",
            "alg": "RS256",
            "n": "AN0M6Y760b9Ok2PxDOps1TgSmiOaR9mLIfUHtZ_o-6JypOckGcl1CxrteyokOb3WyDsfIAN9fFNrycv5YoLKO7sh0IcfzNEXFgzK84HTBcGuqhN8NV98Z6N9EryUrgJYsJeVoPYm0MzkDe4NyWHhnq-9OyNCQzVELH0NhhViQqRyM92OPrJcQlk8s3ZvcgRmkd-rEtRua8SbS3GEvfvgweVy5-qcJCGoziKfx-IteMOm6yKoHvqisKb91N-qw_kSS4YQUx-DZVDo2g24F7VIbcYzJGUOU674HUF1j-wJyXzG3VV8lAXD8hABs5Lh87gr8_hIZD5gbYBJRObJk9XZbfk"
            }
        )).unwrap();

        let mut hasher = sha2::Sha256::new();
        hasher.update(msg);
        let hash = hasher.finalize().to_vec();
        assert! {
            verify_rsa_signature(
                &key,
                rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
                &hash,
                &signature,
            ).is_ok()
        }
    }

    #[test]
    fn test_verify_mldsa_signature_error_paths() {
        let msg = b"test-message";
        let sk = CoreMlDsaPrivateSigningKey::from_ml_dsa_65_seed([0x24u8; 32], None);
        let pk = sk.as_verification_key();
        let sig = sk.sign(&CoreJwsSigningAlgorithm::MlDsa65, msg).unwrap();

        // Non-AKP key must be rejected.
        let rsa_key = CoreJsonWebKey::new_rsa(vec![1, 2, 3], vec![1, 0, 1], None);
        assert!(matches!(
            verify_mldsa_signature(&rsa_key, &CoreJwsSigningAlgorithm::MlDsa65, msg, &sig),
            Err(SignatureVerificationError::InvalidKey(ref err)) if err == "AKP key required"
        ));

        // AKP key without `alg` must be rejected.
        let mut no_alg = serde_json::to_value(&pk).unwrap();
        no_alg.as_object_mut().unwrap().remove("alg");
        let no_alg_key: CoreJsonWebKey = serde_json::from_value(no_alg).unwrap();
        assert!(matches!(
            verify_mldsa_signature(&no_alg_key, &CoreJwsSigningAlgorithm::MlDsa65, msg, &sig),
            Err(SignatureVerificationError::InvalidKey(ref err)) if err == "AKP key must specify `alg`"
        ));

        // AKP key without `pub` must be rejected.
        let no_pub_key: CoreJsonWebKey =
            serde_json::from_str(r#"{"kty":"AKP","use":"sig","alg":"ML-DSA-65"}"#).unwrap();
        assert!(matches!(
            verify_mldsa_signature(&no_pub_key, &CoreJwsSigningAlgorithm::MlDsa65, msg, &sig),
            Err(SignatureVerificationError::InvalidKey(ref err)) if err == "AKP `pub` part is missing"
        ));

        // Wrong-length public key must fail with InvalidKey.
        let short_pk =
            CoreJsonWebKey::new_akp(vec![0u8; 16], CoreJwsSigningAlgorithm::MlDsa65, None);
        assert!(matches!(
            verify_mldsa_signature(&short_pk, &CoreJwsSigningAlgorithm::MlDsa65, msg, &sig),
            Err(SignatureVerificationError::InvalidKey(ref err)) if err.contains("ML-DSA-65 public key must be")
        ));

        // Truncated/malformed signature must fail with CryptoError.
        assert!(matches!(
            verify_mldsa_signature(&pk, &CoreJwsSigningAlgorithm::MlDsa65, msg, b"short"),
            Err(SignatureVerificationError::CryptoError(ref err)) if err == "invalid ML-DSA-65 signature"
        ));

        // Non-ML-DSA algorithm passed to verify_mldsa_signature must fail with UnsupportedAlg.
        assert!(matches!(
            verify_mldsa_signature(
                &pk,
                &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                msg,
                &sig,
            ),
            Err(SignatureVerificationError::UnsupportedAlg(_))
        ));
    }
}
