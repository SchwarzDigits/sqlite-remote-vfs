//! Signers for the post-quantum login algorithms, shared by the tests that log in with them. The composite builds its
//! message representative here, independently of any server code.

// Each test binary that includes this module uses a part of it.
#![allow(dead_code)]

use std::sync::Arc;

use ml_dsa::signature::Keypair as _;
use ml_dsa::{MlDsa87, SigningKey};
use p384::ecdsa::signature::Signer as _;
use sha2::{Digest as _, Sha512};
use sqlite_remote_vfs::{Algorithm, LOGIN_CONTEXT, Signer};

/// The draft's prefix of every composite message representative.
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// The composite's label, also the context of its ML-DSA half.
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn ml_dsa_key() -> SigningKey<MlDsa87> {
    SigningKey::from_seed(&random::<32>().into())
}

/// An ML-DSA-87 key that signs under `context`, which is `LOGIN_CONTEXT` for a valid login.
pub struct MlDsaKey {
    key: SigningKey<MlDsa87>,
    context: &'static [u8],
}

impl MlDsaKey {
    pub fn fresh() -> Arc<dyn Signer> {
        Self::under(LOGIN_CONTEXT)
    }

    pub fn under(context: &'static [u8]) -> Arc<dyn Signer> {
        Arc::new(MlDsaKey {
            key: ml_dsa_key(),
            context,
        })
    }
}

impl Signer for MlDsaKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa87
    }

    fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().encode().to_vec()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key
            .expanded_key()
            .sign_deterministic(message, self.context)
            .unwrap()
            .encode()
            .to_vec()
    }
}

/// A key of the composite id-MLDSA87-ECDSA-P384-SHA512 of draft-ietf-lamps-pq-composite-sigs-19 that signs under
/// `context`, which is `LOGIN_CONTEXT` for a valid login.
pub struct CompositeKey {
    ml_dsa: SigningKey<MlDsa87>,
    ecdsa: p384::ecdsa::SigningKey,
    context: &'static [u8],
}

impl CompositeKey {
    pub fn fresh() -> Arc<dyn Signer> {
        Self::under(LOGIN_CONTEXT)
    }

    pub fn under(context: &'static [u8]) -> Arc<dyn Signer> {
        let ecdsa = loop {
            // A random 48-byte string is a valid scalar almost always.
            if let Ok(key) = p384::ecdsa::SigningKey::from_slice(&random::<48>()) {
                break key;
            }
        };
        Arc::new(CompositeKey {
            ml_dsa: ml_dsa_key(),
            ecdsa,
            context,
        })
    }

    /// The message representative M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).
    fn represented(&self, message: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(COMPOSITE_PREFIX);
        out.extend_from_slice(COMPOSITE_LABEL);
        out.push(self.context.len() as u8);
        out.extend_from_slice(self.context);
        out.extend_from_slice(&Sha512::digest(message));
        out
    }
}

impl Signer for CompositeKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa87EcdsaP384
    }

    fn public_key(&self) -> Vec<u8> {
        let mut key = self.ml_dsa.verifying_key().encode().to_vec();
        key.extend_from_slice(self.ecdsa.verifying_key().to_sec1_point(false).as_bytes());
        key
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let represented = self.represented(message);
        let mut signature = self
            .ml_dsa
            .expanded_key()
            .sign_deterministic(&represented, COMPOSITE_LABEL)
            .unwrap()
            .encode()
            .to_vec();
        let ecdsa: p384::ecdsa::Signature = self.ecdsa.sign(&represented);
        signature.extend_from_slice(ecdsa.to_der().as_bytes());
        signature
    }
}
