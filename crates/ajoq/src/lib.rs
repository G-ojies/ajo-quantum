//! Falcon-512 keys and signatures for Ajo Quantum members.
//!
//! Signing uses PQClean's Falcon-512 (the implementation the on-chain verifier,
//! blueshift-gg/solana-falcon512, was cross-checked against). Signatures are the
//! compressed format (header 0x39), zero-padded to 666 bytes as the verifier expects.
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey};
use sha2::{Digest, Sha256};

pub const PK_LEN: usize = 897;
pub const SIG_LEN: usize = 666;

pub struct Keypair {
    pub pk: [u8; PK_LEN],
    sk: falcon512::SecretKey,
}

impl Keypair {
    pub fn generate() -> Self {
        let (pk, sk) = falcon512::keypair();
        Self { pk: pk.as_bytes().try_into().expect("falcon-512 pk is 897 bytes"), sk }
    }

    pub fn from_bytes(pk: &[u8], sk: &[u8]) -> Result<Self, String> {
        let pk: [u8; PK_LEN] = pk.try_into().map_err(|_| format!("public key must be {PK_LEN} bytes"))?;
        let sk = falcon512::SecretKey::from_bytes(sk).map_err(|e| format!("bad secret key: {e:?}"))?;
        Ok(Self { pk, sk })
    }

    pub fn secret_bytes(&self) -> &[u8] {
        self.sk.as_bytes()
    }

    /// SHA-256 of the 897-byte public key: the short id the program stores and checks.
    pub fn key_hash(&self) -> [u8; 32] {
        key_hash(&self.pk)
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; SIG_LEN] {
        let sig = falcon512::detached_sign(msg, &self.sk);
        let b = sig.as_bytes();
        assert!(b.len() <= SIG_LEN && b[0] == 0x39, "unexpected Falcon signature encoding");
        let mut out = [0u8; SIG_LEN];
        out[..b.len()].copy_from_slice(b);
        out
    }
}

pub fn key_hash(pk: &[u8; PK_LEN]) -> [u8; 32] {
    Sha256::digest(pk).into()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_falcon512::{Falcon512Pubkey, Falcon512Signature};

    fn onchain_verify(pk: &[u8; PK_LEN], msg: &[u8], sig: &[u8; SIG_LEN]) -> bool {
        let pk = Falcon512Pubkey::<false>::try_from(&pk[..]).unwrap();
        let prepared = pk.try_prepare_pubkey().unwrap();
        Falcon512Signature::try_from(&sig[..]).unwrap().verify_with_prepared(msg, &prepared)
    }

    #[test]
    fn signer_and_onchain_verifier_agree() {
        let k = Keypair::generate();
        let id = [1u8; 32];
        let msg = ajoq_msg::claim(&id, &id, &id, 0, &id, 1_000, 0, 500);
        for _ in 0..20 {
            assert!(onchain_verify(&k.pk, &msg, &k.sign(&msg)));
        }
    }

    #[test]
    fn verifier_rejects_wrong_message_key_or_bytes() {
        let a = Keypair::generate();
        let b = Keypair::generate();
        let id = [2u8; 32];
        let msg = ajoq_msg::claim(&id, &id, &id, 0, &id, 1_000, 0, 500);
        let sig = a.sign(&msg);
        // Same claim but a different amount.
        let other = ajoq_msg::claim(&id, &id, &id, 0, &id, 1_001, 0, 500);
        assert!(!onchain_verify(&a.pk, &other, &sig));
        // Someone else's key.
        assert!(!onchain_verify(&b.pk, &msg, &sig));
        // One flipped bit in the signature body.
        let mut bad = sig;
        bad[100] ^= 1;
        assert!(!onchain_verify(&a.pk, &msg, &bad));
    }

    #[test]
    fn secret_key_round_trips() {
        let k = Keypair::generate();
        let k2 = Keypair::from_bytes(&k.pk, k.secret_bytes()).unwrap();
        let msg = b"x";
        assert!(onchain_verify(&k.pk, msg, &k2.sign(msg)));
    }
}
