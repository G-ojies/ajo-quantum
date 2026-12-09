//! Messages signed with a member's Falcon-512 key.
//!
//! Every message starts with a distinct domain tag and binds the program id and the
//! circle, so a signature for one action, circle or deployment can never be reused
//! for another. Fixed-size fields only: no length ambiguity, no parser.
#![no_std]

pub type Key = [u8; 32];

pub const TAG_BIND: &[u8; 13] = b"AJOQ-v1/bind\0";
pub const TAG_CLAIM: &[u8; 13] = b"AJOQ-v1/claim";
pub const TAG_APPROVE: &[u8; 15] = b"AJOQ-v1/approve";

/// Proof of possession: the member proves they hold the private key for the
/// public key they register (stops anyone binding a key copied from someone else).
pub const BIND_LEN: usize = 13 + 32 * 4;
pub fn bind(program: &Key, circle: &Key, member: &Key, key_hash: &Key) -> [u8; BIND_LEN] {
    let mut m = [0u8; BIND_LEN];
    let mut w = W::new(&mut m);
    w.put(TAG_BIND);
    w.put(program);
    w.put(circle);
    w.put(member);
    w.put(key_hash);
    m
}

/// Payout authorisation for one round. `nonce` is the member's on-chain counter
/// and `expiry_slot` bounds how long a signed claim stays usable.
pub const CLAIM_LEN: usize = 13 + 32 * 3 + 1 + 32 + 8 * 3;
#[allow(clippy::too_many_arguments)]
pub fn claim(
    program: &Key,
    circle: &Key,
    member: &Key,
    round: u8,
    recipient: &Key,
    amount: u64,
    nonce: u64,
    expiry_slot: u64,
) -> [u8; CLAIM_LEN] {
    let mut m = [0u8; CLAIM_LEN];
    let mut w = W::new(&mut m);
    w.put(TAG_CLAIM);
    w.put(program);
    w.put(circle);
    w.put(member);
    w.put(&[round]);
    w.put(recipient);
    w.put(&amount.to_le_bytes());
    w.put(&nonce.to_le_bytes());
    w.put(&expiry_slot.to_le_bytes());
    m
}

/// A member's vote on a governance proposal (switch to post-quantum-only, rotate a key).
/// `target` is the member a key rotation is for (zero for other kinds) and `arg`
/// the new key's hash (zero for other kinds).
pub const APPROVE_LEN: usize = 15 + 32 * 3 + 1 + 32 + 32 + 32 + 8;
#[allow(clippy::too_many_arguments)]
pub fn approve(
    program: &Key,
    circle: &Key,
    proposal: &Key,
    kind: u8,
    target: &Key,
    arg: &Key,
    member: &Key,
    nonce: u64,
) -> [u8; APPROVE_LEN] {
    let mut m = [0u8; APPROVE_LEN];
    let mut w = W::new(&mut m);
    w.put(TAG_APPROVE);
    w.put(program);
    w.put(circle);
    w.put(proposal);
    w.put(&[kind]);
    w.put(target);
    w.put(arg);
    w.put(member);
    w.put(&nonce.to_le_bytes());
    m
}

struct W<'a> {
    buf: &'a mut [u8],
    at: usize,
}
impl<'a> W<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, at: 0 }
    }
    fn put(&mut self, b: &[u8]) {
        self.buf[self.at..self.at + b.len()].copy_from_slice(b);
        self.at += b.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lengths_are_filled_exactly() {
        let k = [7u8; 32];
        let b = bind(&k, &k, &k, &k);
        assert_eq!(&b[..13], TAG_BIND);
        let c = claim(&k, &k, &k, 3, &k, 5, 9, 11);
        assert_eq!(&c[CLAIM_LEN - 8..], &11u64.to_le_bytes());
        let a = approve(&k, &k, &k, 1, &k, &k, &k, 2);
        assert_eq!(&a[APPROVE_LEN - 8..], &2u64.to_le_bytes());
    }
    #[test]
    fn tags_differ_so_messages_cannot_cross() {
        assert_ne!(&TAG_BIND[..], &TAG_CLAIM[..]);
        assert_ne!(&TAG_CLAIM[..13], &TAG_APPROVE[..13]);
    }
}
