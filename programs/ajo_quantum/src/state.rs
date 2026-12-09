use anchor_lang::prelude::*;

pub const MAX_MEMBERS: usize = 8;
pub const PK_LEN: usize = 897;
pub const PREPARED_LEN: usize = 1024;
pub const SIG_LEN: usize = 666;
/// A signed claim may be used for at most this many slots (~3 minutes).
pub const MAX_CLAIM_WINDOW: u64 = 450;
/// A proposal stays open for this many slots (~1 day).
pub const PROPOSAL_SLOTS: u64 = 216_000;

#[account]
#[derive(InitSpace)]
pub struct Circle {
    pub creator: Pubkey,
    pub id: u64,
    /// Lamports each member pays per round.
    pub contribution: u64,
    pub max_members: u8,
    /// Falcon approvals needed to pass a proposal.
    pub threshold: u8,
    #[max_len(MAX_MEMBERS)]
    pub members: Vec<Pubkey>,
    pub started: bool,
    pub finished: bool,
    /// Index into `members` of who is paid this round (payout order = join order).
    pub round: u8,
    /// Bit i set = members[i] has paid this round.
    pub paid_mask: u16,
    /// Once true, Ed25519 signatures are no longer needed (or trusted) for payouts and votes.
    pub pq_only: bool,
    pub proposals: u32,
    pub bump: u8,
}

impl Circle {
    pub fn index_of(&self, k: &Pubkey) -> Option<usize> {
        self.members.iter().position(|m| m == k)
    }
    pub fn all_paid(&self) -> bool {
        self.paid_mask.count_ones() as usize == self.members.len()
    }
    pub fn pot(&self) -> Option<u64> {
        self.contribution.checked_mul(self.members.len() as u64)
    }
}

/// A member's Falcon-512 key. Zero-copy: the 1,024-byte prepared key is read
/// straight from account data at every verify, no copy.
#[account(zero_copy)]
#[repr(C)]
pub struct MemberKey {
    /// NTT form of the key, filled at bind; what every verify uses.
    pub prepared: [u8; PREPARED_LEN],
    /// The 897-byte public key, written in chunks (it does not fit one transaction).
    pub raw: [u8; PK_LEN],
    pub bound: u8,
    pub _pad0: [u8; 6],
    pub circle: Pubkey,
    pub member: Pubkey,
    /// SHA-256 of `raw`, set at bind.
    pub key_hash: [u8; 32],
    /// Set by a passed rotation vote: the next bind must use a key with this hash.
    pub expected_hash: [u8; 32],
    /// Increases with every Falcon-signed action, so a signature works once.
    pub nonce: u64,
    pub written: u16,
    pub _pad1: [u8; 6],
}

impl MemberKey {
    pub const SPACE: usize = 8 + core::mem::size_of::<MemberKey>();
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace, Debug)]
pub enum ProposalKind {
    /// Stop accepting Ed25519 as an authoriser; Falcon alone from now on.
    SetPqOnly,
    /// Replace `target`'s Falcon key with the key whose hash is `arg` (lost key recovery).
    RotateKey,
}

impl ProposalKind {
    pub fn code(&self) -> u8 {
        match self {
            ProposalKind::SetPqOnly => 1,
            ProposalKind::RotateKey => 2,
        }
    }
}

#[account]
#[derive(InitSpace)]
pub struct Proposal {
    pub circle: Pubkey,
    pub index: u32,
    pub kind: ProposalKind,
    pub target: Pubkey,
    pub arg: [u8; 32],
    pub approvals: u16,
    pub expiry_slot: u64,
    pub executed: bool,
    pub bump: u8,
}
