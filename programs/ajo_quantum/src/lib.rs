//! Ajo Quantum: a rotating savings circle (ajo, esusu) on Solana where every
//! payout and every governance vote needs the member's Falcon-512 signature,
//! verified on chain.
//!
//! Today a claim needs BOTH the member's Ed25519 signature and their Falcon-512
//! signature (hybrid: breaking one scheme is not enough). When the members
//! decide the quantum threat is real, an m-of-n Falcon vote switches the circle
//! to post-quantum only: from then on Ed25519 authorises nothing, and the fee
//! payer can be anyone because it only carries the transaction.
//!
//! The pot is held by the circle account itself (a PDA: no private key, so
//! nothing for a quantum computer to recover).

#![allow(unexpected_cfgs)]

use anchor_lang::prelude::*;
use anchor_lang::system_program::{self, Transfer};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature};

pub mod error;
pub mod state;

pub use error::AjoqError;
pub use state::*;

declare_id!("7HvM2FvGBZKjzo9tGtkV7WMhJeKkdRD772ppdUUxQuFh");

/// Decode a raw 897-byte key and write its prepared (NTT) form into `out`.
/// Kept out of line so its 2 KB of temporaries get their own stack frame.
#[inline(never)]
pub fn prepare_into(raw: &[u8; PK_LEN], out: &mut [u8; PREPARED_LEN]) -> Result<()> {
    let pk = Falcon512Pubkey::<false>::try_from_slice(&raw[..]).map_err(|_| AjoqError::BadKey)?;
    let prepared = pk.try_prepare_pubkey().map_err(|_| AjoqError::BadKey)?;
    out.copy_from_slice(prepared.as_bytes());
    Ok(())
}

/// Verify a 666-byte Falcon-512 signature against a prepared key stored in account data.
#[inline(never)]
pub fn falcon_ok(prepared: &[u8; PREPARED_LEN], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = Falcon512PreparedPubkey::<false>::try_from_slice(&prepared[..]) else {
        return false;
    };
    let Ok(sig) = Falcon512Signature::try_from_slice(sig) else {
        return false;
    };
    sig.verify_with_prepared(msg, pk)
}

#[event]
pub struct KeyBound {
    pub circle: Pubkey,
    pub member: Pubkey,
    pub key_hash: [u8; 32],
}
#[event]
pub struct PaidOut {
    pub circle: Pubkey,
    pub round: u8,
    pub member: Pubkey,
    pub recipient: Pubkey,
    pub amount: u64,
    pub pq_only: bool,
}
#[event]
pub struct ProposalPassed {
    pub circle: Pubkey,
    pub proposal: Pubkey,
    pub kind: ProposalKind,
}

#[program]
pub mod ajo_quantum {
    use super::*;

    pub fn create_circle(
        ctx: Context<CreateCircle>,
        id: u64,
        contribution: u64,
        max_members: u8,
        threshold: u8,
    ) -> Result<()> {
        require!(
            (2..=MAX_MEMBERS as u8).contains(&max_members)
                && threshold >= 1
                && threshold <= max_members
                && contribution > 0,
            AjoqError::BadParams
        );
        let c = &mut ctx.accounts.circle;
        c.creator = ctx.accounts.creator.key();
        c.id = id;
        c.contribution = contribution;
        c.max_members = max_members;
        c.threshold = threshold;
        c.members = Vec::new();
        c.bump = ctx.bumps.circle;
        Ok(())
    }

    pub fn join(ctx: Context<Join>) -> Result<()> {
        let c = &mut ctx.accounts.circle;
        require!(!c.started, AjoqError::AlreadyStarted);
        require!(c.members.len() < c.max_members as usize, AjoqError::Full);
        let m = ctx.accounts.member.key();
        require!(c.index_of(&m).is_none(), AjoqError::AlreadyMember);
        c.members.push(m);
        Ok(())
    }

    /// Create the account that will hold a member's Falcon key.
    pub fn open_key(ctx: Context<OpenKey>) -> Result<()> {
        let c = &ctx.accounts.circle;
        require!(c.index_of(&ctx.accounts.member.key()).is_some(), AjoqError::NotMember);
        let mut k = ctx.accounts.member_key.load_init()?;
        k.circle = c.key();
        k.member = ctx.accounts.member.key();
        Ok(())
    }

    /// Write part of the 897-byte public key. Chunks go in order; offset 0 restarts.
    /// Before a key is bound only the member may write. After a rotation vote anyone
    /// may, because bind only accepts the key whose hash the circle approved.
    pub fn write_key(ctx: Context<WriteKey>, offset: u16, data: Vec<u8>) -> Result<()> {
        let mut k = ctx.accounts.member_key.load_mut()?;
        require!(k.bound == 0, AjoqError::AlreadyBound);
        let rotating = k.expected_hash != [0u8; 32];
        require!(rotating || ctx.accounts.writer.key() == k.member, AjoqError::NotMember);
        let start = offset as usize;
        let end = start.checked_add(data.len()).ok_or(AjoqError::BadChunk)?;
        require!(end <= PK_LEN && (start == 0 || start == k.written as usize), AjoqError::BadChunk);
        k.raw[start..end].copy_from_slice(&data);
        k.written = end as u16;
        Ok(())
    }

    /// Check the key, prepare it for fast verification, and require a proof of
    /// possession: a Falcon signature over (program, circle, member, key hash).
    pub fn bind_key(ctx: Context<BindKey>, sig: Vec<u8>) -> Result<()> {
        let circle = ctx.accounts.circle.key();
        let mut k = ctx.accounts.member_key.load_mut()?;
        require!(k.bound == 0, AjoqError::AlreadyBound);
        require!(k.written as usize == PK_LEN, AjoqError::KeyIncomplete);
        let key_hash = solana_sha256_hasher::hash(&k.raw).to_bytes();
        if k.expected_hash != [0u8; 32] {
            require!(key_hash == k.expected_hash, AjoqError::WrongRotationKey);
        }
        {
            let k = &mut *k;
            prepare_into(&k.raw, &mut k.prepared)?;
        }
        let member = k.member;
        let msg = ajoq_msg::bind(&crate::ID.to_bytes(), &circle.to_bytes(), &member.to_bytes(), &key_hash);
        require!(falcon_ok(&k.prepared, &msg, &sig), AjoqError::BadSignature);
        k.key_hash = key_hash;
        k.expected_hash = [0u8; 32];
        k.bound = 1;
        emit!(KeyBound { circle, member, key_hash });
        Ok(())
    }

    /// Start the circle. Every member must already have a bound Falcon key:
    /// pass their MemberKey accounts in join order as remaining accounts.
    pub fn start<'info>(ctx: Context<'info, Start<'info>>) -> Result<()> {
        let circle_key = ctx.accounts.circle.key();
        let c = &mut ctx.accounts.circle;
        require!(!c.started, AjoqError::AlreadyStarted);
        require!(c.members.len() >= 2, AjoqError::TooFewMembers);
        require!(ctx.remaining_accounts.len() == c.members.len(), AjoqError::KeysMissing);
        for (m, acc) in c.members.iter().zip(ctx.remaining_accounts.iter()) {
            let (want, _) = Pubkey::find_program_address(&[b"mkey", circle_key.as_ref(), m.as_ref()], &crate::ID);
            require_keys_eq!(acc.key(), want, AjoqError::WrongAccount);
            let loader = AccountLoader::<MemberKey>::try_from(acc)?;
            require!(loader.load()?.bound == 1, AjoqError::KeysMissing);
        }
        c.started = true;
        Ok(())
    }

    /// Pay this round's contribution into the pot. Paying in is low risk, so a
    /// plain Ed25519 signer is enough.
    pub fn contribute(ctx: Context<Contribute>) -> Result<()> {
        let c = &ctx.accounts.circle;
        require!(c.started, AjoqError::NotStarted);
        require!(!c.finished, AjoqError::Finished);
        let i = c.index_of(&ctx.accounts.member.key()).ok_or(AjoqError::NotMember)?;
        require!(c.paid_mask & (1 << i) == 0, AjoqError::AlreadyPaid);
        let amount = c.contribution;
        system_program::transfer(
            CpiContext::new(
                ctx.accounts.system_program.key(),
                Transfer { from: ctx.accounts.member.to_account_info(), to: ctx.accounts.circle.to_account_info() },
            ),
            amount,
        )?;
        ctx.accounts.circle.paid_mask |= 1 << i;
        Ok(())
    }

    /// Pay the pot to this round's member, to any recipient they chose and signed for.
    pub fn claim_payout(ctx: Context<ClaimPayout>, expiry_slot: u64, sig: Vec<u8>) -> Result<()> {
        let circle_key = ctx.accounts.circle.key();
        let c = &ctx.accounts.circle;
        require!(c.started, AjoqError::NotStarted);
        require!(!c.finished, AjoqError::Finished);
        require!(c.all_paid(), AjoqError::NotAllPaid);
        let member = ctx.accounts.member.key();
        require_keys_eq!(c.members[c.round as usize], member, AjoqError::WrongPayee);
        if !c.pq_only {
            require!(ctx.accounts.member.is_signer, AjoqError::Ed25519Required);
        }
        let slot = Clock::get()?.slot;
        require!(
            slot <= expiry_slot && expiry_slot <= slot.saturating_add(MAX_CLAIM_WINDOW),
            AjoqError::Expired
        );
        let amount = c.pot().ok_or(AjoqError::Overflow)?;
        let round = c.round;
        let recipient = ctx.accounts.recipient.key();
        {
            let mut k = ctx.accounts.member_key.load_mut()?;
            require!(k.bound == 1, AjoqError::KeyNotBound);
            let msg = ajoq_msg::claim(
                &crate::ID.to_bytes(),
                &circle_key.to_bytes(),
                &member.to_bytes(),
                round,
                &recipient.to_bytes(),
                amount,
                k.nonce,
                expiry_slot,
            );
            require!(falcon_ok(&k.prepared, &msg, &sig), AjoqError::BadSignature);
            k.nonce = k.nonce.checked_add(1).ok_or(AjoqError::Overflow)?;
        }
        // The circle is owned by this program, so it can move its own lamports.
        ctx.accounts.circle.sub_lamports(amount)?;
        ctx.accounts.recipient.add_lamports(amount)?;
        let c = &mut ctx.accounts.circle;
        c.paid_mask = 0;
        c.round += 1;
        if c.round as usize == c.members.len() {
            c.finished = true;
        }
        emit!(PaidOut { circle: circle_key, round, member, recipient, amount, pq_only: c.pq_only });
        Ok(())
    }

    /// Open a proposal. Anyone in the circle may propose; only Falcon votes pass it.
    pub fn propose(ctx: Context<Propose>, kind: ProposalKind, target: Pubkey, arg: [u8; 32]) -> Result<()> {
        let circle_key = ctx.accounts.circle.key();
        let c = &mut ctx.accounts.circle;
        require!(c.index_of(&ctx.accounts.proposer.key()).is_some(), AjoqError::NotMember);
        if kind == ProposalKind::RotateKey {
            require!(c.index_of(&target).is_some() && arg != [0u8; 32], AjoqError::BadParams);
        } else {
            require!(target == Pubkey::default() && arg == [0u8; 32], AjoqError::BadParams);
        }
        let p = &mut ctx.accounts.proposal;
        p.circle = circle_key;
        p.index = c.proposals;
        p.kind = kind;
        p.target = target;
        p.arg = arg;
        p.expiry_slot = Clock::get()?.slot.saturating_add(PROPOSAL_SLOTS);
        p.bump = ctx.bumps.proposal;
        c.proposals = c.proposals.checked_add(1).ok_or(AjoqError::Overflow)?;
        Ok(())
    }

    /// One member's vote: a Falcon signature over the proposal (plus their
    /// Ed25519 signature until the circle is post-quantum only).
    pub fn approve(ctx: Context<Approve>, sig: Vec<u8>) -> Result<()> {
        let c = &ctx.accounts.circle;
        let member = ctx.accounts.member.key();
        let i = c.index_of(&member).ok_or(AjoqError::NotMember)?;
        if !c.pq_only {
            require!(ctx.accounts.member.is_signer, AjoqError::Ed25519Required);
        }
        let p = &ctx.accounts.proposal;
        require!(!p.executed, AjoqError::AlreadyExecuted);
        require!(Clock::get()?.slot <= p.expiry_slot, AjoqError::Expired);
        require!(p.approvals & (1 << i) == 0, AjoqError::AlreadyApproved);
        {
            let mut k = ctx.accounts.member_key.load_mut()?;
            require!(k.bound == 1, AjoqError::KeyNotBound);
            let msg = ajoq_msg::approve(
                &crate::ID.to_bytes(),
                &c.key().to_bytes(),
                &p.key().to_bytes(),
                p.kind.code(),
                &p.target.to_bytes(),
                &p.arg,
                &member.to_bytes(),
                k.nonce,
            );
            require!(falcon_ok(&k.prepared, &msg, &sig), AjoqError::BadSignature);
            k.nonce = k.nonce.checked_add(1).ok_or(AjoqError::Overflow)?;
        }
        ctx.accounts.proposal.approvals |= 1 << i;
        Ok(())
    }

    /// Apply a proposal that has enough Falcon approvals. Anyone may call this.
    /// For a key rotation, pass the target's MemberKey as the only remaining account.
    pub fn execute<'info>(ctx: Context<'info, Execute<'info>>) -> Result<()> {
        let circle_key = ctx.accounts.circle.key();
        let p = &ctx.accounts.proposal;
        require!(!p.executed, AjoqError::AlreadyExecuted);
        require!(
            p.approvals.count_ones() >= ctx.accounts.circle.threshold as u32,
            AjoqError::NotEnoughApprovals
        );
        match p.kind {
            ProposalKind::SetPqOnly => ctx.accounts.circle.pq_only = true,
            ProposalKind::RotateKey => {
                let acc = ctx.remaining_accounts.first().ok_or(AjoqError::WrongAccount)?;
                let (want, _) =
                    Pubkey::find_program_address(&[b"mkey", circle_key.as_ref(), p.target.as_ref()], &crate::ID);
                require_keys_eq!(acc.key(), want, AjoqError::WrongAccount);
                let loader = AccountLoader::<MemberKey>::try_from(acc)?;
                let mut k = loader.load_mut()?;
                k.bound = 0;
                k.written = 0;
                k.expected_hash = p.arg;
                k.prepared = [0u8; PREPARED_LEN];
            }
        }
        let kind = p.kind;
        ctx.accounts.proposal.executed = true;
        emit!(ProposalPassed { circle: circle_key, proposal: ctx.accounts.proposal.key(), kind });
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(id: u64)]
pub struct CreateCircle<'info> {
    #[account(mut)]
    pub creator: Signer<'info>,
    #[account(
        init,
        payer = creator,
        space = 8 + Circle::INIT_SPACE,
        seeds = [b"circle", creator.key().as_ref(), &id.to_le_bytes()],
        bump
    )]
    pub circle: Account<'info, Circle>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Join<'info> {
    pub member: Signer<'info>,
    #[account(mut)]
    pub circle: Account<'info, Circle>,
}

#[derive(Accounts)]
pub struct OpenKey<'info> {
    #[account(mut)]
    pub member: Signer<'info>,
    pub circle: Account<'info, Circle>,
    #[account(
        init,
        payer = member,
        space = MemberKey::SPACE,
        seeds = [b"mkey", circle.key().as_ref(), member.key().as_ref()],
        bump
    )]
    pub member_key: AccountLoader<'info, MemberKey>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct WriteKey<'info> {
    pub writer: Signer<'info>,
    #[account(mut)]
    pub member_key: AccountLoader<'info, MemberKey>,
}

#[derive(Accounts)]
pub struct BindKey<'info> {
    pub circle: Account<'info, Circle>,
    #[account(mut, constraint = member_key.load()?.circle == circle.key() @ AjoqError::WrongAccount)]
    pub member_key: AccountLoader<'info, MemberKey>,
}

#[derive(Accounts)]
pub struct Start<'info> {
    pub creator: Signer<'info>,
    #[account(mut, has_one = creator)]
    pub circle: Account<'info, Circle>,
}

#[derive(Accounts)]
pub struct Contribute<'info> {
    #[account(mut)]
    pub member: Signer<'info>,
    #[account(mut)]
    pub circle: Account<'info, Circle>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ClaimPayout<'info> {
    #[account(mut)]
    pub circle: Account<'info, Circle>,
    /// CHECK: this round's member. Must sign (Ed25519) unless the circle is post-quantum only;
    /// the Falcon signature over the claim is always required.
    pub member: UncheckedAccount<'info>,
    #[account(mut, seeds = [b"mkey", circle.key().as_ref(), member.key().as_ref()], bump)]
    pub member_key: AccountLoader<'info, MemberKey>,
    /// CHECK: any account; the member's Falcon signature covers this address.
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct Propose<'info> {
    #[account(mut)]
    pub proposer: Signer<'info>,
    #[account(mut)]
    pub circle: Account<'info, Circle>,
    #[account(
        init,
        payer = proposer,
        space = 8 + Proposal::INIT_SPACE,
        seeds = [b"prop", circle.key().as_ref(), &circle.proposals.to_le_bytes()],
        bump
    )]
    pub proposal: Account<'info, Proposal>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Approve<'info> {
    pub circle: Account<'info, Circle>,
    #[account(mut, has_one = circle)]
    pub proposal: Account<'info, Proposal>,
    /// CHECK: the voting member. Must sign (Ed25519) unless the circle is post-quantum only.
    pub member: UncheckedAccount<'info>,
    #[account(mut, seeds = [b"mkey", circle.key().as_ref(), member.key().as_ref()], bump)]
    pub member_key: AccountLoader<'info, MemberKey>,
}

#[derive(Accounts)]
pub struct Execute<'info> {
    #[account(mut)]
    pub circle: Account<'info, Circle>,
    #[account(mut, has_one = circle)]
    pub proposal: Account<'info, Proposal>,
}
