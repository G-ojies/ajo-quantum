//! End-to-end tests over LiteSVM with real Falcon-512 keys and signatures
//! (PQClean signer, blueshift-gg/solana-falcon512 verifier inside the program).
//! Run `AJOQ_REPORT=1 cargo test -- --nocapture` to print compute units and tx sizes.

mod common;

use {
    ajo_quantum::{AjoqError, Proposal, ProposalKind},
    common::*,
    solana_keypair::Keypair,
    solana_pubkey::Pubkey,
    solana_signer::Signer,
};

fn report(what: &str, s: &Sent) {
    if std::env::var_os("AJOQ_REPORT").is_some() {
        eprintln!("{what:<28} {:>9} CU {:>6} bytes", s.cu, s.bytes);
    }
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

#[test]
fn register_key_in_two_chunks_with_proof_of_possession() {
    let mut fx = Fx::new(3, 2);
    fx.create().unwrap();
    fx.join(0).unwrap();
    fx.open_key(0).unwrap();
    let pk = fx.people[0].falcon.pk;
    for (n, s) in fx.write_pk(0, &pk, 0).unwrap().iter().enumerate() {
        report(&format!("write_key chunk {n}"), s);
    }
    let msg = fx.bind_msg(0, &fx.people[0].falcon.key_hash());
    let sig = fx.people[0].falcon.sign(&msg).to_vec();
    let s = fx.bind_with(0, sig).unwrap();
    report("bind_key (prepare + verify)", &s);
    let k = fx.key(0);
    assert_eq!(k.bound, 1);
    assert_eq!(k.key_hash, fx.people[0].falcon.key_hash());
    assert_eq!(k.nonce, 0);
}

#[test]
fn bind_rejects_a_key_the_member_does_not_hold() {
    let mut fx = Fx::new(3, 2);
    fx.create().unwrap();
    fx.join(0).unwrap();
    fx.join(1).unwrap();
    fx.open_key(0).unwrap();
    // Member 0 writes member 1's public key (copied), then cannot prove possession.
    let theirs = fx.people[1].falcon.pk;
    fx.write_pk(0, &theirs, 0).unwrap();
    let msg = fx.bind_msg(0, &ajoq::key_hash(&theirs));
    let sig = fx.people[0].falcon.sign(&msg).to_vec();
    assert_err(fx.bind_with(0, sig), AjoqError::BadSignature);
    // Even member 1's real proof for their own seat does not transfer to member 0's seat.
    let msg1 = fx.bind_msg(1, &ajoq::key_hash(&theirs));
    let sig1 = fx.people[1].falcon.sign(&msg1).to_vec();
    assert_err(fx.bind_with(0, sig1), AjoqError::BadSignature);
}

#[test]
fn bind_rejects_incomplete_or_garbage_keys_and_bad_signature_bytes() {
    let mut fx = Fx::new(3, 2);
    fx.create().unwrap();
    fx.join(0).unwrap();
    fx.open_key(0).unwrap();
    let pk = fx.people[0].falcon.pk;
    // Only the first chunk.
    fx.write_pk(0, &pk[..449], 0).unwrap();
    let msg = fx.bind_msg(0, &fx.people[0].falcon.key_hash());
    let sig = fx.people[0].falcon.sign(&msg).to_vec();
    assert_err(fx.bind_with(0, sig.clone()), AjoqError::KeyIncomplete);
    // Garbage key (wrong header byte).
    let mut bad = pk;
    bad[0] = 0x00;
    fx.write_pk(0, &bad, 0).unwrap();
    assert_err(fx.bind_with(0, sig.clone()), AjoqError::BadKey);
    // Real key, but the signature is truncated, padded or has a flipped bit.
    fx.write_pk(0, &pk, 0).unwrap();
    assert_err(fx.bind_with(0, sig[..665].to_vec()), AjoqError::BadSignature);
    let mut long = sig.clone();
    long.push(0);
    assert_err(fx.bind_with(0, long), AjoqError::BadSignature);
    let mut flipped = sig.clone();
    flipped[300] ^= 0x10;
    assert_err(fx.bind_with(0, flipped), AjoqError::BadSignature);
    fx.bind_with(0, sig).unwrap();
}

#[test]
fn only_the_member_can_write_their_key_and_chunks_go_in_order() {
    let mut fx = Fx::new(3, 2);
    fx.create().unwrap();
    fx.join(0).unwrap();
    fx.join(1).unwrap();
    fx.open_key(0).unwrap();
    let pk = fx.people[1].falcon.pk;
    assert_err(fx.write_pk(0, &pk, 1), AjoqError::NotMember);
    // Chunks must follow on from what is written; offset 0 restarts.
    let mine = fx.people[0].falcon.pk;
    assert_err(fx.write_chunk(0, 449, &mine[449..], 0), AjoqError::BadChunk);
    fx.write_chunk(0, 0, &mine[..449], 0).unwrap();
    assert_err(fx.write_chunk(0, 449, &[0u8; 449], 0), AjoqError::BadChunk); // runs past 897
    fx.write_chunk(0, 449, &mine[449..], 0).unwrap();
    assert_eq!(fx.key(0).written, 897);
}

#[test]
fn start_needs_every_member_to_have_a_bound_key() {
    let mut fx = Fx::new(3, 2);
    fx.create().unwrap();
    for i in 0..3 {
        fx.join(i).unwrap();
    }
    fx.register(0).unwrap();
    fx.register(1).unwrap();
    fx.open_key(2).unwrap(); // opened but never bound
    assert_err(fx.start(), AjoqError::KeysMissing);
    let pk = fx.people[2].falcon.pk;
    fx.write_pk(2, &pk, 2).unwrap();
    let msg = fx.bind_msg(2, &fx.people[2].falcon.key_hash());
    let sig = fx.people[2].falcon.sign(&msg).to_vec();
    fx.bind_with(2, sig).unwrap();
    fx.start().unwrap();
    assert!(fx.circle().started);
}

// ---------------------------------------------------------------------------
// Payouts
// ---------------------------------------------------------------------------

#[test]
fn full_circle_hybrid_payouts_everyone_breaks_even() {
    let n = 3;
    let mut fx = Fx::running(n, 2);
    let start: Vec<u64> = (0..n).map(|i| fx.balance(&fx.pk(i))).collect();
    for round in 0..n {
        fx.all_contribute();
        assert_eq!(fx.circle().paid_mask.count_ones() as usize, n);
        let me = fx.pk(round);
        let before = fx.balance(&me);
        let s = fx.claim(round).unwrap();
        report("claim_payout (hybrid)", &s);
        assert!(s.bytes <= 1232, "claim tx is {} bytes", s.bytes);
        // The member paid the tx fee (5,000 lamports) and received the pot.
        assert_eq!(fx.balance(&me), before + CONTRIBUTION * n as u64 - 5_000);
        assert_eq!(fx.key(round).nonce, 1);
    }
    let c = fx.circle();
    assert!(c.finished);
    assert_err(fx.contribute(0), AjoqError::Finished);
    // Everyone put in n contributions and took out one pot; only fees and key rent differ.
    for i in 0..n {
        let spent = start[i] - fx.balance(&fx.pk(i));
        assert!(spent < 5_000 * 10, "member {i} spent {spent} lamports on fees");
    }
}

#[test]
fn claim_needs_everyone_paid_and_the_right_member() {
    let mut fx = Fx::running(3, 2);
    fx.contribute(0).unwrap();
    fx.contribute(1).unwrap();
    assert_err(fx.claim(0), AjoqError::NotAllPaid);
    fx.contribute(2).unwrap();
    assert_err(fx.contribute(2), AjoqError::AlreadyPaid);
    assert_err(fx.claim(1), AjoqError::WrongPayee);
    fx.claim(0).unwrap();
}

#[test]
fn ed25519_alone_cannot_take_the_pot() {
    let mut fx = Fx::running(3, 2);
    fx.all_contribute();
    let me = fx.pk(0);
    let expiry = fx.slot() + 100;
    // Correct Ed25519 signer, but the Falcon signature is from a different key.
    let msg = fx.claim_msg(0, &me, 0, expiry);
    let forged = ajoq::Keypair::generate().sign(&msg).to_vec();
    let kp = fx.people[0].kp.insecure_clone();
    assert_err(fx.claim_raw(0, me, expiry, forged, true, &kp), AjoqError::BadSignature);
    // Zero bytes where the signature should be.
    assert_err(fx.claim_raw(0, me, expiry, vec![0u8; 666], true, &kp), AjoqError::BadSignature);
}

#[test]
fn falcon_alone_cannot_take_the_pot_until_the_circle_votes_pq_only() {
    let mut fx = Fx::running(3, 2);
    fx.all_contribute();
    let me = fx.pk(0);
    let expiry = fx.slot() + 100;
    let msg = fx.claim_msg(0, &me, 0, expiry);
    let sig = fx.people[0].falcon.sign(&msg).to_vec();
    let stranger = Keypair::new();
    fx.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert_err(fx.claim_raw(0, me, expiry, sig, false, &stranger), AjoqError::Ed25519Required);
}

#[test]
fn a_signed_claim_cannot_be_redirected_replayed_or_used_late() {
    let mut fx = Fx::running(3, 2);
    fx.all_contribute();
    let me = fx.pk(0);
    let thief = Pubkey::new_unique();
    let kp = fx.people[0].kp.insecure_clone();
    let expiry = fx.slot() + 100;
    let msg = fx.claim_msg(0, &me, 0, expiry);
    let sig = fx.people[0].falcon.sign(&msg).to_vec();
    // Same signature, different recipient.
    assert_err(fx.claim_raw(0, thief, expiry, sig.clone(), true, &kp), AjoqError::BadSignature);
    // Same signature, different expiry.
    assert_err(fx.claim_raw(0, me, expiry + 1, sig.clone(), true, &kp), AjoqError::BadSignature);
    // Too late.
    let now = fx.slot();
    fx.set_slot(expiry + 1);
    assert_err(fx.claim_raw(0, me, expiry, sig.clone(), true, &kp), AjoqError::Expired);
    fx.set_slot(now);
    // Window longer than allowed.
    let far = now + 451;
    let far_sig = fx.people[0].falcon.sign(&fx.claim_msg(0, &me, 0, far)).to_vec();
    assert_err(fx.claim_raw(0, me, far, far_sig, true, &kp), AjoqError::Expired);
    // The real claim works once; the nonce moves on, so the same signature is dead
    // even in a later round where member 0 might be paid again.
    fx.claim_raw(0, me, expiry, sig.clone(), true, &kp).unwrap();
    assert_eq!(fx.key(0).nonce, 1);
    fx.all_contribute();
    assert_err(fx.claim_raw(0, me, expiry, sig, true, &kp), AjoqError::WrongPayee);
}

#[test]
fn member_can_send_the_payout_to_another_address_they_sign_for() {
    let mut fx = Fx::running(2, 1);
    fx.all_contribute();
    let savings = Pubkey::new_unique();
    let expiry = fx.slot() + 50;
    let msg = fx.claim_msg(0, &savings, 0, expiry);
    let sig = fx.people[0].falcon.sign(&msg).to_vec();
    let kp = fx.people[0].kp.insecure_clone();
    fx.claim_raw(0, savings, expiry, sig, true, &kp).unwrap();
    assert_eq!(fx.balance(&savings), 2 * CONTRIBUTION);
}

// ---------------------------------------------------------------------------
// Governance: the quantum switch and key rotation
// ---------------------------------------------------------------------------

#[test]
fn quantum_switch_needs_m_of_n_falcon_votes_then_falcon_alone_pays() {
    let mut fx = Fx::running(3, 2);
    let prop = fx.propose(1, ProposalKind::SetPqOnly, Pubkey::default(), [0; 32]).unwrap();
    let payer = fx.people[2].kp.insecure_clone();
    let s = fx.approve(0, prop).unwrap();
    report("approve (one Falcon vote)", &s);
    assert_err(fx.approve(0, prop), AjoqError::AlreadyApproved);
    assert_err(fx.execute(prop, None, &payer), AjoqError::NotEnoughApprovals);
    // A vote with a forged Falcon signature does not count.
    let msg = fx.approve_msg(1, &prop);
    let forged = ajoq::Keypair::generate().sign(&msg).to_vec();
    let kp1 = fx.people[1].kp.insecure_clone();
    assert_err(fx.approve_raw(1, prop, forged, true, &kp1), AjoqError::BadSignature);
    fx.approve(1, prop).unwrap();
    fx.execute(prop, None, &payer).unwrap();
    assert!(fx.circle().pq_only);
    let p: Proposal = read(&fx.svm, &prop);
    assert!(p.executed);
    assert_err(fx.execute(prop, None, &payer), AjoqError::AlreadyExecuted);

    // Now a payout goes through with only the Falcon signature; a stranger pays the fee.
    fx.all_contribute();
    let me = fx.pk(0);
    let expiry = fx.slot() + 100;
    let msg = fx.claim_msg(0, &me, fx.key(0).nonce, expiry);
    let sig = fx.people[0].falcon.sign(&msg).to_vec();
    let relayer = Keypair::new();
    fx.svm.airdrop(&relayer.pubkey(), 1_000_000_000).unwrap();
    let before = fx.balance(&me);
    let s = fx.claim_raw(0, me, expiry, sig, false, &relayer).unwrap();
    report("claim_payout (pq-only)", &s);
    assert_eq!(fx.balance(&me), before + 3 * CONTRIBUTION);
    // And the member's Ed25519 key alone is now worth nothing.
    fx.all_contribute();
    let kp1 = fx.people[1].kp.insecure_clone();
    let me1 = fx.pk(1);
    let exp = fx.slot() + 100;
    assert_err(fx.claim_raw(1, me1, exp, vec![0u8; 666], true, &kp1), AjoqError::BadSignature);
}

#[test]
fn ed25519_is_required_for_votes_before_the_switch() {
    let mut fx = Fx::running(3, 2);
    let prop = fx.propose(0, ProposalKind::SetPqOnly, Pubkey::default(), [0; 32]).unwrap();
    let msg = fx.approve_msg(1, &prop);
    let sig = fx.people[1].falcon.sign(&msg).to_vec();
    let stranger = fx.people[2].kp.insecure_clone();
    assert_err(fx.approve_raw(1, prop, sig, false, &stranger), AjoqError::Ed25519Required);
}

#[test]
fn lost_falcon_key_is_replaced_by_vote_and_only_the_approved_key_binds() {
    let mut fx = Fx::running(3, 2);
    // Member 2 lost their Falcon key and made a new one.
    let new_key = ajoq::Keypair::generate();
    let target = fx.pk(2);
    let prop = fx.propose(2, ProposalKind::RotateKey, target, new_key.key_hash()).unwrap();
    fx.approve(0, prop).unwrap();
    fx.approve(1, prop).unwrap();
    let payer = fx.people[0].kp.insecure_clone();
    // Wrong key account for the target.
    let wrong = fx.mkey(1);
    assert_err(fx.execute(prop, Some(wrong), &payer), AjoqError::WrongAccount);
    let mk = fx.mkey(2);
    fx.execute(prop, Some(mk), &payer).unwrap();
    assert_eq!(fx.key(2).bound, 0);

    // An attacker (here: member 0) may write a key now, but only the voted key binds.
    let evil = ajoq::Keypair::generate();
    fx.write_pk(2, &evil.pk, 0).unwrap();
    let msg = fx.bind_msg(2, &evil.key_hash());
    let sig = evil.sign(&msg).to_vec();
    assert_err(fx.bind_with(2, sig), AjoqError::WrongRotationKey);

    let pk = new_key.pk;
    fx.write_pk(2, &pk, 2).unwrap();
    let msg = fx.bind_msg(2, &new_key.key_hash());
    fx.bind_with(2, new_key.sign(&msg).to_vec()).unwrap();
    assert_eq!(fx.key(2).key_hash, new_key.key_hash());
    fx.people[2].falcon = new_key;

    // Rounds 0 and 1, then member 2 is paid with the new key.
    for r in 0..2 {
        fx.all_contribute();
        fx.claim(r).unwrap();
    }
    fx.all_contribute();
    fx.claim(2).unwrap();
    assert!(fx.circle().finished);
}

#[test]
fn proposals_are_checked() {
    let mut fx = Fx::running(3, 2);
    let outsider = Pubkey::new_unique();
    assert_err(fx.propose(0, ProposalKind::RotateKey, outsider, [1; 32]), AjoqError::BadParams);
    assert_err(fx.propose(0, ProposalKind::RotateKey, fx.pk(1), [0; 32]), AjoqError::BadParams);
    assert_err(fx.propose(0, ProposalKind::SetPqOnly, fx.pk(1), [0; 32]), AjoqError::BadParams);
    let prop = fx.propose(0, ProposalKind::SetPqOnly, Pubkey::default(), [0; 32]).unwrap();
    let expiry = read::<Proposal>(&fx.svm, &prop).expiry_slot;
    fx.set_slot(expiry + 1);
    assert_err(fx.approve(0, prop), AjoqError::Expired);
}
