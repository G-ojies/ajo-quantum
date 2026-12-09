#![allow(dead_code)]

use {
    ajo_quantum::{AjoqError, Circle, MemberKey, Proposal, ProposalKind},
    anchor_lang::{
        solana_program::instruction::Instruction, AccountDeserialize, InstructionData, ToAccountMetas,
    },
    litesvm::LiteSVM,
    solana_clock::Clock,
    solana_compute_budget_interface::ComputeBudgetInstruction,
    solana_keypair::Keypair,
    solana_message::{Message, VersionedMessage},
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
};

pub const CONTRIBUTION: u64 = 100_000_000; // 0.1 SOL
pub const SLOT: u64 = 1_000;
pub const CU_LIMIT: u32 = 1_400_000;

pub fn system_program() -> Pubkey {
    Pubkey::default()
}

pub struct Sent {
    pub cu: u64,
    pub bytes: usize,
}

pub fn send(svm: &mut LiteSVM, ixs: &[Instruction], signers: &[&Keypair]) -> Result<Sent, String> {
    svm.expire_blockhash();
    let blockhash = svm.latest_blockhash();
    let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(CU_LIMIT)];
    all.extend_from_slice(ixs);
    let msg = Message::new_with_blockhash(&all, Some(&signers[0].pubkey()), &blockhash);
    let tx = VersionedTransaction::try_new(VersionedMessage::Legacy(msg), signers).map_err(|e| e.to_string())?;
    let bytes = bincode_len(&tx);
    match svm.send_transaction(tx) {
        Ok(meta) => Ok(Sent { cu: meta.compute_units_consumed, bytes }),
        Err(e) => Err(format!("{:?} | {}", e.err, e.meta.logs.join(" / "))),
    }
}

/// Wire size of a transaction (what must stay under 1,232 bytes).
fn bincode_len(tx: &VersionedTransaction) -> usize {
    // signatures (shortvec len + 64 each) + serialized message
    let sigs = tx.signatures.len();
    1 + sigs * 64 + tx.message.serialize().len()
}

pub fn assert_err<T>(res: Result<T, String>, err: AjoqError) {
    let code = u32::from(err);
    match res {
        Ok(_) => panic!("expected {err:?} ({code}) but the transaction succeeded"),
        Err(e) => assert!(e.contains(&format!("Custom({code})")), "expected {err:?} ({code}), got: {e}"),
    }
}

pub fn read<T: AccountDeserialize>(svm: &LiteSVM, key: &Pubkey) -> T {
    let acct = svm.get_account(key).expect("account");
    T::try_deserialize(&mut &acct.data[..]).unwrap()
}

pub struct Member {
    pub kp: Keypair,
    pub falcon: ajoq::Keypair,
}

pub struct Fx {
    pub svm: LiteSVM,
    pub pid: Pubkey,
    pub circle: Pubkey,
    pub people: Vec<Member>,
    pub threshold: u8,
}

pub fn mkey_pda(pid: &Pubkey, circle: &Pubkey, member: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"mkey", circle.as_ref(), member.as_ref()], pid).0
}

impl Fx {
    pub fn new(n: usize, threshold: u8) -> Self {
        let pid = ajo_quantum::id();
        let mut svm = LiteSVM::new();
        // LiteSVM 0.10 runs SBPF v0-v2, so tests load the v0 build of the same source
        // (scripts/build.sh); devnet gets the v3 build in target/deploy.
        let so = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/deploy-test/ajo_quantum.so"))
            .expect("run scripts/build.sh first");
        svm.add_program(pid, &so).unwrap();
        let mut clock: Clock = svm.get_sysvar();
        clock.slot = SLOT;
        svm.set_sysvar(&clock);
        let people: Vec<Member> = (0..n)
            .map(|_| {
                let kp = Keypair::new();
                svm.airdrop(&kp.pubkey(), 10_000_000_000).unwrap();
                Member { kp, falcon: ajoq::Keypair::generate() }
            })
            .collect();
        let creator = people[0].kp.pubkey();
        let circle = Pubkey::find_program_address(&[b"circle", creator.as_ref(), &1u64.to_le_bytes()], &pid).0;
        Fx { svm, pid, circle, people, threshold }
    }

    pub fn pk(&self, i: usize) -> Pubkey {
        self.people[i].kp.pubkey()
    }
    pub fn mkey(&self, i: usize) -> Pubkey {
        mkey_pda(&self.pid, &self.circle, &self.pk(i))
    }
    pub fn circle(&self) -> Circle {
        read(&self.svm, &self.circle)
    }
    pub fn key(&self, i: usize) -> MemberKey {
        let a = self.svm.get_account(&self.mkey(i)).unwrap();
        *bytemuck::from_bytes::<MemberKey>(&a.data[8..])
    }
    pub fn slot(&self) -> u64 {
        self.svm.get_sysvar::<Clock>().slot
    }
    pub fn set_slot(&mut self, slot: u64) {
        let mut c: Clock = self.svm.get_sysvar();
        c.slot = slot;
        self.svm.set_sysvar(&c);
    }
    pub fn balance(&self, k: &Pubkey) -> u64 {
        self.svm.get_balance(k).unwrap_or(0)
    }

    fn ix(&self, accounts: Vec<anchor_lang::prelude::AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program_id: self.pid, accounts, data }
    }

    pub fn create(&mut self) -> Result<Sent, String> {
        let n = self.people.len() as u8;
        let ix = self.ix(
            ajo_quantum::accounts::CreateCircle {
                creator: self.pk(0),
                circle: self.circle,
                system_program: system_program(),
            }
            .to_account_metas(None),
            ajo_quantum::instruction::CreateCircle { id: 1, contribution: CONTRIBUTION, max_members: n, threshold: self.threshold }
                .data(),
        );
        send(&mut self.svm, &[ix], &[&self.people[0].kp])
    }

    pub fn join(&mut self, i: usize) -> Result<Sent, String> {
        let ix = self.ix(
            ajo_quantum::accounts::Join { member: self.pk(i), circle: self.circle }.to_account_metas(None),
            ajo_quantum::instruction::Join {}.data(),
        );
        send(&mut self.svm, &[ix], &[&self.people[i].kp])
    }

    pub fn open_key(&mut self, i: usize) -> Result<Sent, String> {
        let ix = self.ix(
            ajo_quantum::accounts::OpenKey {
                member: self.pk(i),
                circle: self.circle,
                member_key: self.mkey(i),
                system_program: system_program(),
            }
            .to_account_metas(None),
            ajo_quantum::instruction::OpenKey {}.data(),
        );
        send(&mut self.svm, &[ix], &[&self.people[i].kp])
    }

    /// Write `pk` into member `i`'s key account in two chunks, signed by `writer`.
    pub fn write_pk(&mut self, i: usize, pk: &[u8], writer: usize) -> Result<Vec<Sent>, String> {
        let mut out = vec![];
        for (n, chunk) in pk.chunks(449).enumerate() {
            out.push(self.write_chunk(i, (n * 449) as u16, chunk, writer)?);
        }
        Ok(out)
    }

    pub fn write_chunk(&mut self, i: usize, offset: u16, data: &[u8], writer: usize) -> Result<Sent, String> {
        let ix = self.ix(
            ajo_quantum::accounts::WriteKey { writer: self.pk(writer), member_key: self.mkey(i) }.to_account_metas(None),
            ajo_quantum::instruction::WriteKey { offset, data: data.to_vec() }.data(),
        );
        send(&mut self.svm, &[ix], &[&self.people[writer].kp])
    }

    pub fn bind_msg(&self, i: usize, key_hash: &[u8; 32]) -> Vec<u8> {
        ajoq_msg::bind(&self.pid.to_bytes(), &self.circle.to_bytes(), &self.pk(i).to_bytes(), key_hash).to_vec()
    }

    pub fn bind_with(&mut self, i: usize, sig: Vec<u8>) -> Result<Sent, String> {
        let ix = self.ix(
            ajo_quantum::accounts::BindKey { circle: self.circle, member_key: self.mkey(i) }.to_account_metas(None),
            ajo_quantum::instruction::BindKey { sig }.data(),
        );
        // Anyone can submit a bind: the proof of possession is the authority.
        send(&mut self.svm, &[ix], &[&self.people[i].kp])
    }

    pub fn register(&mut self, i: usize) -> Result<Sent, String> {
        self.open_key(i)?;
        let pk = self.people[i].falcon.pk;
        self.write_pk(i, &pk, i)?;
        let msg = self.bind_msg(i, &self.people[i].falcon.key_hash());
        let sig = self.people[i].falcon.sign(&msg).to_vec();
        self.bind_with(i, sig)
    }

    pub fn start(&mut self) -> Result<Sent, String> {
        let mut accounts = ajo_quantum::accounts::Start { creator: self.pk(0), circle: self.circle }.to_account_metas(None);
        for i in 0..self.people.len() {
            accounts.push(anchor_lang::prelude::AccountMeta::new_readonly(self.mkey(i), false));
        }
        let ix = self.ix(accounts, ajo_quantum::instruction::Start {}.data());
        send(&mut self.svm, &[ix], &[&self.people[0].kp])
    }

    /// Create, join all, register all keys, start.
    pub fn running(n: usize, threshold: u8) -> Self {
        let mut fx = Fx::new(n, threshold);
        fx.create().unwrap();
        for i in 0..n {
            fx.join(i).unwrap();
        }
        for i in 0..n {
            fx.register(i).unwrap();
        }
        fx.start().unwrap();
        fx
    }

    pub fn contribute(&mut self, i: usize) -> Result<Sent, String> {
        let ix = self.ix(
            ajo_quantum::accounts::Contribute { member: self.pk(i), circle: self.circle, system_program: system_program() }
                .to_account_metas(None),
            ajo_quantum::instruction::Contribute {}.data(),
        );
        send(&mut self.svm, &[ix], &[&self.people[i].kp])
    }

    pub fn all_contribute(&mut self) {
        for i in 0..self.people.len() {
            self.contribute(i).unwrap();
        }
    }

    pub fn claim_msg(&self, i: usize, recipient: &Pubkey, nonce: u64, expiry: u64) -> Vec<u8> {
        let c = self.circle();
        ajoq_msg::claim(
            &self.pid.to_bytes(),
            &self.circle.to_bytes(),
            &self.pk(i).to_bytes(),
            c.round,
            &recipient.to_bytes(),
            CONTRIBUTION * self.people.len() as u64,
            nonce,
            expiry,
        )
        .to_vec()
    }

    /// Low-level claim: `ed25519` says whether the member signs the transaction;
    /// `payer` pays the fee.
    pub fn claim_raw(
        &mut self,
        i: usize,
        recipient: Pubkey,
        expiry: u64,
        sig: Vec<u8>,
        ed25519: bool,
        payer: &Keypair,
    ) -> Result<Sent, String> {
        let mut accounts = ajo_quantum::accounts::ClaimPayout {
            circle: self.circle,
            member: self.pk(i),
            member_key: self.mkey(i),
            recipient,
        }
        .to_account_metas(None);
        accounts[1].is_signer = ed25519;
        let ix = self.ix(accounts, ajo_quantum::instruction::ClaimPayout { expiry_slot: expiry, sig }.data());
        let member = self.people[i].kp.insecure_clone();
        if ed25519 && member.pubkey() != payer.pubkey() {
            send(&mut self.svm, &[ix], &[payer, &member])
        } else {
            send(&mut self.svm, &[ix], &[payer])
        }
    }

    /// The honest hybrid claim: member signs with Ed25519 and Falcon, pays to themselves.
    pub fn claim(&mut self, i: usize) -> Result<Sent, String> {
        let nonce = self.key(i).nonce;
        let expiry = self.slot() + 100;
        let me = self.pk(i);
        let msg = self.claim_msg(i, &me, nonce, expiry);
        let sig = self.people[i].falcon.sign(&msg).to_vec();
        let kp = self.people[i].kp.insecure_clone();
        self.claim_raw(i, me, expiry, sig, true, &kp)
    }

    pub fn proposal_pda(&self, index: u32) -> Pubkey {
        Pubkey::find_program_address(&[b"prop", self.circle.as_ref(), &index.to_le_bytes()], &self.pid).0
    }

    pub fn propose(&mut self, by: usize, kind: ProposalKind, target: Pubkey, arg: [u8; 32]) -> Result<Pubkey, String> {
        let index = self.circle().proposals;
        let proposal = self.proposal_pda(index);
        let ix = self.ix(
            ajo_quantum::accounts::Propose {
                proposer: self.pk(by),
                circle: self.circle,
                proposal,
                system_program: system_program(),
            }
            .to_account_metas(None),
            ajo_quantum::instruction::Propose { kind, target, arg }.data(),
        );
        send(&mut self.svm, &[ix], &[&self.people[by].kp])?;
        Ok(proposal)
    }

    pub fn approve_msg(&self, i: usize, proposal: &Pubkey) -> Vec<u8> {
        let p: Proposal = read(&self.svm, proposal);
        ajoq_msg::approve(
            &self.pid.to_bytes(),
            &self.circle.to_bytes(),
            &proposal.to_bytes(),
            p.kind.code(),
            &p.target.to_bytes(),
            &p.arg,
            &self.pk(i).to_bytes(),
            self.key(i).nonce,
        )
        .to_vec()
    }

    pub fn approve_raw(&mut self, i: usize, proposal: Pubkey, sig: Vec<u8>, ed25519: bool, payer: &Keypair) -> Result<Sent, String> {
        let mut accounts = ajo_quantum::accounts::Approve {
            circle: self.circle,
            proposal,
            member: self.pk(i),
            member_key: self.mkey(i),
        }
        .to_account_metas(None);
        accounts[2].is_signer = ed25519;
        let ix = self.ix(accounts, ajo_quantum::instruction::Approve { sig }.data());
        let member = self.people[i].kp.insecure_clone();
        if ed25519 && member.pubkey() != payer.pubkey() {
            send(&mut self.svm, &[ix], &[payer, &member])
        } else {
            send(&mut self.svm, &[ix], &[payer])
        }
    }

    pub fn approve(&mut self, i: usize, proposal: Pubkey) -> Result<Sent, String> {
        let msg = self.approve_msg(i, &proposal);
        let sig = self.people[i].falcon.sign(&msg).to_vec();
        let kp = self.people[i].kp.insecure_clone();
        let ed = !self.circle().pq_only;
        self.approve_raw(i, proposal, sig, ed, &kp)
    }

    pub fn execute(&mut self, proposal: Pubkey, extra: Option<Pubkey>, payer: &Keypair) -> Result<Sent, String> {
        let mut accounts = ajo_quantum::accounts::Execute { circle: self.circle, proposal }.to_account_metas(None);
        if let Some(k) = extra {
            accounts.push(anchor_lang::prelude::AccountMeta::new(k, false));
        }
        let ix = self.ix(accounts, ajo_quantum::instruction::Execute {}.data());
        send(&mut self.svm, &[ix], &[payer])
    }
}
