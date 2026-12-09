// End-to-end run of Ajo Quantum on devnet with real Falcon-512 keys.
//
//   1. Three members join; each registers a Falcon key (2 chunks + proof of possession).
//   2. Round 0: everyone pays in; a forged Falcon payout is rejected; the real hybrid
//      payout (Ed25519 + Falcon) goes through.
//   3. The circle votes 2-of-3 with Falcon signatures to go post-quantum only.
//   4. Round 1: the payout is authorised by Falcon alone and relayed by someone else.
//   5. Member 2 "loses" their Falcon key; a 2-of-3 vote approves a new key's hash;
//      the new key is bound; round 2 is paid with it.
//
// Every transaction signature goes to docs/devnet-run.json.
// Usage: NODE_PATH=<node_modules with @solana/web3.js 1.x> node scripts/e2e-devnet.cjs
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const {
  Connection, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction,
  ComputeBudgetProgram, sendAndConfirmTransaction, LAMPORTS_PER_SOL,
} = require('@solana/web3.js');

const ROOT = path.resolve(__dirname, '..');
const PID = new PublicKey('7HvM2FvGBZKjzo9tGtkV7WMhJeKkdRD772ppdUUxQuFh');
const RPC = process.env.RPC || 'https://api.devnet.solana.com';
const AJOQ = path.join(ROOT, 'target/release/ajoq');
const KEYS = path.join(ROOT, 'private/e2e');
const CONTRIBUTION = 0.01 * LAMPORTS_PER_SOL;
const conn = new Connection(RPC, 'confirmed');
const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(`${os.homedir()}/.config/solana/id.json`))));
const log = [];
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ---- encoding ----
const disc = name => crypto.createHash('sha256').update(`global:${name}`).digest().subarray(0, 8);
const u8 = n => Buffer.from([n]);
const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const vec = b => Buffer.concat([u32(b.length), b]);
const pda = (...seeds) => PublicKey.findProgramAddressSync(seeds, PID)[0];
const W = (pubkey, signer = false) => ({ pubkey, isSigner: signer, isWritable: true });
const R = (pubkey, signer = false) => ({ pubkey, isSigner: signer, isWritable: false });

function ajoq(...args) {
  return execFileSync(AJOQ, args.map(String), { encoding: 'utf8' }).trim();
}

async function send(label, ixs, signers, cu = 400_000, expectFail = false) {
  const tx = new Transaction().add(
    ComputeBudgetProgram.setComputeUnitLimit({ units: cu }),
    ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1000 }), ...ixs);
  for (let attempt = 0; ; attempt++) {
    try {
      const sig = await sendAndConfirmTransaction(conn, tx, signers, { commitment: 'confirmed' });
      if (expectFail) throw new Error(`${label}: expected failure but it succeeded (${sig})`);
      const info = await conn.getTransaction(sig, { commitment: 'confirmed', maxSupportedTransactionVersion: 0 });
      const cuUsed = info?.meta?.computeUnitsConsumed;
      const bytes = tx.serialize().length;
      log.push({ step: label, signature: sig, compute_units: cuUsed, bytes,
        explorer: `https://explorer.solana.com/tx/${sig}?cluster=devnet` });
      console.log(`ok   ${label.padEnd(48)} ${String(cuUsed).padStart(8)} CU ${String(bytes).padStart(5)} B`);
      return sig;
    } catch (e) {
      const logs = e.logs || e.transactionLogs || [];
      const reason = (logs.find(l => /Error Code|failed:/.test(l)) || e.message).slice(0, 160);
      if (expectFail && logs.length) {
        log.push({ step: label, rejected: true, reason });
        console.log(`deny ${label.padEnd(48)} ${reason}`);
        return null;
      }
      if (attempt < 4 && !logs.length) { await sleep(3000 * (attempt + 1)); continue; }
      throw new Error(`${label}: ${reason}\n${logs.join('\n')}`);
    }
  }
}

(async () => {
  fs.mkdirSync(KEYS, { recursive: true, mode: 0o700 });
  const id = Date.now();
  const m = [0, 1, 2].map(() => Keypair.generate());
  const circle = pda(Buffer.from('circle'), m[0].publicKey.toBuffer(), u64(id));
  const mkey = k => pda(Buffer.from('mkey'), circle.toBuffer(), k.toBuffer());
  const falcon = i => path.join(KEYS, `${id}-m${i}`);
  console.log('circle', circle.toBase58());

  // Fund members from the payer (rent for key accounts + contributions + fees).
  await send('fund members', m.map(k => SystemProgram.transfer({
    fromPubkey: payer.publicKey, toPubkey: k.publicKey, lamports: 0.08 * LAMPORTS_PER_SOL })), [payer]);

  await send('create_circle (3 members, threshold 2)', [new TransactionInstruction({ programId: PID,
    keys: [W(m[0].publicKey, true), W(circle), R(SystemProgram.programId)],
    data: Buffer.concat([disc('create_circle'), u64(id), u64(CONTRIBUTION), u8(3), u8(2)]) })], [m[0]]);

  for (let i = 0; i < 3; i++) {
    await send(`join m${i}`, [new TransactionInstruction({ programId: PID,
      keys: [R(m[i].publicKey, true), W(circle)], data: disc('join') })], [m[i]]);
  }

  async function registerKey(i, base, writer) {
    const pk = fs.readFileSync(`${base}.pk`);
    for (const [n, off] of [[1, 0], [2, 449]]) {
      await send(`write_key m${i} chunk ${n}/2`, [new TransactionInstruction({ programId: PID,
        keys: [R(writer.publicKey, true), W(mkey(m[i].publicKey))],
        data: Buffer.concat([disc('write_key'), u16(off), vec(pk.subarray(off, off + 449))]) })], [writer]);
    }
    const sig = Buffer.from(ajoq('sign-bind', base, PID.toBase58(), circle.toBase58(), m[i].publicKey.toBase58()), 'hex');
    await send(`bind_key m${i} (proof of possession)`, [new TransactionInstruction({ programId: PID,
      keys: [R(circle), W(mkey(m[i].publicKey))], data: Buffer.concat([disc('bind_key'), vec(sig)]) })], [writer], 1_400_000);
  }

  for (let i = 0; i < 3; i++) {
    ajoq('keygen', falcon(i));
    await send(`open_key m${i}`, [new TransactionInstruction({ programId: PID,
      keys: [W(m[i].publicKey, true), R(circle), W(mkey(m[i].publicKey)), R(SystemProgram.programId)],
      data: disc('open_key') })], [m[i]]);
    await registerKey(i, falcon(i), m[i]);
  }

  await send('start (all 3 keys bound)', [new TransactionInstruction({ programId: PID,
    keys: [R(m[0].publicKey, true), W(circle), ...m.map(k => R(mkey(k.publicKey)))], data: disc('start') })], [m[0]]);

  const contributeAll = async r => {
    for (let i = 0; i < 3; i++) {
      await send(`round ${r}: contribute m${i}`, [new TransactionInstruction({ programId: PID,
        keys: [W(m[i].publicKey, true), W(circle), R(SystemProgram.programId)], data: disc('contribute') })], [m[i]]);
    }
  };
  const nonceOf = async k => {
    const a = await conn.getAccountInfo(mkey(k), 'confirmed');
    return Number(a.data.readBigUInt64LE(8 + 2056));
  };
  const claim = async (label, i, round, base, { ed25519, relayer, expectFail = false, forgedBase } = {}) => {
    const expiry = (await conn.getSlot('confirmed')) + 150;
    const nonce = await nonceOf(m[i].publicKey);
    const signer = forgedBase || base;
    const sig = Buffer.from(ajoq('sign-claim', signer, PID.toBase58(), circle.toBase58(), m[i].publicKey.toBase58(),
      round, m[i].publicKey.toBase58(), CONTRIBUTION * 3, nonce, expiry), 'hex');
    const keys = [W(circle), { pubkey: m[i].publicKey, isSigner: ed25519, isWritable: false }, W(mkey(m[i].publicKey)), W(m[i].publicKey)];
    // The recipient is the member's own address, so it is writable; Anchor dedups metas.
    keys[1].isWritable = true;
    const signers = ed25519 ? [m[i]] : [relayer];
    return send(label, [new TransactionInstruction({ programId: PID, keys,
      data: Buffer.concat([disc('claim_payout'), u64(expiry), vec(sig)]) })], signers, 500_000, expectFail);
  };

  // Round 0: hybrid.
  await contributeAll(0);
  ajoq('keygen', `${falcon(0)}-attacker`);
  await claim('round 0: payout with Ed25519 + FORGED Falcon sig', 0, 0, falcon(0), { ed25519: true, expectFail: true, forgedBase: `${falcon(0)}-attacker` });
  await claim('round 0: payout, hybrid (Ed25519 + Falcon)', 0, 0, falcon(0), { ed25519: true });

  // Governance helpers.
  let proposals = 0;
  const propose = async (label, by, kind, target, arg) => {
    const prop = pda(Buffer.from('prop'), circle.toBuffer(), u32(proposals++));
    await send(label, [new TransactionInstruction({ programId: PID,
      keys: [W(m[by].publicKey, true), W(circle), W(prop), R(SystemProgram.programId)],
      data: Buffer.concat([disc('propose'), u8(kind === 1 ? 0 : 1), target.toBuffer(), arg]) })], [m[by]]);
    return prop;
  };
  const approve = async (label, i, prop, kind, target, arg, pqOnly) => {
    const nonce = await nonceOf(m[i].publicKey);
    const sig = Buffer.from(ajoq('sign-approve', falcon(i), PID.toBase58(), circle.toBase58(), prop.toBase58(), kind,
      target.toBase58(), arg.toString('hex'), m[i].publicKey.toBase58(), nonce), 'hex');
    await send(label, [new TransactionInstruction({ programId: PID,
      keys: [R(circle), W(prop), { pubkey: m[i].publicKey, isSigner: !pqOnly, isWritable: false }, W(mkey(m[i].publicKey))],
      data: Buffer.concat([disc('approve'), vec(sig)]) })], pqOnly ? [payer] : [m[i]], 500_000);
  };
  const execute = (label, prop, extra = []) => send(label, [new TransactionInstruction({ programId: PID,
    keys: [W(circle), W(prop), ...extra.map(k => W(k))], data: disc('execute') })], [payer]);

  // The quantum switch.
  const zero = PublicKey.default, noArg = Buffer.alloc(32);
  const p1 = await propose('propose: switch to post-quantum only', 1, 1, zero, noArg);
  await approve('approve m0 (Falcon + Ed25519)', 0, p1, 1, zero, noArg, false);
  await approve('approve m1 (Falcon + Ed25519)', 1, p1, 1, zero, noArg, false);
  await execute('execute: circle is now post-quantum only', p1);

  // Round 1: Falcon only, relayed by a third party (the payer).
  await contributeAll(1);
  await claim('round 1: payout, Falcon ONLY, relayed by a stranger', 1, 1, falcon(1), { ed25519: false, relayer: payer });

  // Lost key: member 2 makes a new Falcon key; the circle votes for its hash.
  const newBase = `${falcon(2)}-new`;
  const newHash = Buffer.from(ajoq('keygen', newBase), 'hex');
  const p2 = await propose('propose: replace m2 lost Falcon key', 2, 2, m[2].publicKey, newHash);
  await approve('approve m0 (Falcon only)', 0, p2, 2, m[2].publicKey, newHash, true);
  await approve('approve m1 (Falcon only)', 1, p2, 2, m[2].publicKey, newHash, true);
  await execute('execute: m2 key reset to the voted hash', p2, [mkey(m[2].publicKey)]);
  await registerKey(2, newBase, m[2]);

  await contributeAll(2);
  await claim('round 2: payout with m2 NEW key, Falcon only', 2, 2, newBase, { ed25519: false, relayer: payer });

  const out = { program: PID.toBase58(), circle: circle.toBase58(), members: m.map(k => k.publicKey.toBase58()),
    run_at: new Date().toISOString(), steps: log };
  fs.mkdirSync(path.join(ROOT, 'docs'), { recursive: true });
  fs.writeFileSync(path.join(ROOT, 'docs/devnet-run.json'), JSON.stringify(out, null, 2));
  console.log('saved docs/devnet-run.json');
})().catch(e => { console.error(e.message); process.exit(1); });
