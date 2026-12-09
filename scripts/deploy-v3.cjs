// Deploy an SBPF v3 program with the upgradeable loader, for when the local
// solana CLI is too old to parse v3 ELF files (Agave < 4).
//
// Usage: node scripts/deploy-v3.cjs <program.so> <program-keypair.json> [payer.json] [rpc]
// Requires @solana/web3.js 1.x (set NODE_PATH to a node_modules that has it).
const fs = require('fs');
const os = require('os');
const {
  Connection, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction,
  ComputeBudgetProgram, SYSVAR_RENT_PUBKEY, SYSVAR_CLOCK_PUBKEY, sendAndConfirmTransaction,
} = require('@solana/web3.js');

const LOADER = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');
const BUFFER_META = 37; // u32 state + Option<Pubkey>
const PROGRAMDATA_META = 45; // u32 state + u64 slot + Option<Pubkey>
const CHUNK = 950;

const load = p => Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, 'utf8'))));
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const price = ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1000 });

async function send(conn, ixs, signers, tries = 12) {
  for (let i = 0; ; i++) {
    try {
      return await sendAndConfirmTransaction(conn, new Transaction().add(price, ...ixs), signers, { commitment: 'confirmed' });
    } catch (e) {
      if (i >= tries) throw e;
      await new Promise(r => setTimeout(r, 1500 * (i + 1)));
    }
  }
}

(async () => {
  const [soPath, progPath, payerPath = `${os.homedir()}/.config/solana/id.json`, rpc = 'https://api.devnet.solana.com'] = process.argv.slice(2);
  const so = fs.readFileSync(soPath);
  const program = load(progPath);
  const payer = load(payerPath);
  const conn = new Connection(rpc, 'confirmed');
  if (await conn.getAccountInfo(program.publicKey)) throw new Error('program account already exists; upgrade is not supported by this script');

  // 1. Buffer (kept in target/deploy so an interrupted upload resumes).
  const bufPath = soPath.replace(/\.so$/, '-buffer.json');
  let buffer;
  const bufLen = BUFFER_META + so.length;
  let existing = null;
  if (fs.existsSync(bufPath)) {
    buffer = load(bufPath);
    existing = await conn.getAccountInfo(buffer.publicKey);
  } else {
    buffer = Keypair.generate();
    fs.writeFileSync(bufPath, JSON.stringify(Array.from(buffer.secretKey)), { mode: 0o600 });
  }
  if (!existing) await send(conn, [
    SystemProgram.createAccount({
      fromPubkey: payer.publicKey, newAccountPubkey: buffer.publicKey,
      lamports: await conn.getMinimumBalanceForRentExemption(bufLen), space: bufLen, programId: LOADER,
    }),
    new TransactionInstruction({ programId: LOADER, data: u32(0), keys: [
      { pubkey: buffer.publicKey, isSigner: false, isWritable: true },
      { pubkey: payer.publicKey, isSigner: false, isWritable: false },
    ] }),
  ], [payer, buffer]);
  if (existing && existing.data.length !== bufLen) throw new Error('saved buffer has a different size; close it and delete ' + bufPath);
  const onchain = existing ? existing.data.subarray(BUFFER_META) : Buffer.alloc(so.length);
  console.log('buffer', buffer.publicKey.toBase58(), `(${so.length} bytes)`);

  // 2. Write in chunks: send without waiting (one blockhash per round, ~4 tx/s so the
  // public RPC does not rate-limit), then re-read the buffer and resend what is missing.
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  let onchainNow = onchain;
  for (let round = 1; ; round++) {
    const todo = [];
    for (let o = 0; o < so.length; o += CHUNK) {
      if (!so.subarray(o, o + CHUNK).equals(onchainNow.subarray(o, o + CHUNK))) todo.push(o);
    }
    console.log(`round ${round}: ${todo.length} chunks to write`);
    if (!todo.length) break;
    if (round > 15) throw new Error('buffer still incomplete after 15 rounds; rerun to resume');
    let { blockhash } = await conn.getLatestBlockhash('confirmed');
    for (let n = 0; n < todo.length; n++) {
      const o = todo[n];
      if (n && n % 100 === 0) ({ blockhash } = await conn.getLatestBlockhash('confirmed'));
      const chunk = so.subarray(o, o + CHUNK);
      const tx = new Transaction({ feePayer: payer.publicKey, recentBlockhash: blockhash }).add(price,
        new TransactionInstruction({ programId: LOADER,
          data: Buffer.concat([u32(1), u32(o), u64(chunk.length), chunk]), keys: [
            { pubkey: buffer.publicKey, isSigner: false, isWritable: true },
            { pubkey: payer.publicKey, isSigner: true, isWritable: false },
          ] }));
      tx.sign(payer);
      try {
        await conn.sendRawTransaction(tx.serialize(), { skipPreflight: true, maxRetries: 3 });
      } catch (e) {
        await sleep(2000);
      }
      await sleep(250);
    }
    await sleep(15000);
    for (let t = 0; ; t++) {
      try {
        onchainNow = (await conn.getAccountInfo(buffer.publicKey, 'confirmed')).data.subarray(BUFFER_META);
        break;
      } catch (e) {
        if (t > 10) throw e;
        await sleep(3000);
      }
    }
  }

  // 3. Program account + deploy.
  const [programData] = PublicKey.findProgramAddressSync([program.publicKey.toBuffer()], LOADER);
  const sig = await send(conn, [
    ComputeBudgetProgram.setComputeUnitLimit({ units: 400_000 }),
    SystemProgram.createAccount({
      fromPubkey: payer.publicKey, newAccountPubkey: program.publicKey,
      lamports: await conn.getMinimumBalanceForRentExemption(36), space: 36, programId: LOADER,
    }),
    new TransactionInstruction({ programId: LOADER, data: Buffer.concat([u32(2), u64(so.length)]), keys: [
      { pubkey: payer.publicKey, isSigner: true, isWritable: true },
      { pubkey: programData, isSigner: false, isWritable: true },
      { pubkey: program.publicKey, isSigner: false, isWritable: true },
      { pubkey: buffer.publicKey, isSigner: false, isWritable: true },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: payer.publicKey, isSigner: true, isWritable: false },
    ] }),
  ], [payer, program], 0);
  console.log('deployed', program.publicKey.toBase58(), 'tx', sig);
  fs.unlinkSync(bufPath);
})().catch(e => { console.error(e.logs ? e.logs.join('\n') : e.message); process.exit(1); });
