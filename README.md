# Ajo Quantum

A rotating savings circle (ajo, esusu, susu) on Solana where every payout and every governance vote
needs the member's **Falcon-512** signature, verified on chain.

An ajo pot holds a group's savings for months. Today every key that can move it is an Ed25519 key,
and Solana has said it is moving to post-quantum signatures (Falcon-512 for transactions, a PQ key
registry planned for 2027). Ajo Quantum is a group account that is ready for that now:

- **Hybrid by default.** A payout needs the member's Ed25519 signature **and** a Falcon-512 signature
  over the exact claim (circle, round, recipient, amount, nonce, expiry). Breaking one scheme is not enough.
- **The quantum switch.** When the members decide the threat is real, an m-of-n vote, where each vote is
  a Falcon signature checked on chain, turns the circle **post-quantum only**. From then on Ed25519
  authorises nothing; anyone can relay the transaction because the fee payer only carries it.
- **Lost key recovery.** A member who loses their Falcon key gets a new one by an m-of-n Falcon vote that
  names the new key's hash. Only that exact key can be bound afterwards.
- **No private key holds the pot.** The pot is the circle account itself, a program address.

**Demo video (2:18):** https://youtu.be/J2ZNHE6EJcw · **Circle viewer:** https://g-ojies.github.io/ajo-quantum/

Status: built during the Quantum Solana hackathon (9-16 Dec 2026). Devnet only, unaudited.

## Live on devnet

Program [`7HvM2FvGBZKjzo9tGtkV7WMhJeKkdRD772ppdUUxQuFh`](https://explorer.solana.com/address/7HvM2FvGBZKjzo9tGtkV7WMhJeKkdRD772ppdUUxQuFh?cluster=devnet)
(SBPF v3). [`scripts/e2e-devnet.cjs`](scripts/e2e-devnet.cjs) runs a whole circle with real Falcon-512 keys;
every transaction is listed with an explorer link in [`docs/devnet-run.json`](docs/devnet-run.json):

1. Three members join and each registers a Falcon key (two chunks plus a proof of possession).
2. Round 0: a payout with the right Ed25519 signer but a forged Falcon signature is **rejected**
   (`BadSignature`); the real hybrid payout goes through.
3. A 2-of-3 Falcon vote switches the circle to post-quantum only.
4. Round 1: the payout is authorised by Falcon alone and relayed by a third party.
5. Member 2 "loses" their Falcon key; a 2-of-3 Falcon vote approves a new key's hash; the new key is
   bound and pays round 2.

| Transaction (devnet) | Compute units | Bytes (max 1,232) |
|---|---:|---:|
| bind_key (prepare key + verify proof of possession) | ~415,000 | 966 |
| claim_payout, hybrid | ~330,000 | 976 |
| claim_payout, post-quantum only | ~320,000-330,000 | 1,008 |
| approve (one Falcon vote) | ~320,000-330,000 | 1,000-1,032 |

**Circle viewer ([live](https://g-ojies.github.io/ajo-quantum/)):** [`docs/index.html`](docs/index.html) is a single static page (no build, no wallet) that
reads any circle straight from devnet: hybrid or post-quantum-only mode, each member's Falcon key status
and nonce, who has paid this round, and proposals with their vote counts. It opens on the recorded run's
circle; run it locally with `python3 -m http.server -d docs`.

## How it works

| Step | Instruction | Authorised by |
|---|---|---|
| Create, join | `create_circle`, `join` | Ed25519 |
| Register a Falcon key | `open_key`, `write_key` x2, `bind_key` | 897-byte key written in two chunks; bind checks a proof of possession (Falcon signature over program, circle, member, key hash) |
| Start | `start` | creator; every member must have a bound key |
| Pay in | `contribute` | Ed25519 (paying in is low risk) |
| Pay out | `claim_payout` | Falcon always; plus Ed25519 until the circle is post-quantum only |
| Vote | `propose`, `approve`, `execute` | each approval is a Falcon signature (plus Ed25519 before the switch) |

Every signed message starts with its own domain tag and includes the program id and circle, and each
member has a nonce that increases with every Falcon-signed action, so a signature works exactly once,
for one action, in one circle. Layouts: [`crates/ajoq-msg`](crates/ajoq-msg/src/lib.rs).

## Build and test

```sh
scripts/build.sh                                   # v3 build for devnet + v0 build for LiteSVM
cargo test --release                               # 15 program tests + signer/verifier cross-checks
node scripts/deploy-v3.cjs target/deploy/ajo_quantum.so <program-keypair.json>
NODE_PATH=<node_modules with @solana/web3.js 1.x> node scripts/e2e-devnet.cjs
```

Devnet runs Agave 4.x and only accepted the SBPF v3 build; the Agave 3.1 CLI cannot parse v3 ELF files,
hence the small upgradeable-loader deploy script. LiteSVM 0.10 runs v0-v2, so tests load a v0 build of
the same source.

## Layout

- `programs/ajo_quantum`: the Anchor program, with LiteSVM tests using real Falcon keys and signatures.
- `crates/ajoq-msg`: byte layouts of every signed message, shared by the program and the signer.
- `crates/ajoq`: member tool: Falcon-512 keygen and signing (PQClean via `pqcrypto-falcon`); `sign-bind`,
  `sign-claim` and `sign-approve` build the exact message the program checks.
- `scripts/`: build, v3 deploy, and the devnet end-to-end run.
- `docs/`: read-only circle viewer (GitHub Pages), recorded devnet run, measurements.

## Credits

- Falcon-512 verification on chain: [blueshift-gg/solana-falcon512](https://github.com/blueshift-gg/solana-falcon512) (MIT).
- Falcon-512 signing: PQClean via [pqcrypto-falcon](https://crates.io/crates/pqcrypto-falcon).
- The savings-circle idea comes from my earlier [Ajo](https://github.com/G-ojies/ajo-solana-mobile) program; this program is new code.

## Licence

MIT
