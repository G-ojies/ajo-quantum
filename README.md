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

Status: built during the Quantum Solana hackathon (9-16 Dec 2026). Devnet only, unaudited.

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

## Layout

- `programs/ajo_quantum`: the Anchor program, with LiteSVM tests using real Falcon keys and signatures.
- `crates/ajoq-msg`: byte layouts of every signed message, shared by the program and the signer.
- `crates/ajoq`: member tool: Falcon-512 keygen and signing (PQClean via `pqcrypto-falcon`).

## Credits

- Falcon-512 verification on chain: [blueshift-gg/solana-falcon512](https://github.com/blueshift-gg/solana-falcon512) (MIT).
- Falcon-512 signing: PQClean via [pqcrypto-falcon](https://crates.io/crates/pqcrypto-falcon).
- The savings-circle idea comes from my earlier [Ajo](https://github.com/G-ojies/ajo-solana-mobile) program; this program is new code.

## Licence

MIT
