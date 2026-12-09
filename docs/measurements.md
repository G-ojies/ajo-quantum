# Measurements (LiteSVM, Agave 3.1.14 / platform-tools v1.52, 9 Dec 2026)

| Transaction | Compute units | Size (bytes, max 1,232) |
|---|---:|---:|
| write_key, chunk 1 of 2 (449 B) | 1,597 | 707 |
| write_key, chunk 2 of 2 (448 B) | 1,601 | 706 |
| bind_key (decode + prepare key, verify proof of possession) | 432,139 | 954 |
| claim_payout, hybrid (Ed25519 + Falcon) | 335,827 - 344,918 | 964 |
| claim_payout, post-quantum only (relayed by a stranger) | 334,522 | 996 |
| approve (one Falcon vote) | 334,205 | 988 |

Every Falcon-checked transaction fits a legacy 1,232-byte transaction and the 1.4M CU limit.
Falcon signing is randomized, so CU varies a little from run to run.
Verification costs about twice Blueshift's published 175k CU benchmark (their figure is for
SBPF v3 with a fixed signature); reducing it is on the list.
