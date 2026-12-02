# vkd

A common interface for verifiable key directories (VKDs).

| Item | What |
| :--- | :--- |
| `VkdServer` | The server: `publish` a batch as one epoch, `commitment`, and `lookup`, `history` and `audit` proofs. Async, `&self`. |
| `VkdScheme` | The proof types, and the client (`verify_lookup`, `verify_history`) and auditor (`verify_audit`) verifiers. |
| `Wire` | Canonical byte encoding of commitments and proofs; `wire::{Writer, Reader}` help build it. |
| `akd::AkdDirectory` (feature `akd`) | WhatsApp's AKD (0.13), which as a third-party crate cannot implement the traits itself. |

A directory implements both traits in its own crate. Code that works with any
directory (benchmarks, transports, sharding, ...) depends only on this crate.

```bash
cargo test --features akd
```
