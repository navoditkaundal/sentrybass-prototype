# SentryBaaS-S

**Software-defined security for containerized blockchain services.**

SentryBaaS-S is a proof-of-concept service that composes three software-only controls on a single request path:

1. **Mediated signing:** clients receive signatures, never private keys.
2. **Role-plus-risk authorization:** a role check runs first, then a transparent, rule-based risk score. Risk can restrict a request but can never override a role denial.
3. **Tamper-evident auditing:** every decision, allowed or denied, is appended to a SHA-256 hash-chained log whose head is periodically anchored on a blockchain.

It accompanies the review paper *"Software-Defined Security for Containerized Blockchain Services: A Review of Cryptographic Key Management, Risk-Adaptive Access Control, and Tamper-Evident Auditing"* and the M.E. dissertation *"Design and Evaluation of a Software-Defined Security Framework for Cryptographic Key Management and Risk-Adaptive Access Control in Containerized Blockchain Services"* (Chandigarh University).

---

## Architecture

```
Client ──► Gateway ──► Policy Engine ──► Crypto Service
              │         (role check,          (Ed25519 sign /
              │          then risk band)       verify, no key
              │                │               material returned)
              └────────────────┴──────────────────┐
                                                  ▼
                                      Audit Module (hash chain)
                                                  │  periodic checkpoint
                                                  ▼
                                    Registry contract (Ganache)
```

| Module | Responsibility |
|---|---|
| Gateway | Authenticates the caller and resolves the token to an identity and role |
| Policy engine | Applies the role-action matrix, then the risk score and decision band |
| Crypto service | Signs and verifies with Ed25519 without ever returning key material |
| Audit module | Appends a record (decision, risk score, hash of previous record) for every request |
| Registry contract | Stores periodic checkpoints of the audit chain head on the ledger |

## Authorization model

Authorization is **fail-closed**. A request is first checked against an explicit role-action matrix. Risk is evaluated only if the role permits the action.

```
r = min(100, 30·u + 15·h + 35·f)
```

where `u`, `h` and `f` are 0/1 indicators for an **unfamiliar source address**, a request **outside working hours**, and **at least three recent failures**.

| Band | Condition | Decision |
|---|---|---|
| Role denied | Checked before risk | Deny; risk is not evaluated |
| Normal | `r < 30` | Allow if the role permits the action |
| Restricted | `30 ≤ r < 60` | Allow only read, verify and audit-read actions |
| High | `r ≥ 60` or invalid context | Deny |

Denied requests are logged with the same structure as allowed ones, so failed attempts remain visible in the audit trail.

## Tech stack

- Node.js service
- Ed25519 signatures (RFC 8032)
- SHA-256 hash-chained audit log
- Solidity registry contract on a local Ganache chain

## Getting started

> **Note:** adjust the commands and paths below to match your actual project layout.

### Prerequisites

- Node.js (LTS) and npm
- Ganache (CLI or desktop) running locally

### Install

```bash
git clone https://github.com/<your-username>/sentrybaas-s.git
cd sentrybaas-s
npm install
```

### Configure

Copy the example environment file and fill in your values:

```bash
cp .env.example .env
```

Typical settings: Ganache RPC URL, registry contract address, anchoring interval, working-hours window. **Never commit `.env` or any real key material.**

### Run

```bash
# 1. start a local chain
ganache

# 2. start the service
npm start
```

### Test and benchmark

```bash
npm test            # 63 automated tests
npm run benchmark   # core latency benchmark
```

## Results (from the paper)

| Measurement | Result |
|---|---|
| RBAC authorization (median) | 0.69 µs |
| Risk computation (median) | 1.11 µs |
| Combined risk-aware decision (median) | 1.90 µs |
| Ed25519 sign / verify (median) | 64.8 µs / 142.2 µs |
| Audit integrity verification | Succeeded over 2,515 records |
| Ledger anchoring with confirmation | ~146–183 ms median over three trials |
| Paginated audit reads | ~96% smaller response payload |

Authorization overhead is about two orders of magnitude below signing cost. Ledger anchoring dominates the remaining latency, which is why it runs periodically instead of on every request.

## Limitations

- **Not yet containerized or orchestrated.** No Docker or Kubernetes evaluation has been done (gap G4 in the paper).
- **No matched static-RBAC baseline** for comparing decision accuracy and false denials (gap G5).
- **Does not protect keys from a privileged host.** A host administrator who can read process memory is out of scope; defending against that requires hardware isolation such as TEEs.
- Risk weights are fixed and hand-set; they are not learned.
- Evaluated on a local Ganache chain, not a public or production network.

## Future work

Post-quantum signature schemes, threshold or multi-party key generation, learned or fuzzy risk models that stay explainable, runtime monitoring through kernel-level tracing, and an open benchmark with shared request matrices and tamper scenarios.

## Authors

- Navodit Kaundal
- Ajatray Swagat Bhuyan (supervisor)
- Kushalpreet Kaur (co-supervisor)

Chandigarh University, Mohali, Punjab, India.

## Citation

If you use this work, please cite the accompanying paper:

```bibtex
@inproceedings{kaundal2026sentrybaas,
  author = {Kaundal, Navodit and Bhuyan, Ajatray Swagat and Kaur, Kushalpreet},
  title  = {Software-Defined Security for Containerized Blockchain Services: A Review of Cryptographic Key Management, Risk-Adaptive Access Control, and Tamper-Evident Auditing},
  year   = {2026}
}
```

## License

Add your chosen license here (for example MIT or Apache-2.0) and include a matching `LICENSE` file.
