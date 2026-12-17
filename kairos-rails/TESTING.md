# Kairos Rails candidate handoff

These are instructions for the receiving team. No pass or performance result is implied. Keep the run private, use synthetic data and record the exact archive digest alongside every result. Stop on an unexpected credit, unapproved work or a worker that survives withdrawal.

## 1. Verify the source copy

Use the companion SHA-256 file beside the ZIP, then extract to a fresh directory. On Linux, run the first command beside the archive and the rest inside the extracted folder.

```sh
sha256sum -c Kairos-Rails-Foundation-RC1.zip.sha256
cd kairos-rails
sha256sum -c SHA256SUMS
```

Use an ordinary non-root account on Linux x86-64, AArch64 or RISC-V 64 with a normal process filesystem, working local file locks and an executable temporary directory. Use current stable Rust with Cargo, a C toolchain, Perl and make for bundled dependencies, plus Node.js 20 or newer and npm. Start with an empty writable working copy. Never place keys, production account files or access tokens in the source folder.

## 2. Check protocol and worker behaviour

Use an independent temporary directory with a physical path. Run one heavy suite at a time. Record compiler versions, operating system, architecture, start and finish times and per-suite pass, fail, ignored and filtered counts. Keep logs private.

```sh
export TMPDIR="$(mktemp -d)"
export TMPDIR="$(cd "$TMPDIR" && pwd -P)"
cargo test --locked --no-fail-fast -- --test-threads=1
node tools/check-identity-exchange.mjs
```

Inspect these targets in the output. A platform-filtered suite with zero cases provides no evidence.

| Target | Required evidence |
| --- | --- |
| `settlement_parity` and `peer_earning_guards` | Unit threshold, rejection, replay, reverse relay, overflow and reopened balances |
| `capacity` | Withdrawal, limited demand, 95% target, stale observation, ceiling and fractional carry |
| `identity_exchange` | Both public encodings map to one point, the same signed bytes verify, malformed encodings fail |
| `peer_device_budget` | Concurrent rooms respect the same cap, including across processes |
| `peer_work_fairness_and_withdrawal` | The worker stops, the child is reaped and the reservation is released |
| `peer_meter_sharing_account` | Linked device identities share one ordered, witnessed balance |
| `peer_service_reservation_quote`, `peer_service_settlement` and `peer_service_uncertain_close` | Stale quote, refund, uncertain execution and duplicate close after restart |

Run the specific non-root file-refusal case separately. Other ignored entries include child processes invoked by their parent tests. Do not run them as stand-alone jobs.

```sh
cargo test --locked --test peer_meter_sharing_account meter_write_failure_preserves_original_account_and_ahead_witness_without_adoption -- --ignored --exact --test-threads=1
```

## 3. Check the supplied SDK

Use this source tree, including its lockfile. Keep earlier packages separate from this candidate. The last command lists what would ship. None of these commands publish a package.

```sh
cd typescript/kairos-ting-core-2.0.1-rc.1
npm ci --ignore-scripts
npm test
npm pack --dry-run
```

Use the same workload to compare implementations. At a base rate of 100, three consecutive one-unit jobs and threshold two should show settled/pending amounts of 0/100, 200/0 and 200/100. Starting fresh, one two-unit job should give 200/0. With a five-unit relay cap and funded accounts, five forward units consume the allowance. A single reverse unit in the same epoch must be refused without changing balances.

## 4. Confirm the two-device result against this candidate

Reuse an earlier two-device record if it identifies this exact build, the two independent machines and each outcome below. The linked-device integration case alone uses two identities in one process. A physical rehearsal needs a separately integrated host on each machine, authenticated transport and an independent witness. If any part is absent, record that as unverified.

1. Enrol distinct device identities in one fresh test room with an independently verified starting balance. Configure different limits. Joining a room or downloading a file must leave execution disabled until the owner opts in.
2. Submit the same approved text and query to each host. Compare ordered citations and document identifiers. Accept one eligible receipt per authorised contribution. Retry an identical receipt after reconnect and verify zero additional credit.
3. With two spendable turns, reserve both, settle one and return one. After restart the account must show one available turn and no open hold. A second close must leave the same state.
4. Cancel work in progress. Withdraw consent on one machine, disconnect and reboot it, allow its original grant to expire and re-enrol it. Verify the pause survives. Resume only after an explicit choice. No cancelled result should be published or credited.
5. Interrupt a reservation before its outcome is known. Check that uncertainty blocks conflicting settlement. Restore a stale account copy in a disposable directory while keeping the independent latest head. Require refusal or explicit recovery before further credit.

Record the archive hash, host builds, expected and observed balances, witness heads, cited result digests and any discrepancies. Retain the first failure. Keep private inputs and secret keys out of the report.
