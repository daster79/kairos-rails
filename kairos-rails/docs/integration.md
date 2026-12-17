# Integrating Kairos Rails

## The host owns the decision to run work

A torrent topic identifies content. An opener can take a consenting member to an existing local companion. Neither downloads nor room membership authorise a task. A host must check its current room authority, approved library revision, device consent, remaining lease and local budget before starting a job. Recheck these conditions when accepting output. Match the signed identities to the authenticated connection. Keep private inputs within the agreed work scope.

The host must persist a pause, refuse new work when authority is uncertain and stop active work on withdrawal. A restored set of local files alone cannot establish the latest account state. Keep a trusted record of the latest accepted head independently of the account backup. Refuse further credit when those records disagree until the conflict is resolved.

## Calling the worker

The Rust worker accepts only a compiled cited-search task over approved text. Use the supervisor in [peer_work](../src/peer_work.rs). A model label in a service policy defines accounting vocabulary, not an executable capability. No downloaded model or script runs here.

The supervisor starts the current host executable with the single argument `peer-work-task`. An embedding executable must dispatch this case before starting its normal runtime. Use the exact argument check in [main.rs](../src/main.rs), reject extra arguments and preserve the empty child environment. Installing the included binary next to another host does not change which executable the supervisor starts.

Check `peer_work::capability()` on each host. Supported Linux workers restrict child CPU time, address space and network operations. The CPU percentage is a scheduling target for a child, with possible overshoot. These controls do not isolate every filesystem operation. Keep a dedicated unprivileged test account and a bounded device budget.

## Planning and accounting

1. Count compatible offers after subtracting local work and safety reserves. Use `capacity::plan_capacity` per compatible pool. Local withdrawals override a planned allocation. The ceiling for optional research consumes the same pool.
2. Use `capacity::prospective_quote` on a completed observation. An idle pool alone earns nothing. With more approved demand waiting, 20% idle gives a 15% bonus. The maximum bonus is 20%. A stale observation, disabled bonus or empty queue returns the base rate. Zero eligible resource time produces no quote.
3. Before accepting a quote, bind the exact rate, expiry, work cap and remaining credit budget to the authorised job and reserve the budget once. The helper only projects arithmetic. It neither signs nor settles a receipt. Keep fractional units in hundredths with a consistent divisor. Never add projections directly to a live account.
4. For the compute escrow guard, count verified work units. Crossing the threshold releases the full accumulated pending amount. A zero threshold releases only the newly credited work immediately. Rejection can forfeit the pending amount while preserving settled credit.
5. Use the capped relay entry point with a fixed room-approved limit for the epoch. Both directions count against that pair's limit. The uncapped API is a separate operation. Reject replay at the authenticated receipt boundary. The TypeScript ledger is an in-memory helper and requires the host to persist and deduplicate receipts.
6. Leave optional balance decay off for the pilot. If called explicitly, the flat method floors the charge per account and debits at most the liquid balance. A 1% charge on 100 units takes one. Two accounts with 50 each pay zero. A fully locked balance has no liquid amount to debit.

## Storage and interchange

Use new identities, new rooms and empty data directories. This export uses the `KRS1` file header, `.krs` files and separate Rails domains for room content, membership, encrypted archives, governance journals and time ledgers. Never point it at an existing installation or rename older files to import them. There is no automatic migration. A refused open must preserve the original.

The [key exchange adapter](identity-exchange.md) converts a public key between two representations. Verify signatures over the original bytes, with the correct application domain and current authority. A matching public key does not establish that two different message schemas or account stores are interchangeable.

The AES example and two ledger ciphertexts in [fixtures](../tests/fixtures) were prepared separately with WebCrypto using synthetic public values and the Rails domains. Test keys, nonces and account data are for fixtures only. Generate fresh identities and nonces for actual use.

## Comparing the two source implementations

The SDK in this ZIP is a separate prerelease, version 2.0.1-rc.1. It adds stricter input checks to the earlier 2.0.0 snapshot. For a shared accounting exercise, use 1 to 10,000 units per accepted compute or relay receipt and at most 1,000 basis points for an optional balance charge. Choose rates that pass both policies. The TypeScript helper accepts a wider numeric range and has no durable ledger or witness. Rust validates additional rate relationships. A matching numerical example alone does not make the two policy objects or wire receipts interchangeable.
