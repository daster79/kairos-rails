# Kairos Rails

**A Peer-to-Peer System for Sharing Computing Time**  
Carmpan · Kairos / Ting Project

[**Read the white paper (PDF)**](./Kairos-Rails-White-Paper.pdf) · [Read it on GitHub](./Kairos-Rails-White-Paper.md)

Open weights make it possible to download a model. Running it can take more memory or processing power than one person has available. **Kairos Rails lets a group share the work across machines its members already own.**

Someone with a laptop can serve pieces of a dataset. Someone with a workstation can run a model on that data. Both can earn **turns** for work the group accepts and use them later to request computing time from one another.

## Foundation source candidate

[Start with the handoff guide](TESTING.md) · [Read the integration notes](docs/integration.md)

This snapshot contains Rust protocol libraries, a supervised Linux worker for cited text search and the TypeScript SDK source. The custom Java 21 core described in the paper stays private. No Java installation is needed to review the supplied code.

The examples below describe the room experience a host can build. This archive has no desktop or mobile client, general model executor or hosted service. A host supplies the interface, network transport and consent controls. Use a new test room and new accounts. Keep existing encrypted files and ledgers separate.

## Open and private groups

A group works in a **room**. Its members choose the models, the work they want to do and how to value it.

- **Open room.** A community can let newcomers join without an invitation. They start on probation and earn wider participation rights under the room’s rules.
- **Private room.** A research team or a group of friends can share an invitation privately. The room can grant separate permissions to chat, offer resources or propose changes.

Joining either kind of room gives nobody permission to run work on your devices. You choose what each device offers.

## How a room works

1. **Offer resources.** Choose which files to serve, how much bandwidth or processing time to share and when to stop.
2. **Earn turns.** A signed receipt records the work the room accepts. Small contributions carry forward until they add up to a whole turn.
3. **Use the group’s compute.** Reserve turns for a job on a willing member’s machine. Unused turns return to your account.

The room sets its own rates and can adjust them as available capacity changes. A turn is a unit of access within that room. Each owner keeps control of their device.

## One member, several devices

A member can link several devices to one room account and set a different offer on each. Here is one way a household could share resources throughout the day.

| Device | When to share | Example limit |
| --- | --- | --- |
| Phone | While charging on home Wi-Fi | Serve file pieces at up to 1 Mbit/s |
| Laptop | While away from the keyboard | Offer up to 10% of a processor core |
| Desktop | Overnight | Offer up to 50% of a processor core for approved jobs |

The owner can lower a limit, increase it or pause sharing on that device. A higher limit makes more work possible when the group needs it. Only accepted work earns turns. Leaving a device connected earns nothing by itself.

For example, the phone could serve a file in the afternoon and the desktop could serve another that night. If the room accepts each delivery for one turn, the member can spend both turns on a single calculation. Section 6 explains how the account records those contributions in order.

## Run a model together

Imagine a group comparing two models for predicting frost. Members split the observations by weather station. Each available machine evaluates its part of the dataset. The group combines the results, checks disputed answers and compares missed frosts and false alarms. Even a member who can contribute only ten minutes at a time can take part.

The group chooses the models, the inputs and the rules for judging the results. It can keep both versions, modify them where the licence permits and repeat the comparison.

## Inside the white paper

- Section 5 on [community models](./Kairos-Rails-White-Paper.md#5-community-models) covers dividing work and reproducing results.
- Section 6 on [Chronos and Timē](./Kairos-Rails-White-Paper.md#6-chronos-and-timē) defines how useful contributions earn turns.
- [A variable rate of earning](./Kairos-Rails-White-Paper.md#10-a-variable-rate-of-earning) explains how a room responds to spare capacity.
- [The Java 21 core](./Kairos-Rails-White-Paper.md#11-the-java-21-core) describes how our custom implementation handles authority, review and accounting.

## Source map

| Area | Start here |
| --- | --- |
| Room authority and device access | [Governance](src/peer_governance.rs), [admission](src/peer_admission.rs), [device binding](src/peer_device_binding.rs) |
| Torrent topics, local launch and data | [Discovery](src/discovery.rs), [activation](src/activation.rs), [segmented archives](src/peer_segmented_library.rs) |
| Giving and using time | [Chronos](src/peer_chronos.rs), [receipts and accounts](src/peer_turns.rs), [earning guards](src/peer_earning_guards.rs) |
| Matching capacity to work | [Allocation and quote calculations](src/capacity.rs), [device budget](src/peer_device_budget.rs) |
| Bounded work | [Local worker](src/peer_work.rs), [authenticated task exchange](src/peer_remote_work.rs) |
| Language boundary | [P-256 exchange](docs/identity-exchange.md), [TypeScript SDK](typescript/kairos-ting-core-2.0.1-rc.1/README.md) |

The Rust source is licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`LicenseRef-MITNC-1.0`). See [dependency inventory](THIRD_PARTY_NOTICES.md) and the [SDK licence](typescript/kairos-ting-core-2.0.1-rc.1/LICENSE).

## Acknowledgements

Special thanks to **Bram Cohen** for creating BitTorrent.
