# Kairos Rails: A Peer-to-Peer System for Sharing Computing Time

Carmpan  
Kairos / Ting Project

**Abstract.** A member of a room can supply a single piece of an archive, a few seconds of processor time or bandwidth for a transfer. The same member may later need more computing power than one device can provide. Kairos Rails connects these two exchanges. The room specifies what it needs and what it will accept as evidence. Each member decides which resources to offer and when to withdraw them. A signed receipt assigns accepted work to a member, and an integer remainder carries small contributions forward until they earn a turn. The member can reserve turns for a service and recover any unused part of the reservation. At the centre of the protocol, our custom Java 21 core applies the room’s rules for membership, authority, review and credit. We describe how the core works with peer distribution, how a room can adjust its rates as capacity changes and how a group can use its own models without giving up control of its machines.

## 1. Introduction

Consider a group maintaining a record of weather observations. One member keeps a complete copy of the archive. A second can store only the readings for the current month. A third has enough spare computing time to repeat a calculation over many years of records. A member who needs the result may have neither the storage to keep the archive nor the time to perform the calculation locally.

The group would like to recognise each contribution in proportion to the useful service it receives. Counting the time for which a machine is connected would reward a computer that served no requests. Counting completed jobs would give the same weight to a short calculation and one occupying several processors for an hour. Counting each contribution only when it reaches a minimum size would discard much of the work done by small devices.

Condor established how a workstation can serve other people while its owner is away [1]. Matchmaking lets the owner and the requester each state what they will accept [2]. Here we add a room account that carries the value of accepted work from one request to the next.

We separate the evidence of a contribution from the rule that values it. The evidence identifies a particular interval, the resources used and the work accepted. The rule converts those quantities to a local unit of access called a turn. The rule can change for subsequent work without changing what the member was promised when a job began.

Kairos Rails is the protocol. Ting is the interface through which people enter rooms and choose what to share. A room is a group that agrees on a purpose, a collection of material and the conditions for using its members’ resources. The same protocol can serve rooms with different models, different rates and different standards of evidence.

A turn gives its holder access under the rules of the issuing room. There is no provision for sale, transfer or cash redemption. A turn has no universal duration. For example, a room may charge one turn for a calculation over a month of readings, while a second room charges one turn for retrieving a single file. In either case a willing peer must still be available.

## 2. Signed Room Revisions

A room begins with a record of the keys entitled to approve changes. Members obtain its fingerprint through a trusted channel. Each revision names the digest of its predecessor, the approved edition of the library and the policy that will govern the next change. The signatures on a revision are checked under the authority established by its predecessor.

```text
Revision 1                Revision 2               Revision 3
Initial authority  ---->  Prior digest      ---->  Prior digest
Edition and policy        Edition and policy       Edition and policy
Signatures                Signatures               Signatures
```

A returning peer follows the chain from its last accepted revision. Linking a record to its predecessor draws on the work of Haber and Stornetta [3]. Merkle described how a digest can commit to many records [4], and Nakamoto used linked records in a peer network [5]. Here the room identifies the keys that may approve a successor. If the peer receives conflicting successors, it keeps both and suspends the affected decision. A peer that loses its history needs an independent checkpoint.

We call the rules of authority Axios. The quorum requirement follows a principle of Byzantine fault tolerance [6]. Suppose a room has five governors and allows for one who may sign conflicting decisions. If each decision requires four signatures, any two sets of signers have at least three members in common. At least two of them must be honest under this assumption. If an honest governor signs only one successor at a given position, two conflicting successors cannot both qualify. The argument depends on the signers remembering what they signed.

## 3. Selective Distribution

The library can be distributed as an encrypted BitTorrent release [7, 8]. A magnet link identifies the torrent and lets a compatible client obtain its metadata from peers [9]. The requested pieces can come from any available source. The receiver checks them against the torrent and separately verifies that the room approved the edition and that the selected contents authenticate correctly.

A phone holding a popular file can answer requests without keeping the entire collection. Briquet and colleagues studied how to schedule work around BitTorrent distribution [10]. GatorShare coupled file delivery with computation [11], and CacheD placed reusable inputs near workers [12]. The same principle applies to room libraries. A worker holding the current readings can begin immediately.

A peer that delivers one piece has demonstrated that it could supply that piece at the time of the request. A receipt for the transfer should name the piece, the recipient and the quantity accepted. If the room also rewards long-term storage, it needs separate evidence that the material remained available over the interval claimed.

Before retiring a complete copy, take it offline and ask an independent peer to reconstruct the entire edition from the remaining copies. A missing piece is sufficient to prevent recovery. A count of popular downloads alone would conceal that loss.

## 4. Voluntary Computation

Possession of the archive gives no authority to run a job. A member makes a separate offer specifying the operations the device will accept, its resource limits and the conditions under which the offer expires. A request identifies the room, the requester, an approved input, the operation and a unique job. The worker checks each of these before reserving capacity.

```text
Requester                                      Worker
    | ----- Signed request and input digest -----> |
    | <------- Accepted scope and limits --------- |
    | <----------- Result and evidence ----------- |
    | ------------- Acknowledgement -------------> |
```

The worker accepts only operations its owner has approved. A file cannot grant permission to run it. The peers authenticate their connection separately. Hybrid Public Key Encryption [13] provides a way to deliver key material. ChaCha20-Poly1305 [14] provides authenticated encryption of messages. A worker can also isolate a task in a small virtual machine, as in Firecracker [15]. The member can refuse a job even when every other member approves it.

All rooms drawing from one device must share its budget. Two rooms that each see a free processor at the same instant cannot both reserve it. A local admission decision must account for concurrent reservations, memory, storage and traffic as well as processor time. When the owner returns, the worker must yield the required resources and record what happened to the job. A retry must use the original identity so that an interruption cannot create a second credit.

## 5. Community Models

The choice of a model belongs to the people using it. A group can bring its own model, modify a version it has permission to change, or divide into groups pursuing different approaches. The founder need not approve any of these choices. The protocol specifies what the parties agree to exchange and how they establish which result belongs to a request.

For example, a member may propose a rule for predicting frost from temperature. Another may add the elevation of the measuring station. Before either runs, the group selects the stations, reserves an unseen winter for evaluation and agrees how to count missed frosts and false alarms. It then records the version of each model, its inputs, the scoring rule, the resources used and the result. The members can reproduce the comparison and decide whether the extra work is worth the improvement.

Suppose a member can contribute only ten minutes at a time. The group can divide the observations by station and ask for the counts at each station separately. Each result then names the part of the collection it covers. A second attempt at the same part can check a doubtful answer without adding that station twice to the total.

A room can preserve both versions. Each result names the version that produced it even after a different one becomes the default. A member who prefers the earlier model can continue using it on willing machines. The scope of each offer determines where a model may run and which inputs it may read.

## 6. Chronos and Timē

The name Kairos refers to the moment at which a contribution is useful. We call the participants mȳra. Chronos records the duration and order of their contributions. Timē (τιμή) denotes the value the room recognises in that work. One turn is one spendable unit of Timē. A room can grant a newcomer an initial allowance called Charis. The distinction Kairios recognises a member elected for good judgement. The distinction alone confers no balance or authority to sign.

A room designates an issuer to decide which work qualifies. For each accepted interval, the issuer signs the room, member, job, sequence number, start and end times, resource quantities, rate policy and incoming remainder. The account checks the signature and requires the next sequence number, a positive interval that does not overlap the preceding one and the exact remainder it retained. A signature identifies the approving key. The evidence for the work and the accuracy of the clock must be assessed separately.

Let x denote the vector of eligible quantities and w the corresponding nonnegative integer weights. Let D be the positive number of weighted units required for a turn. If the previous remainder is r, the account computes

> U = r + ∑ wᵢ xᵢ  
> T = floor(U / D)  
> r′ = U − DT.

The account credits T turns and keeps r′ for the next receipt, with 0 ≤ r′ < D. The room selects the rates and caps. The following example uses small integer weights so that a member can check the account by hand.

| Quantity | Accepted amount | Weight | Product |
| :--- | ---: | ---: | ---: |
| Sharing interval | 21 ms | 1 | 21 |
| Processor time | 2 ms | 2 | 4 |
| Memory occupied | 3 MiB × ms | 3 | 9 |
| Storage retained | 4 MiB × ms | 4 | 16 |
| Data served | 5 bytes | 5 | 25 |
| Total |  |  | 75 |

With D = 100 and no initial remainder, the first receipt earns no whole turn and leaves 75 units. A second receipt for 25 more eligible milliseconds at weight one earns one turn and leaves zero. The first receipt advances the sequence even though it credits no whole turn.

Adding the equations for successive receipts cancels every intermediate remainder. For one account within a single window, fixed rates and an unchanged divisor, the final credit therefore depends only on the total eligible quantities and the initial remainder, provided no cap is exceeded. A member who contributes in short intervals keeps the same credit as one who supplies the same accepted total in a single interval.

The distinction between elapsed time and processor time matters even on one machine. Suppose a room counts only processor time and grants one turn for sixty processor seconds. Two processors, each working for fifteen seconds on the same request, supply thirty processor seconds in fifteen seconds of elapsed time. The account earns half a turn in the form of a remainder. A second such request completes the turn. Time spent waiting for an input contributes nothing under this rule.

## 7. Service Reservations

An earning rate says how much access a contribution earns. A service price says what the requester agrees to spend. The two need not be equal. A member may earn a turn by serving portions of a file over several days and spend it on a brief calculation that requires a large amount of memory.

The requester sees a maximum charge before accepting a job. The account sets that amount aside and associates the hold with the request. On completion an authorised statement gives the charge. The unused portion is returned if the original accounting window is still open. The following example starts with three turns of Charis.

```text
Available 3    -- Reserve 2 -->    Available 1    -- Refund 1 -->    Available 2
Held 0                             Held 2                            Spent 1
```

The final state accounts for all three turns. Reopening the account and presenting the same completion returns the recorded outcome without restoring or spending another turn. If the reply is lost, the requester first looks up the job. A timeout alone cannot establish whether the work was done. An unresolved hold requires an explicit decision.

One room policy allows fixed windows of three or four days in UTC. At expiry, unused spendable credit and the earning remainder clear. An unused hold from an expired window cannot be refunded into the next one. The account retains the last interval, sequence and welcome claim. Charis is available once per intact account. That rule cannot establish that a person has only one account.

## 8. Verification and Pending Credit

For a count of weather readings, another worker can repeat the calculation and check for exact agreement. A measurement may instead need a numerical tolerance agreed before execution. The unit of measurement must still match. The room also needs a way to decide a dispute when two results disagree.

Suppose two workers counting days below freezing return 43 and 44. Before asking a third worker to repeat the count, compare the input digests, units and treatment of a day at exactly zero degrees. If one worker counted that day and the other excluded it, another vote on the two answers cannot settle what the requester meant. The room must first make the operation precise.

The core can hold a reward until the worker completes an agreed quantity of verified work. Suppose a member begins with 500 settled units. The room requires 75 units of work before releasing new earnings. After 40 units of work at a rate of 100 each, 4,000 credit units are pending. If the room rejects that work, it can cancel the pending credit. The 500 units already settled remain available.

For independent checks with a fixed selection probability p, the chance of checking at least one of n jobs is 1 − (1 − p)ⁿ [16]. This expression applies only while the rate stays fixed and selections are independent. A room can raise the rate after a disagreement.

A research job can require distinct keys for the institution requesting it, the custodian of the data, the worker and the observers reporting capacity. Distinct signatures make the roles visible. The room must still determine who controls the keys and who is entitled to review a dispute.

## 9. Allocation of Available Capacity

The supply of computing time changes when a member returns to a desk, a laptop disconnects or a new machine comes online. A useful control rule must respond to a reduction in supply without waiting for the whole room to agree on a new schedule. The member’s local limit takes effect first. The scheduler then adjusts the remaining assignments.

Consider a set of interchangeable processing slots for the next minute. Let A be the number offered after allowing for local work, safety margins and existing commitments outside this pool. Let Q be the number that approved jobs could use. Each job must fit the memory, storage and connection limits of a participating device. Within a compatible pool the following rule sets a target for the number B of occupied slots.

> B = min(Q, ceil(0.95 A)).

When there is enough work, rounding up leaves at most five per cent of the offered slots unassigned. The calculation makes no demand on a device that has offered nothing. If Q is zero, B is zero. Different classes of equipment require separate calculations whenever one class cannot carry out the work of another.

| Event | Offered | Demand | Assigned | Unused |
| :--- | ---: | ---: | ---: | ---: |
| Office closes | 1,000 | 1,000 | 950 | 50 |
| More peers join | 2,000 | 2,000 | 1,900 | 100 |
| People return | 600 | 2,000 | 570 | 30 |
| Queue runs low | 600 | 240 | 240 | 360 |

Between the second and third observations the room must give up 1,330 assignments. It can move a job to another willing worker, save its progress or stop it. The correct response depends on the job and the cost of repeating its work. In the last observation 360 slots remain idle. Creating tasks merely to fill those slots would consume energy without meeting a request.

Basney and Livny distinguish allocated time from useful work delivered [17]. A worker may lose its connection immediately after receiving an assignment. Its slot can appear occupied for a minute while the room receives nothing. The scheduler records these two outcomes separately.

```text
Eligible offers       Match jobs       Observe work
and demand     ---->  to devices  ---> and idle time
     ^                                      |
     +------ Update the next interval ------+
```

A separate policy may let an institution request at most five per cent of a stated pool for research. The policy must identify the pool and the period over which the limit applies. For a base of 2,000 eligible units the cap is 100. If only 60 units remain available, a request for 80 must be refused or deferred even though it is below the cap.

Research assignments count within the total allocation. The research ceiling and the target for unused capacity answer different questions. Neither gives the foundation a standing claim on a member’s machine.

## 10. A Variable Rate of Earning

When many compatible devices are idle, the room can offer a higher rate for work that it wants completed. A member must know the rate before accepting a request. Otherwise a worker who takes a job while the pool is idle might receive less merely because other members started work before the first job finished.

Consider a room that sets its rate using observations over the preceding minute. Let A be the eligible capacity during that interval and C the part occupied, both expressed in the same units of resource time. For A greater than zero, define the idle percentage I and the bonus percentage b as follows.

> I = floor(100 (A − C) / A)  
> b = min(20, max(0, I − 5)).

The bonus applies only when further approved work is waiting. It is zero if the observation is stale or there is no additional queue. With no eligible capacity the room makes no new assignment. A job accepted at rate b earns its eligible weighted units multiplied by (100 + b) / 100. The account must retain fractions until it can apply the conversion in Section 6. It must never round each small job up to a whole turn.

```text
Further jobs waiting

Eligible capacity idle (%)    0    5   10   15   20   25   30   35   40
Bonus (%)                     0    0    5   10   15   20   20   20   20
```

Suppose the same work would ordinarily earn 100 weighted units. With further jobs waiting and 20 per cent idle capacity it earns 115. At 35 per cent idle it earns 120 because the increase has reached its ceiling. Under the example divisor of 100 a worker starting with no remainder earns one turn and keeps 20 units. As idle capacity falls to five per cent, the next quote returns to 100. An idle machine with no accepted work earns no bonus.

An account can keep the calculation in hundredths. Scale the divisor and the initial remainder by 100 once. Multiply each new weighted quantity by (100 + b) and carry the resulting remainder forward unchanged when the next quote arrives.

A member could delay work in the hope of a better quote. Counting machines that lack the required memory would also overstate the supply. The room can limit both effects by basing the quote on compatible capacity over a completed interval, keeping each accepted rate fixed and paying only for useful service. A device earns nothing merely by reporting that it is idle.

The room must also consider the services it can supply when members spend their turns. Raising the rate creates more claims on that capacity. For this reason the room sets a ceiling on new credit and can suspend the bonus on future quotations. An accepted quote remains valid for its agreed interval.

## 11. The Java 21 Core

We built the Java 21 core to make room decisions consistent across different kinds of work [18]. Serving a file, checking a calculation and introducing a member require different evidence. Each decision still depends on who authorised it, which rule applied and what changed in the member’s account.

Consider a proposal to add a year of weather readings. The core keeps a new contribution separate from the current edition. An endorsement counts only if the member qualifies under the room’s rules. The ordinary rule requires endorsements from at least three distinct invitation lineages outside the contributor’s own. Several members invited through the same line count as one lineage. A small room can instead require a quorum of eligible governors. Acceptance advances the edition that subsequent jobs may name.

```text
                              Java 21 core
       Authority          →         Review          →       Accounting
    Keys and quorum           Evidence and audit        Holds and credit
```

The Java 21 core uses P-256 signatures to establish which key approved a record. The quorum rule counts each authorised signer once. A member on probation earns standing through verified work, time in the room and activity on distinct days. A member who invites another can place part of their own reputation behind the invitation.

For a selected calculation the core compares the worker’s answer with an independent answer. The room may require exact agreement or specify the tolerance for numerical results. If the answers differ, a third member from a separate lineage can resolve the disagreement. When all three disagree, the matter passes to the governors. A penalty larger than the member’s reputation leaves a debt. Further verified contributions first reduce that debt.

The ledger distinguishes pending earnings, spendable credit and amounts held in escrow. A room can set a threshold in verified work units. A contribution that reaches the threshold releases the accumulated pending amount. The room can also limit relay credit by counting traffic in both directions of a pair against a single allowance for the period.

The Java 21 source remains private. The Rust components handle peer requests, signed revisions, file verification and durable accounts. The TypeScript package @kairos-ting/core, version 2.0.0, makes selected room rules available to Node.js applications. It keeps state in memory and leaves transport and persistent storage to the application.

A common vocabulary alone cannot make two accounts agree. Peers must use the same key encoding, count the same unit of work and apply the same relay limit. Where a component counts jobs and the room counts work units, one job worth three units exposes the difference. The safe boundary is the signed policy. A peer that cannot apply it must decline the request before committing resources.

The public foundation code will follow this paper through GitHub and BitTorrent. The TypeScript library will also be distributed through npm.

## 12. Conclusion

Kairos Rails turns a small contribution to one task into access to another. A member who stores one month of weather readings can earn turns by serving them, then spend those turns on a calculation over the entire archive. The member never has to store the other years of data or own the machine that performs the calculation.

The Java 21 core applies the room’s rules to each exchange. The receipt fixes the terms of the contribution. The account carries eligible fractions forward and reserves only the agreed maximum for a request. This lets a room change its next offer as machines arrive and leave while honouring work already accepted.

The members choose the collection, the models and the work worth doing. Each owner retains control of the device. A room can therefore share the use of a large collection and the means to process it while ownership remains distributed among the people who supplied both.

## Acknowledgements

Special thanks to Bram Cohen for creating BitTorrent. His insight that peers can share pieces of a file while they are still downloading it helped shape Kairos Rails. We thank the maintainers of qBittorrent, Transmission and libtorrent for their work on interoperable file distribution, and the HTCondor community for its work on sharing idle computers.

## References

[1] M. J. Litzkow, M. Livny and M. W. Mutka (1988). Condor — A Hunter of Idle Workstations. 8th International Conference on Distributed Computing Systems, pp. 104–111. <https://research.cs.wisc.edu/htcondor/doc/condor-hunter.pdf>

[2] R. Raman, M. Livny and M. Solomon (1998). Matchmaking: Distributed Resource Management for High Throughput Computing. IEEE HPDC, pp. 140–146. <https://htcondor.org/doc/hpdc98.pdf>

[3] S. Haber and W. S. Stornetta (1991). How to Time-Stamp a Digital Document. Journal of Cryptology, 3, pp. 99–111. <https://doi.org/10.1007/BF00196791>

[4] R. C. Merkle (1980). Protocols for Public Key Cryptosystems. IEEE Symposium on Security and Privacy. <https://www.ralphmerkle.com/papers/Protocols.pdf>

[5] S. Nakamoto (2008). Bitcoin: A Peer-to-Peer Electronic Cash System. <https://bitcoin.org/bitcoin.pdf>

[6] M. Castro and B. Liskov (1999). Practical Byzantine Fault Tolerance. 3rd USENIX Symposium on Operating Systems Design and Implementation, pp. 173–186. <https://www.usenix.org/conference/osdi-99/presentation/practical-byzantine-fault-tolerance>

[7] B. Cohen (2003). Incentives Build Robustness in BitTorrent. Workshop on Economics of Peer-to-Peer Systems. <https://web.stanford.edu/class/cs244/papers/BitTorrent.pdf>

[8] B. Cohen (2008). The BitTorrent Protocol Specification. BEP 3. <https://www.bittorrent.org/beps/bep_0003.html>

[9] G. Hazel and A. Norberg (2008). Extension for Peers to Send Metadata Files. BEP 9. <https://www.bittorrent.org/beps/bep_0009.html>

[10] C. Briquet, X. Dalem, S. Jodogne and P.-A. de Marneffe (2007). Scheduling Data-Intensive Bags of Tasks in P2P Grids with BitTorrent-enabled Data Distribution. UPGRADE-CN. <https://orbi.uliege.be/handle/2268/3203>

[11] J. Xu and R. J. O. Figueiredo (2010). GatorShare: A File System Framework for High-Throughput Data Management. ACM HPDC, pp. 776–786. <https://doi.org/10.1145/1851476.1851588>

[12] D. Weitzel, B. Bockelman and D. Swanson (2015). Distributed Caching Using the HTCondor CacheD. PDPTA. <https://digitalcommons.unl.edu/hollandfacpub/4/>

[13] R. Barnes, K. Bhargavan, B. Lipp and C. A. Wood (2022). Hybrid Public Key Encryption. RFC 9180. <https://www.rfc-editor.org/rfc/rfc9180>

[14] Y. Nir and A. Langley (2018). ChaCha20 and Poly1305 for IETF Protocols. RFC 8439. <https://www.rfc-editor.org/rfc/rfc8439>

[15] A. Agache, M. Brooker, A. Florescu, A. Iordache, A. Liguori, R. Neugebauer, P. Piwonka and D.-M. Popa (2020). Firecracker: Lightweight Virtualization for Serverless Applications. USENIX NSDI, pp. 419–434. <https://www.usenix.org/conference/nsdi20/presentation/agache>

[16] W. Feller (1957). An Introduction to Probability Theory and Its Applications. Vol. I, 2nd ed. Wiley. <https://books.google.com/books?id=K7kdAQAAMAAJ>

[17] J. Basney and M. Livny (1999). Improving Goodput by Coscheduling CPU and Network Capacity. International Journal of High Performance Computing Applications, 13(3), pp. 220–230. <https://htcondor.org/doc/goodput.pdf>

[18] Carmpan (2026). Kairos / Ting Reference Implementation, Reproducible Release Manifest, and Verification Ledger. Project documentation and TypeScript package @kairos-ting/core, v2.0.0.
