# Threat model

What ic-vote trusts, what it does not, and where it is honestly weak. Written
before the code so the code cannot quietly widen the trust set.

Rule for this document: **a mechanism may only ever be described as closing
the specific attack it closes.** ic-git's attestation doctrine ("a check may
add warnings, never falsely upgrade a verdict") applies here too.

## 1. The trust set, enumerated

Anything on this list can break the election. Nothing off this list should be
able to, and any change that adds a row is a design regression.

| # | Trusted | Why it is here | Can we remove it? |
|---|---|---|---|
| T1 | The IC subnet (supermajority honest) | Executes the canister, certifies state, holds vetKD shares; sees every submission's arrival time and ordering (2.7) | No -- it is the platform |
| T2 | The voter's browser and OS | Sees the plaintext choice before encryption | **No** -- hard floor of remote voting |
| T3 | The approvers of the ic-vote repo on ic-git (K of N, not all colluding), and of ic-git's own code through its governors (one for each of ic-git's two canisters) | Bridge from certified module hash to auditable source: nothing is installed in any governed canister that they did not vote through, and each install is recorded on chain | No, but it amortizes -- one approval covers every election run on that build |
| T4 | The eligibility issuer (whoever defines the roll) | Decides who is a voter | No -- this is a political question, not a cryptographic one |
| T5 | The HTTP gateway, and whoever runs the DNS and certificates of `icp0.io` | For *non-verifying users*: delivers the bundle and can lie about it, and what it serves in the page's place has the page's origin, so it can read the voting key the browser keeps there (2.8). For **everyone**: sees the source IP and timing of every request, including ballot submissions (2.7) | Integrity: yes, per-user, by running the verifier. Metadata: no |
| T6 | The election administrator, for *availability* only | Can stop or delay an election | Partially (open bulletin board makes censorship evident) |
| T7 | The controllers of the poll and site canisters, *bounded by the pin* | A controller can upgrade a canister, replacing the code that counts ballots or the page that collects them | Not removable, but contained: the election pins both module hashes for the window (see 2.5), so a mid-window change is a RED verdict rather than a silent one |

Deliberately **not** on the list, and this is the point of the project:

- the server operator's honesty about what code is running (T3 replaces it,
  and the controller structure is read from the IC's certificates, not asked);
- the CI pipeline, its secrets, and everyone with commit access to it
  (no standing deploy credential exists);
- a CDN (no mutable hosting layer), and any DNS zone of this project's: the
  page's name is its canister's id under `icp0.io` (T5);
- the tallier's honesty (E2E-V proofs replace it);
- the canister's ability to read ballots (vetKD replaces it -- V1 onward).

## 2. Attacks, and what stops them

### 2.1 Malicious ballot client (the project's reason to exist)

*Attack:* the server serves modified JavaScript to all voters, or to a
targeted subset, that encrypts a different choice than displayed and proves
the wrong thing correctly.

*Status quo:* undetectable. Every downstream E2E-V proof still verifies. This
is the open problem described in VISION.md section 2.

*Here:* the served bundle's sha256 is bound on-chain to a commit; the serving
canister's module hash and controllers are read from a certificate the IC
signed, and the canister must be governed -- its only controller the pinned
governor, its module the one its approvers' vote recorded; the client-side
verifier checks all of it before the voter marks a ballot. Targeted delivery is *worse* for
the attacker than blanket delivery, because a single verifying voter's
mismatch is evidence.

*Residual:* a bug in the reviewed code. Reviewers are humans reading source.
Attestation proves identity of code, not correctness of code -- hence the
Benaloh challenge is retained as defense-in-depth.

### 2.2 Compromised voter endpoint

*Attack:* malware on the voter's own machine reads the choice pre-encryption,
or manipulates the UI.

*Status:* **not mitigated.** Cannot be, on user-owned hardware. Cast-or-audit
gives partial detection if the audit is performed on a *different* device.

We state this plainly wherever the system is described. A system whose
marketing implies otherwise is worse than one that admits it, because voters
calibrate on the claim.

### 2.3 Ballot secrecy against the infrastructure

*Attack:* whoever can read canister state reads how each voter voted. Canister
memory is not secret from the replicas executing it, so "it's on a blockchain"
is an argument *against* naive secrecy, not for it.

*V0:* not mitigated -- V0 is deliberately a public-ballot system (see
ROADMAP.md). Suitable only where votes are already public (many board and
shareholder votes are).

*V1 onward:* ballots encrypted under a vetKD-derived key. The canister holds
no decryption key; threshold shares live across the subnet and derivation is
gated by the canister's own audited logic. Tally either homomorphically or
after a threshold decrypt at close.

### 2.4 Tally manipulation

*Attack:* the authority reports a result inconsistent with the ballots.

*Mitigation:* standard E2E-V. Public bulletin board, published proofs, anyone
recomputes. We invent nothing here and should resist the temptation to.

### 2.5 Silent code change mid-election

*Attack:* the canister is upgraded partway through voting to malicious code.

*Mitigation:* the election **pins the expected module hash of both canisters
for the duration of the voting window**, and the page reads each canister's
live hash out of a certificate the IC signed, verified by ic-git's core; any
change is a spoiling event (RED) requiring administrator disclosure, even a
change that was itself voted. Change detection on top: the serving
canister's last-seen hash is cached, and a difference clamps to YELLOW, never
upward.

*Which canisters:* **both**, and this needs saying because the first
implementation only did one. The canister serving the ballot page and the
canister holding the ballots are separate, separately controlled, and
separately able to break the election -- one by changing what the voter sees,
the other by changing what their vote means. An election pins a module hash for
each (`Pin.module_sha256`, `Pin.poll_module_sha256`). Pinning only the serving
canister leaves "upgrade the thing that counts" entirely unobserved, which is
the state this project shipped in until a review caught it.

*Limit:* the pin makes a *change* visible; it does not by itself establish
that the pinned value was ever the right one. What does is section 4 of the
verdict (T3): the poll canister's only controller must be ic-git and its hash
the build ic-git recorded for an approved commit; ic-git's only controller
must be its pinned governor, and its hash the build recorded as
`ic-git#canister`; the serving canister's only controller must be its own
pinned governor, and its hash the build recorded as `ic-git#git`.
A pin the administrator chose freely is a tripwire; the pin plus those checks
is the claim. Which canisters are ic-git's in those checks, and which contract
on which chain is the registry, come from the bundle (`config.js`), not from
the pin's `site_canister`, `registry_chain_id` and `registry_address`, and
the pin must name them: a pin the administrator wrote could otherwise name
another instance of ic-git's modules, with approvers of their choosing, and
pass the checks against it, or name a registry of their own whose records
agree with the pin by construction.

*Since ic-git's split* (ic-git docs/CANISTER_SPLIT.md, 2026-11-16), ic-git is
two canisters, each under a governor of its own: ic-git itself, the
authority, which controls the poll canister and publishes the records, and
its git canister, which serves the ballot page, or copies it to the site
host that does (2.8) and that it alone controls. The
serving canister the pin names (`site_canister`, `module_sha256`) is the git
canister. ic-git itself is read and judged by section 4, but **not pinned**:
the poll canister has no method a controller may call that others may not,
so what ic-git can do to an election it does by installing code in the poll
canister, changing its controllers, or publishing records, and the first
two show in the poll canister's pinned module and certified controllers,
the third against the pin. A voted upgrade of ic-git during the window is
therefore not by itself a spoiling event, as it was while one canister did
both jobs. What that leaves to T3 alone: a controller's IC-level powers that
move neither the module nor the controllers -- stopping the poll canister
(availability, as T6), or restoring an older snapshot of it, which rolls
back its state under the same module. The second would show to a voter
whose receipt names a ballot the log no longer holds, not to the verdict.
Pinning ic-git's module too would close it; that is a new field in the pin,
so a poll canister upgrade.

### 2.6 Eligibility fraud / Sybil

*Attack:* votes cast by non-members, or one member voting many times.

*V0:* roll-based. The organization supplies a member list; ballots are signed
by roll-listed identities; double-voting prevented by identity. Trust lands
squarely on T4, which is honest -- the organization already decides who its
members are.

*V1:* anonymous but eligible, via ZK set membership over a Merkle root of the
roll plus a nullifier that makes a second vote from the same member
detectable without linking either vote to them. (This was V2 until 2026-07-26;
it moved into V1 because encrypting a ballot that is still signed by a named
identity only defers the disclosure to close. See ROADMAP.md, "Why the rungs
merged.") *V2* is now the eligibility-issuance ladder above rung 1 -- the same
mechanism, different signer on the leaves.

*Never solved by us:* "one human, one vote" at population scale. That requires
an issuer -- a government, a passport authority, a biometric registry -- and
choosing one is a political act, not an engineering decision. Internet
Identity supplies per-origin pseudonyms, which is unlinkability, **not**
uniqueness. Any claim otherwise is false.

### 2.7 Ballot-submission linkability (V1)

*Attack:* the membership proof unlinks the ballot from the roll, but the
submission carries identifiers of its own: the ingress message's caller
principal, the gateway's view of the source IP, and the replica's view of
arrival time and ordering. At close, the vetKey opens every ciphertext for
the election at once. Any identifier that survived next to a ciphertext is
the voter-to-choice link reconstituted -- the ZK circuit removed the
cryptographic link, not the transport's.

*Mitigation (mechanism, built at V0):* a cast is submitted from a
single-use self-authenticating principal generated in the browser for that
one message -- never the voter's Internet Identity or any roll-linked
principal. Eligibility rides entirely on an in-ballot credential, so the
canister accepts a cast from any caller, never reads `msg_caller` in the
cast path, and stores nothing caller-derived (`state.rs::cast` does not
even take a caller parameter). V0's original design was the opposite --
the caller principal *was* the ballot signature -- and it was replaced
rather than kept until V1, for two reasons. First, the transport must
already be caller-blind when V1's encryption arrives, or every "encrypted"
ballot is attributable the moment the vetKey opens (2.3). Second, the V0
replacement is itself an upgrade to the public board: the credential (an
Ed25519 key on the roll) and its signature over (poll canister, manifest
hash, choice, expiry) are published in the log and bound into the entry
hash, so the franchise check is recomputable from published data instead
of resting on this canister's word about who called `cast`. The signed
expiry matters: dropping the envelope also dropped its ingress_expiry, and
without a replacement a harvested (pubkey, sig, choice) tuple would be a
bearer token any observer -- the gateway above all -- could submit for the
rest of the window. The canister enforces `now <= expiry <= now + 15 min`,
and verifiers check the public half of that invariant (`at <= expiry`) per
ballot. In V1 the credential column becomes a ZK membership proof and a
nullifier; the transport does not change.

*Residual (not absorbed by "we have ZK"):* the gateway sees source IP and
timing for every submission -- T5's trust scope for metadata covers all
users, not only non-verifying ones -- and the replicas see arrival order
(T1). An observer holding those logs can correlate ciphertexts to network
identities regardless of the circuit. This project cannot remove that.
User-level mitigations (submitting over Tor or a VPN) are real but are the
voter's to perform, and client-side submit-time jitter blunts only coarse
correlation, not the infrastructure's own logs. Per the rule at the top of
this document: the circuit closes the cryptographic link and is described
as closing exactly that.

*Re-voting disclosure:* recasts reuse the nullifier, so the public record
shows that *some* anonymous member revoted and how many times, without
identifying them. This is inherent to last-ballot-counts (section 3) and is
stated rather than hidden.

### 2.8 The page's origin

*Attack:* another page at the page's origin reads what the page keeps in
the browser: the voter's identity key, which signs ballots and is the
enrolment credential.

*Until 2026-12:* the page was used at `/site/ic-vote/` on ic-git's git
canister, a gateway host where every site ic-git serves shares one
origin. Any tenant's page there could read the key. No row of section 1
named this. It was an exposure to every ic-git tenant, which is worse
than any row.

*Here:* the page runs at its own origin, `HOME` (site/config.js): a site
host, `https://jbylq-daaaa-aaaab-ahhla-cai.icp0.io`, a canister ic-git's
git canister made for this site alone, is the only controller of, and
copies each served commit to (ic-git docs/TENANCY.md, "Site hosts"). At any
other address but this machine's the page stops before touching storage and
links there (app.js `boot`; tools/test-site-lib.mjs boots the staged page
at each kind and records every storage access).

The page holds the canister that served it to being that host on each load
(site/lib/verifier.js, section 5). From a certified read, its only
controller must be the git canister, or the verdict is RED. By its own
certified answer, it must serve this repo at the pinned commit, or RED. And
it should run the build recorded as `ic-git#site-host`. The election pins
no hash for the host: the git canister installs there only the module it
carries, and that canister's module is pinned (2.5).

The host serves the page under a Content-Security-Policy, from the
`_headers` file staged with it (tools/stage-site.mjs) and certified with
the answer: the one script by the hash the page pins it with, the one
inline style by its hash, connections to the page's origin, the IC's API
and the registry's RPC endpoint, nothing else, and no framing by another
page. A script added to the honest page in transit is then not run, and
one that ran could send the key only to those hosts. This is for the
party that adds to the page and leaves the rest: a proxy on the voter's
own machine that rewrites pages (2.2), which injects from the page's own
origin. Whoever rewrites the page can drop the header too, and the gateway
(T5) checks the certificate, not the voter's browser; so it is not a
check, and the verdict does not count it. What reports a changed page is
still the page's own read of its served bytes against the pin, once an
election has one, and before that nothing does.

*Residual:* T5. The origin is a name under `icp0.io`, and whoever answers
for it -- its gateways, its DNS -- can serve other bytes there. Those bytes
have the origin, and with it every key voters kept under it, and can claim
any verdict: the page's own verdict is computed by the page (2.1 holds only
for the reviewed page). A voter is protected by an independent check, and
ic-git's extensions make one here, from 0.5.0: they learn site hosts, and
run no script at one until its page is verified (ic-git docs/EXTENSION.md,
"Site hosts"). T5 is not new here: the page has been behind the IC's
gateways at every address it has had.

*Until 2026-12-14* `HOME` was `https://vote.jesse.glass`, a custom domain.
That cost a row of section 1, T8: whoever controlled the domain's DNS could
point the name at a server of their own and have the origin. The site host
removed it. ic-git's extensions did not check the page there either. Keys
kept under that origin did not follow the move, which went live on
2026-12-15 with no election open. The domain was dropped the same day and
no longer resolves.

## 3. Coercion resistance, stated honestly

**We do not solve it.** Neither does mail-in voting, and mail-in voting is
used at enormous scale.

This symmetry matters and earlier drafts of our thinking got it wrong by
treating coercion as disqualifying for remote voting while ignoring that the
same exposure is tolerated in paper absentee systems. There is no cryptography
in an envelope. A spouse, a union boss, or an employer can watch you fill in a
mail ballot exactly as they can watch you fill in a web form.

The honest distinction is **attack economics**, not the presence or absence of
the vulnerability:

| | Mail ballot | Naive online voting |
|---|---|---|
| Granularity | Retail -- one voter at a time | Wholesale -- one compromise, everyone |
| Physical presence | Required | Not required |
| Jurisdiction | Local | Possibly foreign |
| Evidence trail | Paper; prosecutable (e.g. the 2018 NC-09 congressional race was overturned for absentee ballot harvesting) | Possibly none |

So the design question is not "is it coercion-resistant" -- nothing remote is
-- but "does it make coercion *scale*." That is a system-compromise question,
and it is the one this project's client attestation actually addresses.

**What a digital system can do that paper cannot:** re-voting. Estonia allows
a voter to cast repeatedly during the voting window with only the last ballot
counted, so a ballot cast under observation can be silently overridden later
in private. It is a partial mitigation, it is real, and mail has no
equivalent. ic-vote should support it from V1 (it interacts with the tally
design, so it cannot be bolted on later).

**What we will not do:** claim JCJ/Civitas-style fake-credential coercion
resistance. It is theoretically sound and has never been made usable; shipping
a checkbox labelled "coercion resistant" that voters cannot operate is worse
than shipping nothing.

## 4. Verdicts shown to the voter

Mirroring ic-git's GREEN/YELLOW/RED doctrine, computed before any change-
detection clamp is applied:

- **GREEN** -- served bundle matches the recorded commit; the serving and
  poll canisters' certified module hashes match the election's pins; the
  poll canister is governed by ic-git and runs the build ic-git recorded;
  ic-git and its git canister are each governed by their own pinned
  governor and run the build each recorded; the site host that served the
  page is controlled by the git canister alone, serves the pinned commit,
  and runs the build ic-git recorded.
- **YELLOW** -- something could not be checked: a certificate the core
  refused or could not fetch, a stale certificate, a registry record missing
  or unreadable, either of ic-git's canisters, or the site host, running a
  module its record does not name yet; or the git canister's hash changed since
  this browser last looked.
- **RED** -- bundle mismatch; a canister's hash off its pin; a pin naming a
  serving canister other than the git canister (an election pinned before
  ic-git's split names ic-git); a poll canister anyone but ic-git can
  change, or running a build no record approves; either of ic-git's
  canisters not under its own pinned governor; a governor that is not the
  recorded one; a site host anyone but the git canister can change, or one
  serving another site or commit.

A RED verdict during an open voting window is an incident, not a warning
banner, and the UI should treat it that way.
