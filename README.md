# ic-vote

End-to-end verifiable voting on the Internet Computer, built as the first
external consumer of [ic-git](https://github.com/DrJesseGlass/ic-git)'s
provenance stack.

**Status: V0 building.** The poll canister, the independent verifier, and the
voter-facing bundle with its provenance gate exist and are tested end to end
against a local replica. The page can reach GREEN: it reads each canister's
module hash and controllers out of a state certificate that ic-git's vendored
core verifies against the pinned NNS root key, and judges them by who may
change the code -- the poll canister governed by ic-git, ic-git and the git
canister that serves the page each by its own governor -- and by the builds
ic-git recorded on chain. See
[docs/V0_STATUS.md](docs/V0_STATUS.md) for exactly what is built, what is
still structural only, and what each gap does instead.

    tools/check.sh --live

## The one-sentence claim

Every remote e-voting system in the literature assumes the voting client is
honest; ic-vote is the first that lets a voter *check* it, because the ballot
page is served by an attested canister from an attested commit.

See [VISION.md](VISION.md) for why that assumption is the open problem, and
[THREAT_MODEL.md](THREAT_MODEL.md) for what this does and does not buy.

## Why this is a separate repo

ic-git is infrastructure; ic-vote is an application that consumes it. If the
voting app lived inside the ic-git tree it would be an *example* -- and
examples get special-cased, reach into internals, and prove nothing. Living
here, hosted by the mainnet git canister, deployed by its push pipeline, and
attested in its ProvenanceRegistry, ic-vote is a *customer*. That forces every
ic-git interface to be real and is the first evidence the stack works for
someone who is not ic-git.

This repo is therefore meant to be pushed to and served from ic-git, not
deployed by hand, and nothing in it needs dfx. Everything a wallet can do
is done in the ic-git console, signed in as the wallet that owns the
repo: create the repo, create its app canister, set "deploy on push" to
`app.wasm`, set "serve as site" to `site`, and mint a push token bound to
an SSH key (`ssh-keygen -t ed25519`; paste the `.pub` into the token's
key field). The one key on this side is that SSH key.

`tools/push-ic-git.sh --repo NAME` does the rest with that token. It
stages `dist/` with `tools/stage-ic-git.sh`, which holds three things:
`app.wasm` for the deploy queue; `site/`, rendered for this deployment;
and the sources and pinned toolchain that reproduce the wasm. Rendering
writes the poll canister's id into `config.js`, links the page's modules
into one `app.js`, inlines `style.css` into `index.html` as a `<style>`,
and puts an `integrity` hash on the one file `index.html` still loads, so
the page's hash covers every byte it runs. The script then
commits `dist/` on top of the repo's tip, pushes it signed, and watches
`/api/NAME/deploys` until the install reports, and then until ic-git
reports the install's record, `NAME#app`.

Every push carries a git push certificate signed with the SSH key
(`--signing-key`, default `~/.ssh/id_ed25519.pub`; ic-git accepts only
ed25519). It binds the ref update to a nonce ic-git issued, and a token
bound to the key accepts no push the key did not sign, so a leaked token
alone cannot push. Two console settings make this the repo's rule rather
than the script's habit: "require signed pushes" refuses unbound tokens
too, and required votes set to 1 holds each push until a voter approves
it. A held push neither deploys nor is served; the site stays on the last
approved commit. The script names the commit to approve, reports each
vote cast on it, and waits; a re-run with nothing new to push asks for no
token and resumes the wait.

ic-git serves the page at `/site/NAME/`, and the poll canister is the
repo's app canister. Voters use it at its own origin, below; at
`/site/NAME/` it only links there. Last, "publish site record to the EVM
registry" in the console attests the served page on chain as `NAME#site`;
with votes required, that is the approved page.

Both records are Sepolia transactions, and ic-git charges their gas to
the gas balance of the wallet that pays for the repo, held in
ckSepoliaETH and funded with `deposit_gas` (ic-git docs/EVM_GAS.md). Fund
it before pushing. With too little, the install still happens and
`NAME#app` is not written, and the page shows RED until it is: the
script says so and fails. `deploy_now` then installs the same module
again and writes the record.

### Its own origin

The ballot page runs at `https://vote.jesse.glass/` (`HOME` in
`site/config.js`), a hostname at which ic-git's git canister serves
ic-vote's site and nothing else. At an IC gateway host (`/site/ic-vote/`
on the git canister, under any gateway domain) every site ic-git serves
shares one origin. A voting key kept in the browser there would be
readable by any other tenant's page, and since ic-git #249 pages there
run sandboxed, with no storage at all. So at a gateway host the page
touches no storage, checks nothing, and links to `HOME`. On this machine
(a local replica) it runs as before.

Setting up the domain is done once, by ic-git's procedure (ic-git
docs/TENANCY.md, "Custom domains"):

1. In the `jesse.glass` zone (Route 53):

   | name | type | value |
   |---|---|---|
   | `vote.jesse.glass` | CNAME | `vote.jesse.glass.icp1.io` |
   | `_canister-id.vote.jesse.glass` | TXT | `34koz-jyaaa-aaaab-ahejq-cai` |
   | `_acme-challenge.vote.jesse.glass` | CNAME | `_acme-challenge.vote.jesse.glass.icp2.io` |
   | `_ic-git.vote.jesse.glass` | TXT | `ic-vote` |

2. Once `dns.google` and `cloudflare-dns.com` both answer the `_ic-git`
   record: `set_site_domains("ic-vote", vec { "vote.jesse.glass" })` on
   ic-git (umobs), from the repo's owner or an operator. The git canister's
   `/.well-known/ic-domains` then lists the name.
3. `curl -sL https://icp.net/custom-domains/v1/vote.jesse.glass/validate`,
   then the same URL without `/validate` with `-X POST`, then GET until
   `registration_status` is `registered`. The certificate follows within
   minutes.

`tools/push-ic-git.sh` checks that `HOME` serves the pushed commit and
says what is missing when it does not.

What the move costs, said plainly. Whoever controls `jesse.glass`'s DNS
can point the name elsewhere and take the origin, with the keys voters
kept under it (THREAT_MODEL.md T8, 2.8). And ic-git's extensions check
pages only at the hosts and domains ic-git's core pins. That is its own
console's domain, not this one, so they load the page at `HOME`
unchecked. Its responses are still certified by the git canister and
verified by the IC's gateway. ic-git's loader fetches the page at
`/site/ic-vote/`, so what it runs is the notice.

### Its next origin: a site host

ic-git can serve a site from a canister of its own, a site host, at
`https://<id>.icp0.io/` (ic-git docs/TENANCY.md, "Site hosts"). The git
canister makes it, is its only controller, and copies each commit the
site serves to it. Its origin is the canister's id, so there is no DNS
for anyone to repoint (THREAT_MODEL.md T8 goes), and ic-git's extensions
check a page there from 0.5.0. `HOME` can be one: the page runs at `HOME`
and is sent there from every other gateway name, the host's own
`<id>.raw.icp0.io` and `<id>.icp1.io` among them, each an origin of its
own (`movedTo`, `siteHostOf` in `site/config.js`).

The move, once ic-git's git canister release with site hosts is on
mainnet (ROADMAP.md, item 5), while no election is open, since keys kept
in browsers at the old origin do not follow:

1. `set_site_host("ic-vote", true)` on ic-git, beside the site's domains
   in the console, from the repo's owner or an operator. The answer names
   the canister. It charges 1.5 trillion cycles to the owner's balance.
2. `HOME` in `site/config.js` set to `https://<that id>.icp0.io`, then a
   push. `tools/push-ic-git.sh` waits for the git canister to copy the
   commit to the host, and checks that the host's
   `/.well-known/ic-git-site` names this repo and the git canister.
3. The domain dropped: `set_site_domains("ic-vote", vec {})`, its four
   records, and `DELETE` of its registration.

To rehearse it on this machine, `tools/site-host-local.sh --keep` builds
ic-git from a checkout beside this one, runs it on a throwaway replica,
pushes, turns on the site host, checks what the page needs there, and
prints the page's address at the host to open in a browser.

## Reporting

A bug: https://github.com/DrJesseGlass/ic-vote/issues/new/choose. A security
problem: privately, through the form [SECURITY.md](SECURITY.md) names, never
in a public issue.

## Documents

| File | What it holds |
|---|---|
| [VISION.md](VISION.md) | The argument: cast-as-intended, the 20-year gap, what ic-git changes |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Enumerated trust set; coercion resistance stated honestly |
| [ROADMAP.md](ROADMAP.md) | The V0-V3 ladder, with verified IC primitive status |
| [docs/V0_STATUS.md](docs/V0_STATUS.md) | What is built vs. stubbed, and how each stub fails closed |
| [SECURITY.md](SECURITY.md) | Where a vulnerability goes, what is in scope, how a fix ships |

## Layout

| Path | What it is |
|---|---|
| `canisters/poll/` | The poll canister: roll, ballot box, hash-chained public log, certified Merkle root |
| `site/` | The voter-facing bundle. No build step and no npm dependencies, so the served bytes are the reviewed source |
| `site/lib/` | Hand-written primitives: sha256, keccak256, CBOR, candid, IC agent, certificate reader, verdict rules |
| `tools/` | Independent verifier, tamper tests, end-to-end demo, `check.sh` |

## Target, stated up front

Organizational votes -- co-ops, unions, professional associations,
shareholder meetings, DAOs -- **not** binding government elections. The
reasoning is in THREAT_MODEL.md; the short version is that rolls already
exist, the incumbent is an unverifiable SaaS ballot box, and the coercion
trade-off is one those organizations already make with mail ballots.
