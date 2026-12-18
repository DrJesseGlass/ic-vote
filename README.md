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
the page's hash covers every byte it runs. It also writes `site/_headers`,
the page's Content-Security-Policy, which its site host serves with every
answer (below, "Its own origin"). The script then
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

The ballot page runs at `https://jbylq-daaaa-aaaab-ahhla-cai.icp0.io/`
(`HOME` in `site/config.js`). That is a site host: a canister ic-git's git
canister made for ic-vote's site alone, is the only controller of, and
copies each commit the site serves to (ic-git docs/TENANCY.md, "Site
hosts"). The origin is the page's own, so the voting key it keeps in the
browser is too.

At any other address the page touches no storage, checks nothing, and links
to `HOME`. At `/site/ic-vote/` on the git canister every site ic-git serves
shares one origin, where any other tenant's page could read the key, and
since ic-git #249 pages there run sandboxed, with no storage at all. The
host's other gateway names (`<id>.raw.icp0.io`, `<id>.icp1.io`) are origins
of their own. On this machine (a local replica) the page runs as before.

On each load the page checks that the canister that served it is that host:
controlled by the git canister alone, and serving this repo at the
election's pinned commit, both from certificates (`site/lib/verifier.js`,
section 5). ic-git's extensions check the page there from 0.5.0, in both
stores' review since 2026-12-15. What remains is the gateway, as at any IC address (THREAT_MODEL.md T5, 2.8).
ic-git's loader fetches the page at `/site/ic-vote/`, so what it runs is
the notice.

The host serves the page with a Content-Security-Policy, certified with
the page like its bytes. Staging writes it to `site/_headers`, which a site
host reads (ic-git docs/TENANCY.md, "Site hosts"): the one script by the
hash `index.html` pins it with, the one inline style by the hash of its
text, connections to the page's own origin, the IC's API and the
registry's RPC endpoint, and nothing else. A script added to the page on
the way to the browser is then not run, even one served from the page's
own origin, which is what a proxy on the voter's machine that rewrites
pages does (some antivirus and VPN products). It is a header and not a tag
in the page so that it holds before any of the page is read. Whoever can
rewrite the page can drop the header as well, so this narrows what gets
through and proves nothing: the page's check of its own served bytes is
what says the page was changed. A `_headers` out of form makes the host
refuse the commit and keep serving the one before it; staging writes the
file and reads it back by the host's rules. The git canister's `/site/`
ignores the file.

The host was turned on with `set_site_host("ic-vote", true)` on ic-git,
beside the site's domains in the console, which names the canister.
Turning it off deletes the canister, and the origin with it. After a push,
`tools/push-ic-git.sh` waits for the git canister to copy the commit to the
host, and checks that the host's `/.well-known/ic-git-site` names this repo
and the git canister, and that the host answers with the staged policy.

Moving `HOME` changes the origin, and keys kept in browsers do not follow,
so it is done only while no election is open. `HOME` can also be a custom
domain (ic-git docs/TENANCY.md, "Custom domains"), as it was until
2026-12-14; that adds the domain's DNS to what a voter trusts. The move
went live on 2026-12-15, and that domain, `vote.jesse.glass`, was dropped
the same day (ROADMAP.md, item 5).

To rehearse on this machine, `tools/site-host-local.sh --keep` builds
ic-git from a checkout beside this one, runs it on a throwaway replica,
pushes, turns on the site host, checks what the page needs there, the
policy included, pushes a `_headers` out of form to see it refused, and
prints the page's address at the host to open in a browser.

## License

Apache-2.0: [LICENSE](LICENSE). The ballot page also contains
`@noble/curves` and `@noble/hashes`, inside ic-git's vendored core
(`site/lib/ic-git-core.js`). Both are MIT, and their notice is
[site/THIRD-PARTY-NOTICES.txt](site/THIRD-PARTY-NOTICES.txt), which is
served with the page.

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
