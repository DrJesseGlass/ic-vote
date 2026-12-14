// Deployment configuration, and the trust anchors that go with it.
//
// This file is INSIDE the verified bundle, deliberately. The governor pins
// below, the registry endpoints and ic-git's two canisters are the web of trust
// this page applies (ic-git docs/GOVERNANCE.md: the client decides whom it
// trusts; the chain only records). If they lived in a fetched config, an
// attacker who could serve a config could name a governor of their own, and
// the bundle hash would not change. Editing this file changes the bundle
// hash, which breaks the page's record, which is exactly the alarm you want.
//
// Reviewers: the addresses below are as load-bearing as any line of code here.

/// The ballot page's own origin: a host at which this site is served and no
/// other, so that what the page keeps in the browser -- the voter's key -- is
/// its own. The page runs here and, for development, on this machine.
///
/// It is a site host, `https://<id>.icp0.io`: a canister ic-git's git
/// canister made for this site alone, is the only controller of, and copies
/// each commit the site serves to (ic-git docs/TENANCY.md, "Site hosts").
/// The page checks that of the canister on each load (servingHost;
/// lib/verifier.js, section 5). No DNS zone of this project's is in the
/// name. The gateway is, as at any IC address: whoever runs icp0.io can
/// answer there with other bytes (THREAT_MODEL.md T5, 2.8).
///
/// HOME can also be a custom domain at which the git canister serves this
/// site (ic-git docs/TENANCY.md, "Custom domains"), as it was until
/// 2026-12-14 (vote.jesse.glass). That adds the domain's DNS as a trust
/// anchor: whoever controls it can point the name at a server of their own
/// and have the origin, with every key voters kept under it.
///
/// Anywhere else the page only says where it lives (movedTo, app.js). At
/// `/site/ic-vote/` on the git canister every site ic-git serves shares one
/// origin: whatever the page kept there any other tenant's page could read,
/// and since ic-git #249 pages there run sandboxed, with no storage at all.
/// At a former home, or at another gateway name of the site host (raw,
/// ic0.app, icp1.io), the origin is not HOME's, so a key kept there would
/// not be the one kept here.
///
/// An origin, exactly: no path, no trailing slash, https, default port.
export const HOME = "https://jbylq-daaaa-aaaab-ahhla-cai.icp0.io";

export const config = {
  /// Where to talk to the IC: mainnet when the page came from its own origin
  /// (HOME) or an icp0.io gateway, the local replica otherwise. See pageURL
  /// for "came from".
  host: hostFor(pageURL()),

  /// The poll canister holding elections. Set at deploy time.
  pollCanisterId: null,

  /// ic-git is two canisters since its split (ic-git docs/CANISTER_SPLIT.md,
  /// the cut of 2026-11-16), and the verdict reads both, each as what it is.
  /// Trust anchors, not fallbacks, and both set here rather than taken from
  /// the election's pin: the pin is the administrator's word, and a pin that
  /// could name ic-git could name another instance of its modules with
  /// approvers of the administrator's choosing, and the governance checks
  /// would be made against that instead of the canisters this page runs on.
  ///
  /// ic-git itself, the authority: the poll canister's only controller,
  /// whose deploy queue installs an approved commit's app.wasm there, and
  /// the publisher of the registry records. Its /api answers what a repo
  /// is. ic-git's core pins it as DEFAULTS.canister.
  icGitCanisterId: "umobs-yiaaa-aaaab-agyrq-cai",

  /// The git canister: it holds the commits, serves this bundle at
  /// /site/ic-vote/, and is the only controller of the site host it copies
  /// the bundle to (HOME).
  /// The election's pin must name it (`site_canister`), and its module is
  /// the one the pin freezes for the voting window (`module_sha256`). Set at
  /// deploy time with the poll canister. ic-git's core pins it as
  /// DEFAULTS.git.
  siteCanisterId: "34koz-jyaaa-aaaab-ahejq-cai",

  /// ic-git's ProvenanceRegistry, by chain id: the contract its records are
  /// read from, and a JSON-RPC endpoint to read it through. The election's
  /// pin names the chain, and must name this address on it: like the
  /// canisters above, the registry is an anchor the pin is checked against,
  /// not a value taken from the pin. The pin is the administrator's word, and
  /// a pin naming a contract of theirs would make the registry agree with
  /// whatever the pin says, which is the one thing the registry is read to
  /// rule out (verifier.js, section 2). Sepolia's address is the one ic-git's
  /// core pins (its DEFAULTS; tools/test-site-lib.mjs checks they agree). A
  /// chain is listed only once ic-git's registry is deployed on it.
  registries: {
    11155111: {
      address: "0xa1362DAda583c56a395D305a8C7A458E0B62A209",
      rpc: "https://ethereum-sepolia-rpc.publicnode.com",
    },
  },

  /// The governors: each the one controller of one of ic-git's canisters,
  /// with no controllers of its own, installing that canister's code only
  /// when ic-git's approvers vote it through (ic-git docs/GOVERNOR.md). Two
  /// instances of the same module. Pinned here by id AND module hash, as
  /// ic-git's own core pins them (DEFAULTS.governor and
  /// DEFAULTS.gitGovernor; tools/test-site-lib.mjs checks they agree): "a
  /// canister nobody controls" would not do, since an immutable controller
  /// is only as good as the code it runs. A successor governor is a
  /// Handover vote in ic-git and a new pin here, which changes this
  /// bundle's hash -- the alarm above.
  ///
  /// This replaces the trusted verifier set of the first design. What vouches
  /// for the code the canisters run is no longer reviewers attesting a hash
  /// after the fact but the controller structure itself: who can install
  /// code, read from the IC's certificates, and the record ic-git publishes
  /// when it does (site/lib/verifier.js, section 4).
  ///
  /// `governor` governs ic-git (icGitCanisterId): kdnwp since ic-git's
  /// handover of 2026-12-09 (ic-git docs/GOVERNOR.md, "The handover of
  /// 2026-12-09"), running ic-governor 0.2.0 from ic-git v0.3.26, which
  /// refuses a read sent as an update and caps each sender's and each
  /// proposer's load. egbya (from 2026-11-29) and 7kkwl (from 2026-10-14)
  /// governed it before, and gave it up. It records what ic-git runs as
  /// `ic-git#canister`.
  governor: {
    id: "kdnwp-tqaaa-aaaab-ahhaa-cai",
    module: "a5e48260dc55535a076ea805e0e78cc6a1a35ddb58706ffe99422bc4ff70367c",
  },

  /// `siteGovernor` governs the git canister (siteCanisterId): b53er since
  /// the same handover (eba6u from 2026-11-29, and 3hps4 from the split,
  /// before it). It records what the git canister runs as `ic-git#git`.
  siteGovernor: {
    id: "b53er-iyaaa-aaaab-ahg7q-cai",
    module: "a5e48260dc55535a076ea805e0e78cc6a1a35ddb58706ffe99422bc4ff70367c",
  },
};

/// The URL this page was served from. document.baseURI rather than location:
/// the two are the same when the page is served directly, but a verifier
/// that runs the checked bytes on its own origin (ic-git's loader) sets
/// <base> to the served URL, and location is then the verifier's page.
export function pageURL() {
  if (typeof document !== "undefined" && typeof document.baseURI === "string") return document.baseURI;
  return typeof location !== "undefined" ? location.href : null;
}

/// The IC API for a page served from `url` (null, or not a URL: local).
/// `home` by origin, exactly: a name that merely starts or ends like it is
/// someone else's. `home` is HOME, and a parameter only for the tests, which
/// run each rule under both kinds of home.
export function hostFor(url, home = HOME) {
  try {
    const u = new URL(url);
    if (u.origin === home) return "https://icp-api.io";
    const h = u.hostname;
    if (h === "icp0.io" || h.endsWith(".icp0.io")) return "https://icp-api.io";
  } catch {
    // not a URL: fall through to the replica
  }
  return "http://127.0.0.1:4943";
}

/// Where the ballot page lives, for a page served from `url` over http or
/// https anywhere but `home` (HOME; a parameter for the tests, as in hostFor)
/// and this machine; null at those two, and for a URL that is not one. A page
/// given an address here stops before it touches the browser's storage: at
/// the git canister's shared host that storage is every tenant's, or,
/// sandboxed, nobody's, and at any other origin it is not the storage at
/// `home`.
///
/// Everywhere, and not a list of gateway domains: a former home still serves
/// this page until its domain is dropped, the IC has more gateway names than
/// one list keeps up with, and a copy at any other address has no replica to
/// talk to and no key worth keeping.
export function movedTo(url, home = HOME) {
  try {
    const u = new URL(url);
    if (u.origin === home || isLocal(url)) return null;
    if (u.protocol === "https:" || u.protocol === "http:") return `${home}/`;
  } catch {
    // not a URL: nowhere to be sent from
  }
  return null;
}

/// A canister id as text. Its shape only, not its checksum: the ids read with
/// it are constants in this file, reviewed with it, or a local gateway's.
const CANISTER_ID = "[a-z2-7]{5}(?:-[a-z2-7]{5}){3}-[a-z2-7]{3}";

/// The site host `home` names: its canister id when `home` is exactly
/// `https://<id>.icp0.io`, the certified gateway host of a canister, and null
/// for anything else (a custom domain, the raw host, a prefixed or other
/// gateway name). Read here by servingHost, and by tools/push-ic-git.sh to
/// check the host serves the pushed commit and says it is this repo's.
export function siteHostOf(home = HOME) {
  try {
    const u = new URL(home);
    if (u.origin !== home || u.protocol !== "https:") return null;
    // The host, port and all: an https origin with a port of its own is not
    // the gateway's.
    const m = new RegExp(`^(${CANISTER_ID})\\.icp0\\.io$`).exec(u.host);
    return m ? m[1] : null;
  } catch {
    return null;
  }
}

/// The canister a page at `url` was served by, when that is to be a site
/// host, which the verdict then holds it to being (lib/verifier.js, section
/// 5): the one HOME names, at HOME; and on this machine the one a local
/// gateway names (`<id>.localhost`), so that tools/site-host-local.sh
/// rehearses the same check. Null where the git canister itself (`git`)
/// serves the page: a custom domain, or its own host.
export function servingHost(url = pageURL(), home = HOME, git = config.siteCanisterId) {
  try {
    const u = new URL(url);
    if (u.origin === home) return siteHostOf(home);
    const m = new RegExp(`^(${CANISTER_ID})(?:\\.raw)?\\.localhost$`).exec(u.hostname);
    return m && m[1] !== git ? m[1] : null;
  } catch {
    return null;
  }
}

/// True for a page served from this machine: localhost, a *.localhost
/// gateway (a dfx replica), or a loopback address. Anything else, including
/// a page with no URL, is not local.
export function isLocal(url) {
  try {
    const h = new URL(url).hostname;
    return h === "localhost" || h.endsWith(".localhost") || /^127\.\d+\.\d+\.\d+$/.test(h) || h === "[::1]";
  } catch {
    return false;
  }
}

/// Overridable from the page URL for local development ONLY, and so honored
/// only on a page served locally. Both the check and the parameters come from
/// the one URL, pageURL by default: a page a verifier runs under <base> is
/// judged by, and configured from, where it was served, not the verifier's
/// own page.
///
/// Note what is and is not overridable: the canister and host can be pointed
/// at a local replica, but the governor pins cannot, because a URL parameter
/// that could weaken the trust anchors would be a phishing primitive -- send
/// a voter a link naming a governor of your own and the page renders confident.
/// The same holds for the canister and host on a deployed page: a link with
/// ?canister=<theirs> would hand a voter's page to someone else's poll
/// canister, so off this machine the parameters are ignored.
export function configFromURL(url = pageURL()) {
  if (!isLocal(url)) return { ...config };
  const params = new URL(url).searchParams;
  return {
    ...config,
    host: params.get("host") ?? config.host,
    pollCanisterId: params.get("canister") ?? config.pollCanisterId,
  };
}
