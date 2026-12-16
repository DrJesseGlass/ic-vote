// The verdict: GREEN / YELLOW / RED, per THREAT_MODEL.md section 4.
//
// Pure. Every input is passed in, nothing is fetched here, so the whole rule
// set is exercised by tools/test-site-lib.mjs without a network. The rules are
// the product; they should be readable in one sitting and testable without a
// replica.
//
// Two invariants, both inherited from ic-git's verification doctrine, and both
// enforced structurally rather than by care:
//
//   1. A check may add warnings and lower the verdict. Nothing may raise it.
//      `worse()` is the only way the verdict moves, and it is monotone.
//   2. "Could not check" is never "checked and fine". A check whose input is
//      missing, unreachable, or not certified resolves to UNKNOWN, and UNKNOWN
//      caps the verdict below GREEN. A certificate that fails ic-git's
//      signature chain reaches this file as `certified: false` -- not read,
//      rather than read and believed -- and this rule is what keeps it from
//      producing a GREEN page.

export const GREEN = "GREEN";
export const YELLOW = "YELLOW";
export const RED = "RED";

export const OK = "OK";
export const UNKNOWN = "UNKNOWN";
export const BAD = "BAD";

const RANK = { [GREEN]: 0, [YELLOW]: 1, [RED]: 2 };
const worse = (a, b) => (RANK[b] > RANK[a] ? b : a);

const short = (h) => (h ? `${String(h).slice(0, 16)}...` : "none");
// Controllers as a voter can read them: ic-git's two canisters by name, any
// other principal by its first group.
const who = (controllers, names) =>
  controllers.length === 0
    ? "nobody"
    : controllers.map((c) => names[c] ?? `${c.slice(0, 5)}...`).join(", ");

/// One canister's certified state, as ic-git's core reports it:
/// `{ certified, moduleHash, controllers, stale, time, checks }`, or
/// `{ error }` when the read could not be attempted. Records the read as a
/// check and returns the state when the certificate was accepted, else null.
///
/// Note the asymmetry between the two failure modes, because it is the
/// weakest point in the current design and should be visible in the code
/// rather than only in the docs: a hash that MISMATCHES is BAD (RED, ballot
/// blocked), but a state that cannot be READ is UNKNOWN (YELLOW, which the UI
/// lets a voter click past). An attacker who can make the read fail therefore
/// gets a softer outcome than one who lets it succeed and mismatch. Closing
/// that means deciding a voting window should hard-block on an unreachable
/// canister, which is a change to the verdict ladder in THREAT_MODEL.md
/// section 4, not a change to this function.
function certifiedState(c, id, label, st) {
  const name = `${label}'s certified state`;
  if (!st || st.error) {
    c.add(`${id}-read`, name, UNKNOWN, st?.error ?? "not read");
    return null;
  }
  if (!st.certified) {
    // ic-git's core refused the certificate: no reply, a signing key not
    // delegated by the NNS root key, a signature that does not verify, no
    // date, or a tree that hides the paths asked for. Nothing in it is read.
    const bad = (st.checks ?? []).find((k) => !k.ok);
    c.add(`${id}-read`, name, UNKNOWN, `certificate not accepted: ${bad ? `${bad.label} (${bad.detail})` : "unknown"}`);
    return null;
  }
  const n = st.controllers.length;
  const summary = `module ${short(st.moduleHash)}, ${n} controller${n === 1 ? "" : "s"}`;
  if (st.stale) {
    // Genuine, but about an earlier moment: a module since replaced would
    // not show. The values are still compared below -- a mismatch in an old
    // certificate is still a mismatch -- but the read cannot be GREEN.
    c.add(`${id}-read`, name, UNKNOWN, `${summary}; the certificate is stale`);
  } else {
    c.add(`${id}-read`, name, OK, summary);
  }
  return st;
}

/// The pin: the module hash the election froze for this canister, against
/// its certified one.
function checkPin(c, id, label, st, pinned) {
  const name = `${label} matches the election's pin`;
  if (!st) {
    c.add(`${id}-pin`, name, UNKNOWN, "no certified hash to compare");
  } else if (st.moduleHash === pinned) {
    c.add(`${id}-pin`, name, OK, short(st.moduleHash));
  } else {
    // THREAT_MODEL.md 2.5: for an election specifically, a module hash that
    // differs from the one pinned for the window is a spoiling event, not a
    // notice -- even if the new hash is itself a voted one.
    c.add(`${id}-pin`, name, BAD, `live ${short(st.moduleHash)} but the election pinned ${short(pinned)}`);
  }
}

class Checks {
  constructor() {
    this.list = [];
    this.verdict = GREEN;
  }
  add(id, label, state, detail) {
    this.list.push({ id, label, state, detail });
    if (state === BAD) this.verdict = worse(this.verdict, RED);
    else if (state === UNKNOWN) this.verdict = worse(this.verdict, YELLOW);
    return state === OK;
  }
}

/// What the page shows before any election is checked, given the poll
/// canister's `elections` (list_elections): `{ select: id }`, the election
/// to open at once (the one open, or the only one), or `{ verdict, summary }`
/// when none stands out. Provenance is checked per election, against the
/// release it pins, so until one is chosen nothing has been checked: YELLOW,
/// never GREEN, and no ballot. With no election at all there is nothing to
/// choose, and the summary says that instead of asking for a choice.
export function firstView(elections) {
  const open = elections.filter((e) => "Open" in e.phase);
  if (open.length === 1) return { select: open[0].id };
  if (elections.length === 1) return { select: elections[0].id };
  const summary = elections.length === 0
    ? "No elections yet. This page checks itself against the release an " +
      "election pins, so there is nothing to check until one exists."
    : "Pick an election. Provenance is verified per election, because the " +
      "pinned release is part of the election, not of this page.";
  return { verdict: { verdict: YELLOW, checks: [], warnings: [], ballot: "blocked" }, summary };
}

/// `input`:
///   pin               the election's Pin record (from get_manifest)
///   served            { sha256, commitHeader, repoHeader } or { error }
///   registryRecord    `<repo>#site`: { commit, bundleHash, updatedAt } | null | { error }
///   site              certified state of ic-git's git canister
///                     (anchors.site), as provenance.canisterState
///                     reports it: { certified, moduleHash, controllers,
///                     stale, checks } or { error }
///   icGit             the same for ic-git itself, the authority (anchors.icGit)
///   poll              the same for the poll canister
///   governor          the same for anchors.governor.id, ic-git's governor
///   siteGovernor      the same for anchors.siteGovernor.id, the git canister's
///   appRecord         `<repo>#app`: the build ic-git installed in the poll
///                     canister, { commit, bundleHash, updatedAt } | null | { error }
///   canisterRecord    `ic-git#canister`: the build ic-git itself runs, same shape
///   gitRecord         `ic-git#git`: the build the git canister runs, same shape
///   siteHost          the canister that served this page (anchors.host), read
///                     as a site host by provenance.siteHostState: { siteHost,
///                     repo, commit, moduleHash, controllers, stale, checks }
///                     or { error }
///   hostRecord        `ic-git#site-host`: the build every site host runs, same
///                     shape as the records above
///   anchors           { icGit, site, host, registries, governor, siteGovernor },
///                     from config.js: ic-git, its git canister, the site host
///                     that served this page (null where the git canister
///                     itself did), the registry contract per chain id, and
///                     each canister's governor as { id, module }
///   lastSeenModuleHash  previously cached hash for the site canister, or null
export function computeVerdict(input) {
  const c = new Checks();
  const {
    pin,
    served,
    registryRecord,
    site: siteState,
    icGit: icGitState,
    poll: pollState,
    governor: governorState,
    siteGovernor: siteGovernorState,
    appRecord,
    canisterRecord,
    gitRecord,
    siteHost,
    hostRecord,
    anchors,
    lastSeenModuleHash = null,
  } = input;

  // --- 1. the bytes running in this browser ------------------------------

  if (!pin) {
    c.add("pin", "Election pins a release", BAD, "this election has no pinned release");
    return finish(c, { live: null, lastSeenModuleHash });
  }
  c.add("pin", "Election pins a release", OK, `${pin.repo} @ ${pin.commit.slice(0, 12)}`);

  // The pin names a serving canister, but the pin is the election's word and
  // the administrator writes it. Which canister served this page, and which
  // is ic-git, are known from the bundle (config.js), and section 4 judges
  // those. Taking them from the pin instead would let a pin name any
  // canister running ic-git's modules -- an instance with approvers of the
  // administrator's choosing, handed to a pinned governor as its only
  // controller -- and the governance checks would pass against it while this
  // page was served by the real one. Since ic-git's split the page is served
  // from its git canister (by it, or by the site host it copies the page to:
  // section 5), not by ic-git itself, and the pin must name that;
  // an election pinned before the split names ic-git, and is refused here.
  const icGit = anchors?.icGit ?? null;
  const siteId = anchors?.site ?? null;
  const names = { ...(icGit ? { [icGit]: "ic-git" } : {}), ...(siteId ? { [siteId]: "the git canister" } : {}) };
  if (!siteId) {
    c.add("site-id", "Election names the git canister", BAD, "no git canister in config.js");
  } else if (pin.site_canister === siteId) {
    c.add("site-id", "Election names the git canister", OK, siteId);
  } else {
    c.add("site-id", "Election names the git canister", BAD, `the election names ${pin.site_canister}; this page is served from ${siteId}`);
  }

  if (!served || served.error) {
    c.add("served", "Served bundle re-read", UNKNOWN, served?.error ?? "not attempted");
  } else if (served.sha256 === pin.bundle_sha256) {
    c.add("served", "Served bundle matches the election's pin", OK, served.sha256);
  } else {
    c.add(
      "served",
      "Served bundle matches the election's pin",
      BAD,
      `this page hashes to ${served.sha256}; the election pinned ${pin.bundle_sha256}`
    );
  }

  // --- 2. the chain's copy of the same claim ------------------------------
  //
  // The pin and the registry are independent statements about the same bundle:
  // the pin is what the election committed to when it opened, the registry is
  // what the serving canister published. Comparing served bytes against only
  // one of them leaves the other free to drift, so all three must agree.
  //
  // Independent only if the registry is not the pin's to choose. The pin
  // names a chain and a contract; the contract read is the one config.js pins
  // for that chain, and the pin must name the same one. A pin naming a
  // contract of the administrator's would otherwise make the records agree
  // with the pin by construction.

  const registry = anchors?.registries?.[Number(pin.registry_chain_id)];
  const sameAddress = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
  if (!registry) {
    c.add("registry-id", "Election names the configured registry", BAD, `no registry configured for chain ${pin.registry_chain_id}`);
  } else if (sameAddress(pin.registry_address, registry.address)) {
    c.add("registry-id", "Election names the configured registry", OK, `${registry.address} on chain ${pin.registry_chain_id}`);
  } else {
    c.add("registry-id", "Election names the configured registry", BAD, `the election names ${pin.registry_address} on chain ${pin.registry_chain_id}; this page reads ${registry.address}`);
  }

  if (!registryRecord || registryRecord.error) {
    c.add(
      "registry",
      "ProvenanceRegistry record",
      UNKNOWN,
      registryRecord?.error ?? "no record for this repo on the configured chain"
    );
  } else {
    const commitOk = registryRecord.commit === pin.commit;
    const bundleOk = registryRecord.bundleHash === pin.bundle_sha256;
    if (commitOk && bundleOk) {
      c.add("registry", "Registry agrees with the election's pin", OK, `commit ${pin.commit.slice(0, 12)}`);
    } else {
      c.add(
        "registry",
        "Registry agrees with the election's pin",
        BAD,
        `registry has commit ${registryRecord.commit.slice(0, 12)} / bundle ` +
          `${registryRecord.bundleHash.slice(0, 12)}; the election pinned ` +
          `${pin.commit.slice(0, 12)} / ${pin.bundle_sha256.slice(0, 12)}`
      );
    }
    if (served && !served.error && served.commitHeader && served.commitHeader !== registryRecord.commit) {
      c.add(
        "commit-header",
        "Served response is bound to the registry's commit",
        BAD,
        `X-Ic-Git-Commit was ${served.commitHeader}`
      );
    }
  }

  // --- 3. the canisters the election freezes ------------------------------
  //
  // There are two, with different controllers and different powers, and they
  // must both be checked. The SITE canister serves the ballot page: its
  // controller can change what the voter sees. The POLL canister holds the
  // roll, the log and the tally: its controller can change what the ballots
  // mean. An earlier version of this file checked only the first, which left
  // "upgrade the canister that counts" entirely unobserved.
  //
  // ic-git itself is read here too, but not pinned: what it can do to an
  // election it does through the poll canister (installs, controllers),
  // whose module and controllers are read below, and through the records,
  // which must agree with the pin. Section 4 judges how it is governed;
  // THREAT_MODEL.md 2.5 says what that leaves to its approvers.

  const site = certifiedState(c, "site", "Git canister", siteState);
  checkPin(c, "site", "Git canister", site, pin.module_sha256);
  const poll = certifiedState(c, "poll", "Poll canister", pollState);
  checkPin(c, "poll", "Poll canister", poll, pin.poll_module_sha256);
  const icGitRead = certifiedState(c, "icgit", "ic-git", icGitState);

  // --- 4. who can change the code, and whether a vote did -----------------
  //
  // The pin makes a mid-window change visible. This is what establishes that
  // the pinned value was ever the right one: not reviewers attesting a hash
  // after the fact, but the controller structure itself, read from the same
  // certificates, plus the records ic-git published when it deployed.
  //
  //   The poll canister is governed when ic-git is its only controller: its
  //   code then changes only when the repo's approvers vote a commit through
  //   and ic-git's deploy queue installs it, and ic-git records what it
  //   installed on chain as `<repo>#app`. The module it runs must be that one.
  //
  //   ic-git is governed when its only controller is the governor pinned in
  //   config.js: a canister with no controllers, running the pinned module,
  //   that installs ic-git's code only when ic-git's approvers vote it
  //   through (ic-git docs/GOVERNOR.md). It records what it runs as
  //   `ic-git#canister`.
  //
  //   The git canister, which serves this page, is governed the same way by
  //   a second instance of the governor module, pinned in config.js beside
  //   the first, and records what it runs as `ic-git#git`. The two are not
  //   interchangeable: each canister must be held by its own.
  //
  // The governor pins are the trust anchor, where the verifier set used to
  // be: a successor governor is a Handover vote in ic-git and a new pin here,
  // which changes this bundle's hash. The rule is ic-git's own (its core,
  // `judge`): what ic-git blocks is BAD here, what it allows with a warning
  // is UNKNOWN, and what it approves is OK. Which canister is ic-git, and
  // which served this page, come from the bundle (section 1), not the pin.

  const pollGoverned = poll && icGit && poll.controllers.length === 1 && poll.controllers[0] === icGit;
  if (!icGit) {
    c.add("poll-governed", "Poll canister is governed by ic-git", BAD, "no ic-git canister in config.js");
  } else if (!poll) {
    c.add("poll-governed", "Poll canister is governed by ic-git", UNKNOWN, "no certified controllers");
  } else if (pollGoverned) {
    c.add("poll-governed", "Poll canister is governed by ic-git", OK, "ic-git is its only controller; its code changes only by an approved commit's deploy");
  } else {
    c.add(
      "poll-governed",
      "Poll canister is governed by ic-git",
      BAD,
      `controlled by ${who(poll.controllers, names)}, who can change the code that counts without a vote`
    );
  }
  if (pollGoverned) {
    const name = "Poll canister runs the build ic-git recorded";
    if (!appRecord) {
      // Not an error: the record was read and is absent. ic-git publishes
      // one with every install into a governed canister, so a governed
      // canister with none has no approved build on record, and ic-git's
      // own rule blocks it.
      c.add("poll-record", name, appRecord === null ? BAD : UNKNOWN, appRecord === null ? `the registry holds no "${pin.repo}#app" record: no approved build is on record` : "not read");
    } else if (appRecord.error) {
      c.add("poll-record", name, UNKNOWN, appRecord.error);
    } else if (poll.moduleHash === appRecord.bundleHash) {
      c.add("poll-record", name, OK, `the approved build of commit ${appRecord.commit.slice(0, 12)}`);
    } else {
      c.add("poll-record", name, BAD, `runs ${short(poll.moduleHash)} where the record approves ${short(appRecord.bundleHash)} (commit ${appRecord.commit.slice(0, 12)})`);
    }
  }

  checkGoverned(c, names, {
    id: "icgit", label: "ic-git", has: icGit, st: icGitRead,
    gov: anchors?.governor, govState: governorState, record: canisterRecord, key: "ic-git#canister",
  });
  checkGoverned(c, names, {
    id: "site", label: "Git canister", has: siteId, st: site,
    gov: anchors?.siteGovernor, govState: siteGovernorState, record: gitRecord, key: "ic-git#git",
  });

  // --- 5. the site host this page came from -------------------------------
  //
  // The page's own origin is a site host: a canister the git canister made
  // for this site, controls alone, and copies each served commit to. What it
  // runs and serves is then the git canister's doing, and the pin on that
  // canister's module bounds it: it installs there only the module it
  // carries. All of which holds only of a canister that IS such a host, so
  // the one that served this page is held to it on every load.
  //
  // Nothing here is taken from the pin or from a response header: the
  // canister is the one the page's address names, and what it serves is its
  // own certified answer. No host is said with null (the git canister itself
  // served the page); left unsaid, it is a mistake here, not a pass.
  if (anchors?.host === undefined) {
    c.add("host-governed", "Site host is controlled by the git canister alone", BAD, "which canister served this page was not given");
  } else if (anchors.host !== null) checkHost(c, names, { st: siteHost, record: hostRecord, git: siteId, pin });

  return finish(c, { live: site?.moduleHash ?? null, lastSeenModuleHash });
}

/// The site host that served this page, as ic-git's core read it (`st`): BAD
/// when someone other than the git canister `git` can change it, or it serves
/// another site or commit than the election pinned; UNKNOWN when either could
/// not be read. Its module is judged as ic-git's core judges it: the record
/// is corroboration, since only the git canister can install there, so one
/// that lags a release warns.
function checkHost(c, names, { st, record, git, pin }) {
  const hname = "Site host is controlled by the git canister alone";
  const failed = (st?.checks ?? []).find((k) => !k.ok);
  if (!st || st.error || !st.controllers) {
    c.add("host-governed", hname, UNKNOWN, st?.error ?? failed?.detail ?? "not read");
    return;
  }
  if (!git || st.controllers.length !== 1 || st.controllers[0] !== git) {
    c.add("host-governed", hname, BAD, `controlled by ${who(st.controllers, names)}: the canister that served this page is no site host of the git canister`);
    return;
  }
  if (st.stale) c.add("host-governed", hname, UNKNOWN, "the certificate is stale");
  else c.add("host-governed", hname, OK, "what it serves changes only by a copy from the git canister");

  // A refused answer and one naming another git canister both reach here as
  // `siteHost: false`, the core's report telling them apart in words only.
  // UNKNOWN for both: the canister's only controller is already known.
  const sname = "Site host serves the election's release";
  if (!st.siteHost) {
    c.add("host-site", sname, UNKNOWN, failed?.detail ?? "it did not say what it serves");
  } else if (st.repo === pin.repo && st.commit === pin.commit) {
    c.add("host-site", sname, OK, `${st.repo} @ ${st.commit.slice(0, 12)}, by its certified answer`);
  } else {
    c.add("host-site", sname, BAD, `it serves ${st.repo} @ ${st.commit.slice(0, 12)}; the election pinned ${pin.repo} @ ${pin.commit.slice(0, 12)}`);
  }

  const rname = "Site host runs the build ic-git recorded";
  if (!record) {
    c.add("host-record", rname, UNKNOWN, record === null ? "the registry holds no ic-git#site-host record" : "not read");
  } else if (record.error) {
    c.add("host-record", rname, UNKNOWN, record.error);
  } else if (st.moduleHash === record.bundleHash) {
    c.add("host-record", rname, OK, `the recorded build of commit ${record.commit.slice(0, 12)}`);
  } else {
    c.add("host-record", rname, UNKNOWN, `runs ${short(st.moduleHash)} where ic-git#site-host names ${short(record.bundleHash)}: a release the host or the record has not caught up with`);
  }
}

/// A certified state without the check entry: for a governor, whose read is
/// reported as part of one judgment rather than as a read of its own.
function certifiedStateQuiet(st) {
  return st && !st.error && st.certified ? st : null;
}

/// One of ic-git's canisters under its governor `gov` (config.js): BAD unless
/// the governor is its only controller and is the recorded one -- no
/// controllers, the pinned module -- and, under it, a warning unless the
/// canister runs the build its record `key` names. `st` is the canister's
/// certified state (null if it was not read), `has` its id in config.js.
function checkGoverned(c, names, { id, label, has, st, gov, govState, record, key }) {
  const name = `${label} is governed`;
  const governed = Boolean(has && st && gov && st.controllers.length === 1 && st.controllers[0] === gov.id);
  if (!has) {
    c.add(`${id}-governed`, name, BAD, "no canister id in config.js");
  } else if (!gov) {
    c.add(`${id}-governed`, name, BAD, "no governor pinned in config.js");
  } else if (!st) {
    c.add(`${id}-governed`, name, UNKNOWN, "no certified controllers");
  } else if (governed) {
    c.add(`${id}-governed`, name, OK, `its only controller is its pinned governor ${gov.id.slice(0, 5)}...`);
  } else {
    c.add(`${id}-governed`, name, BAD, `controlled by ${who(st.controllers, names)}, not the governor pinned for it in config.js`);
  }
  if (gov) {
    const gname = `${label}'s governor is the recorded one`;
    const g = certifiedStateQuiet(govState);
    if (!g) {
      c.add(`${id}-governor`, gname, UNKNOWN, govState?.error ?? "its state could not be certified");
    } else if (g.controllers.length) {
      c.add(`${id}-governor`, gname, BAD, `the governor is itself controlled by ${who(g.controllers, names)}`);
    } else if (g.moduleHash !== gov.module) {
      c.add(`${id}-governor`, gname, BAD, `the governor runs module ${short(g.moduleHash)}, not the pinned ${short(gov.module)}`);
    } else {
      c.add(`${id}-governor`, gname, OK, "no controllers; runs the pinned module, so its rules cannot change");
    }
  }
  if (governed) {
    // Under the governor every module the canister runs was installed by a
    // vote, so the record is corroboration, not the claim: a record that
    // lags an upgrade, or was never written, is a warning, as in ic-git's
    // own rule.
    const rname = `${label} runs the build it recorded`;
    if (!record) {
      c.add(`${id}-record`, rname, UNKNOWN, record === null ? `the registry holds no ${key} record` : "not read");
    } else if (record.error) {
      c.add(`${id}-record`, rname, UNKNOWN, record.error);
    } else if (st.moduleHash === record.bundleHash) {
      c.add(`${id}-record`, rname, OK, `the recorded build of commit ${record.commit.slice(0, 12)}`);
    } else {
      c.add(`${id}-record`, rname, UNKNOWN, `runs ${short(st.moduleHash)} where ${key} names ${short(record.bundleHash)}: an upgrade the record does not name yet`);
    }
  }
}

function finish(c, { live, lastSeenModuleHash }) {
  let verdict = c.verdict;
  const warnings = [];

  // --- 6. change detection, applied LAST and only downward ----------------
  //
  // The ordering is the whole point: a controller who upgrades the canister
  // to malicious code produces a hash the pin does not name, which the checks
  // above already made RED. Assigning YELLOW here would RAISE that verdict
  // and present the exact attack this system exists to catch as a soft
  // caution.
  if (live && lastSeenModuleHash && live !== lastSeenModuleHash) {
    warnings.push(
      `The git canister's code changed since this browser last looked ` +
        `(${lastSeenModuleHash.slice(0, 12)}... -> ${live.slice(0, 12)}...). ` +
        `During an open voting window this requires administrator disclosure.`
    );
    verdict = worse(verdict, YELLOW);
  }

  return {
    verdict,
    checks: c.list,
    warnings,
    // RED during an open window is an incident, not a banner: the ballot is
    // not markable at all. YELLOW is markable only after the voter is shown
    // what could not be checked and says so explicitly.
    ballot: verdict === GREEN ? "allowed" : verdict === YELLOW ? "requires-acknowledgement" : "blocked",
  };
}
