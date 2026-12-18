#!/usr/bin/env node
// Tests for everything in site/lib.
//
// The frontend is hand-written down to sha256 and keccak256, which is only
// defensible if those pieces are pinned by vectors rather than by confidence.
// Everything with a published test vector is checked against it; everything
// else is checked against a live replica, so the agent, the candid decoder and
// the certificate reader are exercised on bytes the IC actually produced
// rather than on bytes this repo also wrote.
//
//   node tools/test-site-lib.mjs                 # offline tests only
//   node tools/test-site-lib.mjs --live <id>     # plus a live local replica
//
// `--live` takes the poll canister id (dfx canister id poll).

import { execFileSync } from "node:child_process";
import { createHash, webcrypto } from "node:crypto";
// The site libraries reach WebCrypto through the browser global; provide it
// under Node 18, where it exists but is not global.
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInThisContext } from "node:vm";
import { sha256, sha224, toHex, utf8, fromHex, concat } from "../site/lib/sha256.js";
import { keccak256, selector, sha3_256 } from "../site/lib/keccak.js";
import {
  ANONYMOUS,
  principalToBytes,
  principalToText,
  derEncodeEd25519,
  selfAuthenticating,
} from "../site/lib/principal.js";
import * as cbor from "../site/lib/cbor.js";
import * as candid from "../site/lib/candid.js";
import { Agent, Ed25519Identity, requestId } from "../site/lib/agent.js";
import { certifiedData, parseCertificate, hashTree } from "../site/lib/certificate.js";
import * as eh from "../site/lib/election-hash.js";
import { HOME, config, configFromURL, hostFor, isLocal, movedTo, pageURL, servingHost, siteHostOf } from "../site/config.js";
import { computeVerdict, firstView, GREEN, YELLOW, RED, BAD } from "../site/lib/verifier.js";
import { canisterState, localRootKey, siteHostState } from "../site/lib/provenance.js";
import { Verifier } from "../site/lib/ic-git-core.js";

/// The identity used for the administrative calls the live test needs
/// (creating an election and enrolling the generated voter). Named rather than
/// ambient, for the reason in tools/check.sh: an administrative identity that
/// gets picked up from whatever `dfx identity use` ran last is one nobody
/// chose.
///
/// `||` rather than `??` on purpose: shell's `${VAR:-default}` treats an
/// exported-but-empty variable as unset, and `??` does not. With `??`, an empty
/// `ADMIN_IDENTITY` from a CI matrix or a sourced env file would make
/// demo-election.sh fall back to its default and pass, then send `--identity ''`
/// from here and die mid-run. The two must agree on what "unset" means.
const ADMIN_IDENTITY = process.env.ADMIN_IDENTITY || "icvote-localtest-admin";

let passed = 0;
let failed = 0;

function check(label, actual, expected) {
  const a = typeof actual === "object" ? JSON.stringify(actual) : String(actual);
  const e = typeof expected === "object" ? JSON.stringify(expected) : String(expected);
  if (a === e) {
    passed++;
    console.log(`  ok    ${label}`);
  } else {
    failed++;
    console.log(`  FAIL  ${label}\n          expected ${e}\n          actual   ${a}`);
  }
}

/// A group that throws is a failure, and the checks it never reached with it.
/// Most groups are not awaited, so without the catch the throw is a rejection
/// nobody holds, which the boot test below swallows for the page's sake: the
/// run then ended "0 failed", exit 0, short of every check after the throw.
async function group(name, fn) {
  console.log(`\n${name}`);
  try {
    return await fn();
  } catch (e) {
    failed++;
    console.log(`  FAIL  ${name}: the group threw\n          ${e?.stack ?? e}`);
  }
}

// --- hashing --------------------------------------------------------------

group("sha256 / sha224 (NIST vectors)", () => {
  check("sha256('')", toHex(sha256(utf8(""))),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  check("sha256('abc')", toHex(sha256(utf8("abc"))),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  check("sha256(448-bit msg)", toHex(sha256(utf8("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  // Multi-block, exercising the padding branch where length spills a block.
  check("sha256(1,000,000 x 'a')", toHex(sha256(utf8("a".repeat(1000000)))),
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  check("sha224('abc')", toHex(sha224(utf8("abc"))),
    "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
});

group("keccak256", () => {
  check("keccak256('')", toHex(keccak256(utf8(""))),
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  check("keccak256('abc')", toHex(keccak256(utf8("abc"))),
    "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  // The selector ic-git pins in docs/ATTESTATION.md. If this fails, our
  // keccak is wrong and every registry read would hit the wrong slot.
  check("selector('get(string)')", selector("get(string)"), "693ec85e");

  // The permutation, cross-checked against Node's own SHA3-256 rather than
  // against digests written from memory. SHA3-256 and keccak256 are the same
  // sponge with a different padding byte, so agreeing on every length that
  // crosses a block boundary is agreement about all 24 rounds.
  let sha3Mismatch = null;
  for (const n of [0, 1, 135, 136, 137, 271, 272, 273, 500]) {
    const msg = utf8("a".repeat(n));
    const ours = toHex(sha3_256(msg));
    const theirs = createHash("sha3-256").update(Buffer.from(msg)).digest("hex");
    if (ours !== theirs && !sha3Mismatch) sha3Mismatch = `length ${n}: ${ours} != ${theirs}`;
  }
  check("permutation agrees with Node's sha3-256 across block boundaries", sha3Mismatch, null);
});

group("principals", () => {
  check("management canister", principalToText(new Uint8Array([])), "aaaaa-aa");
  check("anonymous", principalToText(ANONYMOUS), "2vxsx-fae");
  check("round-trip", principalToText(principalToBytes("2vxsx-fae")), "2vxsx-fae");
  const known = "umobs-yiaaa-aaaab-agyrq-cai";
  check("round-trip (canister)", principalToText(principalToBytes(known)), known);
  let threw = false;
  try {
    principalToBytes("2vxsx-faf");
  } catch {
    threw = true;
  }
  check("rejects a bad checksum", threw, true);
});

group("cbor", () => {
  const value = new Map([
    ["request_type", "query"],
    ["arg", new Uint8Array([1, 2, 3])],
    ["ingress_expiry", 1785026947500345000n],
    ["paths", [[utf8("time")]]],
  ]);
  const round = cbor.decode(cbor.encode(value));
  check("text survives", round.get("request_type"), "query");
  check("bytes survive", toHex(round.get("arg")), "010203");
  check("u64 survives", round.get("ingress_expiry"), 1785026947500345000n);
  check("nested arrays survive", toHex(round.get("paths")[0][0]), toHex(utf8("time")));
  let threw = false;
  try {
    cbor.decode(new Uint8Array([0xa1, 0x61, 0x61, 0x01, 0xff]));
  } catch {
    threw = true;
  }
  check("rejects trailing bytes", threw, true);
});

group("candid encoding", () => {
  check("encodeArgs([nat64 0])", toHex(candid.encodeArgs([["nat64", 0n]])),
    "4449444c0001780000000000000000");
  check("encodeArgs([nat64 1, nat32 2])",
    toHex(candid.encodeArgs([["nat64", 1n], ["nat32", 2]])),
    "4449444c000278790100000000000000" + "02000000");
  // blob is `vec nat8`: one type-table entry (6d 7b), shared by every blob
  // argument, values length-prefixed.
  check("encodeArgs([blob 010203])",
    toHex(candid.encodeArgs([["blob", new Uint8Array([1, 2, 3])]])),
    "4449444c016d7b010003010203");
  check("encodeArgs([nat64 1, blob 0102, blob ff]) shares the table entry",
    toHex(candid.encodeArgs([["nat64", 1n], ["blob", new Uint8Array([1, 2])], ["blob", new Uint8Array([255])]])),
    "4449444c016d7b03780000" + "0100000000000000" + "020102" + "01ff");
  let threw = false;
  try {
    candid.encodeArgs([["text", "hello"]]);
  } catch {
    threw = true;
  }
  check("refuses unsupported argument types", threw, true);
  check("fieldHash('id') is stable", candid.fieldHash("id"), 23515);
});

group("request id (representation-independent hash)", () => {
  // Field order must not change the id; that is the property the whole
  // signing scheme rests on.
  const a = requestId({ request_type: "call", method_name: "cast", sender: ANONYMOUS });
  const b = requestId({ sender: ANONYMOUS, method_name: "cast", request_type: "call" });
  check("order-independent", toHex(a), toHex(b));
  const c = requestId({ request_type: "call", method_name: "casT", sender: ANONYMOUS });
  check("content-sensitive", toHex(a) !== toHex(c), true);
});

await group("identity storage round-trip", async () => {
  // Regression: WebCrypto's pkcs8 export is v1 (private seed only), and an
  // earlier fromPkcs8 read the last 32 bytes as the public key -- so every
  // reloaded identity silently became a different principal, which on a live
  // canister reads as NotEligible for an enrolled voter.
  const a = await Ed25519Identity.generate();
  const b = await Ed25519Identity.fromPkcs8(await a.exportPkcs8());
  check("pkcs8 round-trip preserves the principal", b.principalText, a.principalText);
  const msg = utf8("round-trip signing check");
  const sig = await b.signMessage(msg);
  const key = await crypto.subtle.importKey("raw", a.der.slice(12), { name: "Ed25519" }, false, ["verify"]);
  check("the reloaded key still signs for the original public key",
    await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg), true);
});

group("election hashing", () => {
  // Chain order-sensitivity and manifest binding, matching the Rust tests.
  const m = "a".repeat(64);
  const g = eh.logGenesis(m);
  const k1 = new Uint8Array(44).fill(1);
  const k2 = new Uint8Array(44).fill(2);
  const s1 = new Uint8Array(64).fill(8);
  const s2 = new Uint8Array(64).fill(9);
  const ab = eh.logAppend(eh.logAppend(g, 0, k1, 0, 1, 9, s1), 1, k2, 1, 2, 9, s2);
  const ba = eh.logAppend(eh.logAppend(g, 0, k2, 1, 2, 9, s2), 1, k1, 0, 1, 9, s1);
  check("chain is order-sensitive", ab !== ba, true);
  check("chain is bound to its manifest",
    eh.logAppend(eh.logGenesis("b".repeat(64)), 0, k1, 0, 1, 9, s1) !== eh.logAppend(g, 0, k1, 0, 1, 9, s1), true);
  check("chain commits to the signature",
    eh.logAppend(g, 0, k1, 0, 1, 9, s1) !== eh.logAppend(g, 0, k1, 0, 1, 9, s2), true);
  check("chain commits to the signature's expiry",
    eh.logAppend(g, 0, k1, 0, 1, 9, s1) !== eh.logAppend(g, 0, k1, 0, 1, 8, s1), true);
  // The signed ballot message separates every field, matching the Rust test.
  const cid = "umobs-yiaaa-aaaab-agyrq-cai";
  const base = toHex(eh.ballotSigMessage(cid, m, 0, 9n));
  check("ballot message binds the canister",
    base !== toHex(eh.ballotSigMessage("aaaaa-aa", m, 0, 9n)), true);
  check("ballot message binds the manifest",
    base !== toHex(eh.ballotSigMessage(cid, "b".repeat(64), 0, 9n)), true);
  check("ballot message binds the choice",
    base !== toHex(eh.ballotSigMessage(cid, m, 1, 9n)), true);
  check("ballot message binds the expiry",
    base !== toHex(eh.ballotSigMessage(cid, m, 0, 8n)), true);
  check("ballot message accepts pre-decoded canister bytes",
    toHex(eh.ballotSigMessage(principalToBytes(cid), m, 0, 9n)), base);
  // The manifest commits to the trustee policy, matching the Rust test
  // `trustees_and_threshold_are_bound_into_the_manifest`. A policy the hash
  // did not cover could be swapped after the trustees approved it.
  const draft = {
    id: 1n, title: "t", question: "q", options: ["a", "b"], admin: cid,
    trustees: [], threshold: 0, roll_hash: "0".repeat(64),
    pin: {
      repo: "r", commit: "c", bundle_sha256: "b", site_canister: "s",
      module_sha256: "m", poll_module_sha256: "p", registry_chain_id: 1n, registry_address: "0x0",
    },
  };
  const mh0 = eh.manifestHash(draft);
  check("manifest hash binds the trustee list",
    mh0 !== eh.manifestHash({ ...draft, trustees: ["aaaaa-aa"] }), true);
  check("manifest hash binds the threshold",
    mh0 !== eh.manifestHash({ ...draft, threshold: 1 }), true);
  // Witness recomputation over every shape, as in hashing.rs.
  const leaves = Array.from({ length: 9 }, (_, i) => toHex(sha256(utf8(`leaf${i}`))));
  const root = buildRoot(leaves);
  for (let i = 0; i < leaves.length; i++) {
    check(`witness[${i}] recomputes the root`, eh.merkleRecompute(leaves[i], witness(leaves, i)), root);
  }
});

function buildRoot(leaves) {
  if (leaves.length === 0) return eh.merkleEmpty();
  let level = [...leaves];
  while (level.length > 1) {
    const next = [];
    let i = 0;
    for (; i + 1 < level.length; i += 2) next.push(eh.merkleNode(level[i], level[i + 1]));
    if (i < level.length) next.push(level[i]);
    level = next;
  }
  return level[0];
}

function witness(leaves, index) {
  const steps = [];
  let level = [...leaves];
  let idx = index;
  while (level.length > 1) {
    const next = [];
    let i = 0;
    for (; i + 1 < level.length; i += 2) next.push(eh.merkleNode(level[i], level[i + 1]));
    const promoted = i < level.length;
    if (promoted) next.push(level[i]);
    if (!(promoted && idx === level.length - 1)) {
      steps.push(
        idx % 2 === 0
          ? { sibling: level[idx + 1], sibling_is_right: true }
          : { sibling: level[idx - 1], sibling_is_right: false }
      );
    }
    idx = Math.floor(idx / 2);
    level = next;
  }
  return steps;
}

// --- the verdict ----------------------------------------------------------

group("what the page shows first (verifier.js firstView)", () => {
  const e = (id, phase) => ({ id, phase: { [phase]: null } });
  const none = firstView([]);
  check("no elections: nothing checked, so YELLOW, and no ballot", [none.verdict?.verdict, none.verdict?.ballot, none.verdict?.checks], [YELLOW, "blocked", []]);
  check("...saying there are none, not asking for a choice", [none.summary.startsWith("No elections yet."), /pick/i.test(none.summary)], [true, false]);
  const chosen = (list) => { const v = firstView(list); return [String(v.select), v.verdict ?? null]; };
  check("one election, not open: opened at once", chosen([e(4n, "Draft")]), ["4", null]);
  check("several, one of them open: that one", chosen([e(1n, "Closed"), e(2n, "Open"), e(3n, "Draft")]), ["2", null]);
  for (const [what, list] of [["several, none open", [e(1n, "Closed"), e(2n, "Draft")]], ["several open", [e(1n, "Open"), e(2n, "Open")]]]) {
    const v = firstView(list);
    check(`${what}: a choice asked for, YELLOW and no ballot`, [String(v.select), v.verdict?.verdict, v.verdict?.ballot, v.summary.startsWith("Pick an election.")], ["undefined", YELLOW, "blocked", true]);
  }
});

group("verdict rules", () => {
  // ic-git's two canisters and their governors, as config.js names them:
  // ic-git itself (the authority, the poll canister's controller) and the
  // git canister that serves the page. The governors run one module.
  const IC_GIT = "umobs-yiaaa-aaaab-agyrq-cai";
  const SITE = "34koz-jyaaa-aaaab-ahejq-cai";
  const GOVERNOR = { id: "kdnwp-tqaaa-aaaab-ahhaa-cai", module: "e".repeat(64) };
  const SITE_GOVERNOR = { id: "b53er-iyaaa-aaaab-ahg7q-cai", module: "e".repeat(64) };
  const pin = {
    repo: "ic-vote",
    commit: "a".repeat(40),
    bundle_sha256: "b".repeat(64),
    site_canister: SITE,
    module_sha256: "c".repeat(64),
    poll_module_sha256: "7".repeat(64),
    registry_chain_id: 11155111,
    registry_address: "0x0000000000000000000000000000000000000001",
  };
  const HOST = "jbylq-daaaa-aaaab-ahhla-cai";
  // A certified state as ic-git's core reports one it accepted.
  const certified = (moduleHash, controllers, extra = {}) =>
    ({ certified: true, moduleHash, controllers, stale: false, checks: [], ...extra });
  // One it refused: nothing read, the failing check named.
  const refused = (id, label, detail) =>
    ({ certified: false, moduleHash: null, controllers: null, stale: false, checks: [{ id: "C1", ok: true, label: "read", detail: "" }, { id, ok: false, label, detail }] });
  const healthy = {
    pin,
    served: { sha256: "b".repeat(64), commitHeader: "a".repeat(40) },
    registryRecord: { commit: "a".repeat(40), bundleHash: "b".repeat(64), updatedAt: 1n },
    site: certified("c".repeat(64), [SITE_GOVERNOR.id]),
    icGit: certified("5".repeat(64), [GOVERNOR.id]),
    poll: certified("7".repeat(64), [IC_GIT]),
    governor: certified(GOVERNOR.module, []),
    siteGovernor: certified(SITE_GOVERNOR.module, []),
    appRecord: { commit: "a".repeat(40), bundleHash: "7".repeat(64), updatedAt: 1n },
    canisterRecord: { commit: "d".repeat(40), bundleHash: "5".repeat(64), updatedAt: 1n },
    gitRecord: { commit: "f".repeat(40), bundleHash: "c".repeat(64), updatedAt: 1n },
    // The site host the page came from, as the core's readSiteHost reports one.
    siteHost: {
      canister: HOST, siteHost: true, repo: "ic-vote", commit: "a".repeat(40), moduleHash: "2".repeat(64),
      controllers: [SITE], stale: false, checks: [{ id: "H1", ok: true }, { id: "H2", ok: true }],
    },
    hostRecord: { commit: "f".repeat(40), bundleHash: "2".repeat(64), updatedAt: 1n },
    anchors: {
      icGit: IC_GIT,
      site: SITE,
      host: HOST,
      registries: { 11155111: { address: pin.registry_address, rpc: "" } },
      governor: GOVERNOR,
      siteGovernor: SITE_GOVERNOR,
    },
  };
  const detailOf = (verdict, id) => verdict.checks.find((k) => k.id === id)?.detail ?? "";

  check("fully verified is GREEN", computeVerdict(healthy).verdict, GREEN);
  check("GREEN allows the ballot", computeVerdict(healthy).ballot, "allowed");

  check("served bytes differ -> RED",
    computeVerdict({ ...healthy, served: { sha256: "f".repeat(64) } }).verdict, RED);
  check("RED blocks the ballot",
    computeVerdict({ ...healthy, served: { sha256: "f".repeat(64) } }).ballot, "blocked");

  check("registry disagrees with the pin -> RED",
    computeVerdict({
      ...healthy,
      registryRecord: { commit: "9".repeat(40), bundleHash: "b".repeat(64), updatedAt: 1n },
    }).verdict, RED);

  // The pin alone: everything else, record included, agrees with the new
  // module, so only the election's pin can be what fails.
  check("live module hash != pinned -> RED",
    computeVerdict({
      ...healthy,
      site: certified("9".repeat(64), [SITE_GOVERNOR.id]),
      gitRecord: { commit: "f".repeat(40), bundleHash: "9".repeat(64), updatedAt: 1n },
    }).verdict, RED);

  // The gap the review found: the poll canister -- the one that counts the
  // ballots -- was never observed at all, so upgrading it produced no change
  // in any verdict a voter sees.
  const pollUpgraded = {
    ...healthy,
    poll: certified("8".repeat(64), [IC_GIT]),
    appRecord: { commit: "a".repeat(40), bundleHash: "8".repeat(64), updatedAt: 1n },
  };
  check("poll canister upgraded away from its pin -> RED", computeVerdict(pollUpgraded).verdict, RED);
  check("poll canister upgrade blocks the ballot", computeVerdict(pollUpgraded).ballot, "blocked");

  check("poll canister's state unreadable cannot reach GREEN",
    computeVerdict({ ...healthy, poll: { error: "unreachable" } }).verdict, YELLOW);

  // The load-bearing ones: a certificate the core refused -- a signature that
  // does not verify, a key not delegated by the root key -- must never
  // produce GREEN, no matter how healthy everything else is, and must not be
  // read: the verdict says which check refused it, not what the tree held.
  const badSig = refused("C3", "the certificate is signed by that key", "signature does not verify");
  check("a refused serving-canister certificate cannot reach GREEN",
    computeVerdict({ ...healthy, site: badSig }).verdict, YELLOW);
  check("the refusal names the failing check",
    detailOf(computeVerdict({ ...healthy, site: badSig }), "site-read").includes("signature does not verify"), true);
  check("a refused poll-canister certificate cannot reach GREEN",
    computeVerdict({ ...healthy, poll: refused("C2", "the signing key is delegated by the NNS root key", "not signed by the NNS root key") }).verdict, YELLOW);
  check("a stale certificate cannot reach GREEN",
    computeVerdict({ ...healthy, site: certified("c".repeat(64), [SITE_GOVERNOR.id], { stale: true }) }).verdict, YELLOW);
  check("a stale certificate still compares: a mismatch in it is RED",
    computeVerdict({ ...healthy, site: certified("9".repeat(64), [SITE_GOVERNOR.id], { stale: true }) }).verdict, RED);

  // The two pins must not be interchangeable: a site hash accepted in the poll
  // slot would let one canister vouch for the other.
  check("site and poll pins are not interchangeable",
    computeVerdict({
      ...healthy,
      poll: certified("c".repeat(64), [IC_GIT]),
      appRecord: { commit: "a".repeat(40), bundleHash: "c".repeat(64), updatedAt: 1n },
    }).verdict, RED);

  // --- governance: what vouches for the pinned values ---------------------

  // Which canisters are ic-git's comes from the bundle, not the pin. A pin
  // that names another serving canister is RED on its own; and the
  // governance checks are made against the bundle's canisters, so a poll
  // controlled by the pin's impostor -- running ic-git's module, under a
  // pinned governor -- is RED too, not GREEN.
  const OTHER = "aaaaa-aa";
  const impostor = computeVerdict({
    ...healthy,
    pin: { ...pin, site_canister: OTHER },
    poll: certified("7".repeat(64), [OTHER]),
  });
  check("a pin naming another serving canister -> RED", impostor.verdict, RED);
  check("the verdict names both canisters",
    detailOf(impostor, "site-id").includes(OTHER) && detailOf(impostor, "site-id").includes(SITE), true);
  check("a poll controlled by the pin's canister is not governed by ic-git",
    impostor.checks.find((k) => k.id === "poll-governed")?.state, BAD);
  check("no serving canister in config.js is a configuration error, not a pass",
    computeVerdict({ ...healthy, anchors: { ...healthy.anchors, site: undefined } }).verdict, RED);
  check("no ic-git canister in config.js is a configuration error, not a pass",
    computeVerdict({ ...healthy, anchors: { ...healthy.anchors, icGit: undefined } }).verdict, RED);

  // ic-git's split (ic-git docs/CANISTER_SPLIT.md): the page is served by the
  // git canister, and ic-git itself is the poll canister's controller. An
  // election pinned before it names ic-git as the serving canister, and its
  // pinned module is ic-git's of that day: the page refuses it rather than
  // reading one canister as the other.
  const preSplit = computeVerdict({ ...healthy, pin: { ...pin, site_canister: IC_GIT } });
  check("an election pinned before the split (ic-git as the serving canister) -> RED", preSplit.verdict, RED);
  check("the verdict names the canister that served the page",
    detailOf(preSplit, "site-id").includes(IC_GIT) && detailOf(preSplit, "site-id").includes(SITE), true);
  // The git canister holds no keys and controls nothing; a poll canister it
  // controls is not governed by ic-git, whatever the git canister runs.
  const pollByGit = computeVerdict({ ...healthy, poll: certified("7".repeat(64), [SITE]) });
  check("a poll canister controlled by the git canister -> RED", pollByGit.verdict, RED);
  check("the verdict names the git canister as the poll's controller",
    detailOf(pollByGit, "poll-governed").includes("the git canister"), true);

  // Likewise the registry: the pin names a chain and a contract, and the
  // contract must be the one the bundle pins for that chain. Records that
  // agree with the pin prove nothing if the pin chose where they were read.
  const otherRegistry = computeVerdict({ ...healthy, pin: { ...pin, registry_address: "0x0000000000000000000000000000000000000002" } });
  check("a pin naming another registry contract -> RED", otherRegistry.verdict, RED);
  check("the verdict names both contracts",
    detailOf(otherRegistry, "registry-id").includes("0x0000000000000000000000000000000000000002") && detailOf(otherRegistry, "registry-id").includes(pin.registry_address), true);
  check("a pin naming a chain with no configured registry -> RED",
    computeVerdict({ ...healthy, pin: { ...pin, registry_chain_id: 100 } }).verdict, RED);
  check("the registry address compares case-insensitively",
    computeVerdict({ ...healthy, pin: { ...pin, registry_address: pin.registry_address.toUpperCase().replace(/^0X/, "0x") } }).verdict, GREEN);
  check("no registries in config.js is a configuration error, not a pass",
    computeVerdict({ ...healthy, anchors: { ...healthy.anchors, registries: {} } }).verdict, RED);

  const notGoverned = computeVerdict({ ...healthy, poll: certified("7".repeat(64), ["aaaaa-aa", IC_GIT]) });
  check("poll canister with a controller besides ic-git -> RED", notGoverned.verdict, RED);
  check("the verdict says who can change the code that counts",
    detailOf(notGoverned, "poll-governed").includes("without a vote"), true);
  check("an ungoverned poll canister is not judged by a record it has no claim to",
    notGoverned.checks.some((k) => k.id === "poll-record"), false);

  check("governed poll canister with no app record -> RED",
    computeVerdict({ ...healthy, appRecord: null }).verdict, RED);
  check("governed poll canister running a module the record does not approve -> RED",
    computeVerdict({ ...healthy, appRecord: { commit: "a".repeat(40), bundleHash: "6".repeat(64), updatedAt: 1n } }).verdict, RED);
  check("app record unreadable -> YELLOW",
    computeVerdict({ ...healthy, appRecord: { error: "RPC down" } }).verdict, YELLOW);

  // Each of ic-git's canisters under its own governor. The same rules for
  // both, run once for each, and the two governors are not interchangeable.
  for (const [label, key, own, other] of [
    ["serving canister", "site", SITE_GOVERNOR, GOVERNOR],
    ["ic-git", "icGit", GOVERNOR, SITE_GOVERNOR],
  ]) {
    const mod = healthy[key].moduleHash;
    check(`${label} not controlled by its pinned governor -> RED`,
      computeVerdict({ ...healthy, [key]: certified(mod, ["aaaaa-aa"]) }).verdict, RED);
    check(`${label} held by its governor and someone else -> RED`,
      computeVerdict({ ...healthy, [key]: certified(mod, ["aaaaa-aa", own.id]) }).verdict, RED);
    check(`${label} held by nobody is not its governor -> RED`,
      computeVerdict({ ...healthy, [key]: certified(mod, []) }).verdict, RED);
    check(`${label} held by the other canister's governor -> RED`,
      computeVerdict({ ...healthy, [key]: certified(mod, [other.id]) }).verdict, RED);
  }
  check("ic-git's state unreadable cannot reach GREEN",
    computeVerdict({ ...healthy, icGit: { error: "unreachable" } }).verdict, YELLOW);
  check("a refused ic-git certificate cannot reach GREEN",
    computeVerdict({ ...healthy, icGit: badSig }).verdict, YELLOW);

  for (const [label, key, anchor] of [
    ["ic-git's governor", "governor", "governor"],
    ["the git canister's governor", "siteGovernor", "siteGovernor"],
  ]) {
    check(`${label} has a controller -> RED`,
      computeVerdict({ ...healthy, [key]: certified(GOVERNOR.module, ["aaaaa-aa"]) }).verdict, RED);
    check(`${label} runs another module -> RED`,
      computeVerdict({ ...healthy, [key]: certified("f".repeat(64), []) }).verdict, RED);
    check(`${label} unreadable -> YELLOW`,
      computeVerdict({ ...healthy, [key]: { error: "unreachable" } }).verdict, YELLOW);
    check(`${label}'s certificate refused -> YELLOW`,
      computeVerdict({ ...healthy, [key]: badSig }).verdict, YELLOW);
    check(`${label} not pinned is a configuration error, not a pass`,
      computeVerdict({ ...healthy, anchors: { ...healthy.anchors, [anchor]: undefined } }).verdict, RED);
  }
  check("no anchors at all is a configuration error, not a pass",
    computeVerdict({ ...healthy, anchors: {} }).verdict, RED);

  // Under its governor every module each canister runs was voted; the record
  // is corroboration, so its absence or lag warns rather than blocks, as in
  // ic-git's own rule.
  for (const [key, name] of [["canisterRecord", "ic-git#canister"], ["gitRecord", "ic-git#git"]]) {
    check(`${name} record absent -> YELLOW`,
      computeVerdict({ ...healthy, [key]: null }).verdict, YELLOW);
    check(`${name} record naming another module -> YELLOW`,
      computeVerdict({ ...healthy, [key]: { commit: "d".repeat(40), bundleHash: "9".repeat(64), updatedAt: 1n } }).verdict, YELLOW);
    check(`${name} record unreadable -> YELLOW`,
      computeVerdict({ ...healthy, [key]: { error: "RPC down" } }).verdict, YELLOW);
  }
  // Each canister is held to its own record: swapped, neither matches.
  check("the two canisters' records are not interchangeable",
    computeVerdict({ ...healthy, canisterRecord: healthy.gitRecord, gitRecord: healthy.canisterRecord }).verdict, YELLOW);

  // The site host the page came from: held to being the git canister's, for
  // this repo at the pinned commit, on every load.
  const host = (change) => computeVerdict({ ...healthy, siteHost: { ...healthy.siteHost, ...change } });
  const stateOf = (verdict, id) => verdict.checks.find((k) => k.id === id)?.state;
  const hostIds = (verdict) => verdict.checks.filter((k) => k.id.startsWith("host-")).map((k) => k.id);
  check("a site host is checked three ways", hostIds(computeVerdict(healthy)), ["host-governed", "host-site", "host-record"]);
  for (const [whose, controllers] of [["a person", ["aaaaa-aa"]], ["a person beside the git canister", ["aaaaa-aa", SITE]], ["the git canister beside a person", [SITE, "aaaaa-aa"]], ["nobody", []], ["ic-git", [IC_GIT]]]) {
    const v = host({ siteHost: false, controllers, repo: null, commit: null });
    check(`a host controlled by ${whose} -> RED`, [v.verdict, v.ballot, stateOf(v, "host-governed")], [RED, "blocked", BAD]);
  }
  check("a host serving another repo -> RED", stateOf(host({ repo: "someone-else" }), "host-site"), BAD);
  check("a host serving another commit -> RED", [host({ commit: "9".repeat(40) }).verdict, stateOf(host({ commit: "9".repeat(40) }), "host-site")], [RED, BAD]);
  check("a host whose state was not certified -> YELLOW",
    host({ siteHost: false, controllers: null, checks: [{ id: "H1", ok: false, detail: "its state could not be certified" }] }).verdict, YELLOW);
  const mute = host({ siteHost: false, repo: null, commit: null, checks: [{ id: "H1", ok: true }, { id: "H2", ok: false, detail: "its answer carries no certificate" }] });
  check("a host whose answer was refused -> YELLOW, saying why", [mute.verdict, detailOf(mute, "host-site")], [YELLOW, "its answer carries no certificate"]);
  check("a stale host certificate -> YELLOW", host({ stale: true }).verdict, YELLOW);
  check("a host read that failed -> YELLOW", computeVerdict({ ...healthy, siteHost: { error: "unreachable" } }).verdict, YELLOW);
  check("a host not read at all -> YELLOW, never skipped", computeVerdict({ ...healthy, siteHost: null }).verdict, YELLOW);
  check("a host with no git canister to hold it to cannot pass",
    stateOf(computeVerdict({ ...healthy, anchors: { ...healthy.anchors, site: undefined } }), "host-governed"), BAD);
  for (const [what, hostRecord] of [["absent", null], ["naming another module", { commit: "f".repeat(40), bundleHash: "9".repeat(64), updatedAt: 1n }], ["unreadable", { error: "RPC down" }]]) {
    check(`ic-git#site-host record ${what} -> YELLOW`, computeVerdict({ ...healthy, hostRecord }).verdict, YELLOW);
  }
  check("which canister served the page left unsaid is an error, not a pass",
    computeVerdict({ ...healthy, anchors: { ...healthy.anchors, host: undefined } }).verdict, RED);
  // A page the git canister itself serves (a custom domain) has no host.
  const direct = computeVerdict({ ...healthy, siteHost: null, hostRecord: null, anchors: { ...healthy.anchors, host: null } });
  check("served by the git canister itself: no host to check, GREEN", [direct.verdict, hostIds(direct)], [GREEN, []]);

  // ic-git's module is read and judged, not pinned: a voted upgrade of it
  // during the window, with its record, changes nothing the election froze
  // (the poll canister and the served page are each pinned on their own).
  check("a voted, recorded upgrade of ic-git stays GREEN",
    computeVerdict({
      ...healthy,
      icGit: certified("4".repeat(64), [GOVERNOR.id]),
      canisterRecord: { commit: "d".repeat(40), bundleHash: "4".repeat(64), updatedAt: 1n },
    }).verdict, GREEN);

  check("YELLOW requires acknowledgement",
    computeVerdict({ ...healthy, canisterRecord: null }).ballot, "requires-acknowledgement");

  // Change detection may only lower. A malicious upgrade is RED from the
  // checks; the clamp must not lift it to YELLOW.
  const upgraded = computeVerdict({
    ...healthy,
    site: certified("9".repeat(64), [SITE_GOVERNOR.id]),
    gitRecord: { commit: "f".repeat(40), bundleHash: "9".repeat(64), updatedAt: 1n },
    lastSeenModuleHash: "c".repeat(64),
  });
  check("change detection does not raise RED to YELLOW", upgraded.verdict, RED);
  check("change detection is reported", upgraded.warnings.length > 0, true);

  const benignChange = computeVerdict({ ...healthy, lastSeenModuleHash: "1".repeat(64) });
  check("a benign change clamps GREEN to YELLOW", benignChange.verdict, YELLOW);

  check("an election with no pin -> RED", computeVerdict({ ...healthy, pin: null }).verdict, RED);

  // The trust anchors and the code that applies them must agree: config.js
  // pins ic-git's two canisters and their governors, and so does the
  // vendored core. A re-sync that brings a successor governor, or moves a
  // canister, must bring a new pin here too.
  check("config.js pins ic-git's governor as ic-git's core does",
    config.governor, Verifier.DEFAULTS.governor);
  check("config.js pins the git canister's governor as ic-git's core does",
    config.siteGovernor, Verifier.DEFAULTS.gitGovernor);
  check("config.js names ic-git as ic-git's core does",
    config.icGitCanisterId, Verifier.DEFAULTS.canister);
  check("config.js serves from the git canister ic-git's core pins",
    config.siteCanisterId, Verifier.DEFAULTS.git);
  check("config.js pins the registry ic-git's core pins, on the same chain",
    config.registries[Verifier.DEFAULTS.chainId]?.address, Verifier.DEFAULTS.registry);
});

// --- config.js ------------------------------------------------------------

// Run fn with the browser globals pageURL reads set to a page at `href` whose
// document.baseURI is `baseURI` (undefined: a document without one).
function withPage(href, baseURI, fn) {
  const saved = { document: Object.getOwnPropertyDescriptor(globalThis, "document"), location: Object.getOwnPropertyDescriptor(globalThis, "location") };
  const set = (k, v) => Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
  try {
    set("location", { href });
    set("document", baseURI === undefined ? {} : { baseURI });
    return fn();
  } finally {
    for (const [k, d] of Object.entries(saved)) {
      if (d) Object.defineProperty(globalThis, k, d); else delete globalThis[k];
    }
  }
}

group("page host (config.js)", () => {
  check("served from an icp0.io gateway: mainnet", hostFor("https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/"), "https://icp-api.io");
  check("a local gateway: the replica", hostFor("http://34koz.raw.localhost:4943/site/ic-vote/"), "http://127.0.0.1:4943");
  check("a lookalike host is not icp0.io's", hostFor("https://icp0.io.evil.example/"), "http://127.0.0.1:4943");
  check("no URL: the replica", hostFor(null), "http://127.0.0.1:4943");
  check("not a URL: the replica", hostFor(""), "http://127.0.0.1:4943");
  check("a name merely ending in icp0.io is not icp0.io's", hostFor("https://evilicp0.io/"), "http://127.0.0.1:4943");
  // Under ic-git's loader the page runs on the loader's origin with <base> at
  // the served URL: the base, not location, says where it came from.
  withPage("file:///Users/someone/loader.html?repo=ic-vote", "https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/", () => {
    check("pageURL prefers document.baseURI to location", pageURL(), "https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/");
    check("...so the loaded page talks to mainnet", hostFor(pageURL()), "https://icp-api.io");
  });
  withPage("file:///Users/someone/loader.html?repo=ic-vote", undefined, () => {
    check("without a baseURI, location", pageURL(), "file:///Users/someone/loader.html?repo=ic-vote");
  });
});

// The page's home is one of two kinds (config.js HOME): a custom domain at
// which the git canister serves the site, or a site host, `<id>.icp0.io`,
// itself at a gateway host. HOME is whichever this bundle names; every rule
// runs under both kinds, the other made up, so that moving HOME from one to
// the other changes a constant and nothing that was not tested.
const OTHER_HOME = siteHostOf(HOME) ? "https://vote.example.org" : "https://bkyz2-fmaaa-aaaaa-qaaaq-cai.icp0.io";
const HOMES = [HOME, OTHER_HOME];
const SHARED = [
  "https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/",
  "https://34koz-jyaaa-aaaab-ahejq-cai.icp0.io/site/ic-vote/",
  "https://x--34koz-jyaaa-aaaab-ahejq-cai.icp0.io/site/ic-vote/",
  "https://34koz-jyaaa-aaaab-ahejq-cai.ic0.app/site/ic-vote/",
  "https://34koz-jyaaa-aaaab-ahejq-cai.icp1.io/site/ic-vote/",
  "https://34koz-jyaaa-aaaab-ahejq-cai.icp.net/site/ic-vote/",
  "https://icp0.io/",
];

for (const home of HOMES) {
  const id = siteHostOf(home);
  group(`the page's own origin, ${home}: ${id ? "a site host" : "a custom domain"}${home === HOME ? " (HOME)" : ""}`, () => {
    const u = new URL(home);
    check("an origin, exactly", u.origin, home);
    check("...over https", u.protocol, "https:");
    check("served from it: mainnet", hostFor(`${home}/`, home), "https://icp-api.io");
    check("any path there: mainnet", hostFor(`${home}/index.html?x=1#y`, home), "https://icp-api.io");
    check("the page runs there", movedTo(`${home}/`, home), null);
    check("...at any path", movedTo(`${home}/index.html?x=1#y`, home), null);
    // At the git canister's shared host every site ic-git serves shares the
    // origin: the page there says where it lives and touches nothing.
    for (const g of SHARED) check(`at the shared host, sent home: ${g}`, movedTo(g, home), `${home}/`);
    for (const stay of ["http://34koz.raw.localhost:4943/site/ic-vote/", "http://localhost:8080/", "http://127.0.0.1:4943/",
      "file:///Users/someone/loader.html", "", null]) {
      check(`this machine, or no address, runs: ${stay}`, movedTo(stay, home), null);
    }
    // Anywhere else too, gateway or not: a former home serves this page until
    // its domain is dropped, and would otherwise look for a replica on the
    // voter's own machine.
    for (const other of ["https://former.example.org/", "https://evilicp0.io/", "https://icp0.io.evil.example/", "https://localhost.evil.example/"]) {
      check(`neither home nor this machine, sent home: ${other}`, movedTo(other, home), `${home}/`);
    }
    // Matched by origin: a name that merely starts or ends like home's is
    // someone else's, and the page there is sent home as from any other.
    const host = u.host;
    const near = [`https://${host}.evil.example/`, `https://x.${host}/`, `https://evil${host}/`, `http://${host}/`, `https://${host}:8443/`];
    for (const other of near) {
      check(`not home: ${other}`, [movedTo(other, home), servingHost(other, home)], [`${home}/`, null]);
    }
    check("...and not mainnet's, off the gateway", hostFor(near[0], home), "http://127.0.0.1:4943");
    if (id) {
      // A site host is served under every gateway name, raw or not, with or
      // without a prefix: each an origin other than home, so sent there.
      for (const other of [`https://${id}.raw.icp0.io/`, `https://${id}.ic0.app/`, `https://${id}.icp1.io/`, `https://${id}.icp.net/`, `https://x--${id}.icp0.io/`]) {
        check(`another name of the site host, sent home: ${other}`, movedTo(other, home), `${home}/`);
      }
      check("siteHostOf names the canister", id, u.hostname.slice(0, -".icp0.io".length));
    } else {
      check("siteHostOf: a domain is not a site host", id, null);
    }
    check("the canister to hold to being a site host", [servingHost(`${home}/`, home), servingHost(`${home}/index.html?x=1`, home)], [id, id]);
    // Under the loader the base decides: ic-git's loader fetches the page at
    // the git canister's /site/ URL, a gateway host, so what it runs is the
    // notice.
    withPage("file:///Users/someone/loader.html?repo=ic-vote", "https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/", () => {
      check("under the loader, a page based at /site/ic-vote/ is sent home", movedTo(pageURL(), home), `${home}/`);
    });
    withPage("file:///Users/someone/loader.html?repo=ic-vote", `${home}/`, () => {
      check("under the loader, a page based at home runs", movedTo(pageURL(), home), null);
      check("...against mainnet", hostFor(pageURL(), home), "https://icp-api.io");
    });
  });
}

group("what is a site host's origin (config.js siteHostOf)", () => {
  const id = "bkyz2-fmaaa-aaaaa-qaaaq-cai";
  check("https://<id>.icp0.io", siteHostOf(`https://${id}.icp0.io`), id);
  check("HOME by default", siteHostOf(), siteHostOf(HOME));
  for (const not of [`https://${id}.icp0.io/`, `https://${id}.icp0.io/site/`, `http://${id}.icp0.io`, `https://${id}.icp0.io:8443`,
    `https://${id}.raw.icp0.io`, `https://x--${id}.icp0.io`, `https://x.${id}.icp0.io`, `https://${id}.ic0.app`, `https://${id}.icp1.io`,
    `https://${id}.icp0.io.evil.example`, "https://www.icp0.io", "https://icp0.io", "https://bkyz2-fmaaa.icp0.io", "https://vote.jesse.glass",
    `https://${id.toUpperCase()}.ICP0.IO`, "", null]) {
    check(`not one: ${not}`, siteHostOf(not), null);
  }
});

group("which canister served the page (config.js servingHost)", () => {
  const id = "bkyz2-fmaaa-aaaaa-qaaaq-cai";
  check("HOME is the site host ic-git made for ic-vote", siteHostOf(HOME), "jbylq-daaaa-aaaab-ahhla-cai");
  check("at HOME: its canister", servingHost(`${HOME}/`), siteHostOf(HOME));
  check("at a local gateway: the one it names", servingHost(`http://${id}.localhost:4951/?host=x`), id);
  check("...raw too", servingHost(`http://${id}.raw.localhost:4951/`), id);
  check("the git canister itself is not its own site host", servingHost(`http://${config.siteCanisterId}.localhost:4943/site/ic-vote/`), null);
  for (const none of ["http://localhost:8080/", "http://127.0.0.1:4943/", `http://${id}.localhost.evil.example/`, `https://${id}.icp0.io/`, "file:///x.html", "", null]) {
    check(`no canister named: ${none}`, servingHost(none), null);
  }
  withPage("file:///Users/someone/loader.html?repo=ic-vote", `${HOME}/`, () => {
    check("under a verifier's <base>, the served URL decides", servingHost(), siteHostOf(HOME));
  });
});

await group("reading a site host (provenance.js siteHostState)", async () => {
  // What is asked, and what a refusal comes back as; a real host's answer is
  // read by tools/site-host-local.sh, against a replica.
  const id = siteHostOf(HOME);
  const asked = [];
  const r = await siteHostState("https://icp-api.io", id, {
    git: config.siteCanisterId,
    fetch: async (u) => { asked.push(String(u)); return new Response("no", { status: 503 }); },
  });
  check("the canister the page came from is the one asked", asked.every((u) => u.includes(id)) && asked.length > 0, true);
  check("no certificate: not a site host, and no controllers to judge", [r.siteHost, r.controllers], [false, null]);
  let refused = null;
  try { await siteHostState("https://icp-api.io", id, {}); } catch (e) { refused = e.message; }
  check("no git canister named is refused, not defaulted", refused, "no git canister to read the site host against");
});

group("development overrides only on a local page (config.js)", () => {
  for (const u of ["http://localhost:8080/", "http://34koz.raw.localhost:4943/site/ic-vote/", "http://127.0.0.1:4943/", "http://127.0.0.2:8080/", "http://[::1]:4943/"]) {
    check(`local: ${u}`, isLocal(u), true);
  }
  for (const u of ["https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/", "https://localhost.evil.example/", "https://127.0.0.1.evil.example/", "file:///Users/someone/loader.html", "", null]) {
    check(`not local: ${u}`, isLocal(u), false);
  }
  const q = "?canister=aaaaa-aa&host=https://evil.example";
  const deployed = configFromURL("https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/" + q);
  check("a deployed page ignores ?canister=", deployed.pollCanisterId, config.pollCanisterId);
  check("a deployed page ignores ?host=", deployed.host, config.host);
  const local = configFromURL("http://34koz.raw.localhost:4943/site/ic-vote/" + q);
  check("a local page takes ?canister=", local.pollCanisterId, "aaaaa-aa");
  check("a local page takes ?host=", local.host, "https://evil.example");
  // Under a verifier's <base> the served URL decides, and is where the
  // parameters are read, even when the verifier itself was opened from
  // localhost.
  withPage("http://localhost:8080/loader.html" + q, "https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/", () => {
    check("under the loader, a deployed page ignores the loader's ?canister=", configFromURL().pollCanisterId, config.pollCanisterId);
  });
  withPage("http://localhost:8080/loader.html", "http://34koz.raw.localhost:4943/site/ic-vote/" + q, () => {
    check("under the loader, a local page takes the served URL's ?canister=", configFromURL().pollCanisterId, "aaaaa-aa");
    check("...and its ?host=", configFromURL().host, "https://evil.example");
  });
  withPage("http://localhost:8080/loader.html" + q, "http://34koz.raw.localhost:4943/site/ic-vote/", () => {
    check("under the loader, the loader's own ?canister= is not read", configFromURL().pollCanisterId, config.pollCanisterId);
  });
  // Nothing but canister and host moves: with neither given, a local page's
  // config is exactly the file's, whatever else the link carries.
  check("the trust anchors are never overridable",
    configFromURL("http://localhost/?K=0&verifiers=0xabc&trusted=x&rpc=x"), config);
  check("no URL: the file's config", configFromURL(null), config);
});

// --- the module graph -----------------------------------------------------
//
// app.js is the one file here with no unit tests: it is all DOM wiring, and a
// DOM shim faithful enough to test it would be a bigger thing to trust than
// the file itself. What CAN be checked without a browser is that it parses and
// that every symbol it imports actually exists -- which is where a rename or a
// typo would otherwise sit undetected until a voter loaded the page.

await group("site module graph", async () => {
  const siteDir = new URL("../site/", import.meta.url);
  const files = [];
  for (const entry of readdirSync(siteDir, { recursive: true })) {
    if (String(entry).endsWith(".js")) files.push(String(entry));
  }
  check("every site .js file is discoverable", files.length > 0, true);

  for (const file of files.sort()) {
    const path = fileURLToPath(new URL(file, siteDir));
    let syntaxError = null;
    try {
      execFileSync(process.execPath, ["--check", path], { stdio: "pipe" });
    } catch (e) {
      syntaxError = String(e.stderr ?? e.message).split("\n")[1] ?? "syntax error";
    }
    check(`${file} parses`, syntaxError, null);
  }

  // Resolve every named import against the module it names.
  let unresolved = [];
  for (const file of files.sort()) {
    const source = readFileSync(fileURLToPath(new URL(file, siteDir)), "utf8");
    const importRe = /import\s+(?:\*\s+as\s+\w+|\{([^}]*)\})\s+from\s+["']([^"']+)["']/g;
    for (const [, names, spec] of source.matchAll(importRe)) {
      if (!spec.startsWith(".")) continue;
      const target = new URL(spec, new URL(file, siteDir));
      const mod = await import(target.href);
      for (const raw of (names ?? "").split(",").map((s) => s.trim()).filter(Boolean)) {
        const name = raw.split(/\s+as\s+/)[0].trim();
        if (!(name in mod)) unresolved.push(`${file} imports '${name}' from ${spec}, which does not export it`);
      }
    }
  }
  check("every named import resolves", unresolved, []);
});

await group("staged site (tools/stage-site.mjs)", async () => {
  // Staging links the module graph into one app.js, because the integrity
  // hash index.html carries for a script does not reach the modules that
  // script imports. Stage into a scratch directory and check what came out:
  // one script, pinned by the hash of its bytes, that evaluates, and in
  // which every source module's exports survived the link unchanged; and
  // the stylesheet inlined into the page instead of served beside it.
  const siteDir = new URL("../site/", import.meta.url);
  const sources = readdirSync(siteDir, { recursive: true }).map(String).filter((f) => f.endsWith(".js")).sort();
  const out = mkdtempSync(join(tmpdir(), "ic-vote-stage-"));
  try {
    let stderr = "";
    try {
      execFileSync(process.execPath, [
        fileURLToPath(new URL("./stage-site.mjs", import.meta.url)),
        "--src", fileURLToPath(siteDir), "--out", out, "--poll-canister", "aaaaa-aa",
      ], { stdio: "pipe" });
    } catch (e) {
      stderr = String(e.stderr ?? e.message);
    }
    check("stage-site.mjs succeeds", stderr, "");
    if (stderr) return;

    const staged = readdirSync(out, { recursive: true }).map(String).sort();
    check("the staged tree carries exactly one script", staged.filter((f) => /\.m?js$/.test(f)), ["app.js"]);

    const html = readFileSync(join(out, "index.html"), "utf8");
    const tags = [...html.matchAll(/<(?:script|link)\b[^>]*\s(?:src|href)="[^"]*"[^>]*>/g)].map((m) => m[0]);
    check("index.html loads one file and pins it",
      tags.map((t) => /\sintegrity="sha384-[A-Za-z0-9+/]+={0,2}"/.test(t)), [true]);
    // The stylesheet is inlined rather than pinned as a file, so that a
    // verifier can pin it by the hash of the inline text.
    const styles = [...html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi)];
    check("index.html carries exactly one inline <style>", [html.match(/<style\b/gi)?.length, styles.length], [1, 1]);
    const css = readFileSync(new URL("style.css", siteDir), "utf8");
    check("the inline <style> holds style.css", styles[0]?.[1], `\n${css}`);
    check("style.css is not in the staged tree", staged.includes("style.css"), false);
    // noble's license asks for its notice in every copy, the served one too.
    check("the third-party notice is served with the page", staged.includes("THIRD-PARTY-NOTICES.txt"), true);
    const linked = readFileSync(join(out, "app.js"));
    check("the pin on app.js is the sha384 of the linked file",
      /src="\.\/app\.js" integrity="sha384-([^"]+)"/.exec(html)?.[1],
      createHash("sha384").update(linked).digest("base64"));

    // The page's Content-Security-Policy, which its site host serves from
    // _headers: one rule for every path, the one script by the hash the
    // page pins it with and the one style by the hash of its text, and the
    // hosts config.js names. No 'self' for scripts: a script added to the
    // page in transit is often served from the page's own origin.
    const stage = (dir, ...more) => {
      try {
        execFileSync(process.execPath, [
          fileURLToPath(new URL("./stage-site.mjs", import.meta.url)),
          "--src", fileURLToPath(siteDir), "--out", dir, "--poll-canister", "aaaaa-aa", ...more,
        ], { stdio: "pipe" });
        return "";
      } catch (e) {
        return String(e.stderr ?? e.message);
      }
    };
    const policyOf = (dir) => {
      const lines = readFileSync(join(dir, "_headers"), "utf8").split("\n").filter((l) => l && !l.startsWith("#"));
      return { rule: lines[0], rest: lines.length - 2, policy: /^  Content-Security-Policy: (.*)$/.exec(lines[1] ?? "")?.[1] ?? "" };
    };
    const directives = (policy) => Object.fromEntries(policy.split("; ").map((d) => [d.split(" ")[0], d.split(" ").slice(1)]));
    const served = policyOf(out);
    check("_headers is one rule, for every path, with the one header", [served.rule, served.rest, served.policy !== ""], ["/*", 0, true]);
    check("the policy is what a site host accepts: printable ASCII, within its length",
      /^[\x20-\x7e]{1,4096}$/.test(served.policy), true);
    const d = directives(served.policy);
    const rpcs = Object.values(config.registries).map((r) => new URL(r.rpc).origin);
    check("the policy's directives", Object.keys(d),
      ["default-src", "script-src", "style-src", "connect-src", "base-uri", "form-action", "frame-ancestors"]);
    check("everything not named is refused", [d["default-src"], d["base-uri"], d["form-action"], d["frame-ancestors"]],
      [["'none'"], ["'none'"], ["'none'"], ["'none'"]]);
    check("the one script, by the hash index.html pins it with, and no other source",
      d["script-src"], [`'sha384-${createHash("sha384").update(linked).digest("base64")}'`]);
    check("the one inline style, by the hash of its text",
      d["style-src"], [`'sha256-${createHash("sha256").update(styles[0]?.[1] ?? "").digest("base64")}'`]);
    check("the page talks to itself, the IC's API and the registry's RPC, and nowhere else",
      d["connect-src"], ["'self'", hostFor(HOME), ...rpcs]);
    check("no source in the policy is a wildcard or unsafe-*", /\*|unsafe/.test(served.policy), false);
    const local = mkdtempSync(join(tmpdir(), "ic-vote-stage-local-"));
    try {
      check("--local-api stages", stage(local, "--local-api", "http://127.0.0.1:4951"), "");
      check("  ...and adds that replica to the hosts, and changes nothing else",
        policyOf(local).policy, served.policy.replace("; base-uri", " http://127.0.0.1:4951; base-uri"));
      for (const origin of ["https://example.com", "http://127.0.0.1:4951/x", "http://127.0.0.1:4951 https://example.com", "*"]) {
        check(`--local-api ${origin} is refused: not an origin on this machine`,
          /--local-api is an origin on this machine/.test(stage(local, "--local-api", origin)), true);
      }
    } finally {
      rmSync(local, { recursive: true, force: true });
    }

    // Evaluate the linked file with the browser surface stubbed out, and
    // capture its module registry. `absorb` accepts any property, call or
    // assignment; it is not a thenable, so awaiting it does not hang.
    const absorb = new Proxy(function () {}, {
      get: (_t, k) => (k === "then" ? undefined : k === Symbol.toPrimitive ? () => "" : absorb),
      set: () => true,
      apply: () => absorb,
      construct: () => absorb,
    });
    const stubs = { document: absorb, window: absorb, localStorage: absorb, fetch: () => Promise.reject(new Error("offline test")) };
    const saved = {};
    for (const [k, v] of Object.entries(stubs)) {
      saved[k] = Object.getOwnPropertyDescriptor(globalThis, k);
      Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
    }
    // boot() runs at the end of app.js and fails against the stubs, which is
    // fine; only its rejections must not take the test process down.
    const swallow = () => {};
    process.on("unhandledRejection", swallow);
    const registry = new Map();
    globalThis.__icVoteLinked = registry;
    let evalError = null;
    try {
      const script = linked.toString().split("const __modules = new Map();");
      check("the linked file declares its module registry once", script.length, 2);
      runInThisContext(script.join("const __modules = globalThis.__icVoteLinked;"), { filename: "linked-app.js" });
      await new Promise((r) => setTimeout(r, 50));
    } catch (e) {
      evalError = e.message;
    } finally {
      process.off("unhandledRejection", swallow);
      delete globalThis.__icVoteLinked;
      for (const [k, d] of Object.entries(saved)) {
        if (d) Object.defineProperty(globalThis, k, d); else delete globalThis[k];
      }
    }
    check("the linked app.js evaluates", evalError, null);
    check("every source module was linked, and nothing else", [...registry.keys()].sort(), sources);
    for (const key of sources) {
      if (!registry.has(key)) continue;
      // app.js is the entry: importing the source would run boot() here.
      const want = key === "app.js" ? [] : Object.keys(await import(new URL(key, siteDir).href)).sort();
      check(`${key} exports the same names linked as it does as a module`, Object.keys(registry.get(key)).sort(), want);
    }

    // Boot the linked page as a browser at `baseURI` would, with a DOM that
    // records what is shown, and a localStorage and fetch that record every
    // touch (and refuse it, as a sandboxed page's storage does). Anywhere but
    // home the page must show where it lives and touch neither. At home it
    // must go on to storage, which shows the recorders see what they should. `home` is HOME, or the other kind of home (see
    // OTHER_HOME), put in the linked file's one HOME line in its place.
    const homeLine = `const HOME = ${JSON.stringify(HOME)};`;
    check("the linked file states HOME on one line", linked.toString().split(homeLine).length, 2);
    const bootAt = async (baseURI, home = HOME) => {
      const touched = [];
      const nodes = new Map();
      const node = (tag) => {
        const n = {
          tag, kids: [], classes: new Set(),
          classList: { add: (c) => n.classes.add(c), remove: (c) => n.classes.delete(c), contains: (c) => n.classes.has(c) },
          append: (...k) => n.kids.push(...k),
          replaceChildren: (...k) => { n.kids = k; },
          addEventListener: () => {},
        };
        return n;
      };
      const page = {
        baseURI,
        createElement: node,
        getElementById: (id) => {
          if (!nodes.has(id)) {
            const n = node("section");
            // As index.html has them: every panel but the verdict starts hidden.
            if (id !== "verdict-panel") n.classes.add("hidden");
            nodes.set(id, n);
          }
          return nodes.get(id);
        },
      };
      const refuse = new Proxy({}, { get: (_t, k) => { touched.push(`localStorage.${String(k)}`); throw new Error("storage is not available"); } });
      const browser = {
        document: page, window: absorb, localStorage: refuse,
        fetch: (u) => { touched.push(`fetch ${u}`); return Promise.reject(new Error("offline test")); },
      };
      const kept = {};
      for (const [k, v] of Object.entries(browser)) {
        kept[k] = Object.getOwnPropertyDescriptor(globalThis, k);
        Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
      }
      process.on("unhandledRejection", swallow);
      globalThis.__icVoteLinked = new Map();
      try {
        // In a block: the evaluation above declared the file's top-level
        // names in this context already.
        const body = linked.toString().split("const __modules = new Map();").join("const __modules = globalThis.__icVoteLinked;")
          .split(homeLine).join(`const HOME = ${JSON.stringify(home)};`);
        runInThisContext(`{\n${body}\n}`, { filename: "linked-app.js" });
        await new Promise((r) => setTimeout(r, 50));
      } finally {
        process.off("unhandledRejection", swallow);
        delete globalThis.__icVoteLinked;
        for (const [k, d] of Object.entries(kept)) {
          if (d) Object.defineProperty(globalThis, k, d); else delete globalThis[k];
        }
      }
      return { nodes, touched };
    };
    for (const home of HOMES) {
      const id = siteHostOf(home);
      const away = ["https://34koz-jyaaa-aaaab-ahejq-cai.raw.icp0.io/site/ic-vote/", "https://former.example.org/", ...(id ? [`https://${id}.raw.icp0.io/`] : [])];
      for (const at of away) {
        const moved = await bootAt(at, home);
        check(`home ${home}, at ${at}: the page touches no storage and fetches nothing`, moved.touched, []);
        check("...shows where it lives", moved.nodes.get("moved")?.classes.has("hidden"), false);
        check("...linking home", moved.nodes.get("moved-detail")?.kids.find((k) => k?.tag === "a")?.href, `${home}/`);
        check("...and no verdict", moved.nodes.get("verdict-panel")?.classes.has("hidden"), true);
      }
      const there = await bootAt(`${home}/`, home);
      check(`at home ${home} the page goes on to its stored key`, there.touched.includes("localStorage.getItem"), true);
      check("...and shows no notice", there.nodes.get("moved")?.classes.has("hidden") ?? true, true);
    }
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

// --- live replica ---------------------------------------------------------

const liveIdx = process.argv.indexOf("--live");
if (liveIdx >= 0) {
  const canisterId = process.argv[liveIdx + 1];
  const hostIdx = process.argv.indexOf("--host");
  const host = hostIdx >= 0 ? process.argv[hostIdx + 1] : "http://127.0.0.1:4943";
  await live(canisterId, host);
} else {
  console.log("\n(skipping live-replica tests; pass --live <poll-canister-id> to run them)");
}

async function live(canisterId, host) {
  console.log(`\nlive replica ${host} canister ${canisterId}`);

  // This file documents itself as runnable standalone (`--live <id>`), but the
  // administrative calls below need ADMIN_IDENTITY to exist -- and it is
  // tools/demo-election.sh, not this file, that creates it. Standalone runs
  // therefore used to die inside the agent test with a raw execFileSync stack
  // trace that reads like a decoder bug. Create it here if it is missing, so
  // the file's own documented usage works.
  try {
    execFileSync("dfx", ["identity", "get-principal", "--identity", ADMIN_IDENTITY], {
      stdio: "ignore",
    });
  } catch {
    console.log(`  (creating missing throwaway identity '${ADMIN_IDENTITY}')`);
    execFileSync("dfx", ["identity", "new", "--storage-mode", "plaintext", ADMIN_IDENTITY], {
      stdio: "ignore",
    });
  }

  const agent = new Agent({ host, canisterId });

  const elections = await agent.query("list_elections");
  check("list_elections returns at least one election", elections.length > 0, true);

  const id = elections[0].id;
  const manifest = unwrap(await agent.query("get_manifest", [["nat64", id]]));
  const head = unwrap(await agent.query("certified_head", [["nat64", id]]));
  const roll = unwrap(await agent.query("get_roll", [["nat64", id], ["nat64", 0n], ["nat64", 10000n]]));
  const log = unwrap(await agent.query("get_log", [["nat64", id], ["nat64", 0n], ["nat64", 1000n]]));
  const tally = unwrap(await agent.query("get_tally", [["nat64", id]]));

  // The decoder is only trustworthy if the values it produces are the ones
  // the canister meant; recomputing the hashes from them is that check.
  // A field the canister returns but candid.js has no name for decodes to
  // `_<hash>_`. That is by design -- better a visibly broken field than a
  // silently dropped one -- but it must never survive into a release: adding
  // `poll_module_sha256` to the Pin without registering its name here made
  // every manifest hash in the browser wrong while the CLI verifier, which
  // reads dfx's JSON, still agreed with the canister.
  const unnamed = [];
  const scan = (value, path) => {
    if (Array.isArray(value)) return value.forEach((v, i) => scan(v, `${path}[${i}]`));
    if (value && typeof value === "object" && !(value instanceof Uint8Array)) {
      for (const [k, v] of Object.entries(value)) {
        if (/^_\d+_$/.test(k)) unnamed.push(`${path}.${k}`);
        scan(v, `${path}.${k}`);
      }
    }
  };
  const stages = unwrap(await agent.query("get_approvals", [["nat64", id]]));
  scan(manifest, "manifest");
  scan(head, "certified_head");
  scan(elections, "list_elections");
  scan(stages, "get_approvals");
  check("every decoded field has a registered name", unnamed, []);

  const board = await eh.recomputeBoard({
    manifest: { ...manifest, id: manifest.id },
    roll,
    log: log.map((b) => ({ ...b, seq: b.seq, choice: b.choice, at: b.at })),
    canisterId,
  });
  check("no structural problems in the board", board.problems, []);
  check("recomputed manifest hash matches", board.manifestHash, manifest.manifest_hash);
  check("recomputed log head matches", board.logHead, head.log_head);
  check("recomputed tally matches the canister's", board.counts.map(Number), tally.counts.map(Number));
  check("recomputed tally hash matches", board.tallyHash, tally.tally_hash);

  // The trustee record, decoded by the same hand-written agent and counted
  // against the RECOMPUTED tally hash and the manifest's own policy, the way
  // the CLI verifier's check H does. demo-election.sh names one trustee with
  // threshold one and has them attest the count before closing.
  const closing = stages.find((a) => "Close" in a.stage);
  check("the trustee record for the close exists", closing !== undefined, true);
  check("trustee approvals are on the recomputed tally hash", closing?.subject, board.tallyHash);
  const trusteeSet = new Set(manifest.trustees);
  check("every trustee ballot is from a manifest trustee",
    (closing?.ballots ?? []).every((b) => trusteeSet.has(b.trustee)), true);
  const attested = (closing?.ballots ?? []).filter((b) => b.approve).length;
  check("the count is attested by at least the manifest's threshold",
    attested >= manifest.threshold, true);

  // Certificate: structural verification end to end.
  const cert = parseCertificate(head.certificate);
  const leaf = eh.merkleLeaf(id, manifest.manifest_hash, head.log_head, head.ballot_count);
  const root = eh.merkleRecompute(leaf, head.witness);
  const certified = certifiedData(cert, principalToBytes(canisterId));
  check("certified_data matches the recomputed Merkle root", toHex(certified), root);
  check("hash tree reconstructs", hashTree(cert.tree).length, 32);

  // The path the page takes for module hashes and controllers -- ic-git's
  // vendored core verifying a state certificate end to end: delegation, BLS
  // signature, freshness, tree -- on bytes this replica signed. The replica's
  // own root key stands in for the pinned mainnet key here, as it does on a
  // locally served page (provenance.js, localRootKey); the pinned key must
  // refuse the same certificate, or the pin is not doing anything.
  const rootKey = await localRootKey(host);
  const st = await canisterState(host, canisterId, { rootKey });
  check("certified read of the poll canister verifies against the replica's root key", st.certified, true);
  check("certified module hash is 64 hex", /^[0-9a-f]{64}$/.test(st.moduleHash ?? ""), true);
  check("certified controllers is a list", Array.isArray(st.controllers) && st.controllers.length > 0, true);
  const pinnedKey = await canisterState(host, canisterId, {});
  check("the pinned mainnet root key refuses the local replica's certificate", pinnedKey.certified, false);
  check("the refusal is at the key, not later",
    pinnedKey.checks.find((k) => !k.ok)?.id, "C2");

  // An update call, signed by a generated Ed25519 identity. Enrolling it needs
  // an administrative call, which the JS encoder deliberately cannot make, so
  // dfx does that part -- which is also a fair reproduction of how a real
  // organization would enrol a member.
  const identity = await Ed25519Identity.generate();
  const voter = identity.principalText;
  check("self-authenticating principal has the right suffix",
    principalToBytes(voter).slice(-1)[0], 2);

  const newId = dfx(["canister", "call", "--network", "local", "--identity", ADMIN_IDENTITY,
    canisterId, "create_election",
    '(record { title = "agent test"; question = "does the hand-written agent work?"; options = vec { "yes"; "no" } })'])
    .match(/([0-9_]+) : nat64/)[1].replace(/_/g, "");
  dfx(["canister", "call", "--network", "local", "--identity", ADMIN_IDENTITY, canisterId,
    "set_roll", `(${newId}:nat64, vec { principal "${voter}" })`]);
  dfx(["canister", "call", "--network", "local", "--identity", ADMIN_IDENTITY, canisterId,
    "pin_release", `(${newId}:nat64, record {
      repo = "ic-vote"; commit = "${"0".repeat(40)}"; bundle_sha256 = "${"0".repeat(64)}";
      site_canister = "34koz-jyaaa-aaaab-ahejq-cai"; module_sha256 = "${"0".repeat(64)}";
      poll_module_sha256 = "${"0".repeat(64)}";
      registry_chain_id = 11155111:nat64;
      registry_address = "0xa1362DAda583c56a395D305a8C7A458E0B62A209" })`]);
  dfx(["canister", "call", "--network", "local", "--identity", ADMIN_IDENTITY, canisterId,
    "open_election", `(${newId}:nat64)`]);

  // The cast path the page uses: the roll credential signs the ballot over
  // the RECOMPUTED manifest hash, and a fresh single-use transport identity
  // signs only the envelope (THREAT_MODEL.md 2.7).
  const m2 = unwrap(await agent.query("get_manifest", [["nat64", BigInt(newId)]]));
  const mh2 = eh.manifestHash(m2);
  check("recomputed manifest hash of the fresh election", mh2, m2.manifest_hash);
  const expiry = BigInt(Date.now()) * 1_000_000n + 5n * 60n * 1_000_000_000n;
  const sig = await identity.signMessage(eh.ballotSigMessage(canisterId, mh2, 1, expiry));
  const transport = await Ed25519Identity.generate();
  const submitting = new Agent({ host, canisterId, identity: transport });
  const { value } = await submitting.call("cast", [
    ["nat64", BigInt(newId)], ["nat32", 1], ["blob", identity.der], ["blob", sig], ["nat64", expiry],
  ]);
  const receipt = unwrap(value);
  check("the receipt names the credential's principal, not the transport's", receipt.voter, voter);
  check("the transport principal is a different principal",
    transport.principalText !== voter, true);
  check("the receipt's choice is the one we sent", receipt.choice, 1);

  const after = unwrap(await agent.query("certified_head", [["nat64", BigInt(newId)]]));
  check("the receipt hash is the new log head",
    receipt.entry_hash,
    eh.logAppend(eh.logGenesis(mh2), 0n, identity.der, 1, receipt.at, expiry, sig));
  check("and the canister agrees", after.log_head, receipt.entry_hash);

  // The published log must carry the credential, and the board must verify
  // its signature end to end.
  const freshLog = unwrap(await agent.query("get_log", [["nat64", BigInt(newId)], ["nat64", 0n], ["nat64", 1000n]]));
  const freshRoll = unwrap(await agent.query("get_roll", [["nat64", BigInt(newId)], ["nat64", 0n], ["nat64", 10000n]]));
  const freshBoard = await eh.recomputeBoard({
    manifest: m2, roll: freshRoll, log: freshLog, canisterId,
  });
  check("the fresh board verifies, signature included", freshBoard.problems, []);

  // Casting twice must be refused by the canister, not by the UI -- even from
  // a brand-new transport identity, because the credential is what counts.
  const sig2 = await identity.signMessage(eh.ballotSigMessage(canisterId, mh2, 0, expiry));
  const transport2 = await Ed25519Identity.generate();
  let rejected = false;
  try {
    const second = await new Agent({ host, canisterId, identity: transport2 }).call("cast", [
      ["nat64", BigInt(newId)], ["nat32", 0], ["blob", identity.der], ["blob", sig2], ["nat64", expiry],
    ]);
    rejected = "Err" in second.value && "AlreadyVoted" in second.value.Err;
  } catch {
    rejected = true;
  }
  check("a second ballot from the same credential is refused", rejected, true);

  // An expired signature must be refused: this is the replay bound that
  // replaced the ingress envelope's expiry (THREAT_MODEL.md 2.7). The
  // freshness check runs before eligibility, so an un-enrolled key suffices.
  const voter2 = await Ed25519Identity.generate();
  const staleExpiry = BigInt(Date.now()) * 1_000_000n - 1_000_000_000n;
  const staleSig = await voter2.signMessage(eh.ballotSigMessage(canisterId, mh2, 0, staleExpiry));
  let expired = false;
  try {
    const res = await new Agent({ host, canisterId, identity: await Ed25519Identity.generate() }).call("cast", [
      ["nat64", BigInt(newId)], ["nat32", 0], ["blob", voter2.der], ["blob", staleSig], ["nat64", staleExpiry],
    ]);
    expired = "Err" in res.value && "SignatureExpired" in res.value.Err;
  } catch {
    expired = true;
  }
  check("an expired ballot signature is refused", expired, true);
}

function unwrap(result) {
  if (result && typeof result === "object" && "Ok" in result) return result.Ok;
  throw new Error(`canister returned an error: ${JSON.stringify(result, bigintSafe)}`);
}

const bigintSafe = (_k, v) => (typeof v === "bigint" ? String(v) : v);

function dfx(args) {
  return execFileSync("dfx", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
