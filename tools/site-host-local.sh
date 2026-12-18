#!/usr/bin/env bash
# Rehearse the ballot page at a site host, on a throwaway local replica.
#
#   tools/site-host-local.sh [--ic-git DIR] [--port N] [--keep]
#
# A site host is a canister ic-git's git canister makes for one site, at
# `<id>.icp0.io` on mainnet: an origin of the site's own, with no DNS
# (ic-git docs/TENANCY.md, "Site hosts"; config.js, HOME). This builds ic-git
# from a checkout of it (--ic-git, default ../ic-git), runs it as one
# canister on its own replica and port (default 4951, so a replica you run is
# not touched), and does what the console and tools/push-ic-git.sh do on
# mainnet:
#
#   1. create the repo ic-vote, its app canister, deploy on push of
#      app.wasm, and serve as site the site/ folder;
#   2. mint a push token bound to a throwaway SSH key, and push with
#      tools/push-ic-git.sh --network local (staged into the work directory,
#      not dist/);
#   3. turn on the repo's site host, and wait for the git canister to copy
#      the pushed commit to it;
#   4. check, with curl, what the page needs there: the page and its script
#      at the host's root, byte for byte the staged ones, bound to the commit
#      by ic-git's headers, with no sandbox but with the page's own
#      Content-Security-Policy, the one staged in site/_headers
#      (tools/stage-site.mjs), on every answer; /.well-known/ic-git-site
#      naming the repo, the commit and the git canister; the git canister
#      the host's only controller; and /site/ic-vote/ on the git canister
#      still sandboxed, with no policy of the site's; then, with the page's
#      own code, the check it makes of the host on each load (provenance.js,
#      siteHostState);
#   5. push a commit whose _headers is out of form, and check the host
#      refuses it whole, says why, and goes on serving the commit before it
#      with its policy; then push the staged _headers back, and check the
#      host takes that commit and drops the error;
#   6. create an election pinned to what is then served, with a roll of one
#      throwaway voter, so the page at the host has a verdict to compute.
#
# What it cannot rehearse: ic-git's extensions read mainnet's canisters
# and records, so nothing here is checked by them. The page's verdict here
# is RED, and says why: the registry records on Sepolia name mainnet's
# commits, and this ic-git is controlled by a person, not the governors
# config.js pins. The site host's module is one built here, not the recorded
# build, which the page says too. What it does rehearse is the page at an origin of its own:
# it runs there, keeps its key across loads, reads each canister's certified
# state, finds the canister that served it to be this repo's site host, and
# re-reads its own bytes from the host ("Served bundle matches the election's
# pin"), all under the policy the host serves it with, which here also names
# this replica (stage-site.mjs, --local-api). Open the URL it prints (in a
# browser, with --keep) to see that; the browser's console says what the
# policy refused, which for the page as staged is nothing.
#
# Each check prints PASS or FAIL, and the script exits non-zero if any failed.
# The identity it uses, icvote-localtest-owner, is plaintext and local-only:
# the controller of the throwaway ic-git, so an operator, whose repo pays
# nothing. The build goes to target/ic-git here, not into the checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
HERE=$(pwd)

ic_git_dir=../ic-git; port=4951; keep=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ic-git) ic_git_dir=$2; shift 2 ;;
    --port)   port=$2; shift 2 ;;
    --keep)   keep=1; shift ;;
    -h|--help) awk 'NR > 1 && !/^#/ { exit } NR > 1' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
ic_git_dir=$(cd "$ic_git_dir" && pwd)
[ -d "$ic_git_dir/canisters/site" ] || { echo "$ic_git_dir has no canisters/site: an ic-git with site hosts is needed (its #268 and after)" >&2; exit 2; }
for tool in dfx cargo node curl git ssh-keygen gzip shasum; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 2; }
done

repo=ic-vote
owner=icvote-localtest-owner
work=$(mktemp -d "${TMPDIR:-/tmp}/ic-vote-site-host.XXXXXX")
target=$HERE/target/ic-git

passed=0; failed=0
pass() { passed=$((passed + 1)); printf 'PASS  %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL  %s\n      got: %s\n' "$1" "$(printf '%s' "$2" | tr '\n' ' ' | cut -c1-300)"; }
# expect NAME TEXT PATTERN: pass if TEXT matches PATTERN (grep -E).
expect() { if printf '%s' "$2" | grep -qE -- "$3"; then pass "$1"; else fail "$1" "$2"; fi; }
say() { printf '\n== %s\n' "$*"; }

cleanup() {
  if [ "$keep" = 1 ]; then
    printf '\nreplica left running on 127.0.0.1:%s; stop it with: (cd %s && dfx stop)\n' "$port" "$work"
  else
    (cd "$work" && dfx stop >/dev/null 2>&1) || true
    rm -rf "$work"
  fi
}
trap cleanup EXIT

# A dfx call through the throwaway project, without dfx's warnings. Never
# fails: the checks judge the output.
call() {
  local who=$1; shift
  (cd "$work" && dfx canister call "$@" --identity "$who" 2>&1) | grep -v -e '^WARNING' || true
}
ic() { call "$owner" git "$@"; }
ok_text() { sed -n 's/.*Ok = "\([^"]*\)".*/\1/p'; }
principal_in() { sed -n 's/.*principal "\([^"]*\)".*/\1/p' | head -1; }

say "ic-git $(git -C "$ic_git_dir" rev-parse --short HEAD) at $ic_git_dir, built into $target"
# The site host module first: the git canister carries it (ic-git
# crates/git/build.rs), from a path that stays the same between runs, so a
# second run rebuilds nothing. IC_GIT_LOCAL_HOSTS makes the git canister
# certify its own answers at the local gateway's host too (ic-git
# crates/git/src/certify.rs, `here`), as ic-git's own e2e does.
(cd "$ic_git_dir" && CARGO_TARGET_DIR=$target cargo build --locked -q --release --target wasm32-unknown-unknown -p site_canister)
mkdir -p "$target/site-host"
gzip -9 -n -c "$target/wasm32-unknown-unknown/release/site_canister.wasm" >"$target/site-host/site_host.wasm.gz.new"
cmp -s "$target/site-host/site_host.wasm.gz.new" "$target/site-host/site_host.wasm.gz" 2>/dev/null \
  && rm "$target/site-host/site_host.wasm.gz.new" \
  || mv "$target/site-host/site_host.wasm.gz.new" "$target/site-host/site_host.wasm.gz"
(cd "$ic_git_dir" && CARGO_TARGET_DIR=$target IC_GIT_SITE_HOST_WASM=$target/site-host/site_host.wasm.gz \
  IC_GIT_LOCAL_HOSTS=localhost:$port cargo build --locked -q --release --target wasm32-unknown-unknown -p combined_canister)
wasm=$target/wasm32-unknown-unknown/release/combined_canister.wasm

say "replica on 127.0.0.1:$port"
ids=$(dfx identity list 2>/dev/null)
printf '%s\n' "$ids" | grep -qx "$owner" || dfx identity new "$owner" --storage-mode plaintext >/dev/null 2>&1
cat >"$work/dfx.json" <<EOF
{
  "version": 1,
  "canisters": {
    "git": { "type": "custom", "wasm": "$wasm", "candid": "$ic_git_dir/canisters/combined/combined.did", "build": [] }
  },
  "networks": { "local": { "bind": "127.0.0.1:$port", "type": "ephemeral" } }
}
EOF
(cd "$work" && dfx start --background --clean --system-canisters >"$work/replica.log" 2>&1)
(cd "$work" && dfx canister create git --identity "$owner" --no-wallet --with-cycles 50000000000000 >/dev/null 2>&1)
(cd "$work" && dfx canister install git --identity "$owner" --wasm "$wasm" >/dev/null 2>&1)
G=$(cd "$work" && dfx canister id git --identity "$owner")
echo "ic-git (one canister: the authority and the git canister): $G"

say "the repo, as the console makes it"
expect "create the repo" "$(ic create_repo "(\"$repo\")")" 'Ok'
APP=$(ic create_app_canister "(\"$repo\", 1_000_000_000_000 : nat64)" | principal_in)
expect "its app canister, the poll canister" "$APP" '-cai$'
expect "deploy on push: app.wasm into it" "$(ic set_wasm_deploy "(\"$repo\", \"app\", \"app.wasm\")")" 'Ok'
expect "serve as site: site/" "$(ic set_site "(\"$repo\", \"site\")")" 'Ok'
ssh-keygen -q -t ed25519 -N "" -C ic-vote@local -f "$work/key"
token=$(ic create_push_token "(\"$repo\", opt (1 : nat32), opt \"$(cat "$work/key.pub")\")" | ok_text)
expect "a push token bound to a throwaway key" "$token" '^[0-9a-f]+$'

say "push (tools/push-ic-git.sh --network local)"
# The script fails when the install is not recorded on chain, which a local
# replica has no chain for; what the page needs is checked below either way.
IC_GIT_TOKEN=$token tools/push-ic-git.sh --repo "$repo" --network local --git-canister "$G" --ic-git "$G" \
  --port "$port" --signing-key "$work/key.pub" --out "$work/dist" || echo "(push-ic-git.sh exited $?)"
commit=$(git -C "$work/dist" rev-parse HEAD)
site=$work/dist/site
expect "the commit is deployed" "$(ic get_deploy_status "(\"$repo\")" --query | tr '\n' ' ')" "ok = true;.* commit = \"$commit\""

say "the site host"
out=$(ic set_site_host "(\"$repo\", true)")
expect "turned on" "$out" 'Ok = opt principal "'
SH=$(printf '%s' "$out" | principal_in)
host_commit() { ic get_site_host "(\"$repo\")" --query | sed -n 's/.*commit = opt "\([0-9a-f]*\)".*/\1/p'; }
for _ in $(seq 120); do [ "$(host_commit)" = "$commit" ] && break; sleep 1; done
expect "the git canister copied the commit to it" "$(host_commit)" "^$commit\$"
info=$(cd "$work" && dfx canister info "$SH" --identity "$owner" 2>&1 | tr '\n' ' ')
expect "  ...and is its only controller" "$info" "Controllers: $G Module hash"

home=http://$SH.localhost:$port
# fetched URL: status and size, the headers kept in $work/h, the body in $work/b.
fetched() { curl -s -D "$work/h" -o "$work/b" -w '%{http_code} %{size_download}' "$@"; }
hdr() { sed -n "s/^$1: *//Ip" "$work/h" | tr -d '\r' | head -1; }
same_as() { cmp -s "$work/b" "$1" && echo same || echo differs; }
expect "the page at the host's root, the staged bytes" "$(fetched "$home/") $(same_as "$site/index.html")" '^200 [0-9]+ same$'
expect "  ...bound to the commit and the repo" "$(hdr x-ic-git-commit) $(hdr x-ic-git-repo)" "^$commit $repo\$"
# The policy staged with the page, and nothing ic-git adds: no sandbox, so
# the origin is the page's. Compared as text, not as a pattern.
policy=$(sed -n 's/^  Content-Security-Policy: //p' "$site/_headers")
has_policy() { [ -n "$policy" ] && [ "$(hdr content-security-policy)" = "$policy" ] && echo "the staged policy" || echo "[$(hdr content-security-policy)]"; }
expect "  ...with the page's own policy, and no sandbox: the origin is the page's" "$(has_policy)" '^the staged policy$'
expect "  ...which names the one script by the hash the page pins it with" \
  "$(grep -c -F "script-src '$(sed -n 's/.*src="\.\/app\.js" integrity="\([^"]*\)".*/\1/p' "$site/index.html")';" "$site/_headers")" '^1$'
expect "  ...and this replica among the hosts the page talks to" "$policy" "connect-src 'self' [^;]* http://127\.0\.0\.1:$port;"
expect "./index.html, which the page re-reads to check itself" "$(fetched "$home/index.html") $(same_as "$site/index.html") $(hdr x-ic-git-commit)" "^200 [0-9]+ same $commit\$"
expect "./app.js, the one script, as staged" "$(fetched "$home/app.js") $(same_as "$site/app.js")" '^200 [0-9]+ same$'
expect "_headers itself is not served" "$(fetched "$home/_headers")" '^404 '
expect "/.well-known/ic-git-site names the repo, the commit and the git canister" \
  "$(curl -s "$home/.well-known/ic-git-site" | node -e 'const d = JSON.parse(require("fs").readFileSync(0, "utf8")); process.stdout.write([d.repo, d.commit, d.git_canister].join(" "))')" \
  "^$repo $commit $G\$"
expect "/site/$repo/ on the git canister: the same page" "$(fetched "http://$G.localhost:$port/site/$repo/") $(same_as "$site/index.html")" '^200 [0-9]+ same$'
expect "  ...sandboxed, the host every site shares, where _headers is not read" "$(hdr content-security-policy)" '^sandbox '
# The page's own check of the host, with the page's own code: which canister
# the address names, and whether that is a site host of this git canister.
# Against another git canister the same host is refused.
cat >"$work/host.mjs" <<'EOF'
const [site, page, api, git] = process.argv.slice(2);
const { servingHost, HOME } = await import(site + "/config.js");
const prov = await import(site + "/lib/provenance.js");
const id = servingHost(page, HOME, git);
const rootKey = await prov.localRootKey(api);
const r = await prov.siteHostState(api, id, { git, rootKey });
const other = await prov.siteHostState(api, id, { git: "aaaaa-aa", rootKey });
console.log([id, r.siteHost, r.repo, r.commit, r.stale, "other", other.siteHost].join(" "));
EOF
expect "the page's own check finds it this repo's site host, at this commit, and no other git canister's" \
  "$(node "$work/host.mjs" "file://$HERE/site" "$home/" "http://127.0.0.1:$port" "$G" 2>&1)" "^$SH true $repo $commit false other false\$"

say "a _headers out of form"
# What a typo in _headers would do at the real host: the commit is refused
# whole, and the host keeps the one before it. Pushed as push-ic-git.sh
# pushes, signed, with the same token.
push_tip() {
  git -C "$work/dist" add -A
  git -C "$work/dist" -c user.name=ic-vote -c user.email=ic-vote@ic-git.invalid commit -q -m "$1"
  IC_GIT_TOKEN=$token GIT_TERMINAL_PROMPT=0 git -C "$work/dist" \
    -c credential.helper= \
    -c credential.helper='!f() { cat >/dev/null; [ "$1" = get ] || exit 0; printf "username=ic\npassword=%s\n" "$IC_GIT_TOKEN"; }; f' \
    -c gpg.format=ssh -c user.signingkey="$work/key.pub" \
    push -q --signed "http://$G.raw.localhost:$port/$repo.git" main 2>&1 || echo "(push failed)"
  git -C "$work/dist" rev-parse HEAD
}
host_error() { ic get_site_host "(\"$repo\")" --query | tr '\n' ' ' | sed -n 's/.*error = opt "\([^"]*\)".*/\1/p'; }
cp "$site/_headers" "$work/_headers.staged"
printf '/*\n  Content-Type: text/plain\n' >"$site/_headers"
bad=$(push_tip "a _headers naming a header a site does not set")
expect "pushed" "$bad" '^[0-9a-f]{40}$'
for _ in $(seq 120); do [ -n "$(host_error)" ] && break; sleep 1; done
expect "the host refuses the commit, and says which line" "$(host_error)" '_headers line 2: Content-Type is not a header a site sets here'
expect "  ...and still serves the commit before it" "$(host_commit) $(fetched "$home/") $(hdr x-ic-git-commit)" "^$commit 200 [0-9]+ $commit\$"
expect "  ...with its policy" "$(has_policy)" '^the staged policy$'
cp "$work/_headers.staged" "$site/_headers"
commit=$(push_tip "the staged _headers again")
for _ in $(seq 120); do [ "$(host_commit)" = "$commit" ] && break; sleep 1; done
expect "the staged _headers back: the host takes that commit" "$(host_commit) $(fetched "$home/") $(same_as "$site/index.html") $(hdr x-ic-git-commit)" "^$commit 200 [0-9]+ same $commit\$"
expect "  ...with the policy, and no error left" "$(has_policy) [$(host_error)]" '^the staged policy \[\]$'
deployed() { ic get_deploy_status "(\"$repo\")" --query | tr '\n' ' ' | grep -qE "ok = true;.* commit = \"$commit\""; }
for _ in $(seq 120); do deployed && break; sleep 1; done
expect "  ...and the commit is deployed" "$(ic get_deploy_status "(\"$repo\")" --query | tr '\n' ' ')" "ok = true;.* commit = \"$commit\""

say "an election pinned to what was pushed"
# The pin is the push's own values, so that the page's served-bytes check has
# the right answer to find at the host. The registry is Sepolia's, which names
# mainnet's commit, so the registry check is RED here, as it should be.
poll() { call "$owner" "$APP" "$@" --candid "$HERE/canisters/poll/poll.did"; }
bundle=$(shasum -a 256 "$site/index.html" | cut -d' ' -f1)
git_module=$(cd "$work" && dfx canister info "$G" --identity "$owner" 2>&1 | sed -n 's/^Module hash: 0x//p')
app_module=$(shasum -a 256 "$work/dist/app.wasm" | cut -d' ' -f1)
eid=$(poll create_election '(record { title = "Rehearsal at the site host"; question = "Does the page run at its own origin?"; options = vec { "Yes"; "No" } })' \
  | grep -oE '[0-9_]+ : nat64' | head -1 | tr -d '_' | cut -d' ' -f1)
expect "created" "$eid" '^[0-9]+$'
expect "pinned" "$(poll pin_release "($eid : nat64, record { repo = \"$repo\"; commit = \"$commit\"; bundle_sha256 = \"$bundle\";
  site_canister = \"$G\"; module_sha256 = \"$git_module\"; poll_module_sha256 = \"$app_module\";
  registry_chain_id = 11155111 : nat64; registry_address = \"0xa1362DAda583c56a395D305a8C7A458E0B62A209\" })")" 'Ok'
# A draft has no manifest, and so no pin for the page to read, until it has a
# roll: one throwaway voter, whose key goes with the work directory.
voter=$(node tools/cast-ballot.mjs keygen --key "$work/voter.key")
expect "a roll of one throwaway voter" "$(poll set_roll "($eid : nat64, vec { principal \"$voter\" })")" 'Ok = 1 '
expect "  ...so the page has a manifest to read the pin from" "$(poll get_manifest "($eid : nat64)" --query | tr '\n' ' ')" "Ok = record .*bundle_sha256 = \"$bundle\""

say "done"
echo "ballot page, at its site host : $home/?host=http://127.0.0.1:$port"
echo "  (?host=: the page takes the replica's address from the URL on this machine only)"
echo "at the shared host, sandboxed : http://$G.localhost:$port/site/$repo/"
echo "poll canister                 : $APP"
echo "commit                        : $commit"
echo "election                      : $eid, pinned to bundle $bundle"
echo ""
echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
