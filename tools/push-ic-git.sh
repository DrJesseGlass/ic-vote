#!/usr/bin/env bash
# Push ic-vote to ic-git and watch it deploy. No dfx and no identity here:
# everything a wallet can do is done in the ic-git console, and this does
# only the rest -- stage, commit, push signed with the token, read the
# public /api routes to see it land.
#
#   tools/push-ic-git.sh --repo NAME [--signing-key PATH] [--git-canister ID]
#                        [--ic-git ID] [--network ic|local] [--port N]
#
# ic-git is two canisters since its split (ic-git docs/CANISTER_SPLIT.md):
# ic-git itself answers /api (the repo, its deploys, its votes), and its git
# canister takes pushes and serves /site/. ic-git redirects the old git and
# site URLs to the git canister, but a push through the redirect arrives
# without its token, so each request here goes to the canister that
# answers it. On mainnet both default to ic-git's (--ic-git umobs,
# --git-canister 34koz); on a local replica both must be given.
#
# Before running, in the console, signed in as the wallet that owns NAME:
# create the repo, create its app canister, set "deploy on push" to
# app.wasm, set "serve as site" to site, and mint a push token bound to
# your SSH key (paste the .pub into the token's key field). Give the
# token as IC_GIT_TOKEN in the environment or type it at the prompt. It is
# never printed and never goes on a command line, not even git's: git gets
# it through a credential helper that reads the environment.
#
# Every push is signed: git sends a push certificate signed with the SSH
# key at --signing-key (default ~/.ssh/id_ed25519.pub; ed25519 only, the
# one type ic-git accepts). The certificate binds the ref update and a
# nonce ic-git issued, so the token alone cannot push -- a bound token
# accepts only its key's certificate, and a repo with "require signed
# pushes" on refuses any push without one. The key's private half is used
# through ssh-keygen as git does (the agent, or the file next to the .pub).
#
# What happens, in order, and what is checked before anything is pushed:
#   1. /api/NAME/info must name an app canister: the page is rendered
#      against it, so there is nothing to stage without one.
#   2. /api/NAME/deploys must say app.wasm deploys into that canister;
#      otherwise the push would land and install nothing, silently.
#   3. The signing key must be an ssh-ed25519 public key.
#   4. tools/stage-ic-git.sh produces dist/.
#   5. dist/ is committed on top of the repo's current tip. Only when that
#      makes a new commit are the token (and, while signing, the key's
#      passphrase) asked for, and it is pushed signed. ic-git refuses
#      anything but a fast-forward, so a stale local copy is refused rather
#      than merged. When the tip already matches, nothing is asked and the
#      run goes straight to watching, which is how to resume a wait.
#   6. /api/NAME/deploys is polled until the deploy of that commit reports,
#      and /site/NAME/ is checked to be serving it. When the repo requires
#      votes, the deploy is held until a voter approves the commit; the
#      script says which commit, reports each vote cast on it from
#      /api/NAME/votes/COMMIT, and warns if none has arrived after five
#      minutes -- the usual cause being an approval of a different commit.
set -euo pipefail
cd "$(dirname "$0")/.."

repo=""; git_id=""; ic_git=""; network=ic; port=4943; out=dist
key="$HOME/.ssh/id_ed25519.pub"
while [ $# -gt 0 ]; do
  case "$1" in
    --repo)         repo=$2; shift 2 ;;
    --signing-key)  key=$2; shift 2 ;;
    --git-canister) git_id=$2; shift 2 ;;
    --ic-git)       ic_git=$2; shift 2 ;;
    --network)      network=$2; shift 2 ;;
    --port)         port=$2; shift 2 ;;
    -h|--help)      awk 'NR > 1 && !/^#/ { exit } NR > 1' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
[ -n "$repo" ] || { echo "usage: tools/push-ic-git.sh --repo NAME [--signing-key PATH] [--git-canister ID] [--ic-git ID] [--network ic|local] [--port N]" >&2; exit 2; }
case "$network" in
  ic)    git_id=${git_id:-34koz-jyaaa-aaaab-ahejq-cai}; ic_git=${ic_git:-umobs-yiaaa-aaaab-agyrq-cai}
         origin="https://$git_id.raw.icp0.io"; api_origin="https://$ic_git.raw.icp0.io" ;;
  local) [ -n "$git_id" ] && [ -n "$ic_git" ] || { echo "--git-canister and --ic-git are required with --network local" >&2; exit 2; }
         origin="http://$git_id.raw.localhost:$port"; api_origin="http://$ic_git.raw.localhost:$port" ;;
  *) echo "--network must be ic or local" >&2; exit 2 ;;
esac

say() { printf '\n== %s\n' "$*"; }
# /api is ic-git's; git and /site/ are the git canister's ($origin).
api() { curl -sS -f -A ic-vote-push "$api_origin/api/$1"; }
# A push token is lowercase hex; anything else is refused before it is sent.
check_token() {
  [ -n "$1" ] || { echo "no token given" >&2; exit 1; }
  case "$1" in
    *[!0-9a-f]*) echo "that is not a push token (lowercase hex)" >&2; exit 1 ;;
  esac
}
# One field of a JSON document on stdin, by dotted path; empty when absent.
# node is already required by the staging step.
jget() {
  node -e 'const d = JSON.parse(require("fs").readFileSync(0, "utf8"));
    const v = process.argv[1].split(".").reduce((o, k) => (o == null ? o : o[k]), d);
    process.stdout.write(v == null ? "" : String(v));' "$1"
}

say "repo '$repo' on ic-git $ic_git, git canister $git_id ($network)"
if ! info=$(api "$repo/info" 2>/dev/null); then
  echo "no such repo on ic-git: $repo. Create it in the console first." >&2; exit 1
fi
app=$(printf '%s' "$info" | jget app_canister)
if [ -z "$app" ]; then
  echo "repo '$repo' has no app canister. In the console, on the repo page, create one; the page is rendered against its id." >&2; exit 1
fi
echo "app canister    : $app"
deploys=$(api "$repo/deploys")
cfg_path=$(printf '%s' "$deploys" | jget config.source_path)
cfg_target=$(printf '%s' "$deploys" | jget config.target)
if [ "$cfg_path" != "app.wasm" ] || [ "$cfg_target" != "$app" ]; then
  echo "deploy on push is not set to app.wasm into the app canister (found path '${cfg_path:-none}', target '${cfg_target:-none}')." >&2
  echo "Set it in the console before pushing, or the push lands and installs nothing." >&2; exit 1
fi
echo "deploy on push  : app.wasm -> $app"
votes=$(printf '%s' "$info" | jget required_votes)
signed_only=$(printf '%s' "$info" | jget require_signed_push)
echo "required votes  : ${votes:-0}"
echo "signed pushes   : $([ "$signed_only" = true ] && echo required || echo "not required (this script signs anyway)")"

say "signing key"
[ -f "$key" ] || { echo "no signing key at $key. Make one with: ssh-keygen -t ed25519 (or pass --signing-key PATH)" >&2; exit 1; }
case "$(cut -d' ' -f1 "$key")" in
  ssh-ed25519) ;;
  *) echo "$key is not an ssh-ed25519 public key; ic-git verifies only ed25519 push certificates" >&2; exit 1 ;;
esac
fpr=$(ssh-keygen -lf "$key" | cut -d' ' -f2)
echo "key             : $fpr ($key)"
echo "                  the push token must be bound to this key"

# A token already in the environment is checked now, not after staging.
[ -z "${IC_GIT_TOKEN:-}" ] || check_token "$IC_GIT_TOKEN"

say "stage"
tools/stage-ic-git.sh --poll-canister "$app" --git-canister "$git_id" --ic-git "$ic_git" --out "$out" >/dev/null
wasm_sha=$(shasum -a 256 "$out/app.wasm" | cut -d' ' -f1)
src=$(cat "$out/SOURCE_COMMIT")
echo "source          : ic-vote $src"
case "$src" in *-dirty) echo "                  (uncommitted edits: no ic-vote commit reproduces this push; commit first before pinning an election to it)" ;; esac
echo "app.wasm sha256 : $wasm_sha"
echo "site            : $(find "$out/site" -type f | wc -l | tr -d ' ') files, rendered for $app"

say "push"
# Each run commits on top of whatever ic-git already holds: dist/ is staged
# fresh, then HEAD is moved to the remote tip (if there is one) before the
# commit, so the new commit's parent is the remote's and its tree is
# exactly dist/. ic-git refuses non-fast-forward pushes.
rm -rf "$out/.git"
git -C "$out" init -q -b main
git -C "$out" add -A
if git -C "$out" fetch -q "$origin/$repo.git" main 2>/dev/null; then
  git -C "$out" reset -q --soft FETCH_HEAD
fi
if git -C "$out" -c user.name="ic-vote" -c user.email="ic-vote@ic-git.invalid" \
    commit -q -m "ic-vote, staged for ic-git

source   ic-vote $src
poll     $app
app.wasm sha256 $wasm_sha" >/dev/null 2>&1; then
  commit=$(git -C "$out" rev-parse HEAD)
  echo "new commit      : $commit"
  # Asked for only now: a run that has nothing to push needs no token.
  if [ -z "${IC_GIT_TOKEN:-}" ]; then
    read -rs -p "token for '$repo', minted in the console (not echoed): " IC_GIT_TOKEN; echo
  fi
  check_token "$IC_GIT_TOKEN"
  # The token is the credential, and it stays out of every argument list.
  # A command line is readable by every process on the machine (ps, /proc)
  # for as long as the push runs; a child's environment is readable only
  # by the same user. So the remote URL carries no credential and git is
  # handed a one-off helper that answers its 401 challenge from the
  # environment. The empty helper first clears any configured helper, so
  # the OS keychain is neither asked nor offered the token to store, and
  # GIT_TERMINAL_PROMPT=0 makes a refused token fail instead of prompting.
  # --signed, not push.gpgSign=if-asked: if ic-git ever stopped offering
  # a nonce, the push fails here instead of quietly going unsigned.
  export IC_GIT_TOKEN
  GIT_TERMINAL_PROMPT=0 git -C "$out" \
    -c credential.helper= \
    -c credential.helper='!f() { cat >/dev/null; [ "$1" = get ] || exit 0; printf "username=ic\npassword=%s\n" "$IC_GIT_TOKEN"; }; f' \
    -c gpg.format=ssh -c user.signingkey="$key" \
    push -q --signed "$origin/$repo.git" main
  echo "pushed $commit (signed by $fpr)"
else
  commit=$(git -C "$out" rev-parse HEAD)
  echo "nothing new: $commit is already the tip on ic-git; no token needed"
fi

say "deploy"
# Success is a status for the commit just pushed, not any ok: a previous
# run's result would otherwise pass while this push is still queued. A
# commit held for votes is not a failure: approving it queues its deploy,
# so the wait is extended (to 30 minutes) while someone approves it. While
# held, the commit's ballots are read every 10 seconds: each change is
# reported, and five minutes with none says so, since the likeliest reason
# is an approval cast on another commit's page.
st_commit=""; st_ok=""; st_msg=""; held=""; held_at=0; tally=""; quiet_warned=""
# "<approvals> <rejections>" among the ballots on one commit, or nothing
# when the read fails: a failed read is skipped, not taken as zero votes
# (which would report votes vanishing and could raise the no-vote warning),
# and it does not fail the pipeline, which under pipefail would end a wait
# that is otherwise fine.
ballots() {
  { api "$repo/votes/$1" 2>/dev/null || true; } | node -e '
    let a = 0, r = 0;
    try { for (const b of JSON.parse(require("fs").readFileSync(0, "utf8"))) b.approve ? a++ : r++; } catch (e) { process.exit(0); }
    process.stdout.write(a + " " + r);'
}
tries=60
i=0
while [ "$i" -lt "$tries" ]; do
  i=$((i + 1))
  d=$(api "$repo/deploys" 2>/dev/null || echo '{}')
  st_commit=$(printf '%s' "$d" | jget status.commit)
  st_ok=$(printf '%s' "$d" | jget status.ok)
  st_msg=$(printf '%s' "$d" | jget status.message)
  if [ "$st_commit" = "$commit" ]; then
    if [ "$st_ok" = "true" ]; then break; fi
    case "$st_msg" in
      deploying) ;;
      "awaiting voter approval"*)
        if [ -z "$held" ]; then
          held=1; held_at=$SECONDS; tries=$((i + 900))
          echo "held for approval: $repo requires ${votes:-some} vote(s) before this commit deploys or is served."
          echo "  approve $commit on its commit page in the console, or call vote(\"$repo\", \"$commit\", true)."
          echo "  waiting up to 30 minutes; ^C is safe, the push has landed and a re-run resumes the wait."
        fi
        if [ $((i % 5)) -eq 1 ] || [ -z "$tally" ]; then
          now=$(ballots "$commit")
          if [ -n "$now" ] && [ "$now" != "$tally" ]; then
            tally=$now
            echo "votes           : ${now% *} approve, ${now#* } reject, ${votes:-?} required"
          fi
          # Only a successful read says there are no votes: an empty tally
          # means every read so far failed, and that is reported as such.
          if [ -z "$quiet_warned" ] && [ $((SECONDS - held_at)) -ge 300 ]; then
            if [ "$tally" = "0 0" ]; then
              quiet_warned=1
              echo "  no vote on $commit after 5 minutes. If you approved, it went to another" >&2
              echo "  commit: the page you approve on must show this id in its header." >&2
            elif [ -z "$tally" ]; then
              quiet_warned=1
              echo "  could not read the votes on $commit for 5 minutes (/api/$repo/votes/...);" >&2
              echo "  still waiting on the deploy status, which a vote would change." >&2
            fi
          fi
        fi ;;
      *) echo "deploy failed: $st_msg" >&2; exit 1 ;;
    esac
  fi
  sleep 2
done
if [ -n "$held" ] && [ "$st_commit" = "$commit" ] && [ "$st_ok" != "true" ] \
    && case "$st_msg" in "awaiting voter approval"*) true ;; *) false ;; esac; then
  if [ -n "$tally" ]; then
    echo "still held after 30 minutes: $commit has ${tally% *} approve, ${tally#* } reject, ${votes:-?} required." >&2
  else
    echo "still held after 30 minutes: $commit needs ${votes:-?} vote(s); its votes could not be read." >&2
  fi
  echo "The push has landed. Approve it, then re-run to watch the deploy; nothing is asked when there is nothing to push." >&2
  exit 1
fi
if [ "$st_commit" != "$commit" ] || [ "$st_ok" != "true" ]; then
  echo "timed out waiting for the deploy of $commit; last status: '${st_msg:-none}' for '${st_commit:-none}'" >&2; exit 1
fi
echo "installed       : $st_msg"
echo "wasm on chain   : $(printf '%s' "$d" | jget status.wasm_sha256)"

say "site"
served=$(curl -sS -A ic-vote-push -D - -o /dev/null "$origin/site/$repo/" 2>/dev/null | sed -n 's/^x-ic-git-commit: *//Ip' | tr -d '\r' || true)
if [ "$served" = "$commit" ]; then
  echo "serving         : $origin/site/$repo/  (commit $commit)"
else
  echo "NOT SERVED: /site/$repo/ is ${served:+at $served}${served:-not configured}. Set 'serve as site' to site in the console; the deploy above is done regardless." >&2
fi

say "done"
echo "ballot page : $origin/site/$repo/"
echo "poll        : $app"
echo "commit      : $commit"
echo "app.wasm    : $wasm_sha"
