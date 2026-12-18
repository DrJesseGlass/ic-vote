#!/usr/bin/env bash
# Push ic-vote to ic-git and watch it deploy. No dfx and no identity here:
# everything a wallet can do is done in the ic-git console, and this does
# only the rest -- stage, commit, push signed with the token, read the
# public /api routes to see it land.
#
#   tools/push-ic-git.sh --repo NAME [--signing-key PATH] [--git-canister ID]
#                        [--ic-git ID] [--network ic|local] [--port N]
#                        [--out DIR]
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
#   4. tools/stage-ic-git.sh produces dist/ (or --out DIR).
#   5. dist/ is committed on top of the repo's current tip. Only when that
#      makes a new commit are the token (and, while signing, the key's
#      passphrase) asked for, and it is pushed signed. ic-git refuses
#      anything but a fast-forward, so a stale local copy is refused rather
#      than merged. When the tip already matches, nothing is asked and the
#      run goes straight to watching, which is how to resume a wait.
#   6. /api/NAME/deploys is polled until the deploy of that commit reports,
#      and /site/NAME/ is checked to be serving it, and on mainnet the
#      page's own origin too (site/config.js HOME): at a site host, once
#      the git canister has copied the commit there, which it does on a
#      timer after the site serves it, and there the staged
#      Content-Security-Policy (site/_headers) must be the one served. When
#      the repo requires
#      votes, the deploy is held until a voter approves the commit; the
#      script says which commit, reports each vote cast on it from
#      /api/NAME/votes/COMMIT, and warns if none has arrived after five
#      minutes -- the usual cause being an approval of a different commit.
#   7. When the repo is governed (ic-git the app canister's only
#      controller), ic-git writes NAME#app to the registry after the
#      install: the commit and the module hash, which the ballot page checks
#      the poll canister against. Its outcome is waited for and reported.
#      The record's gas is paid from the gas balance in ic-git of the
#      wallet that pays for NAME (deposit_gas, in ckSepoliaETH). Without
#      enough there, the install still happens and the record does not,
#      every page shows RED until it is written, and the run fails, saying
#      how to write it.
#
# The page's own record, NAME#site, is not written here: "publish site
# record to the EVM registry" in the console does that, once the deploy is
# served. An election pinned to this commit is RED until both records name
# it.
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
    --out)          out=$2; shift 2 ;;
    -h|--help)      awk 'NR > 1 && !/^#/ { exit } NR > 1' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
[ -n "$repo" ] || { echo "usage: tools/push-ic-git.sh --repo NAME [--signing-key PATH] [--git-canister ID] [--ic-git ID] [--network ic|local] [--port N] [--out DIR]" >&2; exit 2; }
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
governed=$(printf '%s' "$info" | jget governed)
echo "governed        : $([ "$governed" = true ] && echo "yes: each install is recorded as $repo#app, its gas from the payer's gas balance" || echo no)"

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
# On a local replica the page talks to that replica, so the page's policy
# (site/_headers, tools/stage-site.mjs) must name it; on mainnet it names
# what config.js does and nothing more.
stage_args=(--poll-canister "$app" --git-canister "$git_id" --ic-git "$ic_git" --out "$out")
[ "$network" = local ] && stage_args+=(--local-api "http://127.0.0.1:$port")
tools/stage-ic-git.sh "${stage_args[@]}" >/dev/null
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
# "<approvals> <objections> <ballots>" on one commit, as ic-git counts
# them, or nothing when the read fails. /api/NAME/votes/COMMIT answers
# { ballots, approvals, objections, required, reached }: a commit passes
# when approvals minus objections reach the required votes, a rejection
# counts for neither side, and a ballot whose caster has left the policy is
# listed but not counted, so the counts are ic-git's, not a tally of the
# list. A failed read is skipped, not taken as zero votes (which would
# report votes vanishing and could raise the no-vote warning), and it does
# not fail the pipeline, which under pipefail would end a wait that is
# otherwise fine.
ballots() {
  { api "$repo/votes/$1" 2>/dev/null || true; } | node -e '
    let v;
    try { v = JSON.parse(require("fs").readFileSync(0, "utf8")); } catch (e) { process.exit(0); }
    const count = (x) => Number.isSafeInteger(x) && x >= 0;
    if (!v || !Array.isArray(v.ballots) || !count(v.approvals) || !count(v.objections)) process.exit(0);
    process.stdout.write(v.approvals + " " + v.objections + " " + v.ballots.length);'
}
# A tally from ballots(), in words.
tally_text() {
  local a o n
  read -r a o n <<<"$1"
  printf '%s approve, %s object (%s ballot(s) cast); approvals minus objections must reach %s' "$a" "$o" "$n" "${votes:-?}"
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
            echo "votes           : $(tally_text "$now")"
          fi
          # Only a successful read says there are no votes: an empty tally
          # means every read so far failed, and that is reported as such.
          if [ -z "$quiet_warned" ] && [ $((SECONDS - held_at)) -ge 300 ]; then
            if [ -n "$tally" ] && [ "${tally##* }" = 0 ]; then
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
    echo "still held after 30 minutes: $commit has $(tally_text "$tally")." >&2
  else
    echo "still held after 30 minutes: $commit needs ${votes:-?} vote(s); its votes could not be read." >&2
  fi
  echo "The push has landed. Approve it, then re-run to watch the deploy; nothing is asked when there is nothing to push." >&2
  exit 1
fi
if [ "$st_commit" != "$commit" ] || [ "$st_ok" != "true" ]; then
  echo "timed out waiting for the deploy of $commit; last status: '${st_msg:-none}' for '${st_commit:-none}'" >&2; exit 1
fi
echo "installed       : ${st_msg%%; app record *}"
echo "wasm on chain   : $(printf '%s' "$d" | jget status.wasm_sha256)"

unrecorded=""
if [ "$governed" = true ]; then
  say "app record"
  # The status goes ok when the module is installed; the record of the
  # install is published after that, and its outcome is appended to the
  # same status: "; app record tx 0x..." or "; app record failed: ...".
  # Neither within two minutes means another deploy has replaced this
  # status, or the network has no registry set (a local replica may not).
  j=0
  while :; do
    case "$st_msg" in *"; app record "*) break ;; esac
    [ "$j" -lt 60 ] || break
    j=$((j + 1))
    sleep 2
    d=$(api "$repo/deploys" 2>/dev/null || echo '{}')
    [ "$(printf '%s' "$d" | jget status.commit)" = "$commit" ] || break
    st_msg=$(printf '%s' "$d" | jget status.message)
  done
  note=${st_msg#*; app record }
  case "$st_msg" in
    *"; app record tx "*)
      tx=${note#tx }
      printf '%-16s: tx %s\n' "$repo#app" "${tx%%;*}"
      echo "                  broadcast, not yet mined: the record exists once Sepolia includes it" ;;
    *"; app record failed: "*)
      unrecorded=1
      echo "NOT RECORDED: $repo#app was not written: ${note#failed: }" >&2
      echo "  $app runs the new module, and $repo#app still names the one before it, so the" >&2
      echo "  ballot page shows RED (poll-record) until the record is written. The install stays." >&2
      echo "  To write the record:" >&2
      echo "    1. fund the gas balance in ic-git of the wallet that pays for '$repo' (in the console," >&2
      echo "       or icrc2_approve ic-git on the gas ledger, then deposit_gas). The error above says" >&2
      echo "       how much one record may cost." >&2
      echo "    2. deploy_now(\"$repo\") (the console's deploy-now): it installs the approved commit" >&2
      echo "       again, the same module as an upgrade, and writes the record. It is charged as a deploy." >&2 ;;
    *)
      echo "no outcome for $repo#app after two minutes (last status: '${st_msg:-none}');" >&2
      echo "  read /api/$repo/deploys: its message ends with the record's tx, or why it failed." >&2 ;;
  esac
fi

say "site"
served=$(curl -sS -A ic-vote-push -D - -o /dev/null "$origin/site/$repo/" 2>/dev/null | sed -n 's/^x-ic-git-commit: *//Ip' | tr -d '\r' || true)
if [ "$served" = "$commit" ]; then
  echo "serving         : $origin/site/$repo/  (commit $commit)"
else
  echo "NOT SERVED: /site/$repo/ is ${served:+at $served}${served:-not configured}. Set 'serve as site' to site in the console; the deploy above is done regardless." >&2
fi

# The page runs at its own origin; at /site/ it only links there. HOME is
# read from the source, which is what was staged. A site host (config.js,
# siteHostOf) serves a commit once the git canister has copied it and the
# host has certified it, on a timer after the site serves it: it is waited
# for, and its /.well-known/ic-git-site must name this repo and this git
# canister. A custom domain serves what /site/ serves at once.
ballot="$origin/site/$repo/"
if [ "$network" = ic ]; then
  home=$(node -e 'import(process.argv[1]).then((m) => process.stdout.write(m.HOME))' "file://$PWD/site/config.js")
  home_host=$(node -e 'import(process.argv[1]).then((m) => process.stdout.write(m.siteHostOf() ?? ""))' "file://$PWD/site/config.js")
  served_at() { curl -sS -A ic-vote-push -D - -o /dev/null "$1" 2>/dev/null | sed -n 's/^x-ic-git-commit: *//Ip' | tr -d '\r' || true; }
  at_home=$(served_at "$home/")
  if [ -n "$home_host" ] && [ "$at_home" != "$commit" ] && [ "$served" = "$commit" ]; then
    echo "site host       : $home_host, waiting for the copy of $commit (up to 5 minutes)"
    k=0
    while [ "$at_home" != "$commit" ] && [ "$k" -lt 60 ]; do
      k=$((k + 1)); sleep 5
      at_home=$(served_at "$home/")
    done
  fi
  if [ "$at_home" = "$commit" ]; then
    echo "at home         : $home/  (commit $commit)"
    ballot="$home/"
    # The policy staged in site/_headers, as the host serves it. A site host
    # reads _headers; a custom domain is the git canister, which does not.
    if [ -n "$home_host" ]; then
      want_csp=$(sed -n 's/^  Content-Security-Policy: //p' "$out/site/_headers")
      got_csp=$(curl -sS -A ic-vote-push -D - -o /dev/null "$home/" 2>/dev/null | sed -n 's/^content-security-policy: *//Ip' | tr -d '\r' || true)
      if [ -n "$want_csp" ] && [ "$got_csp" = "$want_csp" ]; then
        echo "                  with the staged Content-Security-Policy (site/_headers)"
      else
        echo "NO POLICY: $home/ answers with Content-Security-Policy '${got_csp:-none}', not the one staged in site/_headers." >&2
        echo "  The page runs without it; its own check of the served bytes is unchanged. A site host serves" >&2
        echo "  _headers since ic-git v0.3.28 (docs/TENANCY.md, \"Site hosts\")." >&2
      fi
    fi
    if [ -n "$home_host" ]; then
      says=$(curl -sS -f -A ic-vote-push "$home/.well-known/ic-git-site" 2>/dev/null \
        | node -e 'let d; try { d = JSON.parse(require("fs").readFileSync(0, "utf8")); } catch { process.exit(0); }
          process.stdout.write([d.repo, d.commit, d.git_canister].join(" "));' || true)
      if [ "$says" = "$repo $commit $git_id" ]; then
        echo "                  a site host of $repo, copied by $git_id (/.well-known/ic-git-site)"
      else
        echo "NOT THIS SITE'S HOST: $home/.well-known/ic-git-site says '${says:-nothing}', not '$repo $commit $git_id'." >&2
        echo "  HOME in site/config.js names another canister than this repo's site host; get_site_host(\"$repo\") names it." >&2
        ballot="$home/ (not this repo's site host)"
      fi
    fi
  else
    echo "NOT AT HOME: $home/ ${at_home:+serves $at_home}${at_home:-does not answer as this site}. Voters are sent there from /site/$repo/." >&2
    if [ -n "$home_host" ]; then
      echo "  It is a site host ($home_host). set_site_host(\"$repo\", true), beside the site's domains in the console," >&2
      echo "  turns one on and names it; HOME must be that canister. get_site_host(\"$repo\") on the git canister says" >&2
      echo "  which commit it serves and any error of its copy (ic-git docs/TENANCY.md, \"Site hosts\")." >&2
    else
      echo "  Its DNS, set_site_domains(\"$repo\", ...) and its registration with the boundary nodes are in" >&2
      echo "  ic-git docs/TENANCY.md, \"Custom domains\"; README, \"Its own origin\"." >&2
    fi
    ballot="$home/ (not answering yet)"
  fi
fi

say "done"
echo "ballot page : $ballot"
echo "poll        : $app"
echo "commit      : $commit"
echo "app.wasm    : $wasm_sha"
echo ""
echo "Next: \"publish site record to the EVM registry\" in the console (evm_registry_publish_site),"
echo "so that $repo#site names $commit. Its gas also comes from the payer's gas balance."
if [ -n "$unrecorded" ]; then
  echo "" >&2
  echo "FAILED: installed but not recorded; see NOT RECORDED above." >&2
  exit 1
fi
