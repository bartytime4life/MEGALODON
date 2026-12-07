#!/usr/bin/env bash
# update-megalodon.sh: bring this PC's MEGALODON copies up to GitHub main, and restart what runs them.
#
#   ./scripts/update-megalodon.sh            update what is behind
#   ./scripts/update-megalodon.sh --check    only say what is behind; change nothing
#   ./scripts/update-megalodon.sh --desktop  also reinstall the desktop app when your checkout did not change
#
# Run it as yourself: it asks for sudo only for a copy root owns. It updates
#   * your checkout: the one this script is in, else ~/MEGALODON (MEGALODON_DIR names another);
#   * the desktop app (the HUD) installed from it, with scripts/install-local.sh install;
#   * the copy each set of scheduled checks runs (`megalodon schedule install`): root's under /etc/systemd/system,
#     often /opt/megalodon, and your own under ~/.config/systemd/user. Each is read from its units.
# A checkout is updated only when it is on main with nothing uncommitted, and only by fast-forward. Before a copy that
# scheduled checks run is updated, their tamper check must find nothing, since recording the update would also record
# whatever changed MEGALODON before it. After it, their units are written again and their watches restarted, and the
# tamper and persistence checks record the update (persistence only where it found nothing before). See
# docs/updating.md.
set -uo pipefail

# Keep Linux-specific launch, maintenance and tool effects out of other OSes.
if [[ "$(/usr/bin/uname -s)" != Linux ]]; then
  echo 'MEGALODON: This entry point is Linux-only. On macOS use the reviewed Mac core evaluation guide: docs/source-evaluation-setup.md.' >&2
  exit 2
fi

REPO="${MEGALODON_REPO:-https://github.com/bartytime4life/MEGALODON.git}"
MARKER='# Managed by megalodon schedule.'
SYSTEM_UNITS="${MEGALODON_SYSTEM_UNITS:-/etc/systemd/system}"    # MEGALODON_SYSTEM_UNITS and MEGALODON_REPO are
USER_UNITS="${MEGALODON_USER_UNITS:-$HOME/.config/systemd/user}"  # for testing

main() {
    local mode="${1:-}"
    case "$mode" in ''|--check|--desktop) ;; *) awk 'NR > 1 && !/^#/ {exit} NR > 1 {sub(/^# ?/, ""); print}' "$0"; return 2 ;; esac
    if [ "$(id -u)" = 0 ]; then
        echo "Run it as yourself, not with sudo: it asks for sudo where a copy is root's." >&2; return 2
    fi
    latest=$(git ls-remote "$REPO" refs/heads/main 2>/dev/null | cut -c1-40)
    if [ -z "$latest" ]; then echo "GitHub could not be reached; nothing was changed." >&2; return 1; fi
    echo "GitHub main is ${latest:0:8}."
    problems=0 mine_changed=0

    local here mine
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd -P)
    if [ -n "${MEGALODON_DIR:-}" ]; then mine=$MEGALODON_DIR
    elif [ -n "$here" ] && [ -d "$here/.git" ] && [ "$(stat -c %u "$here")" = "$(id -u)" ]; then mine=$here
    else mine=$HOME/MEGALODON; fi
    mine=$(realpath -m "$mine")

    find_schedule user "$USER_UNITS"
    find_schedule system "$SYSTEM_UNITS"

    # Each copy once: yours, then any other a schedule runs.
    local copies=("$mine") scope
    for scope in user system; do
        local code=${CODE[$scope]:-}
        if [ -n "$code" ] && [ "$code" != "$mine" ]; then
            [[ " ${copies[*]} " == *" $code "* ]] || copies+=("$code")
        fi
    done
    local copy
    for copy in "${copies[@]}"; do update_copy "$copy" "$mode"; done
    desktop "$mine" "$mode"
    for scope in user system; do
        if [ -n "${JOBS[$scope]:-}" ] && [ -z "${CODE[$scope]:-}" ]; then
            echo; echo "== $(scope_name "$scope") run an installed package, not a checkout: update it with pip, then"
            echo "   run \`${LAUNCHER[$scope]} schedule install --$scope --yes\` with the same --only jobs"
        fi
    done

    echo
    if [ "$mode" = --check ]; then echo "Nothing was changed."
    elif [ "$problems" = 0 ]; then echo "Done: every copy found is on ${latest:0:8}."
    else echo "Some copies were left alone or not restarted; see above."; return 1; fi
}

declare -A JOBS LAUNCHER CODE

scope_name() { [ "$1" = system ] && echo "root's scheduled checks" || echo "your own scheduled checks"; }

as_scope() {   # as_scope SCOPE COMMAND...: run it as that schedule's account
    if [ "$1" = system ]; then shift; sudo "$@"; else shift; "$@"; fi
}

find_schedule() {   # find_schedule SCOPE UNIT_DIR: its jobs, the command its units run, and the checkout it runs
    local scope=$1 dir=$2 first exec
    JOBS[$scope]=$(grep -lF "$MARKER" "$dir"/megalodon-*.service 2>/dev/null \
        | sed 's|.*/megalodon-||; s|\.service$||' | sort | tr '\n' ' ')
    [ -n "${JOBS[$scope]}" ] || return 0
    first=${JOBS[$scope]%% *}
    exec=$(grep -m1 '^ExecStart=' "$dir/megalodon-$first.service" | cut -d= -f2-)
    # The command ends with `-m megalodon`, or a program named megalodon; the job's own words follow it. A setting
    # such as PYTHONPATH=/opt/megalodon is neither, whatever its folder is called.
    LAUNCHER[$scope]=$(awk '{for (i = 1; i <= NF; i++) if ($i !~ /=/ && $i ~ /(^|\/)megalodon$/) {
        for (j = 1; j < i; j++) printf "%s ", $j; print $i; exit }}' <<<"$exec")
    if [ -z "${LAUNCHER[$scope]}" ] || [[ "${LAUNCHER[$scope]}" == *[\'\"\\]* ]]; then
        echo "  $(scope_name "$scope"): their command could not be read from $dir/megalodon-$first.service; skipped"
        JOBS[$scope]=''; problems=1; return 0
    fi
    local word
    for word in ${LAUNCHER[$scope]}; do
        if [[ "$word" == PYTHONPATH=* ]]; then CODE[$scope]=$(realpath -m "${word#PYTHONPATH=}"); fi
    done
}

ready() {   # ready DIR GIT...: on main with nothing uncommitted
    local dir=$1 branch; shift
    branch=$("$@" symbolic-ref -q --short HEAD) || branch="(detached)"
    if [ "$branch" != main ]; then
        echo "  on $branch, not main: left alone. Switch it to main first."; return 1
    fi
    if [ -n "$("$@" status --porcelain --untracked-files=no)" ]; then
        echo "  has uncommitted changes: left alone. Commit or stash them first."; return 1
    fi
}

runs_from() {   # runs_from DIR: the schedules that run this checkout
    local scope
    for scope in user system; do
        [ -n "${JOBS[$scope]:-}" ] && [ "${CODE[$scope]:-}" = "$1" ] && echo "$scope"
    done
}

has_job() { [[ " ${JOBS[$1]} " == *" $2 "* ]]; }

update_copy() {   # update_copy DIR MODE
    local dir=$1 mode=$2 owner as=() scopes scope
    mapfile -t scopes < <(runs_from "$dir")
    local label=$dir
    for scope in ${scopes[@]+"${scopes[@]}"}; do label+="; $(scope_name "$scope") run it"; done
    echo; echo "== $label"
    if [ ! -d "$dir/.git" ]; then echo "  not found; skipped"; return 0; fi
    owner=$(stat -c %u "$dir")
    if [ "$owner" = 0 ]; then as=(sudo)
    elif [ "$owner" != "$(id -u)" ]; then
        echo "  owned by $(stat -c %U "$dir"): update it as that account"; problems=1; return 0
    fi
    local g=(git -c safe.directory="$dir" -C "$dir") head
    head=$("${g[@]}" rev-parse HEAD)
    if [ "$head" = "$latest" ]; then echo "  up to date (${head:0:8})"; return 0; fi
    if [ "$mode" = --check ]; then echo "  behind: ${head:0:8}, GitHub has ${latest:0:8}"; return 0; fi
    ready "$dir" "${g[@]}" || { problems=1; return 0; }

    local clean_persistence=() status
    for scope in ${scopes[@]+"${scopes[@]}"}; do
        local -a py; read -ra py <<<"${LAUNCHER[$scope]}"
        if has_job "$scope" tamper; then
            as_scope "$scope" "${py[@]}" tamper check >/dev/null 2>&1; status=$?
            if [ "$status" != 0 ]; then
                if [ "$status" = 1 ]; then
                    echo "  not updated: the tamper check of $(scope_name "$scope") finds MEGALODON's own code, units"
                    echo "  or settings changed since it last recorded them. See what changed, and record it only if"
                    echo "  you made the change:"
                else
                    echo "  not updated: the tamper check of $(scope_name "$scope") could not run (exit $status). See why:"
                fi
                echo "    $(prefix "$scope")${LAUNCHER[$scope]} tamper check"
                problems=1; return 0
            fi
        fi
        if has_job "$scope" persistence && as_scope "$scope" "${py[@]}" persistence check >/dev/null 2>&1; then
            clean_persistence+=("$scope")
        fi
    done

    # From GitHub itself, not the copy's origin: a copy cloned from another (root's from yours, say) would otherwise
    # take whatever that one holds, and root's code would come from a folder another account can change.
    if ! ${as[@]+"${as[@]}"} git -C "$dir" pull -q --ff-only "$REPO" main; then
        echo "  not updated: git could not fast-forward it to GitHub main"; problems=1; return 0
    fi
    local now; now=$("${g[@]}" rev-parse HEAD)
    echo "  updated ${head:0:8} -> ${now:0:8}"
    if [ "$now" != "$latest" ]; then echo "  (GitHub main moved to ${now:0:8} during the update)"; latest=$now; fi
    [ "$dir" = "$mine" ] && mine_changed=1 && mine_before=$head
    for scope in ${scopes[@]+"${scopes[@]}"}; do restart "$scope" "${clean_persistence[*]:-}"; done
}

prefix() { [ "$1" = system ] && printf 'sudo '; }

restart() {   # restart SCOPE CLEAN: write its units again and restart its watches, then record the update
    local scope=$1 clean=" $2 " only=() job check
    local -a py; read -ra py <<<"${LAUNCHER[$scope]}"
    for job in ${JOBS[$scope]}; do only+=(--only "$job"); done
    echo "  writing the units of $(scope_name "$scope") again and restarting their watches"
    local out
    if ! out=$(as_scope "$scope" "${py[@]}" schedule install "--$scope" --yes "${only[@]}" 2>&1); then
        echo "  that failed, so the checks were not told about the update:"
        echo "$out" | sed 's/^/    /'
        echo "  once that is fixed, run these (the code is already updated):"
        echo "    $(prefix "$scope")${LAUNCHER[$scope]} schedule install --$scope --yes ${only[*]}"
        for check in persistence tamper; do
            has_job "$scope" "$check" && echo "    $(prefix "$scope")${LAUNCHER[$scope]} $check accept"
        done
        problems=1; return 0
    fi
    echo "  restarted"
    # Persistence first: the tamper check also keeps the other checks' baselines.
    for check in persistence tamper; do
        has_job "$scope" "$check" || continue
        if [ "$check" = persistence ] && [[ "$clean" != *" $scope "* ]]; then
            echo "  its persistence check had findings before the update, so recording it is left to you:"
            echo "    $(prefix "$scope")${LAUNCHER[$scope]} persistence check"
            echo "    $(prefix "$scope")${LAUNCHER[$scope]} persistence accept"
        elif as_scope "$scope" "${py[@]}" "$check" accept >/dev/null 2>&1; then
            echo "  its $check check recorded the update"
        else
            echo "  its $check check could not record the update; run:"
            echo "    $(prefix "$scope")${LAUNCHER[$scope]} $check accept"
            problems=1
        fi
    done
    if has_job "$scope" ebpf; then
        echo "  if its eBPF check then reports programs loaded by MEGALODON's own watches, record them, then"
        echo "  record that with tamper accept (the tamper check keeps the eBPF baseline too):"
        echo "    $(prefix "$scope")${LAUNCHER[$scope]} ebpf accept"
        has_job "$scope" tamper && echo "    $(prefix "$scope")${LAUNCHER[$scope]} tamper accept"
    fi
}

desktop() {   # desktop CHECKOUT MODE
    local dir=$1 mode=$2 manage=$HOME/.local/bin/megalodon-manage
    echo; echo "== Desktop app (the HUD)"
    if [ ! -x "$manage" ]; then echo "  not installed; skipped"; return 0; fi
    if [ "$mode" = --check ]; then "$manage" status 2>&1 | head -3 | sed 's/^/  /'; return 0; fi
    if [ "$mine_changed" = 0 ] && [ "$mode" != --desktop ]; then
        echo "  your checkout did not change, so it was not reinstalled (--desktop reinstalls it anyway)"; return 0
    fi
    # The installer copies the working tree: what it installs must be GitHub main as committed, whether or not this
    # run pulled it.
    local g=(git -c safe.directory="$dir" -C "$dir")
    if [ ! -d "$dir/.git" ] || [ "$("${g[@]}" rev-parse HEAD 2>/dev/null)" != "$latest" ]; then
        echo "  $dir is not on GitHub main, so the app was not reinstalled from it"; problems=1; return 0
    fi
    if ! ready "$dir" "${g[@]}"; then
        echo "  so the app was not reinstalled from it"; problems=1; return 0
    fi
    if [ "$mine_changed" = 1 ] && ! git -C "$dir" diff --quiet "$mine_before" HEAD -- pyproject.toml; then
        echo "  its Python packages changed; the installer builds them into the app's own environment"
    fi
    if (cd "$dir" && ./scripts/install-local.sh install); then
        echo "  reinstalled from $dir; the installer restarted the HUD if it was running"
    else
        echo "  the installer stopped; see its message above. The previous app is kept."; problems=1
    fi
}

main "$@"
