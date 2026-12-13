# Worktrunk (wt) + cross-repo workspace wrapper (ws) for zsh and bash.
# Canonical copy: ~/dotfiles/global/ws/ws.sh
# Symlinked to:   ~/.config/ws/ws.sh

# Initialize native Worktrunk shell integration (directory switching + completions).
if command -v wt >/dev/null 2>&1; then
    if [[ -n "${ZSH_VERSION:-}" ]]; then
        eval "$(command wt config shell init zsh)"
    elif [[ -n "${BASH_VERSION:-}" ]]; then
        eval "$(command wt config shell init bash)"
    fi
fi

# Cross-repo workspace wrapper: changes directory in the current shell and
# optionally launches an agent/command inside the exact target workspace
# (even when `--no-cd` is passed).
ws() {
    local cd_file exec_file exec_dir_file rc=0 target="" exec_dir=""
    cd_file="$(mktemp "${TMPDIR:-/tmp}/ws-cd.XXXXXX")"
    exec_file="$(mktemp "${TMPDIR:-/tmp}/ws-exec.XXXXXX")"
    exec_dir_file="$(mktemp "${TMPDIR:-/tmp}/ws-exec-dir.XXXXXX")"

    WS_CD_FILE="$cd_file" WS_EXEC_FILE="$exec_file" WS_EXEC_DIR_FILE="$exec_dir_file" \
        command ws-core "$@"
    rc=$?

    if [[ $rc -eq 0 && -s "$cd_file" ]]; then
        target="$(cat "$cd_file")"
        if [[ -n "$target" ]]; then
            builtin cd -- "$target" || rc=$?
        fi
    fi

    if [[ $rc -eq 0 && -s "$exec_dir_file" ]]; then
        exec_dir="$(cat "$exec_dir_file")"
    fi

    # Each argv element is NUL-terminated by ws-core so empty args are preserved.
    local -a exec_argv=()
    if [[ $rc -eq 0 && -s "$exec_file" ]]; then
        local item=""
        while IFS= read -r -d '' item; do
            exec_argv+=("$item")
        done < "$exec_file"
    fi

    command rm -f "$cd_file" "$exec_file" "$exec_dir_file"

    if [[ $rc -eq 0 && ${#exec_argv[@]} -gt 0 ]]; then
        _ws_run_exec() {
            local cmd="$1"
            shift
            case "$cmd" in
                agy)    agy "$@" ;;
                claude) claude "$@" ;;
                codex)  codex "$@" ;;
                *)      "$cmd" "$@" ;;
            esac
        }
        if [[ -n "$exec_dir" && "$exec_dir" != "$PWD" ]]; then
            (builtin cd -- "$exec_dir" && _ws_run_exec "${exec_argv[@]}")
            return $?
        fi
        _ws_run_exec "${exec_argv[@]}"
        return $?
    fi
    return $rc
}

# Tab completions for ws (repos, subcommands, and repo branches).
if [[ -n "${ZSH_VERSION:-}" ]] && (( $+functions[compdef] )); then
    _ws_complete() {
        local -a candidates
        if (( CURRENT == 2 )); then
            candidates=(${(f)"$(command ws-core __complete first 2>/dev/null)"})
            _describe 'ws command or repo' candidates
        elif (( CURRENT == 3 )); then
            local prev="${words[2]}"
            case "$prev" in
                ls|list|rm|remove|prune|disk|gc|open|spawn|subdir)
                    candidates=(${(f)"$(command ws-core __complete repos 2>/dev/null)"})
                    _describe 'repo' candidates
                    ;;
                *)
                    candidates=(${(f)"$(command ws-core __complete branches "$prev" 2>/dev/null)"})
                    _describe 'branch' candidates
                    ;;
            esac
        fi
    }
    compdef _ws_complete ws
elif [[ -n "${BASH_VERSION:-}" ]]; then
    _ws_bash_complete() {
        local cur="${COMP_WORDS[COMP_CWORD]}"
        local words_out=""
        if [[ $COMP_CWORD -eq 1 ]]; then
            words_out="$(command ws-core __complete first 2>/dev/null)"
        elif [[ $COMP_CWORD -eq 2 ]]; then
            local prev="${COMP_WORDS[1]}"
            case "$prev" in
                ls|list|rm|remove|prune|disk|gc|open|spawn|subdir)
                    words_out="$(command ws-core __complete repos 2>/dev/null)"
                    ;;
                *)
                    words_out="$(command ws-core __complete branches "$prev" 2>/dev/null)"
                    ;;
            esac
        fi
        COMPREPLY=($(compgen -W "$words_out" -- "$cur"))
    }
    complete -F _ws_bash_complete ws
fi

# One-shot session launch hook for `ws spawn` / `wt spawn`.
# Runs inside the already-initialized interactive shell (with job control
# active) so spawned agents run as direct foreground children of the shell and
# `subhop auto` / `subhop reload` can cleanly /exit and relaunch them in-place.
_ws_run_launch_spec() {
    if [[ -n "${ZSH_VERSION:-}" ]]; then
        eval 'precmd_functions=(${precmd_functions:#_ws_run_launch_spec})'
    elif [[ -n "${BASH_VERSION:-}" ]]; then
        if declare -p PROMPT_COMMAND 2>/dev/null | grep -q 'declare -a'; then
            local -a _ws_new_pc=()
            local _ws_pc_item=""
            for _ws_pc_item in "${PROMPT_COMMAND[@]}"; do
                [[ "$_ws_pc_item" == "_ws_run_launch_spec" ]] || _ws_new_pc+=("$_ws_pc_item")
            done
            PROMPT_COMMAND=("${_ws_new_pc[@]}")
        else
            PROMPT_COMMAND="${PROMPT_COMMAND//_ws_run_launch_spec;/}"
            PROMPT_COMMAND="${PROMPT_COMMAND//;_ws_run_launch_spec/}"
            PROMPT_COMMAND="${PROMPT_COMMAND//_ws_run_launch_spec/}"
        fi
    fi
    [[ -n "${WS_LAUNCH_SPEC:-}" ]] || return 0
    local _ws_spec="$WS_LAUNCH_SPEC"
    unset WS_LAUNCH_SPEC
    [[ -f "$_ws_spec" ]] || return 0
    local _ws_script=""
    _ws_script="$(command ws-core __launch-eval --spec-file "$_ws_spec")" || return $?
    [[ -n "$_ws_script" ]] && eval "$_ws_script"
}
if [[ $- == *i* && -n "${WS_LAUNCH_SPEC:-}" && -f "$WS_LAUNCH_SPEC" ]]; then
    if [[ -n "${ZSH_VERSION:-}" ]]; then
        eval 'precmd_functions=(_ws_run_launch_spec $precmd_functions)'
    elif [[ -n "${BASH_VERSION:-}" ]]; then
        if declare -p PROMPT_COMMAND 2>/dev/null | grep -q 'declare -a'; then
            PROMPT_COMMAND=(_ws_run_launch_spec "${PROMPT_COMMAND[@]}")
        else
            PROMPT_COMMAND="_ws_run_launch_spec${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
        fi
    fi
fi
