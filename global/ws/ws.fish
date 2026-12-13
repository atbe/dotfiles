# Worktrunk (wt) + cross-repo workspace wrapper (ws) for fish.
# Canonical copy: ~/dotfiles/global/ws/ws.fish
# Symlinked to:   ~/.config/ws/ws.fish

if type -q wt
    wt config shell init fish | source
end

function ws --description "Cross-repo agent workspace manager (Worktrunk wrapper)"
    set -l cd_file (mktemp)
    set -l exec_file (mktemp)
    set -l exec_dir_file (mktemp)

    WS_CD_FILE="$cd_file" WS_EXEC_FILE="$exec_file" WS_EXEC_DIR_FILE="$exec_dir_file" \
        command ws-core $argv
    set -l rc $status

    if test $rc -eq 0 -a -s "$cd_file"
        set -l target (string trim (cat "$cd_file"))
        if test -n "$target"
            builtin cd -- "$target"
            set rc $status
        end
    end

    set -l exec_dir ""
    if test $rc -eq 0 -a -s "$exec_dir_file"
        set exec_dir (string trim (cat "$exec_dir_file"))
    end

    set -l exec_argv
    if test $rc -eq 0 -a -s "$exec_file"
        # NUL-terminated records: drop the trailing empty element after final NUL.
        set -l parts (string split0 < "$exec_file")
        if test (count $parts) -gt 1
            set exec_argv $parts[1..-2]
        end
    end

    command rm -f "$cd_file" "$exec_file" "$exec_dir_file"

    if test $rc -eq 0 -a (count $exec_argv) -gt 0
        if test -n "$exec_dir" -a "$exec_dir" != "$PWD"
            set -l prev_pwd "$PWD"
            builtin cd -- "$exec_dir"
            $exec_argv
            set -l cmd_rc $status
            builtin cd -- "$prev_pwd"
            return $cmd_rc
        end
        $exec_argv
        return $status
    end
    return $rc
end

complete -c ws -f -n '__fish_is_first_token' -a '(command ws-core __complete first 2>/dev/null)'

# One-shot session launch hook for `ws spawn` / `wt spawn`.
if status is-interactive; and set -q WS_LAUNCH_SPEC; and test -f "$WS_LAUNCH_SPEC"
    function _ws_run_launch_spec --on-event fish_prompt
        functions -e _ws_run_launch_spec
        set -l _ws_spec "$WS_LAUNCH_SPEC"
        set -e WS_LAUNCH_SPEC
        if test -f "$_ws_spec"
            set -l _ws_script (command ws-core __launch-eval --shell fish --spec-file "$_ws_spec" | string collect)
            if test $status -eq 0 -a -n "$_ws_script"
                eval $_ws_script
            end
        end
    end
end
