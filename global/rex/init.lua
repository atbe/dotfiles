-- Rex config, migrated from ~/.tmux.conf (prefix ctrl+a), Ghostty config.ghostty, and iTerm2.
-- Canonical copy: ~/dotfiles/global/rex/init.lua (symlinked to ~/.config/rex/init.lua).

-- tmux: prefix ctrl+a
rex.bind("ctrl+a>c", "client.tab.new")
rex.bind("ctrl+a>shift+5", "pane.split", { direction = "right" })
rex.bind("ctrl+a>shift+'", "pane.split", { direction = "down" })
rex.bind("ctrl+a>r", "client.config.reload")
-- tmux.conf:109 rebinds C-a after send-prefix (:101), so ctrl+a ctrl+a cycles panes.
rex.bind("ctrl+a>ctrl+a", "pane.focus_next")
-- Keep a way to send a literal ctrl+a (readline, nested tmux).
rex.bind("ctrl+a>a", "pane.send_key", { key = "ctrl+a" })

-- Ghostty
rex.bind("cmd+r", "client.config.reload")

-- iTerm2
rex.bind("shift+enter", "pane.send_key", { key = "ctrl+j" })
rex.bind("cmd+left", "pane.send_key", { key = "ctrl+a" })
rex.bind("cmd+right", "pane.send_key", { key = "ctrl+e" })
rex.bind("delete", "pane.send_key", { key = "ctrl+d" })
rex.bind("cmd+backspace", "pane.send_key", { key = "ctrl+u" })

-- Agent resume is handled by rex-resume (covers agy, claude, and codex uniformly,
-- preserves interactive flags, and notifies resumed sessions after a machine reboot).
-- Disable Rex's built-in Claude/Codex trust rules so they never race rex-resume.
rex.set("resume.trust.claude", false)
rex.set("resume.trust.codex", false)

-- Live AI session forking (agy via headless ACP session/fork, claude via --fork-session,
-- codex via `codex fork`, idle shell -> plain split).
-- Uses session.new_block so the helper always executes on the session's host (works across
-- local macOS, local Linux, Mac-to-Linux remote sessions, and iOS clients) with a skew
-- guard that falls back to a plain split if rex-resume is older on a remote host.
local FORK_SH = [[
bin="$HOME/.local/bin/rex-resume"
if [ ! -x "$bin" ]; then
  bin="$(command -v rex-resume 2>/dev/null || true)"
fi
if [ -n "$bin" ] && "$bin" fork --help >/dev/null 2>&1; then
  exec "$bin" fork "$@"
fi
block=""
sess=""
split="right"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --block) block="$2"; shift 2 ;;
    --session) sess="$2"; shift 2 ;;
    --split) split="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$split" = "window" ]; then
  if [ -n "$sess" ]; then exec rex window new -s "$sess"; else exec rex window new; fi
fi
if [ -n "$sess" ]; then
  exec rex split -b "$block" -s "$sess" --split="$split"
else
  exec rex split -b "$block" --split="$split"
fi
]]

local FORK_PARENT_SH = [[
bin="$HOME/.local/bin/rex-resume"
if [ ! -x "$bin" ]; then
  bin="$(command -v rex-resume 2>/dev/null || true)"
fi
if [ -n "$bin" ]; then
  exec "$bin" fork-parent "$@"
fi
]]

local function spawn_session_helper(ctx, label, script, argv)
  if not ctx or not ctx.block_id or ctx.block_id == "" then
    return nil, "no focused terminal block"
  end
  local cmd = { "sh", "-lc", script, "_" }
  for _, v in ipairs(argv) do
    table.insert(cmd, v)
  end
  local req = {
    flavor = "com.superlogical.terminal.shell",
    label = label,
    options = {
      command = cmd,
      exit = {
        on_completion = true,
        quick_exit_threshold_ms = 0,
      },
    },
  }
  if ctx.session_id and ctx.session_id ~= "" then
    req.session_id = ctx.session_id
  end
  return rex.session.new_block(req)
end

local function trigger_fork(ctx, opts)
  opts = opts or {}
  local argv = { "--block", ctx.block_id }
  if ctx.session_id and ctx.session_id ~= "" then
    table.insert(argv, "--session")
    table.insert(argv, ctx.session_id)
  end
  if opts.split and opts.split ~= "" then
    table.insert(argv, "--split")
    table.insert(argv, opts.split)
  end
  if opts.worktree then
    table.insert(argv, "--worktree")
  end
  if opts.branch and opts.branch ~= "" then
    table.insert(argv, "--branch")
    table.insert(argv, opts.branch)
  end
  if opts.model and opts.model ~= "" then
    table.insert(argv, "--model")
    table.insert(argv, opts.model)
  end
  if opts.prompt and opts.prompt ~= "" then
    table.insert(argv, "--prompt")
    table.insert(argv, opts.prompt)
  end
  return spawn_session_helper(ctx, "rex-fork-helper", FORK_SH, argv)
end

rex.action{
  name = "session_fork_right",
  title = "Fork Agent Session Right",
  description = "Fork the active agy, claude, or codex session into a split on the right (plain split for an idle shell).",
  category = "Agents",
  keywords = "fork split branch agy claude codex right",
  args = {
    split = "string?",
    worktree = "boolean?",
    branch = "string?",
    model = "string?",
    prompt = "string?",
  },
  run = function(ctx, args)
    args = args or {}
    return trigger_fork(ctx, {
      split = args.split or "right",
      worktree = args.worktree == true,
      branch = args.branch,
      model = args.model,
      prompt = args.prompt,
    })
  end,
}

local function trigger_fork_parent(ctx)
  if not ctx or not ctx.block_id or ctx.block_id == "" then
    return nil, "no focused terminal block"
  end
  local argv = { "--block", ctx.block_id }
  if ctx.session_id and ctx.session_id ~= "" then
    table.insert(argv, "--session")
    table.insert(argv, ctx.session_id)
  end
  return spawn_session_helper(ctx, "rex-fork-parent-helper", FORK_PARENT_SH, argv)
end

rex.action{
  name = "session_fork_parent",
  title = "Jump to Parent Fork Pane",
  description = "Focus the source pane that the current forked agent session was forked from.",
  category = "Agents",
  keywords = "fork parent source jump focus",
  run = function(ctx)
    return trigger_fork_parent(ctx)
  end,
}

rex.action{
  name = "session_fork_menu",
  title = "Fork Agent Session (Options...)",
  description = "Choose placement, new git worktree, model override, or initial prompt when forking the active agent session.",
  category = "Agents",
  keywords = "fork menu options worktree model prompt agy claude codex",
  run = function(ctx)
    local choice = rex.ui.pick{
      title = "Fork Agent Session",
      items = {
        { id = "right", title = "Fork right", subtitle = "Split side by side in the same directory" },
        { id = "below", title = "Fork below", subtitle = "Split underneath in the same directory" },
        { id = "window", title = "Fork in new window", subtitle = "Open the forked session in a new tab" },
        { id = "wt_right", title = "Fork right in new git worktree", subtitle = "Branch from HEAD via wt/git worktree and preserve subdir" },
        { id = "wt_window", title = "Fork in new window + git worktree", subtitle = "Isolated worktree branch in a new tab" },
        { id = "prompt", title = "Fork right with prompt...", subtitle = "Open fork on the right and send an initial prompt" },
        { id = "model", title = "Fork right with model override...", subtitle = "Switch model on the forked session" },
        { id = "parent", title = "Jump to parent pane", subtitle = "Return focus to the session this pane was forked from" },
      },
    }
    if not choice then
      return nil
    end
    if choice == "right" or choice == "below" or choice == "window" then
      return trigger_fork(ctx, { split = choice })
    elseif choice == "wt_right" or choice == "wt_window" then
      local branch = rex.ui.input{
        title = "Worktree branch name (leave empty for auto)",
        placeholder = "fork-experiment",
      }
      if branch == nil then
        return nil
      end
      local split = (choice == "wt_window") and "window" or "right"
      return trigger_fork(ctx, { split = split, worktree = true, branch = branch })
    elseif choice == "prompt" then
      local prompt = rex.ui.input{
        title = "Initial prompt for forked session",
        placeholder = "Try an alternative approach...",
      }
      if not prompt or prompt == "" then
        return nil
      end
      return trigger_fork(ctx, { split = "right", prompt = prompt })
    elseif choice == "model" then
      local model = rex.ui.input{
        title = "Model override for forked session",
        placeholder = "e.g. opus, sonnet, gemini-4-neon-high",
      }
      if not model or model == "" then
        return nil
      end
      return trigger_fork(ctx, { split = "right", model = model })
    elseif choice == "parent" then
      return trigger_fork_parent(ctx)
    end
    return nil
  end,
}

-- Intuitive, conflict-free fork shortcuts (never hijack ctrl+f / cmd+f / cmd+d).
-- Universal tmux-prefix chords (work everywhere: macOS, Linux, SSH, iOS keyboard):
rex.bind("ctrl+a>f", "session_fork_right")
rex.bind("ctrl+a>shift+f", "session_fork_menu")
-- One-chord macOS aliases:
rex.bind("cmd+opt+f", "session_fork_right")
rex.bind("cmd+opt+shift+f", "session_fork_menu")
