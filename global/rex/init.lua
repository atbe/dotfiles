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
