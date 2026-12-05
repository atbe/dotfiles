# dotfiles

Personal shell, editor, Git, tmux, fish, and k9s configuration for Linux and
macOS. Shared configuration lives in `global`; platform-specific files live
in `linux` and `mac`.

Run `./makesymlinks.sh` to link everything into `$HOME` (use `--dry-run` to
preview). The k9s config (mouse enabled, `NODE` column hidden, pods sorted by
age) lives in `global/k9s` and links to `~/.config/k9s`. The same run also
pins k9s to open on all namespaces for the current kube context; re-run
`global/k9s/lock-all-ns.sh` after connecting a new cluster (`--unlock` to
undo).

## agy-fleet

`agy-fleet/` is a small Go CLI for running many `agy` (Antigravity CLI)
sessions in tmux across machines: sign every machine in to a new Google
account, finish Slack MCP sign-ins over SSH, check plugins, and restart
sessions back onto their own conversations. `./makesymlinks.sh` builds it into
`~/.local/bin` when Go is installed. Run `agy-fleet --help`.

Machines come from `$AGY_FLEET_HOSTS` or `~/.config/agy-fleet/hosts` (one ssh
host per line, `local` for this machine); host names stay out of this repo.
`cd agy-fleet && go test ./...` runs it end to end against real tmux and checks
the recorded traces against TLA+ models with
[everystate](https://github.com/mattzcarey/everystate); see
`agy-fleet/spec/README.md`. `agy-fleet/sim/run.sh` runs it over real ssh
against a simulated two-machine fleet (arm64 and amd64) in Docker.

## Linux

From this checkout, run:

```sh
./linux/setup.sh
```

The bootstrap installs the packages used by the Linux configuration, creates
the home-directory symlinks (backing up conflicting files), and initializes
the zsh, tmux, Vim/Neovim, and fish plugin managers. It is safe to re-run.

## macOS

Install Homebrew first, then install the declared packages and extensions:

```sh
brew bundle --file=brew/Brewfile
./makesymlinks.sh
```
