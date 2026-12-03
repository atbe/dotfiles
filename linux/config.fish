
if not functions -q fundle; eval (curl -sfL https://git.io/fundle-install); end

fundle plugin 'tuvistavie/fish-ssh-agent'

fundle init

set -gx PATH "$HOME/.local/bin" $PATH
