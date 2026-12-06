autoload -Uz compinit
# Homebrew completions may be group-writable on shared-admin installations.
(( $+functions[compdef] )) || compinit -i
