#!/usr/bin/env bash
# Runs agy-fleet over real ssh against a simulated fleet: two Docker machines
# (arm64 and amd64, the second emulated if this machine is arm64) with sshd,
# tmux and the fake agy. Checks status, sessions, restart, login/finish across
# both machines, and slack/slack-finish relayed on the remote machine.
# Leaves nothing behind: own ssh config and key, containers removed on exit.
set -euo pipefail
cd "$(dirname "$0")/.."
sim=$(mktemp -d /tmp/agy-fleet-sim.XXXX)
names=(agy-fleet-sim-arm agy-fleet-sim-amd)
cleanup() { [ -n "${KEEP:-}" ] && { echo "kept: ${names[*]} (ssh -F $sim/ssh_config sim-arm)"; return; }; docker rm -f "${names[@]}" >/dev/null 2>&1 || true; rm -rf "$sim"; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
expect() { grep -qF -- "$2" <<<"$1" || { printf '%s\n' "$1" >&2; fail "expected: $2"; }; }

mkdir -p "$sim/bin"
CGO_ENABLED=0 go build -o "$sim/bin/agy-fleet" .
for a in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -o "$sim/bin/agy-fleet-linux-$a" .
    CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -o "$sim/agy-$a" ./testdata/fakeagy
done
ssh-keygen -q -t ed25519 -N '' -f "$sim/key"
printf '#!/bin/sh\nexec /usr/bin/ssh -F %s/ssh_config "$@"\n' "$sim" > "$sim/bin/ssh"
chmod +x "$sim/bin/ssh"
export PATH="$sim/bin:$PATH" AGY_FLEET_HOSTS="sim-arm sim-amd"

c1=11111111-1111-1111-1111-111111111111 c2=22222222-2222-2222-2222-222222222222
for i in 0 1; do
    name=${names[$i]} arch=$([ $i = 0 ] && echo arm64 || echo amd64) host=$([ $i = 0 ] && echo sim-arm || echo sim-amd)
    docker build -q --platform linux/$arch -t agy-fleet-sim:$arch sim >/dev/null
    docker run -d --name "$name" --platform linux/$arch -p 127.0.0.1::22 agy-fleet-sim:$arch >/dev/null
    docker cp -q "$sim/agy-$arch" "$name:/usr/local/bin/agy"
    docker cp -q "$sim/key.pub" "$name:/home/fleet/authorized_keys"
    docker exec "$name" sh -c 'mkdir -p ~fleet/.ssh && mv ~fleet/authorized_keys ~fleet/.ssh/ && chown -R fleet ~fleet/.ssh && chmod 700 ~fleet/.ssh'
    port=$(docker port "$name" 22 | head -1 | cut -d: -f2)
    printf 'Host %s\n  HostName 127.0.0.1\n  Port %s\n  User fleet\n  IdentityFile %s/key\n  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile %s/known_hosts\n  LogLevel ERROR\n' \
        "$host" "$port" "$sim" "$sim" >> "$sim/ssh_config"
    # An agy session as the pane itself and one inside a shell; an old account; Slack waiting.
    docker exec -u fleet -w /home/fleet -e HOME=/home/fleet "$name" sh -c "
        mkdir -p .gemini/antigravity-cli .config/antigravity .gemini/config
        echo '{\"id_token_email\":\"old@example.com\"}' > .gemini/antigravity-cli/antigravity-oauth-token
        printf uold > .config/antigravity/credential-user-scope
        echo '{\"uold/mcp-oauth:linear:x\": {\"token\": \"L\"}}' > .config/antigravity/plugin-secrets.json
        echo '{\"mcpServers\": {\"slack\": {\"args\": [\"-y\", \"mcp-remote@0.17.2\", \"https://mcp.slack.com/mcp\", \"3118\", \"--callback-path\", \"/callback\", \"--static-oauth-client-info\", \"{\\\\\"client_id\\\\\":\\\\\"123.456\\\\\"}\"]}}}' > .gemini/config/mcp_config.json
        tmux new-session -d -s work -x 200 -y 50 'exec agy --conversation=$c1'
        tmux split-window -t work 'exec sh'
        tmux send-keys -t work.1 'agy --conversation=$c2' Enter
        nohup agy --fake-slack-helper 3118 ok >/dev/null 2>&1 &"
done
for h in sim-arm sim-amd; do
    for i in $(seq 30); do ssh "$h" true 2>/dev/null && break; sleep 1; done
done
sleep 2

echo '--- status (ships each machine its own binary)'
out=$(agy-fleet status 2>&1); expect "$out" "[sim-arm] ok    account=old@example.com"; expect "$out" "[sim-amd] ok    account=old@example.com"; expect "$out" "== 2 ok, 0 need attention"
expect "$out" "sessions=2"
for i in 0 1; do
    arch=$([ $i = 0 ] && echo arm64 || echo amd64)
    want=$(sha256sum "$sim/bin/agy-fleet-linux-$arch" | cut -c1-16)
    have=$(docker exec "${names[$i]}" ls /home/fleet/.cache/agy-fleet/bin/)
    [ "$have" = "agy-fleet-$want" ] || fail "${names[$i]} cached $have, want agy-fleet-$want ($arch)"
done

echo '--- sessions'
out=$(agy-fleet sessions 2>&1); expect "$out" "== 4 ok, 0 need attention"

echo '--- restart -y'
out=$(agy-fleet restart -y 2>&1); expect "$out" "4 ok, 0 need attention"
out=$(agy-fleet sessions 2>&1); expect "$out" "$c1"; expect "$out" "$c2"; expect "$out" "== 4 ok"

echo '--- login (no terminal) + finish on both machines'
out=$(agy-fleet login </dev/null 2>&1); expect "$out" "1. sim-arm"; expect "$out" "2. sim-amd"; expect "$out" "agy-fleet finish 1=CODE"
out=$(agy-fleet finish 1=4/code-a 2=4/code-b 2>&1)
expect "$out" "[sim-arm] signed in as new@example.com"; expect "$out" "[sim-amd] signed in as new@example.com"
for n in "${names[@]}"; do
    s=$(docker exec "$n" cat /home/fleet/.config/antigravity/plugin-secrets.json)
    expect "$s" '"unew/mcp-oauth:linear:x"'
done
out=$(agy-fleet status 2>&1); expect "$out" "[sim-amd] ok    account=new@example.com"
out=$(agy-fleet sessions 2>&1); expect "$out" "== 4 ok"

echo '--- slack on sim-amd (relayed on the remote machine)'
out=$(AGY_FLEET_HOSTS=sim-amd agy-fleet slack sim-amd </dev/null 2>&1)
url=$(grep -o 'https://slack.com/[^ ]*' <<<"$out" | head -1) || fail "no slack url: $out"
state=$(sed -E 's/.*[?&]state=([^&]*).*/\1/' <<<"$url")
out=$(AGY_FLEET_HOSTS=sim-amd agy-fleet slack-finish sim-amd "http://localhost:3118/callback?code=1.2.abc&state=$state" 2>&1)
expect "$out" "Slack signed in"
docker exec agy-fleet-sim-amd sh -c 'ls /home/fleet/.mcp-auth/mcp-remote-v1/*_tokens.json' >/dev/null || fail "no Slack token on sim-amd"

echo '--- unreachable machine is reported, others still run'
out=$(AGY_FLEET_HOSTS="sim-arm nosuch" agy-fleet status 2>&1 || true); expect "$out" "[sim-arm] ok    account="; expect "$out" "[nosuch] ERROR could not reach nosuch"; expect "$out" "== 1 ok, 1 need attention"

echo "PASS: simulated fleet (arm64 + amd64 over ssh)"
