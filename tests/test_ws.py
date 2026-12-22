#!/usr/bin/env python3
"""Unit and real-git/real-wt integration tests for ws-core, ws-bootstrap, and ws.sh."""

from __future__ import annotations

import concurrent.futures
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DOTFILES_DIR = Path(__file__).resolve().parent.parent
WS_CORE_PATH = DOTFILES_DIR / "scripts" / "ws-core"
WS_BOOTSTRAP_PATH = DOTFILES_DIR / "scripts" / "ws-bootstrap"
WT_SPAWN_PATH = DOTFILES_DIR / "scripts" / "wt-spawn"
WS_SH_PATH = DOTFILES_DIR / "global" / "ws" / "ws.sh"
WS_FISH_PATH = DOTFILES_DIR / "global" / "ws" / "ws.fish"
WT_CONFIG_PATH = DOTFILES_DIR / "global" / "worktrunk" / "config.toml"


def load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


ws_core = load_script_module("ws_core", WS_CORE_PATH)
ws_bootstrap = load_script_module("ws_bootstrap", WS_BOOTSTRAP_PATH)


class PureLogicTests(unittest.TestCase):
    def test_parse_remote_identity_preserves_host_and_slug(self) -> None:
        self.assertEqual(
            ws_core.parse_remote_identity("git@github.com:org-one/my-repo.git"),
            ("github.com/org-one/my-repo", "org-one/my-repo"),
        )
        self.assertEqual(
            ws_core.parse_remote_identity("https://gitlab.example.com/Org-One/My-Repo.git"),
            ("gitlab.example.com/org-one/my-repo", "org-one/my-repo"),
        )
        self.assertEqual(ws_core.parse_remote_identity(""), ("", ""))

    def test_next_slot_name_reuses_lowest_gap(self) -> None:
        self.assertEqual(ws_core.next_slot_name([], []), "ws-1")
        self.assertEqual(ws_core.next_slot_name(["main", "ws-1"], []), "ws-2")
        self.assertEqual(ws_core.next_slot_name(["ws-1", "ws-3"], ["ws-2"]), "ws-4")
        self.assertEqual(ws_core.next_slot_name(["ws-2", "ws-3"], []), "ws-1")

    def test_parse_open_args_flags_and_passthrough(self) -> None:
        parsed = ws_core.parse_open_args(["myrepo", "fix-bug", "--claude", "--", "-p", "hello world"])
        self.assertEqual(parsed["positionals"], ["myrepo", "fix-bug"])
        self.assertEqual(parsed["exec_cmd"], "claude")
        self.assertEqual(parsed["exec_args"], ["-p", "hello world"])

        parsed2 = ws_core.parse_open_args(["myrepo", "-a", "-b", "main", "--no-hooks", "--force-cap"])
        self.assertEqual(parsed2["exec_cmd"], "agy")
        self.assertEqual(parsed2["base_ref"], "main")
        self.assertTrue(parsed2["no_hooks"])
        self.assertTrue(parsed2["force_cap"])

    def test_resolve_repo_query_rejects_ambiguous_names_and_checks_host(self) -> None:
        r_top = ws_core.RepoInfo("app", Path("/tmp/code/app"), "github.com/org/app", "org/app")
        r_nested = ws_core.RepoInfo("app", Path("/tmp/code/team/app"), "github.com/org/app", "org/app")
        r_gh = ws_core.RepoInfo("svc", Path("/tmp/code/svc"), "github.com/acme/svc", "acme/svc")
        repos = [r_top, r_nested, r_gh]

        # Ambiguous duplicate basename fails loudly with disambiguation hints.
        with self.assertRaises(ValueError) as ctx:
            ws_core.resolve_repo_query("app", repos)
        self.assertIn("team/app", str(ctx.exception))

        # Subpath disambiguates cleanly.
        got, clone_spec = ws_core.resolve_repo_query("team/app", repos)
        self.assertEqual(got, r_nested)
        self.assertIsNone(clone_spec)

        # Remote URL matches host strictly (gitlab != github).
        got_gh, _ = ws_core.resolve_repo_query("https://github.com/acme/svc.git", repos)
        self.assertEqual(got_gh, r_gh)
        got_gl, spec_gl = ws_core.resolve_repo_query("https://gitlab.example.com/acme/svc.git", repos)
        self.assertIsNone(got_gl)
        self.assertEqual(spec_gl, "https://gitlab.example.com/acme/svc.git")

    def test_resolve_repo_target_supports_repo_subdir_shorthand(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mono = root / "org" / "mono"
            (mono / "app" / "web").mkdir(parents=True)
            subprocess.run(["git", "-C", str(mono), "init", "-b", "main"], check=True, capture_output=True)
            repos = [ws_core.RepoInfo("mono", mono.resolve(), "github.com/acme/mono", "acme/mono")]

            # `<repo>/<subdir>` and nested `<repo>/<subdir>/<nested>` resolve to repo + implied subdir.
            got, spec, sub = ws_core.resolve_repo_target("mono/app", repos)
            self.assertEqual(got, repos[0])
            self.assertIsNone(spec)
            self.assertEqual(sub, "app")

            got2, spec2, sub2 = ws_core.resolve_repo_target("mono/app/web", repos)
            self.assertEqual(got2, repos[0])
            self.assertIsNone(spec2)
            self.assertEqual(sub2, "app/web")

            # `<parent>/<repo>/<subdir>` also resolves cleanly.
            got3, spec3, sub3 = ws_core.resolve_repo_target("org/mono/app", repos)
            self.assertEqual(got3, repos[0])
            self.assertIsNone(spec3)
            self.assertEqual(sub3, "app")

            # Absolute path inside repo preserves relative subdir.
            got4, spec4, sub4 = ws_core.resolve_repo_target(str(mono / "app"), repos)
            self.assertIsNotNone(got4)
            assert got4 is not None
            self.assertEqual(got4.path, mono.resolve())
            self.assertIsNone(spec4)
            self.assertEqual(sub4, "app")

            # Uncloned `owner/repo` still returns clone_spec without false subdir match.
            got5, spec5, sub5 = ws_core.resolve_repo_target("someone/other-repo", repos)
            self.assertIsNone(got5)
            self.assertEqual(spec5, "someone/other-repo")
            self.assertIsNone(sub5)

            # Known local repo + missing/branch-only subdir resolves to local repo
            # (never falls through to cloning `github.com/mono/branch-only`).
            got6, spec6, sub6 = ws_core.resolve_repo_target("mono/branch-only", repos)
            self.assertEqual(got6, repos[0])
            self.assertIsNone(spec6)
            self.assertEqual(sub6, "branch-only")

            # Reject NUL bytes and option-like explicit labels.
            with self.assertRaises(ValueError):
                ws_core.validate_prompt_text("bad\x00prompt")
            with self.assertRaises(ValueError):
                ws_core.sanitize_window_label("-flag", strict=True)
            self.assertEqual(ws_core.default_window_label("-repo", "br"), "repo:br")

    def test_spawn_agent_detection_argv_env_strip_and_mux_commands(self) -> None:
        self.assertEqual(ws_core.detect_calling_agent({"ANTIGRAVITY_AGENT": "1"}), "agy")
        self.assertEqual(ws_core.detect_calling_agent({"CLAUDECODE": "1"}), "claude")
        self.assertEqual(ws_core.detect_calling_agent({"CODEX_THREAD_ID": "abc"}), "codex")
        self.assertIsNone(ws_core.detect_calling_agent({}))

        self.assertEqual(
            ws_core.resolve_spawn_agent(None, env={"ANTIGRAVITY_CONVERSATION_ID": "id-1"}),
            "agy",
        )
        self.assertEqual(
            ws_core.resolve_spawn_agent("claude", env={"ANTIGRAVITY_AGENT": "1"}),
            "claude",
        )

        # Prompt argv protects leading '-' prompts across all 3 harnesses.
        self.assertEqual(
            ws_core.build_agent_argv("agy", ["--model", "m"], "- fix bug"),
            ["agy", "--model", "m", "--prompt-interactive=- fix bug"],
        )
        self.assertEqual(
            ws_core.build_agent_argv("claude", [], "- fix bug"),
            ["claude", "--", "- fix bug"],
        )
        self.assertEqual(
            ws_core.build_agent_argv("codex", ["-m", "x"], "- fix bug"),
            ["codex", "-m", "x", "--", "- fix bug"],
        )
        with self.assertRaises(ValueError):
            ws_core.build_agent_argv("nvim", [], "prompt")
        with self.assertRaises(ValueError):
            ws_core.build_agent_argv("agy", ["-i", "a"], "b")

        # Nested harness session vars are stripped while user CLI settings stay intact.
        stripped = ws_core.strip_nested_harness_env({
            "CLAUDECODE": "1",
            "ANTIGRAVITY_AGENT": "1",
            "ANTIGRAVITY_CONVERSATION_ID": "abc",
            "CODEX_THREAD_ID": "t1",
            "AGY_CLI_AUTO_COMPACT_OVERRIDE": "250000",
            "CLAUDE_CODE_AUTO_COMPACT_WINDOW": "250000",
            "PATH": "/usr/bin",
        })
        self.assertNotIn("CLAUDECODE", stripped)
        self.assertNotIn("ANTIGRAVITY_AGENT", stripped)
        self.assertNotIn("ANTIGRAVITY_CONVERSATION_ID", stripped)
        self.assertNotIn("CODEX_THREAD_ID", stripped)
        self.assertEqual(stripped["AGY_CLI_AUTO_COMPACT_OVERRIDE"], "250000")
        self.assertEqual(stripped["CLAUDE_CODE_AUTO_COMPACT_WINDOW"], "250000")

        # Multiplexer detection precedence: rex > tmux > zellij > here (TTY).
        fake_which = lambda name: f"/usr/bin/{name}"
        self.assertEqual(ws_core.detect_mux("auto", {"REX_BLOCK": "b1", "TMUX": "t1"}, fake_which), "rex")
        self.assertEqual(ws_core.detect_mux("auto", {"TMUX": "t1"}, fake_which), "tmux")
        self.assertEqual(ws_core.detect_mux("auto", {"ZELLIJ": "z1"}, fake_which), "zellij")
        self.assertEqual(ws_core.detect_mux("auto", {}, fake_which, is_tty=True), "here")
        with self.assertRaises(RuntimeError):
            ws_core.detect_mux("auto", {}, fake_which, is_tty=False)

        # Rex and tmux command builders anchor cwd cleanly.
        rex_cmd = ws_core.build_mux_command(
            "rex",
            "demo:feat",
            Path("/tmp/wt/app"),
            ["/bin/ws-core", "__launch"],
            focus=False,
            user_shell="/usr/bin/zsh",
            which_fn=fake_which,
        )
        self.assertEqual(
            rex_cmd,
            [
                "/usr/bin/rex",
                "window",
                "new",
                "demo:feat",
                "-c",
                "/tmp/wt/app",
                "--shell",
                "zsh",
                "--interactive",
                "--focus=false",
                "--json",
                "--",
                "/bin/ws-core",
                "__launch",
            ],
        )

        tmux_cmd = ws_core.build_mux_command(
            "tmux",
            "demo:feat#1;evil",
            Path("/tmp/wt/#(id)/app"),
            ["/bin/ws-core", "__launch", "--spec-file", "/tmp/ws-launch-123.json"],
            focus=False,
            user_shell="/usr/bin/zsh",
            which_fn=fake_which,
        )
        # Must NOT pass git-controlled landing path to `tmux -c` (prevents format expansion).
        self.assertNotIn("-c", tmux_cmd)
        self.assertEqual(
            tmux_cmd[:8],
            [
                "/usr/bin/tmux",
                "new-window",
                "-d",
                "-P",
                "-F",
                "#{window_id}\t#{pane_id}",
                "-n",
                "demo:feat1:evil",
            ],
        )

        zellij_cmd = ws_core.build_mux_command(
            "zellij",
            "demo:feat",
            Path("/tmp/wt/app"),
            ["/bin/ws-core", "__launch", "--spec-file", "/tmp/ws-launch-123.json"],
            focus=True,
            user_shell="/usr/bin/zsh",
            keep_shell=False,
            which_fn=fake_which,
        )
        self.assertIn("--close-on-exit", zellij_cmd)

        # Native-shell mode (for subhop reload compatibility): Rex & tmux launch a native
        # interactive login shell with WS_LAUNCH_SPEC and zero wrapper commands.
        rex_native = ws_core.build_mux_command(
            "rex",
            "demo:feat",
            Path("/tmp/wt/app"),
            ["/bin/ws-core", "__launch", "--spec-file", "/tmp/ws-launch-123.json"],
            focus=False,
            user_shell="/usr/bin/zsh",
            keep_shell=True,
            native_shell_spec=Path("/tmp/ws-launch-123.json"),
            which_fn=fake_which,
        )
        self.assertEqual(
            rex_native,
            [
                "/usr/bin/rex",
                "window",
                "new",
                "demo:feat",
                "-c",
                "/tmp/wt/app",
                "--focus=false",
                "--env",
                "WS_LAUNCH_SPEC=/tmp/ws-launch-123.json",
                "--json",
            ],
        )
        self.assertNotIn("--", rex_native)

        tmux_native = ws_core.build_mux_command(
            "tmux",
            "demo:feat#1;evil",
            Path("/tmp/wt/#(id)/app"),
            ["/bin/ws-core", "__launch", "--spec-file", "/tmp/ws-launch-123.json"],
            focus=False,
            user_shell="/usr/bin/zsh",
            keep_shell=True,
            native_shell_spec=Path("/tmp/ws-launch-123.json"),
            which_fn=fake_which,
        )
        self.assertNotIn("-c", tmux_native)
        self.assertEqual(tmux_native[-2:], ["-e", "WS_LAUNCH_SPEC=/tmp/ws-launch-123.json"])

    def test_launch_spec_security_and_shell_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Shell detection checks ws.sh hook + rc wiring.
            fake_home = root / "home"
            xdg = fake_home / ".config"
            (xdg / "ws").mkdir(parents=True)
            self.assertFalse(ws_core.shell_supports_ws_launch_spec("/usr/bin/zsh", home_dir=fake_home, xdg_config_home=str(xdg), zdotdir=str(fake_home)))
            (xdg / "ws" / "ws.sh").write_text("_ws_run_launch_spec() { :; }\n", encoding="utf-8")
            (fake_home / ".zshrc").write_text('source "$HOME/.config/ws/ws.sh"\n', encoding="utf-8")
            self.assertTrue(ws_core.shell_supports_ws_launch_spec("/usr/bin/zsh", home_dir=fake_home, xdg_config_home=str(xdg), zdotdir=str(fake_home)))
            self.assertFalse(ws_core.shell_supports_ws_launch_spec("/usr/bin/bash", home_dir=fake_home, xdg_config_home=str(xdg), zdotdir=str(fake_home)))
            (fake_home / ".bashrc").write_text('source "$HOME/.config/ws/ws.sh"\n', encoding="utf-8")
            self.assertTrue(ws_core.shell_supports_ws_launch_spec("/usr/bin/bash", home_dir=fake_home, xdg_config_home=str(xdg), zdotdir=str(fake_home)))

            # read_and_unlink_launch_spec rejects symlinks and world-readable specs.
            target = root / "real.json"
            target.write_text('{"agent":"agy","cwd":"/tmp"}', encoding="utf-8")
            target.chmod(0o644)
            with self.assertRaises(ValueError):
                ws_core.read_and_unlink_launch_spec(str(target))
            self.assertTrue(target.exists(), "must not unlink rejected spec")

            target.chmod(0o600)
            link = root / "link.json"
            os.symlink(target, link)
            with self.assertRaises(RuntimeError):
                ws_core.read_and_unlink_launch_spec(str(link))
            self.assertTrue(target.exists())

            # Valid 0600 regular file is read and unlinked.
            parsed = ws_core.read_and_unlink_launch_spec(str(target))
            self.assertEqual(parsed["agent"], "agy")
            self.assertFalse(target.exists())

            # format_launch_eval_script quotes multiline/special prompts safely.
            script = ws_core.format_launch_eval_script(
                {
                    "agent": "agy",
                    "cwd": str(root),
                    "extra_args": ["--effort", "low"],
                    "prompt": "- Line 1\nKeep 'quotes' and $HOME literal",
                },
                shell="posix",
            )
            self.assertIn("unset ", script)
            self.assertIn("ANTIGRAVITY_AGENT", script)
            self.assertIn("builtin cd -- ", script)
            self.assertIn("agy --effort low ", script)
            self.assertIn("$HOME", script)


class BootstrapTests(unittest.TestCase):
    def test_copy_env_files_requires_gitignored_and_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            dst = Path(tmp) / "dst"
            (src / "apps" / "api").mkdir(parents=True)
            (src / "node_modules" / "pkg").mkdir(parents=True)
            (dst / "apps" / "api").mkdir(parents=True)
            (dst / "node_modules" / "pkg").mkdir(parents=True)

            # Initialize dst as a real git repo where .env and .dev.vars are ignored,
            # but .integration.env is NOT ignored.
            subprocess.run(["git", "-C", str(dst), "init"], check=True, capture_output=True)
            (dst / ".gitignore").write_text(".env\n.dev.vars\n", encoding="utf-8")

            (src / ".env").write_text("ROOT=1\n", encoding="utf-8")
            (src / ".integration.env").write_text("NOT_IGNORED=1\n", encoding="utf-8")
            (src / "apps" / "api" / ".dev.vars").write_text("SECRET=abc\n", encoding="utf-8")
            (src / "apps" / "api" / ".env").write_text("NEW=1\n", encoding="utf-8")
            (dst / "apps" / "api" / ".env").write_text("KEEP=1\n", encoding="utf-8")
            (src / "node_modules" / "pkg" / ".env").write_text("NOPE=1\n", encoding="utf-8")

            # Symlink escape in dst must be rejected.
            outside = Path(tmp) / "outside"
            outside.mkdir()
            os.symlink(outside, dst / "linked_dir")
            (src / "linked_dir").mkdir()
            (src / "linked_dir" / ".env").write_text("ESCAPE=1\n", encoding="utf-8")

            copied = ws_bootstrap.copy_env_files(src, dst)
            self.assertEqual(copied, 2)
            self.assertEqual((dst / ".env").read_text(encoding="utf-8"), "ROOT=1\n")
            self.assertEqual((dst / "apps" / "api" / ".dev.vars").read_text(encoding="utf-8"), "SECRET=abc\n")
            self.assertEqual((dst / "apps" / "api" / ".env").read_text(encoding="utf-8"), "KEEP=1\n")
            self.assertFalse((dst / ".integration.env").exists())
            self.assertFalse((dst / "node_modules" / "pkg" / ".env").exists())
            self.assertFalse((outside / ".env").exists())

    def test_bootstrap_skips_when_git_marker_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            dst = Path(tmp) / "deleted-wt"
            src.mkdir()
            dst.mkdir()
            (src / ".env").write_text("SECRET=1\n", encoding="utf-8")
            self.assertEqual(ws_bootstrap.copy_env_files(src, dst), 0)
            self.assertEqual(ws_bootstrap.warm_deps(dst), 0)

    def test_copy_env_files_resolves_canonical_primary_from_linked_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            primary = root / "repo"
            primary.mkdir()
            subprocess.run(["git", "-C", str(primary), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(primary), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(primary), "config", "user.name", "T"], check=True)
            (primary / ".gitignore").write_text(".env\n.dev.vars\n", encoding="utf-8")
            (primary / "apps").mkdir()
            (primary / "apps" / "README.md").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(primary), "add", "."], check=True)
            subprocess.run(["git", "-C", str(primary), "commit", "-m", "init"], check=True, capture_output=True)
            (primary / ".env").write_text("PRIMARY_SECRET=1\n", encoding="utf-8")
            (primary / "apps" / ".dev.vars").write_text("APP_SECRET=2\n", encoding="utf-8")

            linked_a = root / "wt-a"
            linked_b = root / "wt-b"
            subprocess.run(["git", "-C", str(primary), "worktree", "add", "-b", "br-a", str(linked_a)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(primary), "worktree", "add", "-b", "br-b", str(linked_b)], check=True, capture_output=True)

            # Even if Worktrunk passes linked_a (which has 0 env files) as src_root,
            # copy_env_files resolves primary via git-common-dir and copies both files.
            copied = ws_bootstrap.copy_env_files(linked_a, linked_b)
            self.assertEqual(copied, 2)
            self.assertEqual((linked_b / ".env").read_text(encoding="utf-8"), "PRIMARY_SECRET=1\n")
            self.assertEqual((linked_b / "apps" / ".dev.vars").read_text(encoding="utf-8"), "APP_SECRET=2\n")

    def test_bootstrap_stop_kills_inflight_deps_and_env_clears_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            cache_dir = root / "bun-cache"
            cache_dir.mkdir()
            src = root / "src"
            dst = root / "demo.wt" / "ws-1"
            src.mkdir()
            (dst / "app").mkdir(parents=True)
            (dst / ".git").write_text("gitdir: /dev/null\n", encoding="utf-8")
            (dst / "app" / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
            (dst / "app" / "bun.lock").write_text("# lock\n", encoding="utf-8")

            started_marker = root / "bun-started"
            finished_marker = root / "bun-finished"
            fake_bun = fake_bin / "bun"
            fake_bun.write_text(
                "#!/usr/bin/env bash\n"
                "set -e\n"
                f"echo $$ > {str(started_marker)!r}\n"
                "sleep 10\n"
                "mkdir -p node_modules/.bun\n"
                f"touch {str(finished_marker)!r}\n",
                encoding="utf-8",
            )
            fake_bun.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            env["WS_BOOTSTRAP_STATE_DIR"] = str(state_dir)
            env["BUN_INSTALL_CACHE_DIR"] = str(cache_dir)
            env["WS_MIN_FREE_GB"] = "0"
            env["WS_MIN_FREE_INODES"] = "0"

            # 1. Start background `ws-bootstrap deps` and wait for fake bun to begin.
            deps_proc = subprocess.Popen(
                [sys.executable, str(WS_BOOTSTRAP_PATH), "deps", str(dst)],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            import time as _time
            deadline = _time.monotonic() + 5.0
            while not started_marker.exists() and _time.monotonic() < deadline:
                _time.sleep(0.05)
            self.assertTrue(started_marker.exists(), "fake bun never started")
            bun_pid = int(started_marker.read_text(encoding="utf-8").strip())

            # 2. `ws-bootstrap stop` must synchronously terminate both deps and bun.
            res_stop = subprocess.run(
                [sys.executable, str(WS_BOOTSTRAP_PATH), "stop", str(dst)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_stop.returncode, 0, msg=res_stop.stderr)
            deps_proc.wait(timeout=3)
            self.assertFalse(finished_marker.exists(), "bun should have been terminated before finishing")
            with self.assertRaises(ProcessLookupError):
                os.kill(bun_pid, 0)

            # 3. A delayed `ws-bootstrap deps` after `stop` must see the cancel marker and do nothing.
            started_marker.unlink()
            res_late = subprocess.run(
                [sys.executable, str(WS_BOOTSTRAP_PATH), "deps", str(dst)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_late.returncode, 0, msg=res_late.stderr)
            self.assertFalse(started_marker.exists(), "delayed deps must respect stop cancel marker")

            # 4. Recreating a fresh worktree at the same path (new inode generation)
            # warms deps even if `env` never ran, because cancel is generation-scoped.
            shutil.rmtree(dst)
            (dst / "app").mkdir(parents=True)
            (dst / ".git").write_text("gitdir: /dev/null\n", encoding="utf-8")
            (dst / "app" / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
            (dst / "app" / "bun.lock").write_text("# lock\n", encoding="utf-8")
            fake_bun.write_text(
                "#!/usr/bin/env bash\n"
                "set -e\n"
                "mkdir -p node_modules/.bun\n"
                f"touch {str(finished_marker)!r}\n",
                encoding="utf-8",
            )
            res_reuse = subprocess.run(
                [sys.executable, str(WS_BOOTSTRAP_PATH), "deps", str(dst)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_reuse.returncode, 0, msg=res_reuse.stderr)
            self.assertTrue(finished_marker.exists(), "reused slot with new inode generation should warm deps")

    def test_bootstrap_stop_escalates_sigkill_for_term_ignoring_descendant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            cache_dir = root / "bun-cache"
            cache_dir.mkdir()
            dst = root / "demo.wt" / "ws-term"
            (dst / "app").mkdir(parents=True)
            (dst / ".git").write_text("gitdir: /dev/null\n", encoding="utf-8")
            (dst / "app" / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
            (dst / "app" / "bun.lock").write_text("# lock\n", encoding="utf-8")

            child_pid_file = root / "descendant.pid"
            fake_bun = fake_bin / "bun"
            # Leader spawns a child that ignores SIGTERM, then waits.
            fake_bun.write_text(
                "#!/usr/bin/env bash\n"
                'python3 - "$CHILD_PID_FILE" <<\'PY\' &\n'
                "import os, signal, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "with open(sys.argv[1], 'w') as fh:\n"
                "    fh.write(str(os.getpid()))\n"
                "time.sleep(30)\n"
                "PY\n"
                "wait\n",
                encoding="utf-8",
            )
            fake_bun.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            env["WS_BOOTSTRAP_STATE_DIR"] = str(state_dir)
            env["BUN_INSTALL_CACHE_DIR"] = str(cache_dir)
            env["CHILD_PID_FILE"] = str(child_pid_file)
            env["WS_MIN_FREE_GB"] = "0"
            env["WS_MIN_FREE_INODES"] = "0"

            deps_proc = subprocess.Popen(
                [sys.executable, str(WS_BOOTSTRAP_PATH), "deps", str(dst)],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            import time as _time
            deadline = _time.monotonic() + 5.0
            while (not child_pid_file.exists() or not child_pid_file.read_text(encoding="utf-8").strip()) and _time.monotonic() < deadline:
                _time.sleep(0.05)
            self.assertTrue(child_pid_file.exists(), "descendant process never started")
            desc_pid = int(child_pid_file.read_text(encoding="utf-8").strip())

            res_stop = subprocess.run(
                [sys.executable, str(WS_BOOTSTRAP_PATH), "stop", str(dst)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_stop.returncode, 0, msg=res_stop.stderr)
            deps_proc.wait(timeout=3)
            with self.assertRaises(ProcessLookupError):
                os.kill(desc_pid, 0)

    def test_bootstrap_rejects_fifo_and_stale_pid_without_killing_unrelated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            dst = root / "demo.wt" / "ws-safe"
            dst.mkdir(parents=True)
            (dst / ".git").write_text("gitdir: /dev/null\n", encoding="utf-8")

            # Spawn an unrelated process and write its PID with a bogus start token into pid file.
            unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                old_override = os.environ.get("WS_BOOTSTRAP_STATE_DIR")
                os.environ["WS_BOOTSTRAP_STATE_DIR"] = str(state_dir)
                try:
                    _, pid_path, cancel_path = ws_bootstrap._state_paths(dst)
                    ident = ws_bootstrap._identity_token(ws_bootstrap._worktree_identity(dst))
                    pid_path.write_text(f"{ident}\t{unrelated.pid}\tlinux:0\t{unrelated.pid}\tlinux:0\n", encoding="utf-8")
                    # Place a FIFO at cancel_path to verify stop does not hang on FIFOs.
                    os.mkfifo(cancel_path)
                    self.assertEqual(ws_bootstrap.stop_deps(dst, grace_sec=0.5), 0)
                finally:
                    if old_override is None:
                        os.environ.pop("WS_BOOTSTRAP_STATE_DIR", None)
                    else:
                        os.environ["WS_BOOTSTRAP_STATE_DIR"] = old_override
                # Unrelated process must still be alive.
                self.assertIsNone(unrelated.poll())
            finally:
                unrelated.terminate()
                unrelated.wait(timeout=3)

    def test_bootstrap_aborts_and_scrubs_partial_node_modules_if_git_vanishes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            cache_dir = root / "bun-cache"
            cache_dir.mkdir()
            dst = root / "demo.wt" / "ws-1"
            (dst / "app").mkdir(parents=True)
            (dst / ".git").write_text("gitdir: /dev/null\n", encoding="utf-8")
            (dst / "app" / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
            (dst / "app" / "bun.lock").write_text("# lock\n", encoding="utf-8")

            started_marker = root / "bun-started"
            fake_bun = fake_bin / "bun"
            fake_bun.write_text(
                "#!/usr/bin/env bash\n"
                "set -e\n"
                "mkdir -p node_modules/.bun/pkg\n"
                f"touch {str(started_marker)!r}\n"
                "sleep 10\n",
                encoding="utf-8",
            )
            fake_bun.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            env["WS_BOOTSTRAP_STATE_DIR"] = str(state_dir)
            env["BUN_INSTALL_CACHE_DIR"] = str(cache_dir)
            env["WS_MIN_FREE_GB"] = "0"
            env["WS_MIN_FREE_INODES"] = "0"

            deps_proc = subprocess.Popen(
                [sys.executable, str(WS_BOOTSTRAP_PATH), "deps", str(dst)],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            import time as _time
            deadline = _time.monotonic() + 5.0
            while not started_marker.exists() and _time.monotonic() < deadline:
                _time.sleep(0.05)
            self.assertTrue(started_marker.exists())

            # Simulate `wt remove --no-hooks` deleting `.git` and files except partial node_modules.
            (dst / ".git").unlink()
            (dst / "app" / "package.json").unlink()
            (dst / "app" / "bun.lock").unlink()

            deps_proc.wait(timeout=5)
            self.assertFalse(dst.exists(), "ws-bootstrap must scrub partial node_modules and empty orphan dir")


@unittest.skipUnless(shutil.which("wt"), "wt binary not installed")
class EndToEndIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ws-e2e-"))
        self.roots_dir = self.tmp / "code"
        self.repo = self.roots_dir / "my demo"  # intentional space in path
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir(parents=True)
        os.symlink(WS_CORE_PATH, self.bin_dir / "ws-core")
        os.symlink(WS_CORE_PATH, self.bin_dir / "ws")
        os.symlink(WS_BOOTSTRAP_PATH, self.bin_dir / "ws-bootstrap")

        remote = self.tmp / "demo-remote.git"
        subprocess.run(["git", "init", "--bare", "-b", "development", str(remote)], check=True, capture_output=True)
        self.repo.mkdir(parents=True)
        subprocess.run(["git", "-C", str(self.repo), "init", "-b", "development"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "test@example.com"], check=True)
        (self.repo / ".gitignore").write_text(".env\n.dev.vars\ndist/\n", encoding="utf-8")
        (self.repo / "apps" / "api").mkdir(parents=True)
        (self.repo / "apps" / "api" / "index.txt").write_text("hello\n", encoding="utf-8")
        (self.repo / ".env").write_text("API_KEY=demo\n", encoding="utf-8")
        (self.repo / "apps" / "api" / ".dev.vars").write_text("DEV_VAR=42\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-m", "init"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "remote", "add", "origin", str(remote)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "push", "-u", "origin", "development"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.repo), "remote", "set-head", "origin", "development"], check=True)

        self.env = os.environ.copy()
        self.env["PATH"] = f"{self.bin_dir}:{self.env['PATH']}"
        self.env["WS_ROOTS"] = str(self.roots_dir)
        self.env["WS_SKIP_DEPS"] = "1"
        self.env["WS_MIN_FREE_GB"] = "0"
        self.env["WS_MIN_FREE_INODES"] = "0"
        self.env["WS_BOOTSTRAP_STATE_DIR"] = str(self.tmp / "ws-bootstrap-state")
        self.env["WORKTRUNK_CONFIG_PATH"] = str(WT_CONFIG_PATH)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_shell_ws(
        self,
        shell: str,
        snippet: str,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = self.env.copy()
        if extra_env:
            env.update(extra_env)
        script = f'source "{WS_SH_PATH}"\n{snippet}\n'
        return subprocess.run(
            [shell, "-c", script],
            cwd=cwd or self.tmp,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_space_in_path_env_copy_no_cd_exec_and_empty_arg(self) -> None:
        # 1. Spin up slot 1 in a repo whose path has spaces; verify env copy succeeds!
        r1 = self.run_shell_ws("bash", 'ws "my demo" && pwd')
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        slot1 = Path(r1.stdout.strip().splitlines()[-1]).resolve()
        self.assertEqual(slot1, (self.roots_dir / "my demo.wt" / "ws-1").resolve())
        self.assertEqual((slot1 / ".env").read_text(encoding="utf-8"), "API_KEY=demo\n")
        self.assertEqual((slot1 / "apps" / "api" / ".dev.vars").read_text(encoding="utf-8"), "DEV_VAR=42\n")

        # 2. --no-cd -x runs inside target worktree while parent shell stays in self.tmp,
        # and trailing empty argument "" is preserved losslessly.
        r2 = self.run_shell_ws(
            "bash",
            'ws "my demo" ws-1 --no-cd -x python3 -- -c "import os,sys; print(os.getcwd()); print(repr(sys.argv[1:]))" "a" "" && echo "PARENT=$PWD"',
        )
        self.assertEqual(r2.returncode, 0, msg=r2.stderr)
        lines = r2.stdout.strip().splitlines()
        self.assertEqual(Path(lines[-3]).resolve(), slot1)
        self.assertEqual(lines[-2], "['a', '']")
        self.assertEqual(lines[-1], f"PARENT={self.tmp.resolve()}")

    def test_named_rm_moves_caller_out_and_separates_f_from_D(self) -> None:
        r1 = self.run_shell_ws("bash", 'ws "my demo" unmerged-feat && pwd')
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        wt_path = Path(r1.stdout.strip().splitlines()[-1]).resolve()

        # Make a unique unpushed commit + a dirty untracked file.
        (wt_path / "committed.txt").write_text("keep me\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(wt_path), "add", "committed.txt"], check=True)
        subprocess.run(["git", "-C", str(wt_path), "commit", "-m", "unpushed"], check=True, capture_output=True)
        (wt_path / "dirty.txt").write_text("dirty\n", encoding="utf-8")

        # Named `ws rm unmerged-feat -f` from INSIDE the worktree moves caller out
        # to canonical repo and keeps the unmerged branch intact (since -D not passed).
        r_rm = self.run_shell_ws("bash", "ws rm unmerged-feat -f && pwd", cwd=wt_path)
        self.assertEqual(r_rm.returncode, 0, msg=r_rm.stderr)
        self.assertEqual(Path(r_rm.stdout.strip().splitlines()[-1]).resolve(), self.repo.resolve())
        self.assertFalse(wt_path.exists())
        branches = ws_core.repo_local_branches(self.repo)
        self.assertIn("unmerged-feat", branches)

    def test_concurrent_slot_allocation_is_atomic(self) -> None:
        def spawn_one(_: int) -> tuple[int, str, str]:
            res = subprocess.run(
                [str(self.bin_dir / "ws"), "my demo", "--no-cd"],
                cwd=self.tmp,
                env=self.env,
                capture_output=True,
                text=True,
                check=False,
            )
            return (res.returncode, res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "", res.stderr)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(spawn_one, range(4)))

        for rc, _, err in results:
            self.assertEqual(rc, 0, msg=err)
        paths = {Path(p).name for _, p, _ in results}
        self.assertEqual(paths, {"ws-1", "ws-2", "ws-3", "ws-4"})

    def test_disk_floor_and_worktree_cap_guards(self) -> None:
        # Impossible free-disk and free-inode floors block creation.
        r_disk = self.run_shell_ws("bash", 'ws "my demo"', extra_env={"WS_MIN_FREE_GB": "9999999"})
        self.assertNotEqual(r_disk.returncode, 0)
        self.assertIn("WS_MIN_FREE_GB", r_disk.stderr)

        r_inodes = self.run_shell_ws("bash", 'ws "my demo"', extra_env={"WS_MIN_FREE_INODES": "9999999999"})
        self.assertNotEqual(r_inodes.returncode, 0)
        self.assertIn("WS_MIN_FREE_INODES", r_inodes.stderr)

        # Per-repo cap=1 allows first worktree and blocks second.
        r_ok = self.run_shell_ws("bash", 'ws "my demo" cap-1', extra_env={"WS_MAX_WORKTREES": "1"})
        self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr)
        r_blk = self.run_shell_ws("bash", 'ws "my demo" cap-2', extra_env={"WS_MAX_WORKTREES": "1"})
        self.assertNotEqual(r_blk.returncode, 0)
        self.assertIn("WS_MAX_WORKTREES", r_blk.stderr)

    def test_disk_gc_reclaims_orphans_and_idle_caches(self) -> None:
        r1 = self.run_shell_ws("bash", 'ws "my demo" gc-wt && pwd')
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        wt_path = Path(r1.stdout.strip().splitlines()[-1]).resolve()

        # Create a build cache dir and an orphan dir without .git.
        dist_dir = wt_path / "dist"
        dist_dir.mkdir()
        (dist_dir / "bundle.js").write_bytes(b"x" * 8192)
        orphan = self.roots_dir / "my demo.wt" / "orphan-slot"
        orphan.mkdir(parents=True)
        (orphan / "leftover.bin").write_bytes(b"y" * 8192)

        r_disk = self.run_shell_ws("bash", 'ws disk "my demo"')
        self.assertEqual(r_disk.returncode, 0, msg=r_disk.stderr)
        self.assertIn("[orphan] orphan-slot", r_disk.stdout)

        # Dry-run previews without deleting.
        r_dry = self.run_shell_ws("bash", 'ws gc "my demo" --days 0')
        self.assertEqual(r_dry.returncode, 0, msg=r_dry.stderr)
        self.assertTrue(orphan.exists())
        self.assertTrue(dist_dir.exists())

        # Apply reclaims orphan and build dir while keeping the worktree itself intact.
        r_apply = self.run_shell_ws("bash", 'ws gc "my demo" --days 0 --apply')
        self.assertEqual(r_apply.returncode, 0, msg=r_apply.stderr)
        self.assertFalse(orphan.exists())
        self.assertFalse(dist_dir.exists())
        self.assertTrue((wt_path / "apps" / "api" / "index.txt").is_file())

    def test_zsh_wrapper_non_tty_and_subcommand_help(self) -> None:
        r_help = self.run_shell_ws("bash", "ws ls --help")
        self.assertEqual(r_help.returncode, 0, msg=r_help.stderr)
        self.assertIn("Usage: ws ls", r_help.stdout)

        r_nontty = self.run_shell_ws("bash", "ws")
        self.assertEqual(r_nontty.returncode, 2)

        if shutil.which("zsh"):
            rz = self.run_shell_ws("zsh", 'ws "my demo" zsh-check && pwd')
            self.assertEqual(rz.returncode, 0, msg=rz.stderr)
            self.assertEqual(
                Path(rz.stdout.strip().splitlines()[-1]).resolve(),
                (self.roots_dir / "my demo.wt" / "zsh-check").resolve(),
            )

    def test_any_repo_outside_roots_via_dot_and_abs_path(self) -> None:
        outside_repo = self.tmp / "outside-project"
        outside_repo.mkdir()
        subprocess.run(["git", "-C", str(outside_repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(outside_repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(outside_repo), "config", "user.email", "test@example.com"], check=True)
        (outside_repo / "README.md").write_text("hi\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(outside_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(outside_repo), "commit", "-m", "init"], check=True, capture_output=True)

        # `ws .` from inside an arbitrary repo outside WS_ROOTS spins up a sibling .wt slot.
        r1 = self.run_shell_ws("bash", "ws . && pwd", cwd=outside_repo)
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        slot1 = Path(r1.stdout.strip().splitlines()[-1]).resolve()
        self.assertEqual(slot1, (self.tmp / "outside-project.wt" / "ws-1").resolve())

        # `ws ls` from inside the external repo includes it automatically.
        r_ls = self.run_shell_ws("bash", "ws ls", cwd=slot1)
        self.assertEqual(r_ls.returncode, 0, msg=r_ls.stderr)
        self.assertIn("outside-project", r_ls.stdout)

        # `ws /abs/path` opens a named branch directly from anywhere.
        r2 = self.run_shell_ws("bash", f'ws "{outside_repo}" feat-other && pwd', cwd=self.tmp)
        self.assertEqual(r2.returncode, 0, msg=r2.stderr)
        slot2 = Path(r2.stdout.strip().splitlines()[-1]).resolve()
        self.assertEqual(slot2, (self.tmp / "outside-project.wt" / "feat-other").resolve())

        # `ws rm` cleans up and returns to canonical external repo.
        r_rm = self.run_shell_ws("bash", "ws rm && pwd", cwd=slot2)
        self.assertEqual(r_rm.returncode, 0, msg=r_rm.stderr)
        self.assertEqual(Path(r_rm.stdout.strip().splitlines()[-1]).resolve(), outside_repo.resolve())
        self.assertFalse(slot2.exists())

    def test_clone_remote_repo_avoids_cross_org_name_collision(self) -> None:
        clone_dir = self.tmp / "clones"
        clone_dir.mkdir()

        # Existing clone at clone_dir/shared belongs to org-a/shared.
        org_a = clone_dir / "shared"
        org_a.mkdir()
        subprocess.run(["git", "-C", str(org_a), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(org_a), "remote", "add", "origin", "https://github.com/org-a/shared.git"],
            check=True,
        )

        # Bare remote simulating org-b/shared via local file:// URL.
        remote_b = self.tmp / "remotes" / "org-b" / "shared.git"
        remote_b.parent.mkdir(parents=True)
        subprocess.run(["git", "init", "--bare", "-b", "main", str(remote_b)], check=True, capture_output=True)
        seed = self.tmp / "seed-b"
        seed.mkdir()
        subprocess.run(["git", "-C", str(seed), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(seed), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(seed), "config", "user.email", "test@example.com"], check=True)
        (seed / "b.txt").write_text("from org-b\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(seed), "add", "."], check=True)
        subprocess.run(["git", "-C", str(seed), "commit", "-m", "init b"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(seed), "remote", "add", "origin", str(remote_b)], check=True)
        subprocess.run(["git", "-C", str(seed), "push", "-u", "origin", "main"], check=True, capture_output=True)

        # Cloning org-b/shared must NOT return org-a/shared; it must land in clone_dir/org-b/shared.
        old_gb = os.environ.get("WS_MIN_FREE_GB")
        old_inodes = os.environ.get("WS_MIN_FREE_INODES")
        os.environ["WS_MIN_FREE_GB"] = "0"
        os.environ["WS_MIN_FREE_INODES"] = "0"
        try:
            got = ws_core.clone_remote_repo(f"file://{remote_b}", clone_dir)
        finally:
            if old_gb is None:
                os.environ.pop("WS_MIN_FREE_GB", None)
            else:
                os.environ["WS_MIN_FREE_GB"] = old_gb
            if old_inodes is None:
                os.environ.pop("WS_MIN_FREE_INODES", None)
            else:
                os.environ["WS_MIN_FREE_INODES"] = old_inodes
        self.assertEqual(got.path.resolve(), (clone_dir / "org-b" / "shared").resolve())
        self.assertTrue((got.path / "b.txt").is_file())

    def test_repo_default_subdir_overrides_main_and_rm(self) -> None:
        # Reject traversal / absolute paths.
        with self.assertRaises(ValueError):
            ws_core.validate_rel_subdir("../escape")
        with self.assertRaises(ValueError):
            ws_core.validate_rel_subdir("/etc")

        # Configure per-repo default subdir (`apps/api`) via `ws subdir`.
        r_set = self.run_shell_ws("bash", 'ws subdir "my demo" apps/api')
        self.assertEqual(r_set.returncode, 0, msg=r_set.stderr)
        self.assertIn("apps/api", r_set.stdout)

        # Opening a worktree lands directly in `<wt>/apps/api` and runs -x there.
        r_open = self.run_shell_ws(
            "bash",
            'ws "my demo" sub-wt -x python3 -- -c "import os; print(\'EXEC=\'+os.getcwd())" && echo "SHELL=$PWD"',
        )
        self.assertEqual(r_open.returncode, 0, msg=r_open.stderr)
        lines = r_open.stdout.strip().splitlines()
        wt_root = (self.roots_dir / "my demo.wt" / "sub-wt").resolve()
        wt_sub = (wt_root / "apps" / "api").resolve()
        self.assertEqual(Path(lines[-2].split("=", 1)[1]).resolve(), wt_sub)
        self.assertEqual(Path(lines[-1].split("=", 1)[1]).resolve(), wt_sub)

        # `--root` overrides configured default subdir and lands at worktree root.
        r_root = self.run_shell_ws("bash", 'ws "my demo" sub-wt --root && pwd')
        self.assertEqual(r_root.returncode, 0, msg=r_root.stderr)
        self.assertEqual(Path(r_root.stdout.strip().splitlines()[-1]).resolve(), wt_root)

        # `--subdir apps` overrides configured default subdir for one invocation.
        r_sub = self.run_shell_ws("bash", 'ws "my demo" sub-wt --subdir apps && pwd')
        self.assertEqual(r_sub.returncode, 0, msg=r_sub.stderr)
        self.assertEqual(Path(r_sub.stdout.strip().splitlines()[-1]).resolve(), (wt_root / "apps").resolve())

        # `ws main` lands in canonical repo's default subdir; `ws main --root` lands at repo root.
        r_main = self.run_shell_ws("bash", "ws main && pwd", cwd=wt_sub)
        self.assertEqual(r_main.returncode, 0, msg=r_main.stderr)
        self.assertEqual(Path(r_main.stdout.strip().splitlines()[-1]).resolve(), (self.repo / "apps" / "api").resolve())
        r_main_root = self.run_shell_ws("bash", "ws main --root && pwd", cwd=wt_sub)
        self.assertEqual(r_main_root.returncode, 0, msg=r_main_root.stderr)
        self.assertEqual(Path(r_main_root.stdout.strip().splitlines()[-1]).resolve(), self.repo.resolve())

        # `ws rm` invoked from inside `<wt>/apps/api` removes the whole worktree and returns to canonical subdir cleanly.
        r_rm = self.run_shell_ws("bash", "ws rm && pwd", cwd=wt_sub)
        self.assertEqual(r_rm.returncode, 0, msg=r_rm.stderr)
        self.assertNotIn("not present in", r_rm.stderr)
        self.assertEqual(Path(r_rm.stdout.strip().splitlines()[-1]).resolve(), (self.repo / "apps" / "api").resolve())
        self.assertFalse(wt_root.exists())

        # Clear default subdir and verify user config.toml `[subdirs]` fallback works too.
        r_unset = self.run_shell_ws("bash", 'ws subdir "my demo" --unset')
        self.assertEqual(r_unset.returncode, 0, msg=r_unset.stderr)
        xdg = self.tmp / "xdg"
        (xdg / "ws").mkdir(parents=True)
        (xdg / "ws" / "config.toml").write_text('[subdirs]\n"my demo" = "apps"\n', encoding="utf-8")
        r_cfg = self.run_shell_ws("bash", 'ws "my demo" cfg-wt && pwd', extra_env={"XDG_CONFIG_HOME": str(xdg)})
        self.assertEqual(r_cfg.returncode, 0, msg=r_cfg.stderr)
        self.assertEqual(
            Path(r_cfg.stdout.strip().splitlines()[-1]).resolve(),
            (self.roots_dir / "my demo.wt" / "cfg-wt" / "apps").resolve(),
        )

    def test_non_interactive_agent_stdout_is_pure_path_and_zsh_alias_respected(self) -> None:
        # Calling ~/.local/bin/ws directly (as Claude/AGY/Codex Bash tools do) must print
        # ONLY the exact target path on stdout, even when ws-bootstrap copies env files.
        r_direct = subprocess.run(
            [str(self.bin_dir / "ws"), "my demo", "agent-slot"],
            cwd=self.tmp,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_direct.returncode, 0, msg=r_direct.stderr)
        stdout_lines = [l for l in r_direct.stdout.splitlines() if l.strip()]
        self.assertEqual(len(stdout_lines), 1, msg=f"noisy stdout: {r_direct.stdout!r}")
        self.assertEqual(
            Path(stdout_lines[0]).resolve(),
            (self.roots_dir / "my demo.wt" / "agent-slot").resolve(),
        )

        # In zsh, defining a `codex` alias before sourcing ws.sh must be honored by `ws ... --codex`.
        if shutil.which("zsh"):
            rz = self.run_shell_ws(
                "zsh",
                'alias codex="echo CODEX_ALIAS_HIT"\n'
                f'source "{WS_SH_PATH}"\n'
                'ws "my demo" agent-slot --codex -- --check',
            )
            self.assertEqual(rz.returncode, 0, msg=rz.stderr)
            self.assertIn("CODEX_ALIAS_HIT --check", rz.stdout)

    def test_ws_spawn_and_wt_spawn_launch_anchored_session_and_strip_nested_env(self) -> None:
        import json as _json

        fake_bin = self.tmp / "fake-spawn-bin"
        fake_bin.mkdir()
        os.symlink(WT_SPAWN_PATH, self.bin_dir / "wt-spawn")

        agent_record = self.tmp / "agent-record.json"
        fake_agy = fake_bin / "agy"
        fake_agy.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            f"pathlib.Path({str(agent_record)!r}).write_text(json.dumps({{\n"
            "    'cwd': os.getcwd(),\n"
            "    'argv': sys.argv[1:],\n"
            "    'antigravity': os.environ.get('ANTIGRAVITY_AGENT'),\n"
            "    'claudecode': os.environ.get('CLAUDECODE'),\n"
            "    'keep_var': os.environ.get('AGY_CLI_AUTO_COMPACT_OVERRIDE'),\n"
            "}), encoding='utf-8')\n",
            encoding="utf-8",
        )
        fake_agy.chmod(0o755)

        # Fake `rex` that parses `window new ... -c <cwd> ... -- <cmd...>` and
        # executes `<cmd...>` synchronously so we verify the full __launch chain.
        rex_log = self.tmp / "rex-args.json"
        fake_rex = fake_bin / "rex"
        fake_rex.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, subprocess, sys\n"
            f"pathlib.Path({str(rex_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
            "args = sys.argv[1:]\n"
            "sep = args.index('--')\n"
            "cwd = args[args.index('-c') + 1]\n"
            "rc = subprocess.run(args[sep + 1:], cwd=cwd, check=False).returncode\n"
            "if rc != 0:\n"
            "    raise SystemExit(rc)\n"
            "print(json.dumps({'window_id': 'window:test-123', 'block_ids': ['block:test-456']}))\n",
            encoding="utf-8",
        )
        fake_rex.chmod(0o755)

        prompt_src = self.tmp / "task-prompt.md"
        prompt_text = "- Inspect open PRs\nKeep 'quotes' and $VARS intact."
        prompt_src.write_text(prompt_text, encoding="utf-8")

        spawn_env = self.env.copy()
        spawn_env["PATH"] = f"{fake_bin}:{spawn_env['PATH']}"
        spawn_env["REX_BLOCK"] = "block:caller-1"
        spawn_env["ANTIGRAVITY_AGENT"] = "1"
        spawn_env["CLAUDECODE"] = "1"
        spawn_env["AGY_CLI_AUTO_COMPACT_OVERRIDE"] = "250000"

        # 1. Fail fast before creating any worktree when no mux and no TTY.
        no_mux_env = self.env.copy()
        for k in ("REX_BLOCK", "TMUX", "ZELLIJ"):
            no_mux_env.pop(k, None)
        no_mux_env["ANTIGRAVITY_AGENT"] = "1"
        r_fail = subprocess.run(
            [str(self.bin_dir / "ws"), "spawn", "my demo/apps/api", "should-not-create", "-p", "hi"],
            cwd=self.tmp,
            env=no_mux_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(r_fail.returncode, 0)
        self.assertFalse((self.roots_dir / "my demo.wt" / "should-not-create").exists())

        # 2. `ws spawn "my demo/apps/api" spawn-branch --prompt-file ... --no-focus --no-shell --json`
        r_spawn = subprocess.run(
            [
                str(self.bin_dir / "ws"),
                "spawn",
                "my demo/apps/api",
                "spawn-branch",
                "--prompt-file",
                str(prompt_src),
                "--no-focus",
                "--no-shell",
                "--json",
            ],
            cwd=self.tmp,
            env=spawn_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_spawn.returncode, 0, msg=r_spawn.stderr)
        payload = _json.loads(r_spawn.stdout)
        expected_landing = (self.roots_dir / "my demo.wt" / "spawn-branch" / "apps" / "api").resolve()
        self.assertEqual(Path(payload["landing_dir"]).resolve(), expected_landing)
        self.assertEqual(payload["agent"], "agy")
        self.assertEqual(payload["mux"], "rex")
        self.assertEqual(payload["window_id"], "window:test-123")
        self.assertEqual(payload["block_ids"], ["block:test-456"])
        self.assertFalse(payload["focused"])

        # Verify fake agy received exact cwd, prompt, and stripped nested harness env.
        rec = _json.loads(agent_record.read_text(encoding="utf-8"))
        self.assertEqual(Path(rec["cwd"]).resolve(), expected_landing)
        self.assertEqual(rec["argv"], [f"--prompt-interactive={prompt_text}"])
        self.assertIsNone(rec["antigravity"])
        self.assertIsNone(rec["claudecode"])
        self.assertEqual(rec["keep_var"], "250000")

        # Verify temporary launch spec file was cleaned up by __launch.
        rex_argv = _json.loads(rex_log.read_text(encoding="utf-8"))
        sf_idx = rex_argv.index("--spec-file") + 1
        self.assertFalse(Path(rex_argv[sf_idx]).exists(), "temp launch spec file should be unlinked by __launch")
        # Original caller prompt file must remain untouched.
        self.assertTrue(prompt_src.is_file())

        # 3. `--mux here` routes through `__launch`, strips nested env, and rejects `--json`.
        r_here_json = subprocess.run(
            [str(self.bin_dir / "ws"), "spawn", "my demo/apps/api", "spawn-branch", "--mux", "here", "--json"],
            cwd=self.tmp,
            env=spawn_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(r_here_json.returncode, 0)

        agent_record.unlink()
        r_here = subprocess.run(
            [
                str(self.bin_dir / "ws"),
                "spawn",
                "my demo/apps/api",
                "spawn-branch",
                "--mux",
                "here",
                "--no-cd",
                "-p",
                "in-place launch",
            ],
            cwd=self.tmp,
            env=spawn_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_here.returncode, 0, msg=r_here.stderr)
        rec_here = _json.loads(agent_record.read_text(encoding="utf-8"))
        self.assertEqual(Path(rec_here["cwd"]).resolve(), expected_landing)
        self.assertEqual(rec_here["argv"], ["--prompt-interactive=in-place launch"])
        self.assertIsNone(rec_here["claudecode"])
        self.assertIsNone(rec_here["antigravity"])

        # 4. Real Worktrunk `wt spawn` custom subcommand dispatch (including `-C` forwarding).
        agent_record.unlink()
        r_wt = subprocess.run(
            [
                "wt",
                "spawn",
                "my demo/apps/api",
                "spawn-branch",
                "-p",
                "via real wt spawn",
                "--no-focus",
                "--no-shell",
                "--json",
            ],
            cwd=self.tmp,
            env=spawn_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_wt.returncode, 0, msg=r_wt.stderr)
        rec_wt = _json.loads(agent_record.read_text(encoding="utf-8"))
        self.assertEqual(Path(rec_wt["cwd"]).resolve(), expected_landing)
        self.assertEqual(rec_wt["argv"], ["--prompt-interactive=via real wt spawn"])

        # 5. Native-shell mode (default keep_shell=True when ws.sh is wired):
        # Rex spawns a native interactive login shell with --env WS_LAUNCH_SPEC=...
        # and ws.sh's `_ws_run_launch_spec` unlinks the spec, unsets nested env, cd's,
        # and runs `agy` directly as a child of the shell (for subhop auto reload).
        native_home = self.tmp / "native-home"
        (native_home / ".config" / "ws").mkdir(parents=True)
        os.symlink(WS_SH_PATH, native_home / ".config" / "ws" / "ws.sh")
        (native_home / ".zshrc").write_text('source "$HOME/.config/ws/ws.sh"\n', encoding="utf-8")
        (native_home / ".bashrc").write_text('source "$HOME/.config/ws/ws.sh"\n', encoding="utf-8")

        native_rex_log = self.tmp / "native-rex-args.json"
        native_rex = fake_bin / "rex"
        native_rex.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, subprocess, sys\n"
            f"pathlib.Path({str(native_rex_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
            "args = sys.argv[1:]\n"
            "cwd = args[args.index('-c') + 1]\n"
            "env_val = args[args.index('--env') + 1]\n"
            "k, v = env_val.split('=', 1)\n"
            "env = os.environ.copy()\n"
            "env[k] = v\n"
            "# Simulate the interactive shell sourcing ws.sh and firing _ws_run_launch_spec.\n"
            "shell_cmd = f'source {str(pathlib.Path(env[\"HOME\"]) / \".config/ws/ws.sh\")!r} && _ws_run_launch_spec'\n"
            "rc = subprocess.run(['bash', '-c', shell_cmd], cwd=cwd, env=env, check=False).returncode\n"
            "if rc != 0:\n"
            "    raise SystemExit(rc)\n"
            "print(json.dumps({'window_id': 'window:native-1', 'block_ids': ['block:native-1']}))\n",
            encoding="utf-8",
        )
        native_rex.chmod(0o755)

        native_env = spawn_env.copy()
        native_env["HOME"] = str(native_home)
        native_env["XDG_CONFIG_HOME"] = str(native_home / ".config")
        native_env["ZDOTDIR"] = str(native_home)
        native_env["SHELL"] = "/usr/bin/zsh"

        agent_record.unlink()
        r_native = subprocess.run(
            [
                str(self.bin_dir / "ws"),
                "spawn",
                "my demo/apps/api",
                "spawn-branch",
                "--prompt-file",
                str(prompt_src),
                "--no-focus",
                "--json",
                "--",
                "--effort",
                "low",
            ],
            cwd=self.tmp,
            env=native_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_native.returncode, 0, msg=r_native.stderr)
        native_payload = _json.loads(r_native.stdout)
        self.assertEqual(native_payload["launch_mode"], "native-shell")
        native_rex_argv = _json.loads(native_rex_log.read_text(encoding="utf-8"))
        self.assertNotIn("--", native_rex_argv)
        spec_env_tok = native_rex_argv[native_rex_argv.index("--env") + 1]
        self.assertTrue(spec_env_tok.startswith("WS_LAUNCH_SPEC="))
        self.assertFalse(Path(spec_env_tok.split("=", 1)[1]).exists(), "spec must be unlinked by __launch-eval")

        rec_native = _json.loads(agent_record.read_text(encoding="utf-8"))
        self.assertEqual(Path(rec_native["cwd"]).resolve(), expected_landing)
        self.assertEqual(rec_native["argv"], ["--effort", "low", f"--prompt-interactive={prompt_text}"])
        self.assertIsNone(rec_native["antigravity"])
        self.assertIsNone(rec_native["claudecode"])
        self.assertEqual(rec_native["keep_var"], "250000")

    def test_corrupted_core_worktree_auto_heals_before_wt_switch(self) -> None:
        # Simulate a corrupted core.worktree in canonical repo .git/config pointing
        # at a linked worktree (the bug that nests worktrees under .claude/worktrees/*.wt).
        hijack = self.repo / ".claude" / "worktrees" / "hijack"
        hijack.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "-C", str(self.repo), "worktree", "add", "-b", "hijack-br", str(hijack)],
            check=True,
            capture_output=True,
        )
        cfg = self.repo / ".git" / "config"
        subprocess.run(
            ["git", "config", "--file", str(cfg), "core.worktree", str(hijack)],
            check=True,
        )
        self.assertEqual(ws_core.detect_corrupted_core_worktree(self.repo), str(hijack))

        # Running `ws` must heal core.worktree (with backup) and place the new worktree
        # in the proper sibling `<repo>.wt/<branch>` directory (NOT inside hijack.wt).
        res = subprocess.run(
            [str(self.bin_dir / "ws"), "my demo", "healed-branch", "--no-cd"],
            cwd=self.tmp,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("healed corrupted core.worktree", res.stderr)
        self.assertTrue((self.repo / ".git" / "config.bak-core-worktree").is_file())
        self.assertIsNone(ws_core.detect_corrupted_core_worktree(self.repo))

        created_path = Path(res.stdout.strip()).resolve()
        expected_parent = (self.repo.parent / f"{self.repo.name}.wt").resolve()
        self.assertEqual(created_path.parent, expected_parent)
        self.assertEqual((created_path / ".env").read_text(encoding="utf-8"), "API_KEY=demo\n")
        self.assertEqual((created_path / "apps" / "api" / ".dev.vars").read_text(encoding="utf-8"), "DEV_VAR=42\n")

    def test_gc_protects_tracked_and_unignored_build_dirs_and_nested_worktree_ancestors(self) -> None:
        r1 = self.run_shell_ws("bash", 'ws "my demo" gc-safe && pwd')
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        wt_path = Path(r1.stdout.strip().splitlines()[-1]).resolve()

        # 1. Tracked `deps/` directory (committed file) must NEVER be deleted by `ws gc --apply`.
        deps_dir = wt_path / "deps"
        deps_dir.mkdir()
        (deps_dir / "keep.txt").write_text("tracked source\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(wt_path), "add", "deps/keep.txt"], check=True)
        subprocess.run(["git", "-C", str(wt_path), "commit", "-m", "track deps"], check=True, capture_output=True)

        # 2. Unignored untracked `build/` directory must NEVER be deleted by `ws gc --apply`.
        build_dir = wt_path / "build"
        build_dir.mkdir()
        (build_dir / "notes.txt").write_text("unignored work\n", encoding="utf-8")

        # 3. Gitignored `dist/` directory (in .gitignore) SHOULD be reclaimed.
        dist_dir = wt_path / "dist"
        dist_dir.mkdir()
        (dist_dir / "bundle.js").write_bytes(b"x" * 4096)

        # 4. Nested registered worktree `<repo>.wt/team/feature`: its parent `<repo>.wt/team`
        # has no `.git`, so `find_orphan_wt_dirs` must NOT classify `team` as an orphan!
        nested_wt = self.roots_dir / "my demo.wt" / "team" / "feature"
        nested_wt.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "-C", str(self.repo), "worktree", "add", "-b", "team/feature", str(nested_wt)],
            check=True,
            capture_output=True,
        )

        r_apply = self.run_shell_ws("bash", 'ws gc "my demo" --days 0 --apply')
        self.assertEqual(r_apply.returncode, 0, msg=r_apply.stderr)
        self.assertFalse(dist_dir.exists(), "gitignored dist/ should be reclaimed")
        self.assertTrue((deps_dir / "keep.txt").is_file(), "tracked deps/ must not be deleted")
        self.assertTrue((build_dir / "notes.txt").is_file(), "unignored build/ must not be deleted")
        self.assertTrue(nested_wt.is_dir(), "nested registered worktree must not be deleted")
        self.assertTrue((nested_wt / ".git").is_file(), "nested registered worktree .git must remain intact")

    def test_copy_env_files_survives_submodule_and_nested_repo_env(self) -> None:
        # Create a real git submodule / nested git repo with its own `.env` file.
        sub_src = self.tmp / "sub-repo"
        sub_src.mkdir()
        subprocess.run(["git", "-C", str(sub_src), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(sub_src), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(sub_src), "config", "user.email", "test@example.com"], check=True)
        (sub_src / "README.md").write_text("sub\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(sub_src), "add", "."], check=True)
        subprocess.run(["git", "-C", str(sub_src), "commit", "-m", "sub init"], check=True, capture_output=True)

        subprocess.run(
            ["git", "-c", "protocol.file.allow=always", "-C", str(self.repo), "submodule", "add", str(sub_src), "charts"],
            check=True,
            capture_output=True,
        )
        subprocess.run(["git", "-C", str(self.repo), "commit", "-m", "add charts submodule"], check=True, capture_output=True)
        # Drop an `.env` inside the submodule; previously `git check-ignore` exited 128 on the batch
        # and silently discarded root `.env` and `apps/api/.dev.vars`.
        (self.repo / "charts" / ".env").write_text("SUB_SECRET=1\n", encoding="utf-8")

        wt_dst = self.roots_dir / "my demo.wt" / "submod-env"
        subprocess.run(
            ["git", "-C", str(self.repo), "worktree", "add", "-b", "submod-env", str(wt_dst)],
            check=True,
            capture_output=True,
        )
        copied = ws_bootstrap.copy_env_files(self.repo, wt_dst)
        self.assertEqual(copied, 2)
        self.assertEqual((wt_dst / ".env").read_text(encoding="utf-8"), "API_KEY=demo\n")
        self.assertEqual((wt_dst / "apps" / "api" / ".dev.vars").read_text(encoding="utf-8"), "DEV_VAR=42\n")
        self.assertFalse((wt_dst / "charts" / ".env").exists())

        # Also test direct filter_gitignored per-path fallback when an uninitialized submodule path
        # is included in the batch and makes batch `git check-ignore` exit 128.
        ignored = ws_bootstrap.filter_gitignored(
            wt_dst,
            [Path(".env"), Path("charts/.env"), Path("apps/api/.dev.vars")],
        )
        self.assertIn(Path(".env"), ignored)
        self.assertIn(Path("apps/api/.dev.vars"), ignored)
        self.assertNotIn(Path("charts/.env"), ignored)

    def test_base_pr_ref_suppresses_hooks_by_default(self) -> None:
        # Fake `wt` to inspect argv without requiring GitHub network access.
        fake_bin = self.tmp / "fake-wt-pr"
        fake_bin.mkdir()
        wt_log = self.tmp / "wt-pr-argv.txt"
        fake_wt = fake_bin / "wt"
        fake_wt.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, sys\n"
            f"pathlib.Path({str(wt_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
            f"print(json.dumps({{'path': {str(self.repo)!r}}}))\n",
            encoding="utf-8",
        )
        fake_wt.chmod(0o755)

        pr_env = self.env.copy()
        pr_env["PATH"] = f"{fake_bin}:{pr_env['PATH']}"
        res = subprocess.run(
            [str(self.bin_dir / "ws"), "my demo", "review-pr", "--base", "pr:123", "--no-cd"],
            cwd=self.tmp,
            env=pr_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("skipping hooks for PR checkout", res.stderr)
        import json as _json
        argv = _json.loads(wt_log.read_text(encoding="utf-8"))
        self.assertIn("--no-hooks", argv)

    def test_detect_corrupted_core_worktree_ignores_intentional_external_worktree(self) -> None:
        # An intentional external directory (outside repo_path, not a linked worktree) must NOT
        # be treated as corrupted and must NOT be unset.
        external_wt = self.tmp / "intentional-external-wt"
        external_wt.mkdir()
        cfg = self.repo / ".git" / "config"
        subprocess.run(["git", "config", "--file", str(cfg), "core.worktree", str(external_wt)], check=True)
        try:
            self.assertIsNone(ws_core.detect_corrupted_core_worktree(self.repo))
            self.assertIsNone(ws_core.heal_corrupted_core_worktree(self.repo))
            cur = subprocess.run(
                ["git", "config", "--file", str(cfg), "--get", "core.worktree"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(cur, str(external_wt))
        finally:
            subprocess.run(["git", "config", "--file", str(cfg), "--unset", "core.worktree"], check=True)

    @unittest.skipUnless(shutil.which("fish"), "fish shell not installed")
    def test_fish_wrapper_preserves_single_multi_and_empty_exec_args(self) -> None:
        # Single-token `-x pwd` and multi-arg `-x python3 -- -c ... ""` must keep ALL arguments.
        script_single = f'source "{WS_FISH_PATH}"; ws "my demo" fish-wt --no-cd -x pwd'
        r1 = subprocess.run(
            ["fish", "--no-config", "-c", script_single],
            cwd=self.tmp,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)
        expected_wt = (self.roots_dir / "my demo.wt" / "fish-wt").resolve()
        self.assertEqual(Path(r1.stdout.strip().splitlines()[-1]).resolve(), expected_wt)

        script_multi = (
            f'source "{WS_FISH_PATH}"; '
            'ws "my demo" fish-wt --no-cd -x python3 -- -c "import sys; print(repr(sys.argv[1:]))" "alpha" "" "omega"'
        )
        r2 = subprocess.run(
            ["fish", "--no-config", "-c", script_multi],
            cwd=self.tmp,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r2.returncode, 0, msg=r2.stderr)
        self.assertIn("['alpha', '', 'omega']", r2.stdout)


if __name__ == "__main__":
    unittest.main()
