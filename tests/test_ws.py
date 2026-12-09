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
WS_SH_PATH = DOTFILES_DIR / "global" / "ws" / "ws.sh"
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
        # Impossible free-disk floor blocks creation.
        r_disk = self.run_shell_ws("bash", 'ws "my demo"', extra_env={"WS_MIN_FREE_GB": "9999999"})
        self.assertNotEqual(r_disk.returncode, 0)
        self.assertIn("WS_MIN_FREE_GB", r_disk.stderr)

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
        got = ws_core.clone_remote_repo(f"file://{remote_b}", clone_dir)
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


if __name__ == "__main__":
    unittest.main()
