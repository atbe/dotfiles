package main

// Controller side: which machines, how a step reaches each one, and the
// commands that fan out over them.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// hosts returns the machines and where the list came from. Host names stay out
// of the repo: they come from the environment or an untracked file.
func hosts() ([]string, string) {
	hs, from := hostList()
	return dedupe(hs), from
}

// dedupe makes one list work from every machine: this machine's own name
// means "local", and each machine is listed once.
func dedupe(hs []string) []string {
	self, _ := os.Hostname()
	short, _, _ := strings.Cut(self, ".")
	var out []string
	seen := map[string]bool{}
	for _, h := range hs {
		if h == self || h == short {
			h = "local"
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func hostList() ([]string, string) {
	if v := strings.Fields(os.Getenv("AGY_FLEET_HOSTS")); len(v) > 0 {
		return v, "$AGY_FLEET_HOSTS"
	}
	path := filepath.Join(home(), ".config/agy-fleet/hosts")
	if data, err := os.ReadFile(path); err == nil {
		var hs []string
		for _, line := range strings.Split(string(data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			hs = append(hs, strings.Fields(line)...)
		}
		if len(hs) > 0 {
			return hs, path
		}
	}
	return []string{"local"}, "default (no $AGY_FLEET_HOSTS or " + path + ")"
}

func cmdHosts(args []string) int {
	hs, from := hosts()
	fmt.Printf("from %s:\n", from)
	for i, h := range hs {
		fmt.Printf("  %d. %s\n", i+1, h)
	}
	return 0
}

// isTTY reports whether f is a terminal (a character device other than /dev/null).
func isTTY(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(st, null)
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// on runs a per-host step on host and streams its output to w. Locally that is
// this binary; remotely, a build for the host's OS and CPU, copied over once
// and cached under ~/.cache/agy-fleet/bin by content hash.
func on(host string, w io.Writer, step ...string) error {
	if host == "local" {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		cmd := exec.Command(self, append([]string{"--here"}, step...)...)
		cmd.Stdout, cmd.Stderr = w, w
		return cmd.Run()
	}
	bin, err := binaryFor(host)
	if err != nil {
		return err
	}
	sum, err := fileHash(bin)
	if err != nil {
		return err
	}
	remote := ".cache/agy-fleet/bin/agy-fleet-" + sum
	quoted := make([]string, len(step))
	for i, s := range step {
		quoted[i] = shellQuote(s)
	}
	const missing = 97
	run := fmt.Sprintf("if [ -x %s ]; then exec %s --here %s; else exit %d; fi", remote, remote, strings.Join(quoted, " "), missing)
	err = sshRun(host, run, nil, w)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != missing {
		return err
	}
	f, err := os.Open(bin)
	if err != nil {
		return err
	}
	defer f.Close()
	install := fmt.Sprintf("mkdir -p .cache/agy-fleet/bin && cat > %[1]s.tmp && chmod 700 %[1]s.tmp && mv %[1]s.tmp %[1]s", remote)
	if err := sshRun(host, install, f, w); err != nil {
		return fmt.Errorf("copying agy-fleet to %s: %w", host, err)
	}
	return sshRun(host, run, nil, w)
}

func sshRun(host, script string, stdin io.Reader, w io.Writer) error {
	cmd := exec.Command("ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", host, script)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, w, w
	return cmd.Run()
}

var archNames = map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}

// binaryFor finds a build of agy-fleet for host's OS and CPU: this binary when
// they match, else one built beside it by makesymlinks.sh (agy-fleet-linux-amd64, …).
func binaryFor(host string) (string, error) {
	var out bytes.Buffer
	if err := sshRun(host, "uname -sm", nil, &out); err != nil {
		return "", fmt.Errorf("could not reach %s: %s", host, strings.TrimSpace(out.String()))
	}
	f := strings.Fields(out.String())
	if len(f) != 2 || archNames[f[1]] == "" {
		return "", fmt.Errorf("%s: unknown platform %q", host, strings.TrimSpace(out.String()))
	}
	goos, goarch := strings.ToLower(f[0]), archNames[f[1]]
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if goos == runtime.GOOS && goarch == runtime.GOARCH {
		return self, nil
	}
	p := filepath.Join(filepath.Dir(self), "agy-fleet-"+goos+"-"+goarch)
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("%s is %s/%s but there is no %s (rerun makesymlinks.sh)", host, goos, goarch, p)
	}
	return p, nil
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}

// ---- parallel output -------------------------------------------------------

var (
	outMu  sync.Mutex
	okRe   = regexp.MustCompile(`^ok\b`)
	badRe  = regexp.MustCompile(`^(WRONG|ERROR|FAILED|skip)\b`)
	colour = isTTY(os.Stdout)
)

// tally counts ok and needs-attention lines across hosts.
type tally struct {
	mu      sync.Mutex
	ok, bad int
}

// prefixed returns a writer that prints each line as "[host] line", coloured on
// a terminal, and counts it in t.
func prefixed(host string, t *tally) io.WriteCloser {
	r, w := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			isOK, isBad := okRe.MatchString(line), badRe.MatchString(line)
			t.mu.Lock()
			if isOK {
				t.ok++
			} else if isBad {
				t.bad++
			}
			t.mu.Unlock()
			if colour && isOK {
				line = "\x1b[32m" + line + "\x1b[0m"
			} else if colour && isBad {
				line = "\x1b[31m" + line + "\x1b[0m"
			}
			outMu.Lock()
			fmt.Printf("[%s] %s\n", host, line)
			outMu.Unlock()
		}
	}()
	return &pipeCloser{w, done}
}

type pipeCloser struct {
	*io.PipeWriter
	done chan struct{}
}

func (p *pipeCloser) Close() error { p.PipeWriter.Close(); <-p.done; return nil }

// fanOut runs step(host) on every host in parallel and prints a tally line.
// It returns 0 when nothing needs attention.
func fanOut(hs []string, label string, step func(host string) []string) int {
	t := &tally{}
	var wg sync.WaitGroup
	for _, h := range hs {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			w := prefixed(h, t)
			if err := on(h, w, step(h)...); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) { // a step's own failure is already printed
					fmt.Fprintf(w, "ERROR %v\n", err)
				}
			}
			w.Close()
		}(h)
	}
	wg.Wait()
	if t.ok+t.bad > 0 {
		fmt.Printf("== %d %s, %d need attention\n", t.ok, label, t.bad)
	}
	if t.bad > 0 {
		return 1
	}
	return 0
}

func each(step string) func([]string) int {
	return func(args []string) int {
		hs, _ := hosts()
		return fanOut(hs, "ok", func(string) []string { return []string{step} })
	}
}

// ---- commands --------------------------------------------------------------

func cmdCheck(args []string) int {
	fmt.Println("Asking a fresh agy on each machine (up to 5 min)…")
	return each("check")(args)
}

func cmdRestart(args []string) int {
	yes := len(args) > 0 && args[0] == "-y"
	if yes {
		args = args[1:]
	}
	hs, _ := hosts()
	if len(args) > 0 {
		hs = args
	}
	if !yes && isTTY(os.Stdin) {
		fmt.Printf("Restart every agy session on: %s? Each is interrupted, then resumed on its own conversation. [y/N] ", strings.Join(hs, " "))
		a, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(a)), "y") {
			fmt.Println("Cancelled.")
			return 1
		}
	}
	return fanOut(hs, "ok", func(string) []string { return []string{"restart"} })
}

// resolvePairs turns N=CODE / HOST=CODE arguments into host -> code.
func resolvePairs(hs []string, args []string) (map[string]string, error) {
	pairs := map[string]string{}
	for _, a := range args {
		key, code, ok := strings.Cut(a, "=")
		host := key
		if n, err := strconv.Atoi(key); err == nil {
			host = ""
			if n >= 1 && n <= len(hs) {
				host = hs[n-1]
			}
		}
		if !ok || host == "" || code == "" {
			return nil, fmt.Errorf("bad argument %q (want N=CODE or HOST=CODE)", a)
		}
		pairs[host] = code
	}
	return pairs, nil
}

func finishLogins(pairs map[string]string) int {
	var hs []string
	for h := range pairs {
		hs = append(hs, h)
	}
	return fanOut(hs, "sessions restarted ok", func(h string) []string { return []string{"login-finish", pairs[h]} })
}

func cmdFinish(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: agy-fleet finish N=CODE …")
		return 2
	}
	hs, _ := hosts()
	pairs, err := resolvePairs(hs, args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return finishLogins(pairs)
}

var urlRe = regexp.MustCompile(`(?m)^https://\S+`)

func cmdLogin(args []string) int {
	hs, _ := hosts()
	fmt.Printf("Starting a sign-in on %d machine(s)…\n", len(hs))
	outs := make([]bytes.Buffer, len(hs))
	var wg sync.WaitGroup
	for i, h := range hs {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			if err := on(h, &outs[i], "login-start"); err != nil && outs[i].Len() == 0 {
				fmt.Fprintf(&outs[i], "%v", err)
			}
		}(i, h)
	}
	wg.Wait()
	var ready []int
	for i, h := range hs {
		if u := urlRe.FindString(outs[i].String()); u != "" {
			fmt.Printf("\n%d. %s\n%s\n", i+1, h, u)
			ready = append(ready, i)
		} else {
			s := outs[i].String()
			if len(s) > 300 {
				s = s[len(s)-300:]
			}
			fmt.Printf("\n%d. %s  FAILED: %s\n", i+1, h, strings.TrimSpace(s))
		}
	}
	if len(ready) == 0 {
		return 1
	}
	fmt.Println("\nOpen each link in a browser signed in to the new Google account and copy the code it shows.")
	if !isTTY(os.Stdin) {
		fmt.Println("Then run: agy-fleet finish 1=CODE 2=CODE …")
		return 0
	}
	fmt.Println("Paste the codes as '1. CODE' lines (all at once is fine), or one per prompt in order. Empty line when done.")
	codes := map[int]string{}
	numbered := regexp.MustCompile(`^([0-9]+)[.):=](.+)$`)
	in := bufio.NewReader(os.Stdin)
	for len(codes) < len(ready) {
		next := -1
		for _, i := range ready {
			if _, ok := codes[i]; !ok {
				next = i
				break
			}
		}
		fmt.Printf("code for %d. %s: ", next+1, hs[next])
		line, _ := in.ReadString('\n')
		line = strings.Join(strings.Fields(line), "")
		if line == "" { // empty line or end of input: done
			break
		}
		n := next
		if m := numbered.FindStringSubmatch(line); m != nil {
			n, _ = strconv.Atoi(m[1])
			n--
			line = m[2]
		}
		isReady := false
		for _, i := range ready {
			isReady = isReady || i == n
		}
		if !isReady {
			fmt.Printf("  no pending link %d; ignored\n", n+1)
			continue
		}
		codes[n] = line
	}
	if len(codes) == 0 {
		fmt.Println("No codes entered. Finish later with: agy-fleet finish N=CODE …")
		return 1
	}
	pairs := map[string]string{}
	for i, c := range codes {
		pairs[hs[i]] = c
	}
	fmt.Printf("Signing in %d machine(s) and restarting their sessions…\n", len(pairs))
	return finishLogins(pairs)
}

func cmdSlack(args []string) int {
	host := "local"
	if len(args) > 0 {
		host = args[0]
	}
	var out bytes.Buffer
	err := on(host, io.MultiWriter(os.Stdout, &out), "slack-url")
	if err != nil || !strings.HasPrefix(out.String(), "https://") {
		if err != nil && out.Len() == 0 {
			fmt.Println("ERROR", err)
		}
		return 1
	}
	fmt.Println("\nOpen that, approve, then copy the localhost callback URL your browser fails to load.")
	if !isTTY(os.Stdin) {
		fmt.Printf("Then run: agy-fleet slack-finish %s 'CALLBACK_URL'\n", host)
		return 0
	}
	fmt.Print("callback URL: ")
	cb, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return slackFinishOn(host, strings.TrimSpace(cb))
}

func cmdSlackFinish(args []string) int {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: agy-fleet slack-finish HOST CALLBACK_URL")
		return 2
	}
	return slackFinishOn(args[0], args[1])
}

func slackFinishOn(host, cb string) int {
	if err := on(host, os.Stdout, "slack-finish", cb); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			fmt.Println("ERROR", err)
		}
		return 1
	}
	return 0
}
