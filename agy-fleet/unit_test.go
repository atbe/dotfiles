package main

import (
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"
)

func TestRelaunchArgs(t *testing.T) {
	got := relaunchArgs([]string{"--dangerously-skip-permissions", "--conversation=old", "-i", "hello",
		"--model", "fast", "--resume", "x", "-c", "--prompt-interactive=hi"}, "new")
	want := []string{"--dangerously-skip-permissions", "--model", "fast", "--conversation=new"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestResolvePairs(t *testing.T) {
	hs := []string{"local", "box"}
	got, err := resolvePairs(hs, []string{"1=a=b", "box=c"})
	if err != nil || !reflect.DeepEqual(got, map[string]string{"local": "a=b", "box": "c"}) {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"3=x", "0=x", "box", "box="} {
		if _, err := resolvePairs(hs, []string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestShellQuote(t *testing.T) {
	for _, s := range []string{"plain", "it's", `a"b$c` + "`d`", "x&y;z", ""} {
		out, err := exec.Command("sh", "-c", "printf %s "+shellQuote(s)).Output()
		if err != nil || string(out) != s {
			t.Errorf("%q came back as %q (%v)", s, out, err)
		}
	}
}

func TestProcStart(t *testing.T) {
	// This test process started before now, and after the test binary was built.
	got, ok := procStart(os.Getpid())
	if !ok || got.After(time.Now()) || time.Since(got) > time.Minute {
		t.Fatalf("procStart = %v %v", got, ok)
	}
}

func TestDedupe(t *testing.T) {
	self, _ := os.Hostname()
	got := dedupe([]string{"local", "box", self, "box", "other"})
	if want := []string{"local", "box", "other"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}
