package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	defaultOwnerName = "Ibrahim Ahmed (Abe)"
	ProfilePersonal  = "personal"
	ProfileWork      = "work"
)

type Identity struct {
	Name     string
	Device   string
	Hostname string
	OS       string
	Arch     string
	Extra    map[string]string
}

func WhoamiPath(home string) string {
	return filepath.Join(home, "whoami")
}

func NormalizeProfile(s string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	switch v {
	case ProfilePersonal, ProfileWork:
		return v, nil
	default:
		return "", fmt.Errorf("invalid profile %q (expected %q or %q)", s, ProfilePersonal, ProfileWork)
	}
}

func currentPlatform() string {
	switch runtime.GOOS {
	case "darwin":
		return "mac"
	default:
		return runtime.GOOS
	}
}

func ReadIdentity(path string) (*Identity, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	id := &Identity{Extra: map[string]string{}}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		switch k {
		case "name":
			id.Name = v
		case "device":
			id.Device = strings.ToLower(v)
		case "hostname":
			id.Hostname = v
		case "os":
			id.OS = v
		case "arch":
			id.Arch = v
		default:
			id.Extra[k] = v
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, true, err
	}
	return id, true, nil
}

func BuildDefaultIdentity(device string) *Identity {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	return &Identity{
		Name:     defaultOwnerName,
		Device:   device,
		Hostname: host,
		OS:       currentPlatform(),
		Arch:     runtime.GOARCH,
		Extra:    map[string]string{},
	}
}

func FormatIdentity(id *Identity) string {
	var b strings.Builder
	b.WriteString("# Machine identity (used by dotfiles)\n")
	if id.Name != "" {
		fmt.Fprintf(&b, "name=%s\n", id.Name)
	}
	if id.Device != "" {
		fmt.Fprintf(&b, "device=%s\n", id.Device)
	}
	if id.Hostname != "" {
		fmt.Fprintf(&b, "hostname=%s\n", id.Hostname)
	}
	if id.OS != "" {
		fmt.Fprintf(&b, "os=%s\n", id.OS)
	}
	if id.Arch != "" {
		fmt.Fprintf(&b, "arch=%s\n", id.Arch)
	}
	return b.String()
}

func SeedIdentity(path, device string) (*Identity, error) {
	prof, err := NormalizeProfile(device)
	if err != nil {
		return nil, err
	}
	id := BuildDefaultIdentity(prof)
	if err := writeFileAtomic(path, []byte(FormatIdentity(id)), 0o644); err != nil {
		return nil, err
	}
	return id, nil
}

// SetIdentityDevice updates device= in ~/whoami, or seeds ~/whoami if missing.
func SetIdentityDevice(path, device string) (*Identity, error) {
	prof, err := NormalizeProfile(device)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return SeedIdentity(path, prof)
	}
	if err != nil {
		return nil, err
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	replaced := false
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		k, _, ok := strings.Cut(trimmed, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "device") {
			lines[i] = "device=" + prof
			replaced = true
			break
		}
	}
	if !replaced {
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = append(lines[:len(lines)-1], "device="+prof, "")
		} else {
			lines = append(lines, "device="+prof)
		}
	}
	out := strings.Join(lines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	if err := writeFileAtomic(path, []byte(out), 0o644); err != nil {
		return nil, err
	}
	id, _, err := ReadIdentity(path)
	return id, err
}

func promptDeviceProfile(defaultProfile string) string {
	var in *os.File
	var out *os.File
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer tty.Close()
		in = tty
		out = tty
	} else {
		return defaultProfile
	}

	reader := bufio.NewReader(in)
	for {
		fmt.Fprintf(out, "Device profile [work/personal] (default: %s): ", defaultProfile)
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			return defaultProfile
		}
		choice := strings.ToLower(strings.TrimSpace(line))
		if choice == "" {
			return defaultProfile
		}
		switch choice {
		case "w", "work":
			return ProfileWork
		case "p", "personal":
			return ProfilePersonal
		default:
			fmt.Fprintf(out, "Please enter 'work' or 'personal'.\n")
		}
	}
}

// EnsureIdentity reads ~/whoami or seeds it if absent.
// Returns (identity, wasSeeded, error).
func EnsureIdentity(home string, interactive bool, overrideDevice string, dryRun bool) (*Identity, bool, error) {
	path := WhoamiPath(home)
	id, exists, err := ReadIdentity(path)
	if err != nil {
		return nil, false, err
	}

	if exists {
		if overrideDevice != "" {
			prof, err := NormalizeProfile(overrideDevice)
			if err != nil {
				return nil, false, err
			}
			id.Device = prof
			return id, false, nil
		}
		if id.Device == "" {
			id.Device = ProfileWork
		} else if _, err := NormalizeProfile(id.Device); err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		return id, false, nil
	}

	device := ProfileWork
	if overrideDevice != "" {
		prof, err := NormalizeProfile(overrideDevice)
		if err != nil {
			return nil, false, err
		}
		device = prof
	} else if interactive {
		device = promptDeviceProfile(ProfileWork)
	}

	if dryRun {
		return BuildDefaultIdentity(device), true, nil
	}

	seeded, err := SeedIdentity(path, device)
	if err != nil {
		return nil, false, err
	}
	return seeded, true, nil
}
