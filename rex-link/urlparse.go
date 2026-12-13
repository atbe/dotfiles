package main

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// CallbackInfo summarizes what a URL targets and whether it expects a loopback
// callback back to the initiating remote host.
type CallbackInfo struct {
	RawURL          string `json:"raw_url"`
	Host            string `json:"host,omitempty"`
	ServiceName     string `json:"service_name,omitempty"`
	DirectLocalhost bool   `json:"direct_localhost,omitempty"`
	IsOAuthCallback bool   `json:"is_oauth_callback,omitempty"`
	IsAuthLike      bool   `json:"is_auth_like,omitempty"`
	Ports           []int  `json:"ports,omitempty"`
	RedirectURI     string `json:"redirect_uri,omitempty"`
	CallbackScheme  string `json:"callback_scheme,omitempty"`
	State           string `json:"state,omitempty"`
}

var priorityRedirectParams = []string{
	"redirect_uri",
	"redirect_url",
	"callback",
	"callback_url",
	"return_to",
	"returnto",
	"post_logout_redirect_uri",
	"continue",
	"next",
	"redirect",
	"url",
	"target",
	"success_url",
	"finish_url",
	"dest",
	"destination",
}

const defaultDaemonPort = 7619

// ExtractCallbacks inspects rawURL for direct loopback targets and nested OAuth
// loopback callback URLs (up to 3 levels of URL encoding / wrapping).
func ExtractCallbacks(rawURL string) CallbackInfo {
	return ExtractCallbacksWithDaemonPort(rawURL, defaultDaemonPort)
}

// ExtractCallbacksWithDaemonPort inspects rawURL like ExtractCallbacks while
// excluding rex-link's own daemon routes on daemonPort (in addition to 7619).
func ExtractCallbacksWithDaemonPort(rawURL string, daemonPort int) CallbackInfo {
	info := CallbackInfo{RawURL: strings.TrimSpace(rawURL)}
	if info.RawURL == "" {
		return info
	}

	u, err := url.Parse(info.RawURL)
	if err != nil || u.Scheme == "" {
		return info
	}

	info.Host = u.Host
	info.IsAuthLike = isAuthLikeURL(u)

	// Case 1: Direct loopback link (e.g., http://localhost:8080/login).
	// Exclude rex-link's own local daemon UI/jump routes so clicking a
	// provenance deeplink inside a remote terminal opens on the Mac browser
	// directly rather than trying to port-forward remote port 7619.
	if isWebScheme(u.Scheme) && isLoopbackHost(u.Hostname()) {
		if port := effectivePort(u); port > 0 {
			if isRexLinkDaemonURL(u, port, daemonPort) {
				info.ServiceName = "rex-link"
				return info
			}
			info.DirectLocalhost = true
			info.Ports = []int{port}
			info.CallbackScheme = strings.ToLower(u.Scheme)
			info.ServiceName = "localhost:" + strconv.Itoa(port)
			return info
		}
	}

	// Case 2: External URL that may contain loopback redirect_uri / callback query params.
	seenPorts := map[int]bool{}
	scanNestedURL(u, 0, daemonPort, &info, seenPorts)

	info.ServiceName = classifyService(u, info.IsOAuthCallback || info.IsAuthLike)
	return info
}

func scanNestedURL(u *url.URL, depth, daemonPort int, info *CallbackInfo, seenPorts map[int]bool) {
	if u == nil || depth > 3 {
		return
	}
	q := u.Query()
	if len(q) == 0 {
		return
	}

	if info.State == "" {
		if st := strings.TrimSpace(q.Get("state")); st != "" {
			info.State = st
		}
	}

	// Check known redirect parameter names first so RedirectURI prefers canonical OAuth params.
	checked := map[string]bool{}
	for _, want := range priorityRedirectParams {
		for k, vals := range q {
			if strings.EqualFold(k, want) {
				checked[k] = true
				for _, v := range vals {
					inspectParamValue(v, depth, daemonPort, info, seenPorts)
				}
			}
		}
	}

	// Scan remaining parameters in case a provider uses an uncommon param name.
	for k, vals := range q {
		if checked[k] {
			continue
		}
		for _, v := range vals {
			inspectParamValue(v, depth, daemonPort, info, seenPorts)
		}
	}
}

func inspectParamValue(val string, depth, daemonPort int, info *CallbackInfo, seenPorts map[int]bool) {
	candidates := []string{strings.TrimSpace(val)}
	if unesc, err := url.QueryUnescape(val); err == nil && unesc != val {
		candidates = append(candidates, strings.TrimSpace(unesc))
	}

	for _, cand := range candidates {
		if cand == "" || (!strings.Contains(cand, "://") && !strings.HasPrefix(cand, "/")) {
			continue
		}
		nested, err := url.Parse(cand)
		if err != nil {
			continue
		}
		if isWebScheme(nested.Scheme) && isLoopbackHost(nested.Hostname()) {
			if port := effectivePort(nested); port > 0 {
				if isRexLinkDaemonURL(nested, port, daemonPort) {
					continue
				}
				info.IsOAuthCallback = true
				if info.RedirectURI == "" {
					info.RedirectURI = cand
					info.CallbackScheme = strings.ToLower(nested.Scheme)
				}
				if !seenPorts[port] {
					seenPorts[port] = true
					info.Ports = append(info.Ports, port)
				}
			}
			continue
		}
		if nested.RawQuery != "" {
			scanNestedURL(nested, depth+1, daemonPort, info, seenPorts)
		}
	}
}

func isWebScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

func isRexLinkDaemonURL(u *url.URL, port, daemonPort int) bool {
	if port != defaultDaemonPort && (daemonPort <= 0 || port != daemonPort) {
		return false
	}
	p := u.Path
	return p == "" || p == "/" || p == "/jump" || strings.HasPrefix(p, "/jump/") || strings.HasPrefix(p, "/open/")
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "0.0.0.0" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func effectivePort(u *url.URL) int {
	pStr := u.Port()
	if pStr == "" {
		return 0
	}
	p, err := strconv.Atoi(pStr)
	if err == nil && p >= 1 && p <= 65535 {
		return p
	}
	return 0
}

func isAuthLikeURL(u *url.URL) bool {
	if !isWebScheme(u.Scheme) {
		return false
	}
	q := u.Query()
	for _, key := range []string{"redirect_uri", "client_id", "code_challenge", "response_type", "oauth_token"} {
		if q.Get(key) != "" {
			return true
		}
	}
	lowerPath := strings.ToLower(u.Path)
	for _, tok := range []string{"/oauth", "/authorize", "/auth/", "/login", "/signin", "/sign-in", "/sso", "/consent", "/device"} {
		if strings.Contains(lowerPath, tok) {
			return true
		}
	}
	lowerHost := strings.ToLower(u.Hostname())
	for _, prefix := range []string{"auth.", "login.", "accounts.", "id.", "sso.", "oauth."} {
		if strings.HasPrefix(lowerHost, prefix) {
			return true
		}
	}
	return false
}

func classifyService(u *url.URL, auth bool) string {
	host := strings.ToLower(u.Hostname())
	suffix := ""
	if auth {
		suffix = " OAuth"
	}
	switch {
	case host == "slack.com" || strings.HasSuffix(host, ".slack.com"):
		return "Slack" + suffix
	case host == "accounts.google.com" || strings.HasSuffix(host, ".google.com"):
		return "Google" + suffix
	case host == "github.com" || strings.HasSuffix(host, ".github.com"):
		return "GitHub" + suffix
	case host == "claude.ai" || strings.HasSuffix(host, ".anthropic.com"):
		return "Claude" + suffix
	case host == "auth.openai.com" || strings.HasSuffix(host, ".openai.com"):
		return "OpenAI" + suffix
	case host == "linear.app" || strings.HasSuffix(host, ".linear.app"):
		return "Linear" + suffix
	case host == "notion.so" || strings.HasSuffix(host, ".notion.so") || strings.HasSuffix(host, ".notion.com"):
		return "Notion" + suffix
	case strings.Contains(host, "infisical"):
		return "Infisical" + suffix
	case strings.Contains(host, "tailscale"):
		return "Tailscale" + suffix
	case host != "":
		return host
	default:
		return "Link"
	}
}
