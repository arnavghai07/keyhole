package audit

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const catKube = "Kubernetes"

// kubeItem is one entry of a kubeconfig list (clusters/contexts/users) with its
// item-level name and the scalar keys found anywhere beneath it.
type kubeItem struct {
	name   string
	fields map[string]string
}

type kubeFile struct {
	currentContext string
	lists          map[string][]kubeItem // "clusters", "contexts", "users"
}

// kubeconfigPaths returns $KUBECONFIG split on the OS list separator, or
// ~/.kube/config when it is unset.
func kubeconfigPaths(e Env) []string {
	if v := e.env("KUBECONFIG"); v != "" {
		var out []string
		for _, p := range filepath.SplitList(v) {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, e.expand(p))
			}
		}
		return dedupe(out)
	}
	return []string{e.home(".kube", "config")}
}

// CheckKube flags every context whose cluster is not on the local machine.
// The current context is HIGH; inactive contexts are MEDIUM because an agent
// can reach them with `kubectl --context <name>`.
func CheckKube(e Env) []Finding {
	type ctxRef struct {
		item   kubeItem
		source string
	}
	clusters := map[string]kubeItem{}
	users := map[string]kubeItem{}
	var contexts []ctxRef
	seenCtx := map[string]bool{}
	current := ""

	// Merge with kubectl semantics: the first file to define a name wins.
	for _, p := range kubeconfigPaths(e) {
		kf, err := parseKubeconfig(p)
		if err != nil {
			continue
		}
		if current == "" {
			current = kf.currentContext
		}
		for _, c := range kf.lists["clusters"] {
			if _, ok := clusters[c.name]; !ok {
				clusters[c.name] = c
			}
		}
		for _, u := range kf.lists["users"] {
			if _, ok := users[u.name]; !ok {
				users[u.name] = u
			}
		}
		for _, c := range kf.lists["contexts"] {
			if c.name == "" || seenCtx[c.name] {
				continue
			}
			seenCtx[c.name] = true
			contexts = append(contexts, ctxRef{c, p})
		}
	}

	var out []Finding
	for _, c := range contexts {
		name := c.item.name
		cl, ok := clusters[c.item.fields["cluster"]]
		if !ok {
			out = append(out, Finding{Category: catKube, Target: "context:" + name, Risk: RiskLow,
				Detail: fmt.Sprintf("references undefined cluster %q", c.item.fields["cluster"]), Source: c.source})
			continue
		}
		server := cl.fields["server"]
		if isLocalServer(server) {
			continue
		}
		userName := c.item.fields["user"]
		var detail string
		risk := RiskMedium
		if name == current {
			risk = RiskHigh
			detail = fmt.Sprintf("current-context targets remote cluster %s as user %s", server, orNone(userName))
		} else {
			detail = fmt.Sprintf("inactive context still reachable via `kubectl --context %s` -> %s as user %s", name, server, orNone(userName))
		}
		if cred := kubeCredKind(users[userName]); cred != "" {
			detail += "; " + cred
		}
		out = append(out, Finding{Category: catKube, Target: "context:" + name, Risk: risk, Detail: detail, Source: c.source})
	}
	return out
}

func kubeCredKind(u kubeItem) string {
	if u.fields == nil {
		return ""
	}
	f := u.fields
	_, hasExec := f["exec"]
	_, hasAuthProvider := f["auth-provider"]
	switch {
	case f["token"] != "" || f["tokenfile"] != "":
		return "static bearer token"
	case f["client-key-data"] != "" || f["client-key"] != "":
		return "embedded client certificate key"
	case f["password"] != "":
		return "basic-auth password"
	case hasExec:
		if cmd := f["command"]; cmd != "" {
			return "exec credential plugin (" + cmd + ")"
		}
		return "exec credential plugin"
	case hasAuthProvider:
		return "auth-provider plugin"
	}
	return ""
}

// isLocalServer reports whether a cluster API server lives on this machine.
func isLocalServer(server string) bool {
	if server == "" {
		return false
	}
	u, err := url.Parse(server)
	if err != nil {
		return false
	}
	if u.Scheme == "unix" {
		return true
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "localhost", "host.docker.internal", "kubernetes.docker.internal":
		return true
	}
	if strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

func parseKubeconfig(path string) (kubeFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return kubeFile{}, err
	}
	text := strings.TrimPrefix(string(data), "\uFEFF")
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		return parseKubeJSON([]byte(text))
	}
	return parseKubeYAML(text), nil
}

func parseKubeJSON(data []byte) (kubeFile, error) {
	var raw struct {
		CurrentContext string `json:"current-context"`
		Clusters       []struct {
			Name    string         `json:"name"`
			Cluster map[string]any `json:"cluster"`
		} `json:"clusters"`
		Contexts []struct {
			Name    string         `json:"name"`
			Context map[string]any `json:"context"`
		} `json:"contexts"`
		Users []struct {
			Name string         `json:"name"`
			User map[string]any `json:"user"`
		} `json:"users"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return kubeFile{}, err
	}
	kf := kubeFile{currentContext: raw.CurrentContext, lists: map[string][]kubeItem{}}
	for _, c := range raw.Clusters {
		kf.lists["clusters"] = append(kf.lists["clusters"], kubeItem{c.Name, flattenJSON(c.Cluster)})
	}
	for _, c := range raw.Contexts {
		kf.lists["contexts"] = append(kf.lists["contexts"], kubeItem{c.Name, flattenJSON(c.Context)})
	}
	for _, u := range raw.Users {
		kf.lists["users"] = append(kf.lists["users"], kubeItem{u.Name, flattenJSON(u.User)})
	}
	return kf, nil
}

func flattenJSON(m map[string]any) map[string]string {
	out := map[string]string{}
	var walk func(map[string]any)
	walk = func(m map[string]any) {
		for k, v := range m {
			switch t := v.(type) {
			case string:
				out[strings.ToLower(k)] = t
			case map[string]any:
				out[strings.ToLower(k)] = ""
				walk(t)
			default:
				if _, ok := out[strings.ToLower(k)]; !ok {
					out[strings.ToLower(k)] = ""
				}
			}
		}
	}
	walk(m)
	return out
}

// parseKubeYAML understands the block-style YAML that kubectl writes. It is
// intentionally small: it only needs names, servers, context refs and the
// kind of credential each user carries.
func parseKubeYAML(text string) kubeFile {
	kf := kubeFile{lists: map[string][]kubeItem{}}
	section := ""
	dashIndent, keyIndent := -1, -1
	var cur *kubeItem
	flush := func() {
		if cur != nil && section != "" {
			kf.lists[section] = append(kf.lists[section], *cur)
		}
		cur = nil
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r \t")
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(trimmed)

		if indent == 0 && !strings.HasPrefix(trimmed, "-") {
			flush()
			k, v := splitYAMLKey(trimmed)
			section, dashIndent, keyIndent = "", -1, -1
			switch k {
			case "clusters", "contexts", "users":
				section = k
			case "current-context":
				kf.currentContext = v
			}
			continue
		}
		if section == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if dashIndent == -1 {
				dashIndent = indent
			}
			if indent == dashIndent {
				flush()
				cur = &kubeItem{fields: map[string]string{}}
				rest := strings.TrimLeft(strings.TrimPrefix(trimmed, "-"), " ")
				keyIndent = indent + (len(trimmed) - len(rest))
				if rest == "" {
					keyIndent = -1 // first key on the next line sets it
					continue
				}
				trimmed, indent = rest, keyIndent
			} else {
				trimmed = strings.TrimLeft(strings.TrimPrefix(trimmed, "-"), " ")
			}
		}
		if cur == nil {
			continue
		}
		if keyIndent == -1 {
			keyIndent = indent
		}
		k, v := splitYAMLKey(trimmed)
		if k == "" {
			continue
		}
		if k == "name" {
			if indent == keyIndent {
				cur.name = v
			}
			continue
		}
		if _, exists := cur.fields[k]; !exists || v != "" {
			cur.fields[k] = v
		}
	}
	flush()
	return kf
}

func splitYAMLKey(s string) (string, string) {
	k, v, ok := strings.Cut(s, ":")
	if !ok {
		return "", ""
	}
	v = strings.TrimSpace(v)
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return strings.ToLower(strings.TrimSpace(k)), v
}
