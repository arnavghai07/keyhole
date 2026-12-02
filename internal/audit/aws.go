package audit

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

const catAWS = "AWS"

// CheckAWS inspects AWS environment variables and every profile in the shared
// credentials and config files. Env vars are checked even when ~/.aws is absent.
func CheckAWS(e Env) []Finding {
	var out []Finding
	out = append(out, checkAWSEnv(e)...)

	credPath := e.home(".aws", "credentials")
	if p := e.env("AWS_SHARED_CREDENTIALS_FILE"); p != "" {
		credPath = e.expand(p)
	}
	out = append(out, checkAWSFile(credPath, false)...)

	cfgPath := e.home(".aws", "config")
	if p := e.env("AWS_CONFIG_FILE"); p != "" {
		cfgPath = e.expand(p)
	}
	out = append(out, checkAWSFile(cfgPath, true)...)
	return out
}

// classifyAWSKey distinguishes long-lived IAM user keys (AKIA) from temporary
// STS session keys (ASIA).
func classifyAWSKey(id string) (string, Risk) {
	switch {
	case strings.HasPrefix(id, "AKIA"):
		return "long-lived static IAM access key (AKIA)", RiskHigh
	case strings.HasPrefix(id, "ASIA"):
		return "temporary STS session key (ASIA)", RiskMedium
	default:
		return "access key with unrecognized prefix", RiskMedium
	}
}

func checkAWSEnv(e Env) []Finding {
	var out []Finding
	id := e.env("AWS_ACCESS_KEY_ID")
	secret := e.env("AWS_SECRET_ACCESS_KEY")
	token := e.env("AWS_SESSION_TOKEN")
	if id != "" {
		kind, risk := classifyAWSKey(id)
		detail := kind + " exported in environment; inherited by every agent subprocess"
		switch {
		case secret == "":
			detail += " (no AWS_SECRET_ACCESS_KEY set)"
		case strings.HasPrefix(id, "ASIA") && token == "":
			detail += " (AWS_SESSION_TOKEN missing; key may be unusable)"
		}
		out = append(out, Finding{Category: catAWS, Target: "env:AWS_ACCESS_KEY_ID", Risk: risk,
			Detail: detail, Evidence: MaskSecret(id)})
	} else if secret != "" {
		out = append(out, Finding{Category: catAWS, Target: "env:AWS_SECRET_ACCESS_KEY", Risk: RiskMedium,
			Detail: "secret access key exported without AWS_ACCESS_KEY_ID", Evidence: MaskSecret(secret)})
	}
	for _, k := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE"} {
		if v := e.env(k); v != "" {
			out = append(out, Finding{Category: catAWS, Target: "env:" + k, Risk: RiskLow,
				Detail: fmt.Sprintf("selects profile %q for every AWS SDK/CLI call made by agents", v)})
		}
	}
	return out
}

type iniSection struct {
	name string
	keys map[string]string
}

// parseINI is a minimal reader for AWS-style INI files.
func parseINI(path string) ([]iniSection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var secs []iniSection
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			secs = append(secs, iniSection{name: strings.TrimSpace(line[1 : len(line)-1]), keys: map[string]string{}})
			continue
		}
		if len(secs) == 0 {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			secs[len(secs)-1].keys[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return secs, sc.Err()
}

func checkAWSFile(path string, isConfig bool) []Finding {
	secs, err := parseINI(path)
	if err != nil {
		return nil
	}
	var out []Finding
	for _, s := range secs {
		name := s.name
		if isConfig {
			if after, ok := strings.CutPrefix(name, "profile "); ok {
				name = strings.TrimSpace(after)
			} else if name != "default" {
				continue // sso-session, services, etc. are not profiles
			}
		}
		target := "profile:" + name
		add := func(r Risk, detail, evidence string) {
			out = append(out, Finding{Category: catAWS, Target: target, Risk: r, Detail: detail, Evidence: evidence, Source: path})
		}
		if id := s.keys["aws_access_key_id"]; id != "" {
			kind, risk := classifyAWSKey(id)
			add(risk, kind+" stored in plaintext; usable via --profile "+name, MaskSecret(id))
		}
		if arn := s.keys["role_arn"]; arn != "" {
			risk := RiskMedium
			if privilegedName(arn) {
				risk = RiskHigh
			}
			via := s.keys["source_profile"]
			if via == "" {
				via = s.keys["credential_source"]
			}
			add(risk, fmt.Sprintf("can assume role %s (via %s)", arn, orNone(via)), "")
		}
		if s.keys["sso_start_url"] != "" || s.keys["sso_session"] != "" {
			risk := RiskMedium
			role := s.keys["sso_role_name"]
			if privilegedName(role) {
				risk = RiskHigh
			}
			add(risk, fmt.Sprintf("IAM Identity Center profile (role %s); cached SSO tokens let agents mint credentials without prompting", orNone(role)), "")
		}
		if cp := s.keys["credential_process"]; cp != "" {
			add(RiskMedium, "credential_process runs automatically to fetch credentials: "+firstWord(cp), "")
		}
		if s.keys["web_identity_token_file"] != "" {
			add(RiskMedium, "web identity token file grants role credentials", "")
		}
	}
	return out
}

func privilegedName(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "admin") || strings.Contains(l, ":root") || strings.Contains(l, "poweruser")
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func firstWord(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}
