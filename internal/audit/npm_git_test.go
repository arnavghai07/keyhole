package audit

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
)

func TestNPMRC(t *testing.T) {
	e := testEnv(t, nil)
	token := "npm_" + fakeRandom[:36]
	quoted := "npm_" + fakeRandom[8:44]
	auth := base64.StdEncoding.EncodeToString([]byte("octo:notarealpassword"))
	password := base64.StdEncoding.EncodeToString([]byte("notarealpassword2"))
	commented := "npm_" + strings.Repeat("c0Mm", 9)
	path := write(t, e.home(".npmrc"), strings.Join([]string{
		"\uFEFF; //old.example/:_authToken=" + commented,
		"# _authToken=" + commented,
		"  # _password=" + commented,
		"",
		"registry=https://registry.npmjs.org/",
		"//registry.npmjs.org/:_authToken=" + token + "\r",
		`//npm.corp.example:8443/team/:_authToken = "` + quoted + `"`,
		"_auth=" + auth,
		"//legacy.example/:username=octo",
		"//legacy.example/:_password=" + password,
		"//ci.example/:_authToken=${NPM_TOKEN}",
		"//empty.example/:_authToken=",
		"",
	}, "\n"))

	fs := CheckNPM(e)
	m := byTarget(fs)
	for target, evidence := range map[string]string{
		"npm:registry.npmjs.org":         MaskSecret(token),
		"npm:npm.corp.example:8443/team": MaskSecret(quoted),
		"npm:default registry":           "****",
		"npm:legacy.example":             "****",
	} {
		if f := one(t, m, target); f.Risk != RiskHigh || f.Evidence != evidence || f.Source != path {
			t.Errorf("%s: %+v, want HIGH with evidence %q", target, f, evidence)
		}
	}
	if f := one(t, m, "npm:ci.example"); f.Risk != RiskLow || f.Evidence != "" {
		t.Errorf("an env reference is not a stored secret: %+v", f)
	}
	if len(fs) != 5 {
		t.Errorf("want 5 findings, got %d: %+v", len(fs), fs)
	}
	assertNoRaw(t, fs, token, quoted, auth, password, commented, "notarealpassword")
}

func TestNPMRCCleanOrMissing(t *testing.T) {
	e := testEnv(t, nil)
	if fs := CheckNPM(e); len(fs) != 0 {
		t.Errorf("missing file: %+v", fs)
	}
	write(t, e.home(".npmrc"), "registry=https://registry.npmjs.org/\n")
	if fs := Run(e); len(fs) != 0 {
		t.Errorf("false positive on a clean .npmrc: %+v", fs)
	}
}

func TestGitCredentials(t *testing.T) {
	e := testEnv(t, nil)
	corp := "corp-" + fakeRandom[:20]
	path := write(t, e.home(".git-credentials"), strings.Join([]string{
		"https://octo:" + fakeGHP + "@github.com\r",
		"http://ci:" + corp + "@git.corp.example:8080/team/repo.git",
		"https://" + fakeFineGrain + ":x-oauth-basic@ghe.example",
		"https://bob:notareal@pass@word@raw.example", // unescaped "@"
		"",
		"https://github.com/octo/repo",        // no credentials
		"https://octo@userless.example",       // username only
		"https://example.com/a:b@c",           // "@" in the path
		"ssh://git:" + corp + "@ssh.example",  // not http(s)
		"# https://no.example is just a note", // not a credential line
	}, "\n"))

	fs := CheckGitCredentials(e)
	m := byTarget(fs)
	for target, secret := range map[string]string{
		"git:github.com":            fakeGHP,
		"git:git.corp.example:8080": corp,
		"git:ghe.example":           fakeFineGrain,
		"git:raw.example":           "notareal@pass@word",
	} {
		if f := one(t, m, target); f.Risk != RiskHigh || f.Evidence != MaskSecret(secret) || f.Source != path {
			t.Errorf("%s: %+v, want HIGH with evidence %q", target, f, MaskSecret(secret))
		}
	}
	if len(fs) != 4 {
		t.Errorf("want 4 findings, got %d: %+v", len(fs), fs)
	}
	if f := one(t, m, "git:github.com"); !strings.Contains(f.Detail, "classic personal access token") {
		t.Errorf("GitHub token type not named: %+v", f)
	}
	assertNoRaw(t, fs, fakeGHP, corp, fakeFineGrain, "notareal@pass", "pass@word")
}

func TestGitCredentialsMissing(t *testing.T) {
	e := testEnv(t, nil)
	if fs := CheckGitCredentials(e); len(fs) != 0 {
		t.Errorf("missing file: %+v", fs)
	}
}

// Both checks must be wired into Run, and its report must stay masked.
func TestRunIncludesNPMAndGitCredentials(t *testing.T) {
	e := testEnv(t, nil)
	token := "npm_" + fakeRandom[:36]
	write(t, filepath.Join(e.Home, ".npmrc"), "//registry.npmjs.org/:_authToken="+token+"\n")
	write(t, filepath.Join(e.Home, ".git-credentials"), "https://octo:"+fakeGHP+"@github.com\n")
	fs := Run(e)
	m := byTarget(fs)
	one(t, m, "npm:registry.npmjs.org")
	one(t, m, "git:github.com")
	assertNoRaw(t, fs, token, fakeGHP)
}
