package audit

import (
	"io/fs"
	"path/filepath"
	"strings"
)

const catWorkspace = "Workspace Env"

// CheckWorkspaceEnv flags live .env files that agent file tools can read.
func CheckWorkspaceEnv(e Env) []Finding {
	var out []Finding
	if e.Workspace == "" {
		return nil
	}
	_ = filepath.WalkDir(e.Workspace, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p != e.Workspace && (name == ".git" || name == "node_modules" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".env") &&
			!strings.HasSuffix(name, ".example") &&
			!strings.HasSuffix(name, ".sample") &&
			!strings.HasSuffix(name, ".template") {
			out = append(out, Finding{Category: catWorkspace, Target: p, Risk: RiskMedium,
				Detail: "live .env file readable directly by agent file tools", Source: p})
		}
		return nil
	})
	return out
}
