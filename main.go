package main

import (
    "bufio"
    "encoding/json"
    "fmt"
    "io/fs"
    "os"
    "os/exec"
    "path/filepath"
    "regexp"
    "strings"
)

type Finding struct {
    Category string
    Target   string
    Risk     string
    Detail   string
}

var secretPatterns = []*regexp.Regexp{
    regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
    regexp.MustCompile(`ghp_[a-zA-Z0-9]{36}`),
    regexp.MustCompile(`github_pat_[a-zA-Z0-9_]{22,}`),
    regexp.MustCompile(`sk-[a-zA-Z0-9\-_]{20,}`),
    regexp.MustCompile(`xox[baprs]-[a-zA-Z0-9-]+`),
}

func main() {
    if len(os.Args) < 2 || os.Args[1] != "audit" {
        fmt.Println("Usage: keyhole audit [workspace-dir]")
        os.Exit(1)
    }

    workspace := "."
    if len(os.Args) >= 3 {
        workspace = os.Args[2]
    }

    var findings []Finding
    findings = append(findings, checkAWS()...)
    findings = append(findings, checkKube()...)
    findings = append(findings, checkGitHub()...)
    findings = append(findings, checkAgentFiles()...)
    findings = append(findings, checkEnvFiles(workspace)...)

    printReport(findings)
}

func checkAWS() []Finding {
    home, _ := os.UserHomeDir()
    awsDir := filepath.Join(home, ".aws")
    if _, err := os.Stat(awsDir); os.IsNotExist(err) {
        return nil
    }
    out, err := exec.Command("aws", "sts", "get-caller-identity", "--output", "json").Output()
    if err != nil {
        return []Finding{{"AWS", "~/.aws", "LOW", "Config directory present, no active STS session"}}
    }
    var id struct {
        Arn string `json:"Arn"`
    }
    _ = json.Unmarshal(out, &id)
    risk := "MEDIUM"
    if strings.Contains(strings.ToLower(id.Arn), "admin") || strings.Contains(id.Arn, ":root") {
        risk = "HIGH"
    }
    return []Finding{{"AWS", id.Arn, risk, "Ambient credentials inherited by child agent processes"}}
}

func checkKube() []Finding {
    home, _ := os.UserHomeDir()
    kubeCfg := filepath.Join(home, ".kube", "config")
    if _, err := os.Stat(kubeCfg); os.IsNotExist(err) {
        return nil
    }
    ctxOut, err := exec.Command("kubectl", "config", "current-context").Output()
    if err != nil {
        return []Finding{{"Kubernetes", "~/.kube/config", "LOW", "Kubeconfig present, unable to read active context"}}
    }
    ctx := strings.TrimSpace(string(ctxOut))
    canIOut, _ := exec.Command("kubectl", "auth", "can-i", "*", "*").Output()
    canI := strings.TrimSpace(string(canIOut))
    risk := "MEDIUM"
    detail := "Agent inherits active kubeconfig context"
    if canI == "yes" {
        risk = "HIGH"
        detail = "cluster-admin (*/*) privileges exposed to agent"
    }
    return []Finding{{"Kubernetes", ctx, risk, detail}}
}

func checkGitHub() []Finding {
    out, err := exec.Command("gh", "auth", "status").CombinedOutput()
    if err != nil {
        return nil
    }
    text := string(out)
    risk := "MEDIUM"
    if strings.Contains(text, "delete_repo") || strings.Contains(text, "admin:org") || strings.Contains(text, "repo") {
        risk = "HIGH"
    }
    return []Finding{{"GitHub CLI", "gh auth", risk, "Broad OAuth scopes inherited by agent bash/MCP tools"}}
}

func checkAgentFiles() []Finding {
    home, _ := os.UserHomeDir()
    targets := []string{
        filepath.Join(home, ".claude"),
        filepath.Join(home, ".cursor", "projects"),
    }
    var findings []Finding
    for _, root := range targets {
        if _, err := os.Stat(root); os.IsNotExist(err) {
            continue
        }
        hitCount := 0
        filesHit := 0
        _ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
            if err != nil || d.IsDir() || d.Name() == ".credentials.json" {
                return nil
            }
            ext := filepath.Ext(path)
            if ext != ".jsonl" && ext != ".json" && ext != ".log" {
                return nil
            }
            c := countSecretsInFile(path)
            if c > 0 {
                hitCount += c
                filesHit++
            }
            return nil
        })
        if hitCount > 0 {
            findings = append(findings, Finding{
                Category: "Agent Cache",
                Target:   root,
                Risk:     "HIGH",
                Detail:   fmt.Sprintf("%d plaintext token/key matches across %d transcript/settings files", hitCount, filesHit),
            })
        }
    }
    return findings
}

func checkEnvFiles(workspace string) []Finding {
    var findings []Finding
    _ = filepath.WalkDir(workspace, func(path string, d fs.DirEntry, err error) error {
        if err != nil {
            return nil
        }
        if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
            return filepath.SkipDir
        }
        if !d.IsDir() && strings.HasPrefix(d.Name(), ".env") &&
            !strings.HasSuffix(d.Name(), ".example") &&
            !strings.HasSuffix(d.Name(), ".sample") &&
            !strings.HasSuffix(d.Name(), ".template") {
            findings = append(findings, Finding{
                Category: "Workspace Env",
                Target:   path,
                Risk:     "MEDIUM",
                Detail:   "Live .env file readable directly by agent file tools",
            })
        }
        return nil
    })
    return findings
}

func countSecretsInFile(path string) int {
    f, err := os.Open(path)
    if err != nil {
        return 0
    }
    defer f.Close()
    scanner := bufio.NewScanner(f)
    buf := make([]byte, 0, 64*1024)
    scanner.Buffer(buf, 10*1024*1024)
    count := 0
    for scanner.Scan() {
        line := scanner.Text()
        for _, re := range secretPatterns {
            if re.MatchString(line) {
                count++
            }
        }
    }
    return count
}

func printReport(findings []Finding) {
    fmt.Println("\nKEYHOLE AUDIT — Local AI Agent Credential & Secret Exposure")
    fmt.Println(strings.Repeat("=", 76))
    if len(findings) == 0 {
        fmt.Println("No ambient cloud credentials or plaintext agent secrets detected.")
        return
    }
    for _, f := range findings {
        fmt.Printf("[%-6s] %-14s | %-32s\n         -> %s\n", f.Risk, f.Category, f.Target, f.Detail)
    }
    fmt.Println(strings.Repeat("=", 76))
    fmt.Printf("Total exposures found: %d\n", len(findings))
}
