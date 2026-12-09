package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"deaconguard/internal/local"
)

func TestSecretStore(t *testing.T) {
	for dir, want := range map[string]bool{
		"/etc/ssh": true, "/root/.ssh": true, "/home/ana/.aws": true, "/home/ana/.config/gcloud": true, "/var/lib/docker": true,
		"/etc/nginx": false, "/home/ana/projects": false, "/home/ana/projects/.ssh": false,
	} {
		if got := secretStore(dir); got != want {
			t.Errorf("secretStore(%s) = %v", dir, got)
		}
	}
}

// The check reads a host's files under DEACONGUARD_HOST_ROOT, leaves out
// where keys belong, and reports each secret masked.
func TestRunSecrets(t *testing.T) {
	root := t.TempDir()
	token := "gh" + "p_" + strings.Repeat("aB3dE5fG7h", 4)[:36]
	write := func(name, text string, mode os.FileMode) {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("bin/sh", "", 0o755)
	write("home/ana/.bash_history", "ls\nexport GITHUB_TOKEN="+token+"\n", 0o600)
	write("var/www/site/config.php", "$url = 'mysql://shop:Hq83ksl2Pw@db/shop';\n", 0o644)
	write("home/ana/.aws/credentials", "aws_secret_access_key = "+strings.Repeat("Ab1/", 10)+"\n", 0o600)
	t.Setenv("DEACONGUARD_HOST_ROOT", root)
	target, err := local.New()
	if err != nil {
		t.Skip(err)
	}
	result := runSecrets(NewExecutor(target, false, nil))
	if len(result.Findings) != 2 {
		t.Fatalf("findings = %+v", result.Findings)
	}
	if !strings.HasPrefix(result.Summary, "2 secrets found in ") {
		t.Errorf("summary = %q", result.Summary)
	}
	for _, f := range result.Findings {
		if strings.Contains(f.Evidence, token[6:30]) || strings.Contains(f.Title, token) {
			t.Errorf("the secret leaked: %+v", f)
		}
	}
	if !strings.Contains(result.Findings[0].Title, "/home/ana/.bash_history:2") {
		t.Errorf("first finding %+v", result.Findings[0])
	}
	if !strings.HasPrefix(result.Findings[1].Detail, "Every account on the machine can read this file") {
		t.Errorf("world-readable not said: %+v", result.Findings[1])
	}
}
