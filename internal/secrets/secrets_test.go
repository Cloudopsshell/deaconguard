package secrets

import (
	"strings"
	"testing"
)

// fake makes a token-like value of n characters from alphabet. Tests build
// their sample secrets at run time, so no file in the repository holds one.
func fake(alphabet string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[(i*7+3)%len(alphabet)])
	}
	return b.String()
}

const (
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alnum  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	base64 = alnum + "+/"
)

func TestScanFindsEachKind(t *testing.T) {
	sshBody := "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
	pem := "\n" + fake(base64, 64) + "\n"
	cases := []struct {
		name, file, text, rule, severity string
	}{
		{"aws id", "/app/config.py", "KEY = '" + "AK" + "IA" + fake(upper, 16) + "'", "DG-SEC-002", "CRITICAL"},
		{"aws secret", "/app/credentials", "aws_secret_access_key = " + fake(base64, 40), "DG-SEC-003", "CRITICAL"},
		{"github", "/app/deploy.sh", "TOKEN=" + "gh" + "p_" + fake(alnum, 36), "DG-SEC-007", "CRITICAL"},
		{"gitlab", "/app/ci.yml", "token: " + "gl" + "pat-" + fake(alnum, 20), "DG-SEC-008", "CRITICAL"},
		{"stripe", "/app/pay.js", "const k = '" + "sk" + "_live_" + fake(alnum, 24) + "'", "DG-SEC-011", "CRITICAL"},
		{"google", "/app/maps.js", "key=" + "AI" + "za" + fake(alnum, 35), "DG-SEC-005", "HIGH"},
		{"url", "/app/settings.ini", "url = postgres://shop:" + fake(alnum, 12) + "@db.internal:5432/shop", "DG-SEC-020", "HIGH"},
		{"env", "/srv/app/.env", "DB_PASSWORD=" + fake(alnum, 14), "DG-SEC-021", "MEDIUM"},
		{"rsa", "/etc/app/server.key", "-----BEGIN RSA " + "PRIVATE KEY-----" + pem, "DG-SEC-001", "CRITICAL"},
		{"ssh", "/root/backup/id", "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + sshBody + "\n", "DG-SEC-001", "CRITICAL"},
		{"ssh encrypted", "/root/backup/id", "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABA\n", "DG-SEC-001", "MEDIUM"},
		{"pkcs8 encrypted", "/k.pem", "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----" + pem, "DG-SEC-001", "MEDIUM"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			found := Scan(c.file, []byte("first line\n"+c.text+"\n"))
			if len(found) != 1 {
				t.Fatalf("found %d, want 1: %+v", len(found), found)
			}
			f := found[0]
			if f.Rule != c.rule || f.Severity != c.severity || f.Line != 2 || f.Path != c.file {
				t.Fatalf("got %+v", f)
			}
		})
	}
}

func TestScanNeverShowsTheSecret(t *testing.T) {
	token := "gh" + "p_" + fake(alnum, 36)
	found := Scan("/a", []byte(token))
	if len(found) != 1 || strings.Contains(found[0].Masked, token[4:len(token)-4]) {
		t.Fatalf("masked badly: %+v", found)
	}
	if !strings.HasPrefix(found[0].Masked, "ghp_") || !strings.HasSuffix(found[0].Masked, token[len(token)-4:]) {
		t.Fatalf("masked %q", found[0].Masked)
	}
}

func TestScanSkipsPlaceholdersAndOtherFiles(t *testing.T) {
	for name, text := range map[string]string{
		"example key":   "AK" + "IAIOSFODNN7EXAMPLE",
		"env elsewhere": "DB_PASSWORD=" + fake(alnum, 14),
		"env variable":  "url = postgres://shop:${DB_PASSWORD}@db/shop",
		"repeated":      "aws_secret_access_key=" + strings.Repeat("x", 40),
	} {
		if found := Scan("/app/notes.txt", []byte(text)); len(found) != 0 {
			t.Errorf("%s: found %+v", name, found)
		}
	}
	if found := Scan("/etc/ImageMagick-7/mime.xml", []byte(`<mime type="application/pgp-keys" pattern="-----BEGIN PGP `+`PRIVATE KEY BLOCK-----"/>`+"\n")); len(found) != 0 {
		t.Errorf("header only: %+v", found)
	}
	if found := Scan("/app/a.py", []byte("t = '"+"gh"+"p_"+fake(alnum, 36)+"'  # deaconguard:ignore test token\n")); len(found) != 0 {
		t.Errorf("ignored line: %+v", found)
	}
	if found := Scan("/app/.env.example", []byte("API_TOKEN="+fake(alnum, 20))); len(found) != 0 {
		t.Errorf(".env.example: %+v", found)
	}
	if found := Scan("/bin/x", append([]byte{0x7f, 'E', 'L', 'F', 0}, []byte("gh"+"p_"+fake(alnum, 36))...)); len(found) != 0 {
		t.Errorf("binary: %+v", found)
	}
}

func TestWanted(t *testing.T) {
	for name, want := range map[string]bool{
		"/app/config.yaml":                         true,
		"/app/node_modules/x/key.pem":              false,
		"/usr/local/lib/python3.15/test/key.pem":   false,
		"/usr/share/doc/openssl/demo.key":          false,
		"/app/logo.png":                            false,
		"/home/me/project/tests/fixtures/id_rsa":   false,
		"/home/me/go/pkg/mod/example.com/x/key.go": false,
	} {
		if got := Wanted(name, 100); got != want {
			t.Errorf("Wanted(%s) = %v", name, got)
		}
	}
	if Wanted("/app/big.txt", MaxFileBytes+1) {
		t.Error("a large file is read")
	}
}

func TestCollectorCaps(t *testing.T) {
	var c Collector
	text := []byte("-----BEGIN RSA " + "PRIVATE KEY-----\n" + fake(base64, 64) + "\n")
	for i := 0; i < MaxFindings+5; i++ {
		c.Add("/k", text, 2)
	}
	if len(c.Findings) != MaxFindings || c.Dropped != 5 || c.Findings[0].Layer != 2 {
		t.Fatalf("findings %d dropped %d", len(c.Findings), c.Dropped)
	}
}
