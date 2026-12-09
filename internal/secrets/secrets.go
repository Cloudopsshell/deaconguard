// Package secrets finds passwords, keys and tokens left in files: in a
// container image's layers, on a machine, or in a project's folder. It reads
// text only, and reports where a secret is and what kind it is, never the
// secret itself: Finding.Masked keeps at most its first and last characters.
//
// The rules are DeaconGuard's own, written from the token formats the
// providers publish (a fixed prefix and an alphabet, such as GitHub's ghp_).
// Each rule has short keywords that must appear before its pattern runs, so
// a file without them costs one quick search.
package secrets

import (
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Limits for one file, and for all the files of one scan.
const (
	// MaxFileBytes is the largest file read; secrets live in small text files.
	MaxFileBytes = 1 << 20
	// MaxFindings bounds what one scan reports.
	MaxFindings = 200
	// sniffBytes are read to tell text from binary.
	sniffBytes = 8 << 10
	// maxLineBytes bounds the line shown around a match.
	maxLineBytes = 4 << 10
)

// Finding is one secret in one file.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	// Kind names the secret, such as "AWS access key".
	Kind string `json:"kind"`
	Path string `json:"path"`
	Line int    `json:"line"`
	// Masked shows a few characters of the secret, such as "ghp_…k3Zq",
	// so a person can tell which one it is; never the whole value.
	Masked string `json:"masked"`
	// Layer is the image layer it is in, counted from 1; 0 outside images.
	// Deleted says a later layer deletes its file, which leaves the secret
	// in the image all the same.
	Layer   int  `json:"layer,omitempty"`
	Deleted bool `json:"deleted,omitempty"`
}

// Rule describes a rule, for documentation and SARIF.
type Rule struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Kind     string `json:"kind"`
	// Fix says what to do about a secret of this kind.
	Fix string `json:"fix"`
}

type rule struct {
	Rule
	keywords [][]byte
	pattern  *regexp.Regexp
	// group is the submatch that holds the secret; 0 for the whole match.
	group int
	// only, when set, limits the rule to files it accepts by path.
	only func(name string) bool
	// mask shows this many leading characters, besides the last four.
	mask int
}

const rotate = "Remove it from the file and from the image or repository's history, then revoke it and issue a new one: anyone who read the file can use it."

var rules = []rule{
	{Rule{"DG-SEC-001", "CRITICAL", "Private key", "Remove the key from the file, the image and the repository's history, and replace it with a new key pair: anyone who read the file holds the key. Keep keys in a secret store and mount them at run time."},
		kw("PRIVATE KEY"), regexp.MustCompile(`-----BEGIN ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?)-----`), 1, nil, 0},
	{Rule{"DG-SEC-002", "CRITICAL", "AWS access key", rotate + " In AWS, deactivate the access key in IAM."},
		kw("AKIA", "ASIA"), regexp.MustCompile(`\b((?:AKIA|ASIA)[A-Z2-7]{16})\b`), 1, nil, 4},
	{Rule{"DG-SEC-003", "CRITICAL", "AWS secret access key", rotate + " In AWS, deactivate the access key in IAM."},
		kw("aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", "SecretAccessKey", "secret_access_key"),
		regexp.MustCompile(`(?i)(?:aws_?secret_?access_?key|secretaccesskey)["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})\b`), 1, nil, 0},
	{Rule{"DG-SEC-004", "CRITICAL", "Google Cloud service account key", rotate + " In Google Cloud, delete the key under IAM, Service accounts."},
		kw(`"service_account"`), regexp.MustCompile(`"type"\s*:\s*"service_account"[\s\S]{0,1000}?"private_key_id"\s*:\s*"([0-9a-f]{40})"`), 1, nil, 0},
	{Rule{"DG-SEC-005", "HIGH", "Google API key", rotate + " In Google Cloud, delete or restrict the key under APIs & Services, Credentials."},
		kw("AIza"), regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})\b`), 1, nil, 4},
	{Rule{"DG-SEC-006", "CRITICAL", "Azure storage account key", rotate + " In Azure, rotate the storage account's access keys."},
		kw("AccountKey="), regexp.MustCompile(`AccountKey=([A-Za-z0-9+/]{86}==)`), 1, nil, 0},
	{Rule{"DG-SEC-007", "CRITICAL", "GitHub token", rotate + " On GitHub, revoke it under Settings, Developer settings."},
		kw("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), regexp.MustCompile(`\b((?:gh[pousr]_[A-Za-z0-9]{36,255})|(?:github_pat_[A-Za-z0-9_]{60,255}))\b`), 1, nil, 4},
	{Rule{"DG-SEC-008", "CRITICAL", "GitLab token", rotate + " In GitLab, revoke it under the user's or project's access tokens."},
		kw("glpat-", "gldt-", "glrt-"), regexp.MustCompile(`\b((?:glpat|gldt|glrt)-[A-Za-z0-9_-]{20,})\b`), 1, nil, 6},
	{Rule{"DG-SEC-009", "HIGH", "Slack token", rotate + " In Slack, revoke it on the app's OAuth page."},
		kw("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"), regexp.MustCompile(`\b(xox[abprs]-[0-9]{6,}-[A-Za-z0-9-]{10,})\b`), 1, nil, 5},
	{Rule{"DG-SEC-010", "HIGH", "Slack webhook", rotate + " In Slack, remove the webhook and add a new one."},
		kw("hooks.slack.com/"), regexp.MustCompile(`https://hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9/_]{20,})`), 1, nil, 0},
	{Rule{"DG-SEC-011", "CRITICAL", "Stripe secret key", rotate + " In Stripe, roll the key under Developers, API keys."},
		kw("sk_live_", "rk_live_"), regexp.MustCompile(`\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b`), 1, nil, 8},
	{Rule{"DG-SEC-012", "HIGH", "npm token", rotate + " On npmjs.com, delete the token under Access Tokens."},
		kw("npm_"), regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`), 1, nil, 4},
	{Rule{"DG-SEC-013", "HIGH", "PyPI token", rotate + " On pypi.org, remove the token under Account settings, API tokens."},
		kw("pypi-AgE"), regexp.MustCompile(`\b(pypi-AgE[A-Za-z0-9_-]{50,})`), 1, nil, 5},
	{Rule{"DG-SEC-014", "HIGH", "Docker Hub token", rotate + " On Docker Hub, delete the token under Account settings, Personal access tokens."},
		kw("dckr_pat_", "dckr_oat_"), regexp.MustCompile(`\b(dckr_(?:pat|oat)_[A-Za-z0-9_-]{24,})`), 1, nil, 9},
	{Rule{"DG-SEC-015", "HIGH", "SendGrid API key", rotate + " In SendGrid, delete the key under Settings, API Keys."},
		kw("SG."), regexp.MustCompile(`\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b`), 1, nil, 3},
	{Rule{"DG-SEC-016", "HIGH", "OpenAI API key", rotate + " In OpenAI, delete the key on the API keys page."},
		kw("sk-proj-", "sk-svcacct-", "sk-admin-"), regexp.MustCompile(`\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,})`), 1, nil, 8},
	{Rule{"DG-SEC-017", "HIGH", "Anthropic API key", rotate + " In the Claude Console, delete the key on the API keys page."},
		kw("sk-ant-"), regexp.MustCompile(`\b(sk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{80,})`), 1, nil, 10},
	{Rule{"DG-SEC-018", "HIGH", "Hugging Face token", rotate + " On Hugging Face, delete the token under Settings, Access Tokens."},
		kw("hf_"), regexp.MustCompile(`\b(hf_[A-Za-z]{34,})\b`), 1, nil, 3},
	{Rule{"DG-SEC-019", "HIGH", "DigitalOcean token", rotate + " In DigitalOcean, delete the token under API, Tokens."},
		kw("dop_v1_", "doo_v1_", "dor_v1_"), regexp.MustCompile(`\b(do[por]_v1_[a-f0-9]{64})\b`), 1, nil, 7},
	{Rule{"DG-SEC-020", "HIGH", "Password in a connection URL", "Move the password out of the URL into a secret the program reads at run time, and change it: anyone who read the file has it."},
		kw("://"), regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|ftp|smtp|ldap)://[^/\s:@"'<>]{1,64}:([^/\s:@"'<>]{6,128})@[A-Za-z0-9.-]+`), 1, nil, 0},
	{Rule{"DG-SEC-021", "MEDIUM", "Password or key in a .env file", "Keep .env files out of images and repositories (add them to .dockerignore and .gitignore), pass the values as secrets at run time, and change any that were shared."},
		kw("="), regexp.MustCompile(`(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|TOKEN|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*["']?([^\s"'#$]{8,})`), 1, envFile, 0},
}

func kw(words ...string) [][]byte {
	out := make([][]byte, len(words))
	for index, word := range words {
		out[index] = []byte(word)
	}
	return out
}

// envFile accepts .env, .env.production and the like, but not examples.
func envFile(name string) bool {
	base := path.Base(name)
	if base != ".env" && !strings.HasPrefix(base, ".env.") {
		return false
	}
	for _, sample := range []string{"example", "sample", "template", "dist", "defaults"} {
		if strings.Contains(strings.ToLower(base), sample) {
			return false
		}
	}
	return true
}

// Rules lists every rule.
func Rules() []Rule {
	list := make([]Rule, len(rules))
	for index, r := range rules {
		list[index] = r.Rule
	}
	return list
}

// RuleByID returns a rule, for its fix.
func RuleByID(id string) (Rule, bool) {
	for _, r := range rules {
		if r.ID == id {
			return r.Rule, true
		}
	}
	return Rule{}, false
}

// placeholders are values that show how to set a secret rather than being one.
var placeholders = []string{"example", "sample", "changeme", "change_me", "change-me", "your", "xxxx", "****", "dummy", "fake",
	"placeholder", "redacted", "password", "secret", "insert", "replace", "todo", "<", ">", "${", "{{", "%(", "$("}

func placeholder(value string) bool {
	lower := strings.ToLower(value)
	for _, p := range placeholders {
		if strings.Contains(lower, p) {
			return true
		}
	}
	// One character repeated, such as 0000000000000000.
	if strings.Count(value, value[:1]) == len(value) {
		return true
	}
	return false
}

// Binary reports whether data looks like a binary file: a NUL byte near its start.
func Binary(data []byte) bool {
	return bytes.IndexByte(data[:min(len(data), sniffBytes)], 0) >= 0
}

// binaryExtensions are skipped without reading.
var binaryExtensions = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".ico": true, ".webp": true, ".svg": true, ".woff": true, ".woff2": true,
	".ttf": true, ".otf": true, ".eot": true, ".gz": true, ".tgz": true, ".zip": true, ".xz": true, ".bz2": true, ".zst": true, ".7z": true,
	".jar": true, ".war": true, ".whl": true, ".so": true, ".a": true, ".o": true, ".dll": true, ".exe": true, ".pyc": true, ".class": true,
	".mo": true, ".db": true, ".sqlite": true, ".pdf": true, ".mp3": true, ".mp4": true, ".wasm": true, ".map": true, ".lock": true,
	".crt": true, ".cer": true, ".pub": true,
}

// skippedDirs are folders of others' code, tests and documentation, where
// sample keys are common and a project's own secrets rarely are.
var skippedDirs = map[string]bool{
	".git": true, "node_modules": true, "__pycache__": true, "site-packages": true, "dist-packages": true,
	"test": true, "tests": true, "testdata": true, "testing": true, "fixtures": true, "examples": true, "example": true,
	"vendor": true, "third_party": true, ".venv": true, "venv": true, ".tox": true, ".cache": true, ".npm": true, ".cargo": true,
}

// skippedPrefixes are folders the distribution and language runtimes own:
// their files come from packages, which don't carry anyone's secrets, and
// reading them would cost most of the time. A project's own files are in
// /app, /srv, /opt, /home, /root, /etc, /var/www and the like.
var skippedPrefixes = []string{
	"/proc/", "/sys/", "/dev/", "/usr/share/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libexec/", "/usr/include/", "/usr/src/",
	"/lib/", "/lib32/", "/lib64/", "/var/lib/dpkg/", "/var/lib/apt/", "/var/lib/rpm/", "/var/cache/", "/var/log/",
	"/usr/local/lib/python3", "/usr/local/lib/node_modules/", "/usr/local/include/", "/usr/local/share/", "/usr/local/go/",
	"/opt/java/", "/opt/conda/pkgs/", "/root/go/pkg/mod/", "/etc/ssl/certs/", "/etc/pki/ca-trust/",
}

// SkipDir reports whether a folder, by its name or full path, is left out.
func SkipDir(full, name string) bool {
	if skippedDirs[name] || strings.HasSuffix(full, "/pkg/mod") {
		return true
	}
	for _, prefix := range skippedPrefixes {
		if strings.HasPrefix(full+"/", prefix) {
			return true
		}
	}
	return false
}

// Wanted reports whether a file is read, by its path and size.
func Wanted(name string, size int64) bool {
	if size <= 0 || size > MaxFileBytes {
		return false
	}
	ext := strings.ToLower(path.Ext(name))
	if binaryExtensions[ext] {
		return false
	}
	for dir := path.Dir(name); dir != "/" && dir != "." && dir != ""; dir = path.Dir(dir) {
		if SkipDir(dir, path.Base(dir)) {
			return false
		}
	}
	return true
}

// Scan looks for secrets in one file's contents. name is where the file is,
// for the findings and the rules that look only at some files.
func Scan(name string, data []byte) []Finding {
	if len(data) == 0 || len(data) > MaxFileBytes || Binary(data) {
		return nil
	}
	var found []Finding
	seen := map[string]bool{}
	for _, r := range rules {
		if r.only != nil && !r.only(name) {
			continue
		}
		hit := false
		for _, word := range r.keywords {
			if bytes.Contains(data, word) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		for _, match := range r.pattern.FindAllSubmatchIndex(data, 20) {
			start, end := match[2*r.group], match[2*r.group+1]
			if start < 0 {
				continue
			}
			value := string(data[start:end])
			if r.ID != "DG-SEC-001" && placeholder(value) {
				continue
			}
			if r.ID == "DG-SEC-001" && !keyBody(data[match[1]:]) {
				continue // the header alone, such as in a list of file types
			}
			line := 1 + bytes.Count(data[:start], []byte{'\n'})
			if ignored(data, start) {
				continue
			}
			key := r.ID + "\x00" + value
			if seen[key] {
				continue
			}
			seen[key] = true
			f := Finding{Rule: r.ID, Severity: r.Severity, Kind: r.Kind, Path: name, Line: line, Masked: mask(value, r.mask)}
			if r.ID == "DG-SEC-001" {
				f.Masked = value
				f.Kind = keyKind(value)
				if encrypted(value, data[match[1]:]) {
					f.Severity = "MEDIUM"
					f.Kind += " (encrypted with a passphrase)"
				}
			}
			found = append(found, f)
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].Line < found[j].Line })
	return found
}

// IgnoreMarker on a secret's line, in a comment, tells DeaconGuard the
// value is meant to be there, such as a test key.
const IgnoreMarker = "deaconguard:ignore"

func ignored(data []byte, at int) bool {
	lineStart := bytes.LastIndexByte(data[:at], '\n') + 1
	lineEnd := bytes.IndexByte(data[at:], '\n')
	if lineEnd < 0 {
		lineEnd = len(data) - at
	}
	return bytes.Contains(data[lineStart:at+lineEnd], []byte(IgnoreMarker))
}

// keyBody reports whether a key follows its header: the header ends its
// line, and within a few lines (PEM headers such as Proc-Type may come
// first) there is a line of 40 or more base64 characters.
func keyBody(rest []byte) bool {
	if len(rest) == 0 || (rest[0] != '\n' && rest[0] != '\r') {
		return false
	}
	lines := bytes.SplitN(rest[:min(len(rest), 600)], []byte{'\n'}, 8)
	for _, line := range lines {
		line = bytes.TrimRight(line, "\r \t")
		if len(line) >= 40 && base64Line(line) {
			return true
		}
	}
	return false
}

func base64Line(line []byte) bool {
	for _, b := range line {
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '+' || b == '/' || b == '=') {
			return false
		}
	}
	return true
}

// keyKind names a private key by its header.
func keyKind(header string) string {
	switch {
	case strings.HasPrefix(header, "RSA"):
		return "RSA private key"
	case strings.HasPrefix(header, "EC"):
		return "EC private key"
	case strings.HasPrefix(header, "DSA"):
		return "DSA private key"
	case strings.HasPrefix(header, "OPENSSH"):
		return "OpenSSH private key"
	case strings.HasPrefix(header, "PGP"):
		return "PGP private key"
	case strings.HasPrefix(header, "ENCRYPTED"):
		return "Private key"
	}
	return "Private key"
}

// encrypted reports whether the private key that follows its header is
// protected by a passphrase: a PKCS #8 "ENCRYPTED PRIVATE KEY", a PEM key
// with a Proc-Type header that says so, or an OpenSSH key whose cipher is
// not "none". An OpenSSH key's body starts with "openssh-key-v1", a zero
// byte and the cipher's name; unencrypted, that is the base64 below.
func encrypted(header string, rest []byte) bool {
	if strings.HasPrefix(header, "ENCRYPTED") {
		return true
	}
	head := rest[:min(len(rest), 400)]
	if bytes.Contains(head, []byte("Proc-Type: 4,ENCRYPTED")) {
		return true
	}
	if strings.HasPrefix(header, "OPENSSH") {
		body := bytes.TrimLeft(head, "\r\n\t ")
		const sshHeader, unencrypted = "b3BlbnNzaC1rZXktdjEAAAAA", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"
		return bytes.HasPrefix(body, []byte(sshHeader)) && !bytes.HasPrefix(body, []byte(unencrypted))
	}
	return false
}

// mask keeps the first shown characters and the last four of a value, so
// a person can tell which secret it is; short values show only their length.
func mask(value string, shown int) string {
	if len(value) < 16 {
		return strings.Repeat("•", 8)
	}
	if shown > len(value)/3 {
		shown = len(value) / 3
	}
	return value[:shown] + "…" + value[len(value)-4:]
}

// Collector gathers findings from many files, up to MaxFindings.
type Collector struct {
	Findings []Finding
	// Files counts the files read; Dropped the findings past MaxFindings.
	Files   int
	Dropped int
}

// Add scans one file and keeps what it finds.
func (c *Collector) Add(name string, data []byte, layer int) {
	c.Files++
	for _, f := range Scan(name, data) {
		if len(c.Findings) >= MaxFindings {
			c.Dropped++
			continue
		}
		f.Layer = layer
		c.Findings = append(c.Findings, f)
	}
}

// Sort puts the worst first, then by path and line.
func Sort(findings []Finding) {
	rank := map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if rank[a.Severity] != rank[b.Severity] {
			return rank[a.Severity] > rank[b.Severity]
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Line < b.Line
	})
}
