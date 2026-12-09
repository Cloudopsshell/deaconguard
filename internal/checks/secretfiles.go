package checks

import (
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"deaconguard/internal/libraries"
	"deaconguard/internal/local"
	"deaconguard/internal/secrets"
)

// Secrets is the secrets check: it reads the text files where people leave
// passwords, keys and tokens by mistake (configuration, scripts, web sites,
// shell history) and reports where each is and what kind, masked. Only the
// kind, the file, the line and a few characters leave the machine; never
// the secret.
const Secrets = "secrets"

// Limits on the secrets check.
const (
	maxSecretFiles     = 50000
	maxSecretReadBytes = 256 << 20
	secretsTimeout     = 3 * time.Minute
)

// secretRoots are the folders read, each on its own file system.
var secretRoots = []string{"/etc", "/root", "/home", "/opt", "/srv", "/var/www", "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc", "/app"}

// secretStores are where keys and tokens belong: SSH and TLS keys, cloud
// and cluster logins, keyrings. The attack path check looks at who can read
// them; this check looks for secrets everywhere else.
var secretStores = []string{
	"/etc/ssh", "/etc/ssl/private", "/etc/pki/tls/private", "/etc/pki/CA/private", "/etc/kubernetes/pki", "/etc/rancher",
	"/etc/letsencrypt", "/etc/ipsec.d/private", "/etc/wireguard", "/etc/docker/certs.d", "/etc/containerd/certs.d",
}

// homeStores are the same, inside each home folder.
var homeStores = map[string]bool{
	".ssh": true, ".gnupg": true, ".aws": true, ".azure": true, ".kube": true, ".docker": true, ".password-store": true,
	".minikube": true, ".terraform.d": true,
}

func init() {
	secretStores = append(secretStores, libraries.ContainerStorage...)
}

// secretStore reports whether a folder is a place secrets belong.
func secretStore(dir string) bool {
	for _, store := range secretStores {
		if dir == store {
			return true
		}
	}
	name := path.Base(dir)
	parent := path.Dir(dir)
	inHome := parent == "/root" || path.Dir(parent) == "/home"
	if inHome && homeStores[name] {
		return true
	}
	// ~/.config/gcloud and the like.
	return path.Base(parent) == ".config" && (name == "gcloud" || name == "gh" || name == "doctl")
}

func runSecrets(executor *Executor) Result {
	result := Result{Privileged: true}
	if !executor.OnThisMachine() {
		result.Status = StatusSkipped
		result.Summary = "Runs only on the machine the agent is installed on"
		return result.finish(false)
	}
	var found secrets.Collector
	read := 0
	deadline := time.Now().Add(secretsTimeout)
	stopped := ""
	unreadable := 0
	worldReadable := map[string]bool{}
	visited := map[string]bool{}
	var walk func(dir string, device uint64)
	walk = func(dir string, device uint64) {
		if stopped != "" || visited[dir] {
			return
		}
		visited[dir] = true
		if time.Now().After(deadline) {
			stopped = "Stopped after 3 minutes; some files weren't read."
			return
		}
		entries, err := os.ReadDir(local.HostPath(dir))
		if err != nil {
			unreadable++
			return
		}
		for _, entry := range entries {
			full := strings.TrimSuffix(dir, "/") + "/" + entry.Name()
			if entry.IsDir() {
				if secretStore(full) || secrets.SkipDir(full, entry.Name()) {
					continue
				}
				if info, err := entry.Info(); err == nil {
					if dev, ok := deviceOf(info); ok && dev == device {
						walk(full, device)
					}
				}
				continue
			}
			if !entry.Type().IsRegular() {
				continue
			}
			info, err := entry.Info()
			if err != nil || !secrets.Wanted(full, info.Size()) {
				continue
			}
			if found.Files >= maxSecretFiles || read+int(info.Size()) > maxSecretReadBytes {
				stopped = "More than 50,000 files or 256 MB of text; the rest weren't read."
				return
			}
			data, err := readNoFollow(local.HostPath(full), info.Size())
			if err != nil {
				unreadable++
				continue
			}
			read += len(data)
			before := len(found.Findings)
			found.Add(full, data, 0)
			if len(found.Findings) > before && info.Mode().Perm()&0o004 != 0 {
				worldReadable[full] = true
			}
		}
	}
	for _, root := range secretRoots {
		info, err := os.Stat(local.HostPath(root))
		if err != nil || !info.IsDir() {
			continue
		}
		if device, ok := deviceOf(info); ok {
			walk(root, device)
		}
	}
	secrets.Sort(found.Findings)
	for _, f := range found.Findings {
		rule, _ := secrets.RuleByID(f.Rule)
		detail := rule.Fix
		if worldReadable[f.Path] {
			detail = "Every account on the machine can read this file. " + detail
		}
		result.add(Finding{
			Rule: f.Rule, Severity: f.Severity, Title: fmt.Sprintf("%s in %s:%d", f.Kind, f.Path, f.Line),
			Detail: detail, Evidence: f.Masked, Paths: []string{f.Path}, Summary: f.Kind,
		})
	}
	if found.Dropped > 0 {
		result.note("%d more secrets were found but not listed.", found.Dropped)
	}
	if stopped != "" {
		result.note("%s", stopped)
	}
	if unreadable > 0 {
		result.note("%d files or folders couldn't be read.", unreadable)
	}
	result.note("Read %d text files in %s. Places keys belong, such as ~/.ssh and /etc/ssl/private, are left to the Attack paths check, which looks at who can read them.",
		found.Files, strings.Join(secretRoots, ", "))
	if len(result.Findings) == 0 {
		result.Summary = fmt.Sprintf("No secrets found in %d files", found.Files)
	} else {
		result.Summary = fmt.Sprintf("%s found in %d files", plural(len(result.Findings), "secret", "secrets"), found.Files)
	}
	return result.finish(stopped != "")
}

// readNoFollow reads a file without following a symbolic link at its end.
func readNoFollow(name string, size int64) ([]byte, error) {
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	return io.ReadAll(io.LimitReader(file, min(size, secrets.MaxFileBytes)))
}
