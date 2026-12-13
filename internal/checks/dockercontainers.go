package checks

import (
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
)

// The settings of containers started with docker run or Compose (1.45.0
// and later): what each running container is allowed to do on this
// machine. Containers that Kubernetes started are left to the Kubernetes
// check, which reads their pods.

// DockerContainerSettings is what one running container is allowed.
type DockerContainerSettings struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	// Compose is the Compose project and service that started it, as
	// project/service; empty for docker run.
	Compose string `json:"compose,omitempty"`
	// User is who its programs run as: root, or the user it was given.
	User     string `json:"user"`
	ReadOnly bool   `json:"read_only"`
	// DropsCapabilities: it drops all of root's capabilities and adds back
	// only what it needs.
	DropsCapabilities bool `json:"drops_capabilities"`
	// Memory is its memory limit, such as "512 MiB"; empty when it has none.
	Memory string `json:"memory,omitempty"`
	// Concerns are short names for the serious findings about it, such as
	// "privileged" or "host network".
	Concerns []string `json:"concerns,omitempty"`
}

// dockerHostConfig is the part of a container's HostConfig the check needs.
type dockerHostConfig struct {
	Privileged     bool
	ReadonlyRootfs bool
	CapAdd         []string
	CapDrop        []string
	SecurityOpt    []string
	NetworkMode    string
	PidMode        string
	IpcMode        string
	UTSMode        string
	UsernsMode     string
	Memory         int64
	Devices        []struct{ PathOnHost string }
}

// dangerousCapabilities are those that let root in a container reach the
// machine: load kernel modules, read any file, trace the machine's
// programs, change its network, or do nearly anything (SYS_ADMIN).
var dangerousCapabilities = []string{"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "NET_ADMIN", "BPF", "PERFMON", "SYS_BOOT", "MAC_ADMIN", "MAC_OVERRIDE"}

// Host folders whose contents are the machine itself: writing to them, or
// to anything in them, can make a program run as root.
var (
	hostWriteRoots = []string{"/", "/etc", "/root", "/home", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/var/lib", "/proc", "/sys", "/dev"}
	hostWriteTrees = []string{"/root", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ssh", "/etc/sudoers.d", "/etc/cron.d", "/etc/systemd", "/etc/init.d",
		"/etc/profile.d", "/etc/pam.d", "/var/spool/cron", "/var/lib/docker", "/var/lib/containerd", "/var/lib/kubelet"}
	hostWriteFiles = []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/crontab", "/etc/ld.so.preload", "/etc/hosts"}
	// Reading these is enough to take passwords and keys.
	hostReadRoots = []string{"/", "/etc", "/home"}
	hostReadTrees = []string{"/root", "/etc/ssh", "/var/lib/docker", "/var/lib/kubelet"}
	hostReadFiles = []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers"}
	diskDevices   = []string{"/dev/sd", "/dev/nvme", "/dev/vd", "/dev/xvd", "/dev/hd", "/dev/dm-", "/dev/mapper/", "/dev/md", "/dev/mem", "/dev/kmem", "/dev/port"}
)

func under(name string, trees []string) bool {
	for _, tree := range trees {
		if name == tree || strings.HasPrefix(name, tree+"/") {
			return true
		}
	}
	return false
}

// composeLabel names the Compose service that started a container.
func (c dockerContainer) compose() string {
	if service := c.Labels["com.docker.compose.service"]; service != "" {
		return c.Labels["com.docker.compose.project"] + "/" + service
	}
	return ""
}

func (c dockerContainer) where() string {
	text := c.Name + " (" + truncate(c.Image, 120)
	if compose := c.compose(); compose != "" {
		text += ", Compose service " + compose
		if files := c.Labels["com.docker.compose.project.config_files"]; files != "" {
			text += " in " + truncate(files, 200)
		}
	}
	return text + ")"
}

// fixFor says how to change a setting with Compose or docker run, as the
// container was started.
func fixFor(c dockerContainer, compose, run string) string {
	if c.compose() != "" {
		return "in its Compose service, " + compose
	}
	return "start it " + run
}

func capability(name string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(name)), "CAP_")
}

// checkDockerContainers reports what running containers are allowed to do
// that reaches past them, and lists each one's settings.
//
// confinement is what the engine confines containers with, from docker
// info, such as "apparmor": turning off one it doesn't use changes nothing.
// Docker itself turns off SELinux labels for a container that shares the
// machine's processes, so that isn't the container's doing.
func checkDockerContainers(result *Result, host *DockerHost, containers []dockerContainer, userns, noNewPrivileges bool, confinement map[string]bool) {
	var root, writable, kept, unlimited, gains []string
	var skipped []string
	// Empty, not missing: older agents leave it out.
	host.ContainerSettings = []DockerContainerSettings{}
	for _, c := range containers {
		if c.Labels["io.kubernetes.pod.name"] != "" {
			continue
		}
		if c.Env["DEACONGUARD_HOST_ROOT"] != "" && strings.Contains(strings.ToLower(c.Image), "deaconguard") {
			skipped = append(skipped, c.Name)
			continue
		}
		h := c.Host
		settings := DockerContainerSettings{Name: c.Name, Image: c.Image, Compose: c.compose(), User: c.User, ReadOnly: h.ReadonlyRootfs}
		if settings.User == "" {
			settings.User = "root"
		}
		concern := func(name string) { settings.Concerns = append(settings.Concerns, name) }
		add := func(f Finding) {
			f.Container, f.Image = c.Name, c.Image
			result.add(f)
		}

		if h.Privileged {
			concern("privileged")
			add(Finding{Rule: "docker.container-privileged", Severity: "CRITICAL", Title: fmt.Sprintf("Container %s is privileged", c.Name),
				Detail: "A privileged container has every capability, every device of the machine and no system call filter or AppArmor profile, so whoever gets into it is root on this machine. " +
					capitalize(fixFor(c, "remove privileged: true", "without --privileged")) + ", and give it only the capability or device it really needs, such as NET_ADMIN or /dev/net/tun (cap_add and devices in Compose, --cap-add and --device with docker run).",
				Evidence: c.where() + " runs with --privileged", Path: []string{"container " + c.Name, "privileged", "root"}})
		}

		var shared []string
		for _, mode := range []struct{ value, name, flag string }{{h.NetworkMode, "network", "network"}, {h.PidMode, "processes", "pid"}, {h.IpcMode, "shared memory", "ipc"}} {
			if mode.value == "host" {
				shared = append(shared, mode.name)
				concern("host " + mode.name)
			}
		}
		if h.UsernsMode == "host" && userns {
			shared = append(shared, "users")
			concern("host users")
		}
		if len(shared) > 0 {
			add(Finding{Rule: "docker.container-host-namespace", Severity: "HIGH", Title: fmt.Sprintf("Container %s shares the machine's %s", c.Name, joinAnd(shared)),
				Detail: "With the machine's network, a container can reach services that listen only on this machine, such as databases on 127.0.0.1. With its processes, it sees and can signal every program, and with ptrace read their memory. " +
					"With its shared memory, it can read other programs' data, and with its users, root in it is root here. Keep this for tools that watch the machine; for others, publish ports with -p instead of the host network, and remove --pid=host and --ipc=host (in Compose: network_mode, pid and ipc).",
				Evidence: c.where() + ": " + strings.Join(shared, ", ") + " of the machine", Path: []string{"container " + c.Name, "the machine's " + shared[0]}})
		}

		var added []string
		for _, name := range h.CapAdd {
			if name = capability(name); slices.Contains(dangerousCapabilities, name) && !slices.Contains(added, name) {
				added = append(added, name)
			}
		}
		if len(added) > 0 && !h.Privileged {
			concern("adds " + strings.Join(added, ", "))
			add(Finding{Rule: "docker.container-capabilities", Severity: "HIGH", Title: fmt.Sprintf("Container %s has capabilities that reach the machine", c.Name),
				Detail: "These capabilities let root in the container load kernel modules, read any file, trace other programs or change the machine's network, depending on which: SYS_ADMIN alone is close to privileged. " +
					"Keep only those the program needs: " + fixFor(c, "remove the others from cap_add", "without the others in --cap-add") + ". Running it as another user also keeps them from applying.",
				Evidence: c.where() + " adds " + strings.Join(added, ", "), Path: []string{"container " + c.Name, "CAP_" + added[0], "root"}})
		}

		var unconfined []string
		for _, option := range h.SecurityOpt {
			key, value, found := strings.Cut(option, "=")
			if !found {
				key, value, _ = strings.Cut(option, ":")
			}
			switch {
			case key == "seccomp" && value == "unconfined" && confinement["seccomp"]:
				unconfined = append(unconfined, "the system call filter (seccomp)")
			case key == "apparmor" && value == "unconfined" && confinement["apparmor"]:
				unconfined = append(unconfined, "AppArmor")
			case key == "label" && value == "disable" && confinement["selinux"] && h.PidMode != "host" && h.IpcMode != "host":
				unconfined = append(unconfined, "SELinux")
			case key == "systempaths" && value == "unconfined":
				unconfined = append(unconfined, "the masking of /proc and /sys")
			case key == "no-new-privileges" && value == "false" && noNewPrivileges:
				gains = append(gains, c.Name)
			}
		}
		if len(unconfined) > 0 && !h.Privileged {
			concern("unconfined")
			add(Finding{Rule: "docker.container-unconfined", Severity: "HIGH", Title: fmt.Sprintf("Container %s runs without %s", c.Name, joinAnd(unconfined)),
				Detail: "These are what keep a program that gets root in a container from using the kernel to break out. Remove the --security-opt that turns them off (in Compose, from security_opt). " +
					"If the program needs one system call the filter blocks, give it a copy of Docker's profile that allows that call, rather than none.",
				Evidence: c.where() + ": --security-opt " + strings.Join(h.SecurityOpt, " "), Path: []string{"container " + c.Name, "no confinement", "the kernel"}})
		}

		var mounts, readOnly []string
		for _, m := range c.Mounts {
			if m.Type != "bind" {
				continue
			}
			source := path.Clean(m.Source)
			if path.Base(source) == "docker.sock" || source == "/run" || source == "/var/run" {
				continue // the socket rule reports these
			}
			if m.RW {
				if slices.Contains(hostWriteRoots, source) || under(source, hostWriteTrees) || slices.Contains(hostWriteFiles, source) {
					mounts = append(mounts, source+" on "+m.Destination)
				}
			} else if slices.Contains(hostReadRoots, source) || under(source, hostReadTrees) || slices.Contains(hostReadFiles, source) {
				readOnly = append(readOnly, source+" on "+m.Destination+" (read-only)")
			}
		}
		for _, device := range h.Devices {
			for _, prefix := range diskDevices {
				if strings.HasPrefix(device.PathOnHost, prefix) {
					mounts = append(mounts, "device "+device.PathOnHost)
					break
				}
			}
		}
		if len(mounts) > 0 || len(readOnly) > 0 {
			severity, title := "HIGH", fmt.Sprintf("Container %s can change the machine's own files", c.Name)
			detail := "Writing to these, from a container that runs as root, is enough to become root on this machine: through its startup files, scheduled jobs, SSH keys or programs."
			if len(mounts) == 0 {
				severity, title = "MEDIUM", fmt.Sprintf("Container %s can read the machine's passwords and keys", c.Name)
				detail = "Read-only, these still hold the machine's password hashes, SSH keys and other containers' files."
			}
			concern("host files")
			add(Finding{Rule: "docker.container-host-files", Severity: severity, Title: title,
				Detail:   detail + " Mount only the folder the program works with, read-only where it only reads (:ro), or use a Docker volume: volumes in Compose, -v with docker run.",
				Evidence: c.where() + " mounts " + truncate(strings.Join(append(mounts, readOnly...), "; "), 400), Path: []string{"container " + c.Name, "host files"}})
		}

		if names := secretVariables(c.Env); len(names) > 0 {
			concern("secrets in variables")
			add(Finding{Rule: "docker.container-secret-env", Severity: "MEDIUM", Title: fmt.Sprintf("Container %s gets secrets in environment variables", c.Name),
				Detail: "Variables are shown by docker inspect, copied into every program the container starts, and often end up in logs and error reports. Pass the secret as a file instead: " +
					fixFor(c, "with secrets: and the image's *_FILE variable where it has one, such as POSTGRES_PASSWORD_FILE=/run/secrets/db_password", "with a file mounted read-only and the image's *_FILE variable where it has one") +
					". Then change the secret, since it may already have been copied. Only the variables' names are shown here.",
				Evidence: c.where() + ": " + truncate(strings.Join(names, ", "), 300)})
		}

		if !userns && (settings.User == "root" || settings.User == "0" || strings.HasPrefix(settings.User, "0:") || strings.HasPrefix(settings.User, "root:")) {
			root = append(root, c.Name)
		}
		if !h.ReadonlyRootfs {
			writable = append(writable, c.Name)
		}
		for _, name := range h.CapDrop {
			if capability(name) == "ALL" {
				settings.DropsCapabilities = true
			}
		}
		if !settings.DropsCapabilities && !h.Privileged {
			kept = append(kept, c.Name)
		}
		if h.Memory > 0 {
			settings.Memory = memorySize(h.Memory)
		} else {
			unlimited = append(unlimited, c.Name)
		}
		host.ContainerSettings = append(host.ContainerSettings, settings)
	}
	// Those with serious findings first.
	slices.SortStableFunc(host.ContainerSettings, func(a, b DockerContainerSettings) int {
		if len(a.Concerns) != len(b.Concerns) {
			return len(b.Concerns) - len(a.Concerns)
		}
		return strings.Compare(a.Name, b.Name)
	})

	group := func(rule, severity, title string, names []string, detail string) {
		if len(names) == 0 {
			return
		}
		slices.Sort(names)
		result.add(Finding{Rule: rule, Severity: severity, Title: title, Detail: detail, Evidence: truncate(strings.Join(names, ", "), 400)})
	}
	// A title without the count, so a new notification is about a new
	// finding, not one more container.
	group("docker.containers-root", "MEDIUM", "Containers run as root, which is root on this machine", root,
		"Docker doesn't remap users here, so root in these containers is root on the machine for whatever they can reach: mounted folders, and the kernel if they break out. "+
			"Run them as another user, with user: \"1000:1000\" in Compose or --user 1000:1000, giving that user the folders it writes to. Many images have one ready, such as node or nobody.")
	group("docker.containers-writable", "LOW", plural(len(writable), "container's root file system is", "containers' root file systems are")+" writable", writable,
		"Someone who gets into one of these can change its programs and leave tools behind that stay until it is recreated. Make it read-only with read_only: true in Compose or --read-only, "+
			"and give the program a tmpfs (/tmp) or a volume for what it writes.")
	group("docker.containers-capabilities-kept", "LOW", plural(len(kept), "container keeps", "containers keep")+" root's default capabilities", kept,
		"Docker gives every container a set of root's capabilities, such as changing file owners and sending raw network packets, which most programs never use. "+
			"Drop them all and add back only what is needed: cap_drop: [ALL] and cap_add in Compose, or --cap-drop ALL --cap-add NET_BIND_SERVICE.")
	group("docker.containers-no-memory-limit", "LOW", plural(len(unlimited), "container has", "containers have")+" no memory limit", unlimited,
		"One of these that leaks or is attacked can take all the machine's memory, and the kernel then stops programs to free it, possibly the wrong ones. "+
			"Set a limit a little above what it uses: mem_limit: 512m in Compose (or deploy.resources.limits.memory), or --memory 512m.")
	group("docker.containers-new-privileges", "LOW", plural(len(gains), "container turns", "containers turn")+" Docker's no-new-privileges off", gains,
		"Docker is set to stop programs in containers gaining privileges through setuid programs such as sudo, and these opt out with no-new-privileges=false. "+
			"Remove that option unless the program really needs sudo inside.")

	if len(skipped) > 0 {
		result.note("Left out: %s, the DeaconGuard agent, which needs to see the machine's processes and files to check it.", strings.Join(skipped, ", "))
	}
}

func joinAnd(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

func memorySize(bytes int64) string {
	switch {
	case bytes >= 1<<30 && bytes%(1<<30) == 0:
		return fmt.Sprintf("%d GiB", bytes>>30)
	case bytes >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(bytes)/(1<<30))
	case bytes >= 1<<20:
		return fmt.Sprintf("%d MiB", bytes>>20)
	}
	return fmt.Sprintf("%d bytes", bytes)
}

// secretWords mark a variable that holds a secret, as a whole word of its
// name; secretPairs as two words in a row.
var (
	secretWords = []string{"PASSWORD", "PASSWD", "PASS", "PWD", "SECRET", "TOKEN", "APIKEY", "CREDENTIAL", "CREDENTIALS", "PASSPHRASE"}
	secretPairs = []string{"API_KEY", "PRIVATE_KEY", "ACCESS_KEY", "SECRET_KEY", "AUTH_KEY", "ENCRYPTION_KEY", "SIGNING_KEY", "MASTER_KEY", "LICENSE_KEY", "CLIENT_SECRET"}
	// notSecret: a last word that makes the variable about the secret, not
	// the secret, such as DB_PASSWORD_FILE.
	notSecret = []string{"FILE", "PATH", "DIR", "HOST", "PORT", "USER", "USERNAME", "NAME", "ENABLED", "LENGTH", "LEN", "MIN", "MAX", "TTL", "EXPIRY", "EXPIRES", "TYPE",
		"ENDPOINT", "HEADER", "TIMEOUT", "URL", "URI", "POLICY", "MODE", "ID", "HASH", "ALGORITHM", "FORMAT"}
)

// secretVariables names the variables that hold a secret: by their name,
// or a URL with a password in it. Values never leave this function.
func secretVariables(env map[string]string) []string {
	var names []string
	for name, value := range env {
		value = strings.TrimSpace(value)
		if value == "" || strings.HasPrefix(value, "/") || placeholderValue(value) {
			continue
		}
		if u, err := url.Parse(value); err == nil && u.User != nil && u.Host != "" {
			if password, set := u.User.Password(); set && password != "" && !placeholderValue(password) {
				names = append(names, name)
				continue
			}
		}
		words := strings.FieldsFunc(strings.ToUpper(name), func(r rune) bool { return r == '_' || r == '-' || r == '.' })
		if len(words) == 0 || slices.Contains(notSecret, words[len(words)-1]) || name == "PWD" || name == "OLDPWD" {
			continue
		}
		joined := "_" + strings.Join(words, "_") + "_"
		secret := false
		for _, word := range words {
			if slices.Contains(secretWords, word) {
				secret = true
			}
		}
		for _, pair := range secretPairs {
			if strings.Contains(joined, "_"+pair+"_") {
				secret = true
			}
		}
		if secret {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func placeholderValue(value string) bool {
	switch strings.ToLower(value) {
	case "true", "false", "yes", "no", "on", "off", "none", "null", "<redacted>":
		return true
	}
	return strings.HasPrefix(value, "${") || strings.HasPrefix(value, "$(")
}
