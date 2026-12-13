package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Docker is the Docker host check: how the Docker engine itself is set up,
// and who can control it, which is as good as root on the machine. It reads
// the engine's settings and asks it what is in force; it changes nothing,
// and never starts an engine that isn't running.
const Docker = "docker"

const dockerTimeout = time.Minute

// dockerFacts is what the check reads. An engine is only asked when its
// process is there: with systemd's docker.socket, connecting to the socket
// would start a stopped one. An engine inside a container, as CI runners
// have, belongs to that container and is left out.
var dockerFacts = []fact{
	{"installed", `PATH="$PATH:/usr/sbin:/sbin"; command -v dockerd || ls /snap/bin/docker`},
	{"engines", `for d in /proc/[0-9]*; do [ "$(cat "$d/comm")" = dockerd ] || continue; grep -qE '[0-9a-f]{64}' "$d/cgroup" && continue; ` +
		`u=$(awk '/^Uid:/{print $2; exit}' "$d/status"); e=$(getent passwd "$u"); ` +
		`printf 'ENGINE %s %s\n' "$u" "$(printf '%s' "$e" | cut -d: -f1)"; tr '\0' '\n' < "$d/cmdline" | sed 1d | sed 's/^/ARG /'; ` +
		`f=$(tr '\0' '\n' < "$d/cmdline" | sed -n 's/^--config-file=//p; /^--config-file$/{n;p;}' | head -n 1); ` +
		`if [ -z "$f" ]; then if [ "$u" = 0 ]; then f=/etc/docker/daemon.json; else f="$(printf '%s' "$e" | cut -d: -f6)/.config/docker/daemon.json"; fi; fi; ` +
		`printf 'FILE %s\n' "$f"; [ -f "$f" ] && head -c 65536 "$f" | tr -d '\r' | sed 's/^/JSON /'; echo; done`},
	{"stopped-config", `[ -f /etc/docker/daemon.json ] && head -c 65536 /etc/docker/daemon.json`},
	{"socket-unit", `systemctl show docker.socket -p Listen -p ActiveState`},
	{"info", `pgrep -x dockerd >/dev/null && [ -S /var/run/docker.sock ] && timeout 20 "$(command -v docker || echo /snap/bin/docker)" -H unix:///var/run/docker.sock info --format '{{json .}}'`},
	{"containers", `pgrep -x dockerd >/dev/null && [ -S /var/run/docker.sock ] && timeout 20 "$(command -v docker || echo /snap/bin/docker)" -H unix:///var/run/docker.sock ps -q --no-trunc | head -n 300 | ` +
		`while read -r id; do timeout 20 "$(command -v docker || echo /snap/bin/docker)" -H unix:///var/run/docker.sock inspect --format ` +
		`'{"name":{{json .Name}},"image":{{json .Config.Image}},"mounts":{{json .Mounts}},"ports":{{json .NetworkSettings.Ports}},` +
		`"user":{{json .Config.User}},"env":{{json .Config.Env}},"labels":{{json .Config.Labels}},"host":{{json .HostConfig}}}' "$id"; done`},
	{"files", `for f in /var/run/docker.sock /etc/docker /etc/docker/daemon.json; do [ -e "$f" ] && stat -Lc '%a %u %g %U %G %n' "$f"; done; ` +
		`find /etc/docker -maxdepth 3 -type f \( -name '*key*.pem' -o -name '*.key' \) -exec stat -Lc '%a %u %g %U %G %n' {} + | head -n 50`},
	{"group", "getent group docker"},
	{"apparmor", "cat /sys/module/apparmor/parameters/enabled"},
	{"selinux", "cat /sys/fs/selinux/enforce"},
	{"ufw", `PATH="$PATH:/usr/sbin:/sbin"; ufw status | head -n 1; iptables -S DOCKER-USER`},
}

// DockerHost is what the Docker host check read of the engine.
type DockerHost struct {
	Version string `json:"version,omitempty"`
	// Running: the machine's engine runs; false when it is only installed.
	Running bool `json:"running"`
	// Rootless are the accounts that run an engine of their own without root.
	Rootless []string `json:"rootless,omitempty"`
	// Hosts are the addresses the engine's API listens on.
	Hosts []string `json:"hosts,omitempty"`
	// Controllers are who can control the engine, each with how: root, the
	// docker group's members, and containers given its socket.
	Controllers []DockerController `json:"controllers,omitempty"`
	// Settings are the engine's settings in force, for reading.
	Settings   []DockerSetting `json:"settings,omitempty"`
	Containers int             `json:"containers"`
	// ContainerSettings are what each running container started with
	// docker run or Compose is allowed (1.45.0 and later).
	ContainerSettings []DockerContainerSettings `json:"container_settings"`
}

// DockerController is someone, or a container, that can control the engine.
type DockerController struct {
	Kind string `json:"kind"` // account, group or container
	Name string `json:"name"`
	How  string `json:"how"`
}

// DockerSetting is a setting in force, and whether it is the safer choice.
type DockerSetting struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Good  bool   `json:"good"`
}

// dockerConfig is the settings the check needs, from daemon.json and the
// engine's command line. Others, such as a proxy with a password, stay
// unread.
type dockerConfig struct {
	Hosts       dockerList        `json:"hosts"`
	TLS         bool              `json:"tls"`
	TLSVerify   bool              `json:"tlsverify"`
	LogDriver   string            `json:"log-driver"`
	LogOpts     map[string]string `json:"log-opts"`
	LiveRestore bool              `json:"live-restore"`
	NoNewPrivs  bool              `json:"no-new-privileges"`
	UsernsRemap string            `json:"userns-remap"`
	Insecure    dockerList        `json:"insecure-registries"`
	IPTables    *bool             `json:"iptables"`
	Seccomp     string            `json:"seccomp-profile"`
}

// dockerList is a list of texts; a single text is a list of one.
type dockerList []string

func (l *dockerList) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*l = dockerList{one}
		return nil
	}
	return json.Unmarshal(data, (*[]string)(l))
}

type dockerEngine struct {
	uid, user, file string
	arguments       []string
	config          dockerConfig
	// unreadable: daemon.json is there and isn't valid JSON.
	unreadable bool
}

type dockerInfo struct {
	ServerVersion      string
	LoggingDriver      string
	CgroupVersion      string
	SecurityOptions    []string
	LiveRestoreEnabled bool
	ContainersRunning  int
	RegistryConfig     struct{ InsecureRegistryCIDRs []string }
	Swarm              struct{ LocalNodeState string }
}

type dockerContainer struct {
	Name   string `json:"name"`
	Image  string `json:"image"`
	Mounts []struct {
		Type        string
		Source      string
		Destination string
		RW          bool
	} `json:"mounts"`
	User   string            `json:"user"`
	RawEnv []string          `json:"env"`
	Labels map[string]string `json:"labels"`
	Host   dockerHostConfig  `json:"host"`
	Env    map[string]string `json:"-"`
	Ports  map[string][]struct {
		HostIP   string `json:"HostIp"`
		HostPort string
	} `json:"ports"`
}

func runDocker(executor *Executor) Result {
	output, _, privileged, err := executor.RunPrivileged(script(dockerFacts), 16<<20, dockerTimeout)
	if err != nil {
		return failed(fmt.Errorf("read Docker's settings: %w", err))
	}
	return evaluateDocker(sections(output), privileged)
}

func evaluateDocker(facts map[string]string, privileged bool) Result {
	result := Result{Privileged: privileged}
	engines := parseEngines(facts["engines"])
	host := &DockerHost{}
	var main *dockerEngine
	for index := range engines {
		if engines[index].uid == "0" {
			if main == nil {
				main = &engines[index]
			}
			continue
		}
		host.Rootless = append(host.Rootless, engines[index].user)
	}
	if main == nil && strings.TrimSpace(facts["installed"]) == "" && len(engines) == 0 {
		result.Summary = "Docker isn't installed"
		return result.finish(false)
	}
	result.Docker = host
	if main != nil {
		host.Running = true
	} else if len(engines) == 0 {
		// Stopped: what its settings would do once it starts.
		main = &dockerEngine{uid: "0", user: "root", file: "/etc/docker/daemon.json"}
		main.unreadable = !readDockerConfig([]byte(facts["stopped-config"]), &main.config)
	}

	// A rootless engine has a network of its own, so an address it listens
	// on isn't the machine's.
	if main == nil {
		result.note("Only rootless Docker runs here, as %s: a container that breaks out has that account's rights, not root's.", strings.Join(host.Rootless, ", "))
		return result.finish(!privileged)
	}

	if main.unreadable {
		result.note("%s isn't valid JSON, so the settings in it were not checked. Docker doesn't start with it like that.", main.file)
	}
	var info dockerInfo
	asked := json.Unmarshal([]byte(strings.TrimSpace(facts["info"])), &info) == nil && info.ServerVersion != ""
	host.Version, host.Containers = info.ServerVersion, info.ContainersRunning
	host.Hosts = append(host.Hosts, main.config.Hosts...)
	var unit []string
	for _, line := range lines([]byte(facts["socket-unit"])) {
		if address, found := strings.CutPrefix(line, "Listen="); found && strings.Contains(facts["socket-unit"], "ActiveState=active") {
			address, _, _ = strings.Cut(address, " ")
			if !strings.HasPrefix(address, "/") {
				address = "tcp://" + address
			}
			unit = append(unit, address)
		}
	}
	checkDockerAPI(&result, *main, unit)
	for _, address := range unit {
		if !strings.HasPrefix(address, "/") {
			host.Hosts = append(host.Hosts, address)
		}
	}
	host.Hosts = slices.DeleteFunc(host.Hosts, func(address string) bool { return strings.HasPrefix(address, "fd:") })
	if len(host.Hosts) == 0 || len(unit) > 0 {
		host.Hosts = append([]string{"unix:///var/run/docker.sock"}, host.Hosts...)
	}

	containers := parseDockerContainers(facts["containers"])
	checkDockerControl(&result, host, facts, *main, containers)
	userns, noNewPrivileges := main.config.UsernsRemap != "", main.config.NoNewPrivs
	if asked || !main.unreadable {
		userns, noNewPrivileges = checkDockerSettings(&result, host, facts, *main, info, asked)
	}
	checkDockerPorts(&result, facts["ufw"], main.config, containers)
	confinement := map[string]bool{}
	for _, option := range info.SecurityOptions {
		name, _, _ := strings.Cut(strings.TrimPrefix(option, "name="), ",")
		confinement[name] = true
	}
	checkDockerContainers(&result, host, containers, userns, noNewPrivileges, confinement)

	if !host.Running {
		result.note("Docker is installed but not running. Its settings were read from %s; what is in force shows once it runs.", main.file)
	} else if !asked {
		result.note("Docker could not be asked for the settings in force%s, so they come from its command line and %s.", map[bool]string{true: "", false: ", which needs sudo"}[privileged], main.file)
	}
	if len(host.Rootless) > 0 {
		result.note("%s also %s Docker without root.", strings.Join(host.Rootless, ", "), map[bool]string{true: "runs", false: "run"}[len(host.Rootless) == 1])
	}
	sort.SliceStable(result.Findings, func(i, j int) bool {
		return severityRank(result.Findings[i].Severity) < severityRank(result.Findings[j].Severity)
	})
	return result.finish(!privileged || host.Running && !asked)
}

func parseEngines(text string) []dockerEngine {
	var engines []dockerEngine
	var files []string
	for _, line := range strings.Split(text, "\n") {
		kind, value, _ := strings.Cut(line, " ")
		if kind == "ENGINE" {
			uid, user, _ := strings.Cut(value, " ")
			if user == "" {
				user = "account " + uid
			}
			engines, files = append(engines, dockerEngine{uid: uid, user: user}), append(files, "")
			continue
		}
		if len(engines) == 0 {
			continue
		}
		last := len(engines) - 1
		switch kind {
		case "ARG":
			engines[last].arguments = append(engines[last].arguments, value)
		case "FILE":
			engines[last].file = value
		case "JSON":
			files[last] += value + "\n"
		}
	}
	for index := range engines {
		engines[index].unreadable = !readDockerConfig([]byte(files[index]), &engines[index].config)
		applyDockerArguments(engines[index].arguments, &engines[index].config)
	}
	return engines
}

// readDockerConfig reads daemon.json; a missing or empty one is fine.
func readDockerConfig(data []byte, config *dockerConfig) bool {
	if strings.TrimSpace(string(data)) == "" {
		return true
	}
	// A setting of an unexpected type leaves the others read.
	var kind *json.UnmarshalTypeError
	err := json.Unmarshal(data, config)
	return err == nil || errors.As(err, &kind)
}

// applyDockerArguments adds the engine's command line options to config.
func applyDockerArguments(arguments []string, config *dockerConfig) {
	for index := 0; index < len(arguments); index++ {
		name, value, given := strings.Cut(arguments[index], "=")
		if rest, short := strings.CutPrefix(arguments[index], "-H"); short {
			name, value, given = "--host", strings.TrimPrefix(rest, "="), rest != ""
		}
		next := func() string {
			if !given && index+1 < len(arguments) {
				index++
				return arguments[index]
			}
			return value
		}
		on := !given || value == "true" || value == "1"
		switch name {
		case "--host":
			config.Hosts = append(config.Hosts, next())
		case "--tls":
			config.TLS = on
		case "--tlsverify":
			config.TLSVerify = on
		case "--log-driver":
			config.LogDriver = next()
		case "--log-opt":
			if key, option, found := strings.Cut(next(), "="); found {
				if config.LogOpts == nil {
					config.LogOpts = map[string]string{}
				}
				config.LogOpts[key] = option
			}
		case "--live-restore":
			config.LiveRestore = on
		case "--no-new-privileges":
			config.NoNewPrivs = on
		case "--userns-remap":
			config.UsernsRemap = next()
		case "--insecure-registry":
			config.Insecure = append(config.Insecure, next())
		case "--iptables":
			config.IPTables = &on
		case "--seccomp-profile":
			config.Seccomp = next()
		}
	}
}

// dockerTCP splits an API address that isn't a local socket into its host
// and port. Docker listens on this machine only when the host is left out.
func dockerTCP(address string) (host string, port string, network bool) {
	if address == "" || strings.HasPrefix(address, "/") {
		return "", "", false
	}
	scheme, rest, found := strings.Cut(address, "://")
	if !found {
		scheme, rest = "tcp", address
	}
	if scheme != "tcp" {
		return "", "", false
	}
	rest, _, _ = strings.Cut(rest, "/")
	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		host, port = strings.Trim(rest, "[]"), "2375"
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return host, port, true
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
}

// checkDockerAPI reports an engine whose API can be used without a client
// certificate. unit are the addresses systemd's docker.socket listens on;
// the engine's TLS settings cover those too.
func checkDockerAPI(result *Result, engine dockerEngine, unit []string) {
	for _, address := range append(append([]string{}, engine.config.Hosts...), unit...) {
		host, port, network := dockerTCP(address)
		if !network || engine.config.TLSVerify {
			continue
		}
		where := net.JoinHostPort(host, port)
		evidence := "the engine listens on " + where + " without --tlsverify"
		if engine.config.TLS {
			evidence += "; --tls alone encrypts, and lets anyone connect"
		}
		remedy := "Remove the tcp address from Docker's service or daemon.json and restart Docker. To manage it from elsewhere, use DOCKER_HOST=ssh://user@host, or require client certificates with tlsverify."
		if loopback(host) {
			result.add(Finding{Rule: "docker.api-local", Severity: "HIGH", Title: "Every account and program on this machine can control Docker over TCP",
				Detail:   "Docker's API on " + where + " asks for no login, so any local account, or a program tricked into opening a web address, can start a container and become root on this machine. " + remedy,
				Evidence: evidence, Path: []string{"every account", "Docker API on " + where, "root"}})
			continue
		}
		result.add(Finding{Rule: "docker.api-open", Severity: "CRITICAL", Title: "Docker's API is open to the network without a login",
			Detail:   "Anyone who can reach " + where + " can start a container and become root on this machine. Attackers scan the internet for this port all the time. " + remedy,
			Evidence: evidence, Path: []string{"the network", "Docker API on " + where, "root"}})
	}
}

func parseDockerContainers(text string) []dockerContainer {
	var containers []dockerContainer
	for _, line := range lines([]byte(text)) {
		var container dockerContainer
		if json.Unmarshal([]byte(line), &container) == nil && container.Name != "" {
			container.Name = strings.TrimPrefix(container.Name, "/")
			container.Env = make(map[string]string, len(container.RawEnv))
			for _, variable := range container.RawEnv {
				name, value, _ := strings.Cut(variable, "=")
				container.Env[name] = value
			}
			container.RawEnv = nil
			containers = append(containers, container)
		}
	}
	return containers
}

// checkDockerControl reports who can control the engine and shouldn't, and
// records everyone who can.
func checkDockerControl(result *Result, host *DockerHost, facts map[string]string, engine dockerEngine, containers []dockerContainer) {
	host.Controllers = append(host.Controllers, DockerController{Kind: "account", Name: "root", How: "Docker runs as root"})
	if fields := strings.Split(strings.TrimSpace(facts["group"]), ":"); len(fields) == 4 {
		for _, member := range strings.Split(fields[3], ",") {
			if member = strings.TrimSpace(member); member != "" && member != "root" {
				host.Controllers = append(host.Controllers, DockerController{Kind: "account", Name: member, How: "in the docker group"})
			}
		}
	}
	for _, line := range lines([]byte(facts["files"])) {
		mode, ok := parsePermissions(line)
		if !ok {
			continue
		}
		switch {
		case path.Base(mode.name) == "docker.sock":
			who := ""
			if mode.worldWrite {
				who = "every account"
			} else if mode.groupWrite && mode.gid != "0" && mode.grp != "docker" {
				who = "group " + mode.grp
			}
			if who == "" {
				continue
			}
			host.Controllers = append(host.Controllers, DockerController{Kind: "group", Name: who, How: "can write to " + mode.name})
			severity := "HIGH"
			if mode.worldWrite {
				severity = "CRITICAL"
			}
			result.add(Finding{Rule: "docker.socket-open", Severity: severity, Title: capitalize(who) + " can control Docker through its socket",
				Detail: "Whoever can write to the socket can start a container that mounts the machine's disk as root. Someone changed its permissions, often to get around a permission error. " +
					"Set them back with chmod 660 " + mode.name + " and chgrp docker " + mode.name + ", and give sudo to whoever needs Docker.",
				Evidence: line, Path: []string{who, mode.name, "root"}})
		case mode.name == "/etc/docker" || mode.name == "/etc/docker/daemon.json":
			if who := mode.changers(); who != "" {
				result.add(Finding{Rule: "docker.config-writable", Severity: "HIGH", Title: "Accounts other than root can change Docker's settings",
					Detail: fmt.Sprintf("%s can change %s. Docker runs as root and reads it when it starts, so a change there, such as another runtime program, runs as root. "+
						"Give it to root: chown root:root %s and chmod go-w %s.", capitalize(who), mode.name, mode.name, mode.name),
					Evidence: line, Path: []string{who, mode.name, "root"}})
			}
		default:
			if mode.worldRead || mode.groupRead && mode.gid != "0" {
				result.add(Finding{Rule: "docker.key-readable", Severity: "HIGH", Title: "Other accounts can read a private key in Docker's settings",
					Detail:   "With Docker's private key, an account can pass itself off as this Docker server, and with a client's key, control it. Only root should read it: chmod 400 " + mode.name + ", and replace the key if others may have read it.",
					Evidence: line})
			}
		}
	}
	for _, container := range containers {
		for _, mount := range container.Mounts {
			if base := path.Clean(mount.Source); path.Base(base) != "docker.sock" && base != "/run" && base != "/var/run" {
				continue
			}
			host.Controllers = append(host.Controllers, DockerController{Kind: "container", Name: container.Name, How: "has " + mount.Source + " inside"})
			result.add(Finding{Rule: "docker.socket-in-container", Severity: "HIGH", Title: fmt.Sprintf("Container %s can control Docker", container.Name),
				Detail: "Docker's socket is mounted in the container, so whoever breaks into it can start another container and become root on this machine. Mounting it read-only doesn't help: that protects the file, not what is sent through it. " +
					"Keep it only for tools that manage Docker, and put a proxy that allows just the calls they need in between.",
				Evidence: fmt.Sprintf("%s (%s) mounts %s on %s", container.Name, truncate(container.Image, 120), mount.Source, mount.Destination),
				Path:     []string{"container " + container.Name, mount.Source, "root"}})
			break
		}
	}
}

// checkDockerSettings reports the engine's own settings. Where it could be
// asked, what is in force counts, not what the files say.
func checkDockerSettings(result *Result, host *DockerHost, facts map[string]string, engine dockerEngine, info dockerInfo, asked bool) (userns, noNewPrivileges bool) {
	config := engine.config
	set := func(name, value string, good bool) {
		host.Settings = append(host.Settings, DockerSetting{Name: name, Value: value, Good: good})
	}
	onOff := map[bool]string{true: "On", false: "Off"}
	option := func(name string) (string, bool) {
		for _, text := range info.SecurityOptions {
			first, rest, _ := strings.Cut(text, ",")
			if first == "name="+name {
				return rest, true
			}
		}
		return "", false
	}
	where := engine.file

	userns = config.UsernsRemap != ""
	if asked {
		_, userns = option("userns")
	}
	set("User namespaces", onOff[userns], userns)
	if !userns {
		result.add(Finding{Rule: "docker.userns", Severity: "LOW", Title: "Root in a container is root on the machine",
			Detail: "Docker runs without user namespaces, so a program that breaks out of a container running as root is root here. Set \"userns-remap\": \"default\" in " + where + " to give containers a root of their own, or run Docker rootless. " +
				"Plan the change: with userns-remap, Docker starts with none of the images and containers it has now, and files in mounted folders need new owners. Running containers as another user helps until then.",
			Evidence: "userns-remap is not set"})
	}

	privileges := config.NoNewPrivs
	if asked {
		if _, on := option("no-new-privileges"); on {
			privileges = true
		}
	}
	set("No new privileges", onOff[privileges], privileges)
	if !privileges {
		result.add(Finding{Rule: "docker.no-new-privileges", Severity: "LOW", Title: "Programs in containers can gain privileges",
			Detail:   "Without no-new-privileges, an ordinary account in a container can use a setuid program, such as su or sudo, to become root there. Set \"no-new-privileges\": true in " + where + " and restart Docker. A container that really needs sudo inside can have it with --security-opt no-new-privileges=false.",
			Evidence: "no-new-privileges is not set"})
	}

	if asked {
		profile, on := option("seccomp")
		off := !on || strings.Contains(profile, "unconfined")
		set("System call filter (seccomp)", map[bool]string{true: "Off", false: "On"}[off], !off)
		if off {
			result.add(Finding{Rule: "docker.seccomp-off", Severity: "HIGH", Title: "Docker's system call filter is off",
				Detail:   "Docker normally keeps containers from the kernel calls that break-outs use. Here every container starts without that filter. Remove \"seccomp-profile\": \"unconfined\" from " + where + " or --seccomp-profile from Docker's service, and restart Docker.",
				Evidence: "docker info: " + truncate(strings.Join(info.SecurityOptions, "; "), 200)})
		}
		_, apparmor := option("apparmor")
		_, selinux := option("selinux")
		switch {
		case apparmor || selinux:
			set("Confinement", map[bool]string{true: "AppArmor", false: "SELinux"}[apparmor], true)
		case strings.TrimSpace(facts["selinux"]) == "1":
			set("Confinement", "None", false)
			result.add(Finding{Rule: "docker.selinux-off", Severity: "MEDIUM", Title: "SELinux protects this machine, but not from its containers",
				Detail:   "The machine enforces SELinux, and Docker runs its containers without it. Set \"selinux-enabled\": true in " + where + " and restart Docker. Folders mounted in containers then need the :z or :Z option.",
				Evidence: "SELinux is enforcing; docker info doesn't list selinux"})
		case strings.TrimSpace(facts["apparmor"]) == "Y":
			set("Confinement", "None", false)
			result.add(Finding{Rule: "docker.apparmor-off", Severity: "MEDIUM", Title: "AppArmor is on, but Docker doesn't use it",
				Detail:   "Docker normally confines containers with its docker-default AppArmor profile. Here it doesn't, usually because apparmor_parser is missing: install the apparmor package and restart Docker.",
				Evidence: "AppArmor is enabled in the kernel; docker info doesn't list apparmor"})
		}
		if info.CgroupVersion != "" {
			set("Resource limits (cgroups)", "Version "+info.CgroupVersion, info.CgroupVersion != "1")
		}
		if info.CgroupVersion == "1" {
			result.add(Finding{Rule: "docker.cgroup-v1", Severity: "LOW", Title: "Containers use the old cgroups version",
				Detail:   "With cgroups version 1, limits on memory and processes are less reliable, rootless containers have none, and Docker, systemd and Kubernetes are dropping it. Newer distributions use version 2; on this one, boot with systemd.unified_cgroup_hierarchy=1 where systemd supports it, or plan the upgrade.",
				Evidence: "docker info: cgroup version 1"})
		}
	}

	driver := config.LogDriver
	if asked {
		driver = info.LoggingDriver
	}
	if driver == "" {
		driver = "json-file"
	}
	limited := driver != "json-file" || config.LogOpts["max-size"] != "" && config.LogOpts["max-size"] != "-1"
	set("Container logs", map[bool]string{true: driver, false: driver + ", no size limit"}[limited], limited)
	if !limited {
		result.add(Finding{Rule: "docker.logs-unlimited", Severity: "LOW", Title: "One container's logs can fill the disk",
			Detail:   "Docker keeps every line a container writes, without a limit, so a busy or broken one can stop everything on the machine. In " + where + " set \"log-driver\": \"local\", which rotates them, or \"log-opts\": {\"max-size\": \"10m\", \"max-file\": \"3\"}, and restart Docker. It applies to containers created after that.",
			Evidence: "log driver json-file without max-size"})
	}

	swarm := info.Swarm.LocalNodeState == "active"
	restore := config.LiveRestore || info.LiveRestoreEnabled
	if !swarm {
		set("Containers keep running while Docker restarts", onOff[restore], restore)
		if !restore {
			result.add(Finding{Rule: "docker.live-restore", Severity: "LOW", Title: "Updating Docker stops every container",
				Detail:   "Without live restore, containers stop whenever Docker restarts, so its security updates tend to wait. Set \"live-restore\": true in " + where + ", then run systemctl reload docker: that needs no restart.",
				Evidence: "live-restore is not set"})
		}
	} else {
		set("Swarm", "On", true)
	}

	insecure := append([]string{}, config.Insecure...)
	if asked {
		for _, network := range info.RegistryConfig.InsecureRegistryCIDRs {
			if !slices.Contains(insecure, network) {
				insecure = append(insecure, network)
			}
		}
	}
	insecure = slices.DeleteFunc(insecure, localRegistry)
	set("Registries without encryption", map[bool]string{true: "None", false: strings.Join(insecure, ", ")}[len(insecure) == 0], len(insecure) == 0)
	if len(insecure) > 0 {
		result.add(Finding{Rule: "docker.insecure-registry", Severity: "MEDIUM", Title: "Docker pulls images without checking where they come from",
			Detail:   "For these registries Docker accepts plain HTTP or any certificate, so someone on the network between can hand this machine a changed image, or read the registry's password. Give the registry a certificate, put its CA in /etc/docker/certs.d/, and remove it from insecure-registries.",
			Evidence: "insecure registries: " + truncate(strings.Join(insecure, ", "), 300)})
	}
	return userns, privileges
}

// localRegistry reports whether an insecure registry is this machine, as
// Docker allows by itself.
func localRegistry(name string) bool {
	if ip, _, err := net.ParseCIDR(name); err == nil {
		return ip.IsLoopback()
	}
	host, _, err := net.SplitHostPort(name)
	if err != nil {
		host = name
	}
	return loopback(strings.Trim(host, "[]"))
}

// checkDockerPorts reports published ports that the ufw firewall doesn't
// cover: Docker's own rules are looked at first.
func checkDockerPorts(result *Result, firewall string, config dockerConfig, containers []dockerContainer) {
	status, chain, _ := strings.Cut(firewall, "\n")
	if !strings.Contains(strings.ToLower(status), "status: active") || config.IPTables != nil && !*config.IPTables {
		return
	}
	// Rules of the administrator's own, there for this purpose.
	for _, line := range lines([]byte(chain)) {
		if strings.HasPrefix(line, "-A DOCKER-USER") && !strings.HasSuffix(strings.TrimSpace(line), "-j RETURN") {
			return
		}
	}
	var open []string
	for _, container := range containers {
		seen := map[string]bool{}
		for inside, bindings := range container.Ports {
			for _, binding := range bindings {
				_, protocol, _ := strings.Cut(inside, "/")
				text := container.Name + " on " + binding.HostPort + "/" + protocol
				if _, err := strconv.Atoi(binding.HostPort); err != nil || loopback(binding.HostIP) || seen[text] {
					continue
				}
				seen[text] = true
				open = append(open, text)
			}
		}
	}
	if len(open) == 0 {
		return
	}
	slices.Sort(open)
	result.add(Finding{Rule: "docker.ports-past-ufw", Severity: "MEDIUM", Title: plural(len(open), "container port is", "container ports are") + " open past the ufw firewall",
		Detail: "ufw is on, but Docker's own firewall rules come first, so a port published with -p is reachable from other machines even where ufw denies it. Publish ports that only this machine needs on 127.0.0.1, such as -p 127.0.0.1:8080:80, " +
			"and limit the others with rules in the DOCKER-USER chain.",
		Evidence: truncate(strings.Join(open, "; "), 400)})
}
