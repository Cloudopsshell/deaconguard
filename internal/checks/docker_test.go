package checks

import (
	"slices"
	"strings"
	"testing"
)

func dockerRules(result Result) string {
	var rules []string
	for _, finding := range result.Findings {
		rules = append(rules, strings.TrimPrefix(finding.Rule, "docker."))
	}
	slices.Sort(rules)
	return strings.Join(rules, " ")
}

const (
	dockerSafeConfig = `JSON {"userns-remap":"default","live-restore":true,"no-new-privileges":true,"log-driver":"local"}`
	dockerSafeInfo   = `{"ServerVersion":"29.1.3","LoggingDriver":"local","CgroupVersion":"2","LiveRestoreEnabled":true,"ContainersRunning":2,` +
		`"SecurityOptions":["name=apparmor","name=seccomp,profile=builtin","name=cgroupns","name=no-new-privileges","name=userns"],"RegistryConfig":{"InsecureRegistryCIDRs":["::1/128","127.0.0.0/8"]}}`
)

func dockerEngineFacts(arguments ...string) string {
	text := "ENGINE 0 root\n"
	for _, argument := range arguments {
		text += "ARG " + argument + "\n"
	}
	return text + "FILE /etc/docker/daemon.json\n" + dockerSafeConfig
}

func TestDockerWellConfigured(t *testing.T) {
	result := evaluateDocker(map[string]string{
		"installed": "/usr/bin/dockerd", "engines": dockerEngineFacts("-H", "fd://", "--containerd=/run/containerd/containerd.sock"), "info": dockerSafeInfo,
		"socket-unit": "Listen=/run/docker.sock (Stream)\nActiveState=active",
		"files":       "660 0 103 root docker /var/run/docker.sock\n755 0 0 root root /etc/docker\n644 0 0 root root /etc/docker/daemon.json",
		"group":       "docker:x:103:deploy,root", "apparmor": "Y",
	}, true)
	if len(result.Findings) != 0 || result.Status != StatusCompleted {
		t.Fatalf("status %s, findings %+v", result.Status, result.Findings)
	}
	if len(result.Docker.Controllers) != 2 || result.Docker.Controllers[1].Name != "deploy" || result.Docker.Version != "29.1.3" || result.Docker.Containers != 2 {
		t.Fatalf("host %+v", result.Docker)
	}
	for _, setting := range result.Docker.Settings {
		if !setting.Good {
			t.Errorf("setting %+v", setting)
		}
	}
}

func TestDockerBadlyConfigured(t *testing.T) {
	result := evaluateDocker(map[string]string{
		"installed": "/usr/bin/dockerd",
		"engines":   "ENGINE 0 root\nARG -H\nARG tcp://0.0.0.0:2375\nFILE /etc/docker/daemon.json\nJSON {\"insecure-registries\":[\"registry.example.com:5000\"]}",
		"info":      `{"ServerVersion":"20.10.1","LoggingDriver":"json-file","CgroupVersion":"1","SecurityOptions":["name=seccomp,profile=unconfined"]}`,
		"files":     "666 0 103 root docker /var/run/docker.sock\n664 0 1000 root deploy /etc/docker/daemon.json\n644 0 0 root root /etc/docker/server-key.pem",
		"containers": `{"name":"/web","image":"web:1","mounts":[],"ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"},{"HostIp":"::","HostPort":"8080"}],"81/tcp":null}}` + "\n" +
			`{"name":"/local","image":"web:1","mounts":[],"ports":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"9000"}]}}` + "\n" +
			`{"name":"/portainer","image":"p:1","mounts":[{"Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock"}],"ports":{}}`,
		"ufw": "Status: active\n-N DOCKER-USER\n-A DOCKER-USER -j RETURN", "apparmor": "Y",
	}, true)
	want := "api-open apparmor-off cgroup-v1 config-writable containers-capabilities-kept containers-no-memory-limit containers-root containers-writable insecure-registry key-readable live-restore logs-unlimited no-new-privileges ports-past-ufw seccomp-off socket-in-container socket-open userns"
	if got := dockerRules(result); got != want {
		t.Fatalf("rules\n got %s\nwant %s", got, want)
	}
	for _, finding := range result.Findings {
		if finding.Rule == "docker.ports-past-ufw" && finding.Evidence != "web on 8080/tcp" {
			t.Errorf("ports evidence %q", finding.Evidence)
		}
	}
}

func TestDockerAPIAddresses(t *testing.T) {
	for _, test := range []struct {
		name, unit string
		arguments  []string
		want       string
	}{
		{"socket only", "", []string{"-H", "unix:///var/run/docker.sock"}, ""},
		{"every address", "", []string{"--host=tcp://0.0.0.0:2375"}, "api-open"},
		{"no host is this machine", "", []string{"-Htcp://:2375"}, "api-local"},
		{"local", "", []string{"-H=tcp://localhost:2375"}, "api-local"},
		{"IPv6", "", []string{"-H", "tcp://[::1]:2375"}, "api-local"},
		{"IPv6 without a port", "", []string{"-H", "tcp://[::]"}, "api-open"},
		{"client certificates", "", []string{"-H", "tcp://0.0.0.0:2376", "--tlsverify"}, ""},
		{"encryption alone", "", []string{"-H", "tcp://0.0.0.0:2376", "--tls"}, "api-open"},
		{"verification turned off", "", []string{"-H", "tcp://0.0.0.0:2376", "--tlsverify=false"}, "api-open"},
		{"systemd's socket", "Listen=/run/docker.sock (Stream)\nListen=[::]:2375 (Stream)\nActiveState=active", []string{"-H", "fd://"}, "api-open"},
		{"systemd's socket with certificates", "Listen=[::]:2376 (Stream)\nActiveState=active", []string{"-H", "fd://", "--tlsverify"}, ""},
	} {
		result := evaluateDocker(map[string]string{"engines": dockerEngineFacts(test.arguments...), "info": dockerSafeInfo, "socket-unit": test.unit}, true)
		if got := dockerRules(result); got != test.want {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
}

func TestDockerStates(t *testing.T) {
	if result := evaluateDocker(map[string]string{}, true); result.Docker != nil || result.Summary != "Docker isn't installed" || result.Status != StatusCompleted {
		t.Errorf("not installed: %+v", result)
	}
	stopped := evaluateDocker(map[string]string{"installed": "/usr/bin/dockerd", "stopped-config": `{"hosts":"tcp://0.0.0.0:2375","userns-remap":"default","live-restore":true,"no-new-privileges":true,"log-opts":{"max-size":"10m"}}`}, true)
	if got := dockerRules(stopped); got != "api-open" || stopped.Docker.Running || stopped.Status != StatusCompleted {
		t.Errorf("stopped: %q %+v", got, stopped)
	}
	broken := evaluateDocker(map[string]string{"installed": "/usr/bin/dockerd", "stopped-config": `{"hosts"`}, true)
	if len(broken.Findings) != 0 || !strings.Contains(strings.Join(broken.Notes, " "), "isn't valid JSON") {
		t.Errorf("broken settings: %+v", broken)
	}
	rootless := evaluateDocker(map[string]string{"engines": "ENGINE 1001 ci\nARG -H\nARG tcp://0.0.0.0:2375\nFILE /home/ci/.config/docker/daemon.json"}, true)
	if len(rootless.Findings) != 0 || !slices.Equal(rootless.Docker.Rootless, []string{"ci"}) {
		t.Errorf("rootless: %+v", rootless)
	}
	// Without sudo the engine can't be asked: what could be read counts, as partial.
	unasked := evaluateDocker(map[string]string{"engines": dockerEngineFacts("-H", "fd://")}, false)
	if len(unasked.Findings) != 0 || unasked.Status != StatusPartial {
		t.Errorf("not asked: %+v", unasked)
	}
}

func TestDockerContainerSettings(t *testing.T) {
	containers := strings.Join([]string{
		// Hardened: nothing to report.
		`{"name":"/api","image":"api:2","user":"1000","env":["PATH=/usr/bin","DB_PASSWORD_FILE=/run/secrets/db"],"labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"api","com.docker.compose.project.config_files":"/srv/shop/compose.yaml"},` +
			`"mounts":[{"Type":"volume","Source":"/var/lib/docker/volumes/x/_data","Destination":"/data","RW":true}],"host":{"ReadonlyRootfs":true,"CapDrop":["ALL"],"CapAdd":["NET_BIND_SERVICE"],"Memory":536870912}}`,
		`{"name":"/ci","image":"docker:dind","user":"","env":["DOCKER_TLS_CERTDIR=/certs"],"host":{"Privileged":true}}`,
		`{"name":"/monitor","image":"agent:1","user":"","env":["API_TOKEN=abc123def","DATABASE_URL=postgres://app:s3cret@db/app","LOG_TOKEN_URL=https://x","ENABLE=true","GPG_KEY=ABCD"],` +
			`"mounts":[{"Type":"bind","Source":"/","Destination":"/host","RW":false},{"Type":"bind","Source":"/etc/localtime","Destination":"/etc/localtime","RW":false}],` +
			`"host":{"NetworkMode":"host","PidMode":"host","CapAdd":["CAP_SYS_PTRACE","chown"],"SecurityOpt":["apparmor=unconfined","seccomp:unconfined","label=disable"]}}`,
		`{"name":"/backup","image":"b:1","user":"0","mounts":[{"Type":"bind","Source":"/root/.ssh","Destination":"/keys","RW":true}],"host":{"Devices":[{"PathOnHost":"/dev/sda"}],"Memory":1073741824}}`,
		`{"name":"/k8s_web_web-1_default","image":"web:1","labels":{"io.kubernetes.pod.name":"web-1"},"host":{"Privileged":true}}`,
		`{"name":"/deaconguard-agent-1","image":"ghcr.io/cloudopsshell/deaconguard:1.45.0","user":"0","env":["DEACONGUARD_HOST_ROOT=/host"],"host":{"NetworkMode":"host","PidMode":"host"}}`,
	}, "\n")
	result := evaluateDocker(map[string]string{
		"installed": "/usr/bin/dockerd", "engines": "ENGINE 0 root\nARG -H\nARG fd://\nFILE /etc/docker/daemon.json\nJSON {\"live-restore\":true,\"log-driver\":\"local\"}",
		"info":       `{"ServerVersion":"29.1.3","LoggingDriver":"local","CgroupVersion":"2","LiveRestoreEnabled":true,"SecurityOptions":["name=apparmor","name=seccomp,profile=builtin"]}`,
		"containers": containers, "apparmor": "Y",
	}, true)
	byRule := map[string][]Finding{}
	for _, finding := range result.Findings {
		byRule[strings.TrimPrefix(finding.Rule, "docker.")] = append(byRule[strings.TrimPrefix(finding.Rule, "docker.")], finding)
	}
	evidence := func(rule string) string {
		var all []string
		for _, finding := range byRule[rule] {
			all = append(all, finding.Container+": "+finding.Evidence)
		}
		return strings.Join(all, " | ")
	}
	for rule, want := range map[string]string{
		"container-privileged":         "ci",
		"container-host-namespace":     "monitor",
		"container-capabilities":       "monitor",
		"container-unconfined":         "monitor",
		"container-host-files":         "monitor backup",
		"container-secret-env":         "monitor",
		"containers-root":              "",
		"containers-writable":          "",
		"containers-capabilities-kept": "",
		"containers-no-memory-limit":   "",
		"containers-new-privileges":    "-",
		"no-new-privileges":            "",
		"userns":                       "",
	} {
		findings := byRule[rule]
		if want == "-" {
			if len(findings) != 0 {
				t.Errorf("%s: %s", rule, evidence(rule))
			}
			continue
		}
		if len(findings) == 0 {
			t.Errorf("%s: missing", rule)
			continue
		}
		for _, name := range strings.Fields(want) {
			if !strings.Contains(evidence(rule), name+": ") {
				t.Errorf("%s: no finding for %s in %s", rule, name, evidence(rule))
			}
		}
	}
	if got := evidence("container-secret-env"); !strings.Contains(got, "API_TOKEN, DATABASE_URL") || strings.Contains(got, "s3cret") || strings.Contains(got, "abc123") || strings.Contains(got, "LOG_TOKEN_URL") || strings.Contains(got, "GPG_KEY") {
		t.Errorf("secret evidence %q", got)
	}
	// No SELinux here, and Docker disables its labels for --pid=host itself.
	if got := byRule["container-unconfined"][0].Title; got != "Container monitor runs without AppArmor and the system call filter (seccomp)" {
		t.Errorf("unconfined title %q", got)
	}
	if got := evidence("container-host-files"); !strings.Contains(got, "/root/.ssh on /keys") || !strings.Contains(got, "device /dev/sda") || strings.Contains(got, "localtime") {
		t.Errorf("host files %q", got)
	}
	for _, finding := range byRule["container-host-files"] {
		if (finding.Container == "monitor") != (finding.Severity == "MEDIUM") {
			t.Errorf("host files severity %s for %s", finding.Severity, finding.Container)
		}
	}
	if got := byRule["containers-root"][0].Evidence; got != "backup, ci, monitor" {
		t.Errorf("root %q", got)
	}
	if got := byRule["containers-capabilities-kept"][0].Evidence; got != "backup, monitor" {
		t.Errorf("capabilities kept %q (privileged ci has them all and is reported as such)", got)
	}
	if got := byRule["containers-no-memory-limit"][0].Evidence; got != "ci, monitor" {
		t.Errorf("memory %q", got)
	}
	if !strings.Contains(byRule["container-privileged"][0].Detail, "Start it without --privileged, and") {
		t.Errorf("docker run advice expected: %s", byRule["container-privileged"][0].Detail)
	}
	settings := result.Docker.ContainerSettings
	if len(settings) != 4 || settings[3].Name != "api" || settings[3].Compose != "shop/api" || !settings[3].ReadOnly || !settings[3].DropsCapabilities || settings[3].Memory != "512 MiB" || len(settings[3].Concerns) != 0 || settings[0].Name != "monitor" {
		t.Fatalf("settings %+v", settings)
	}
	if settings[1].Name != "backup" || settings[1].User != "0" || settings[1].Memory != "1 GiB" {
		t.Errorf("backup %+v", settings[1])
	}
	if !strings.Contains(strings.Join(result.Notes, " "), "deaconguard-agent-1, the DeaconGuard agent") {
		t.Errorf("notes %v", result.Notes)
	}
}

func TestDockerContainersWithEngineDefaults(t *testing.T) {
	// User namespaces make root in a container someone else here, and a
	// container that opts out of the engine's no-new-privileges is named.
	containers := `{"name":"/app","image":"app:1","user":"","host":{"SecurityOpt":["no-new-privileges=false"],"UsernsMode":"host","CapDrop":["ALL"],"ReadonlyRootfs":true,"Memory":1048576}}`
	result := evaluateDocker(map[string]string{"engines": dockerEngineFacts("-H", "fd://"), "info": dockerSafeInfo, "containers": containers, "apparmor": "Y"}, true)
	if got := dockerRules(result); got != "container-host-namespace containers-new-privileges" {
		t.Errorf("rules %q", got)
	}
}
