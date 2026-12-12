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
	want := "api-open apparmor-off cgroup-v1 config-writable insecure-registry key-readable live-restore logs-unlimited no-new-privileges ports-past-ufw seccomp-off socket-in-container socket-open userns"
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
