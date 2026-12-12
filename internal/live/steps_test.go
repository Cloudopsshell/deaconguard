package live

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func commands(steps []Step) string {
	var all []string
	for _, step := range steps {
		if step.Command != "" {
			all = append(all, step.Command)
		}
	}
	return strings.Join(all, "\n")
}

const testContainer = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestSteps(t *testing.T) {
	for name, test := range map[string]struct {
		alert      Alert
		with, sans []string
	}{
		"reverse shell": {Alert{Rule: RuleReverseShell, PID: 4960, Program: "/usr/bin/bash", Remote: "8.8.4.4:4444"},
			[]string{"-p 4960", "sudo kill -9 4960", "blackhole 8.8.4.4"}, []string{"mv ", "docker", "kubectl"}},
		"reverse shell inside the network": {Alert{Rule: RuleReverseShell, PID: 4960, Remote: "10.0.0.5:4444"},
			[]string{"kill -9 4960"}, []string{"blackhole"}},
		"IPv6": {Alert{Rule: RuleMarkedOut, PID: 9, Program: "/tmp/x", Remote: "[2606:4700::1]:443"},
			[]string{"blackhole 2606:4700::1", "mv -n -- '/tmp/x'"}, nil},
		"program in a temporary folder": {Alert{Rule: RuleTempProgram, PID: 12, Program: "/tmp/.x/run me"},
			[]string{"sha256sum -- '/tmp/.x/run me'", "mv -n -- '/tmp/.x/run me'"}, nil},
		"program from memory": {Alert{Rule: RuleTempProgram, PID: 12, Program: "/memfd:x (deleted)"},
			[]string{"kill -9 12"}, []string{"mv ", "sha256sum"}},
		"the system's own program": {Alert{Rule: RulePrivilege, PID: 12, Program: "/usr/bin/python3.12"},
			[]string{"kill -9 12"}, []string{"mv "}},
		"container": {Alert{Rule: RuleTempProgram, PID: 12, Program: "/tmp/x", ContainerID: testContainer},
			[]string{"kill -9 12", "docker pause 0123456789ab"}, []string{"mv ", "kubectl"}},
		"pod": {Alert{Rule: RuleMiner, PID: 12, Program: "/tmp/xmrig", ContainerID: testContainer, Namespace: "shop", Pod: "web-7d9-x"},
			[]string{"kubectl -n shop label pod web-7d9-x", "kind: NetworkPolicy"}, []string{"docker", "mv "}},
		"a pod's name that isn't one": {Alert{Rule: RuleMiner, PID: 12, ContainerID: testContainer, Namespace: "shop", Pod: "web; reboot"},
			nil, []string{"reboot", "kubectl"}},
		"accounts": {Alert{Rule: RuleAccounts, PID: 7, Path: "/etc/passwd"},
			[]string{"stat -- '/etc/passwd'", "awk"}, []string{"kill", "mv "}},
		"service": {Alert{Rule: RulePersistence, PID: 7, Path: "/etc/systemd/system/evil.service"},
			[]string{"disable --now -- 'evil.service'"}, []string{"kill"}},
		"drop-in": {Alert{Rule: RulePersistence, PID: 7, Path: "/etc/systemd/system/ssh.service.d/x.conf"},
			[]string{"cat -v"}, []string{"disable"}},
		"deleted file": {Alert{Rule: RuleWatched, Path: "/var/www/html/a.php", Title: "/var/www/html/a.php deleted (periodic check)"},
			[]string{"ls -la -- '/var/www/html'"}, []string{"stat", "kill"}},
		"kernel module": {Alert{Rule: RuleModule, PID: 8, Path: "/tmp/r.ko"}, []string{"lsmod"}, []string{"rmmod"}},
		"no process":    {Alert{Rule: RuleTempProgram, PID: 0, Program: "/tmp/x"}, nil, []string{"kill"}},
		"init":          {Alert{Rule: RulePrivilege, PID: 1, Program: "/sbin/init"}, nil, []string{"kill"}},
	} {
		steps := Steps(test.alert)
		all := commands(steps)
		for _, want := range test.with {
			if !strings.Contains(all, want) {
				t.Errorf("%s: no %q in:\n%s", name, want, all)
			}
		}
		for _, not := range test.sans {
			if strings.Contains(all, not) {
				t.Errorf("%s: %q in:\n%s", name, not, all)
			}
		}
		for _, step := range steps {
			if step.Title == "" || (step.Command == "") != (step.Where == "") {
				t.Errorf("%s: incomplete step: %+v", name, step)
			}
		}
	}
	if steps := Steps(Alert{Rule: RuleTempProgram, PID: 3, Test: true}); steps != nil {
		t.Errorf("a test alert has steps: %+v", steps)
	}
	// Every rule has steps.
	for _, rule := range []string{RuleTempProgram, RuleServiceShell, RuleMiner, RuleDownloadRun, RuleAccounts, RuleSudoers, RuleSSHLogins, RulePersistence,
		RuleWatched, RuleReverseShell, RuleMarkedOut, RulePoolPort, RulePrivilege, RuleModule, RuleTrace, RuleMemoryWrite} {
		if len(Steps(Alert{Rule: rule, PID: 5, Program: "/tmp/x", Path: "/etc/x"})) < 2 {
			t.Errorf("%s: too few steps", rule)
		}
	}
}

// TestStepsHostileNames has a real shell run the commands with names an
// attacker could choose: each must reach the program as one argument, and
// nothing else may run.
func TestStepsHostileNames(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell")
	}
	folder := t.TempDir()
	// Stand-ins for what the commands start, writing down their arguments.
	for _, name := range []string{"sudo", "ps", "last"} {
		script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$LOG\"; done\n"
		if err := os.WriteFile(filepath.Join(folder, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{
		"/tmp/x; touch OWNED", "/tmp/$(touch OWNED)", "/tmp/`touch OWNED`", "/tmp/a' ; touch OWNED ; '", `/tmp/a\' ; touch OWNED ; '`,
		"/tmp/x && touch OWNED", "/tmp/-rf", "/tmp/*", "/tmp/a\"b", "/tmp/!!", "/tmp/été",
	} {
		log := filepath.Join(folder, "log")
		os.Remove(log)
		for _, step := range append(Steps(Alert{Rule: RuleTempProgram, PID: 77, Program: name}), Steps(Alert{Rule: RulePersistence, Path: name})...) {
			if step.Command == "" {
				continue
			}
			command := exec.Command(shell, "-c", step.Command)
			command.Dir = folder
			command.Env = []string{"PATH=" + folder + ":/usr/bin:/bin", "LOG=" + log}
			if out, err := command.CombinedOutput(); err != nil {
				t.Errorf("%q: %s: %v %s", name, step.Command, err, out)
			}
		}
		if _, err := os.Stat(filepath.Join(folder, "OWNED")); err == nil {
			t.Fatalf("%q ran a command", name)
		}
		arguments, _ := os.ReadFile(log)
		if !strings.Contains(string(arguments), "\n"+name+"\n") {
			t.Errorf("%q didn't arrive whole:\n%s", name, arguments)
		}
	}
	// No command at all for names that hide what they are.
	for _, name := range []string{"/tmp/a\ntouch OWNED", "/tmp/a\rb", "/tmp/a\x1b[2Kb", "/tmp/‮gnp.sh", "/tmp/a\xff", "x", "./x", "/tmp/../etc/passwd", "/", "",
		"/tmp/" + strings.Repeat("a", 250)} {
		if quoted, ok := quotePath(name); ok {
			t.Errorf("%q was quoted: %s", name, quoted)
		}
	}
}
