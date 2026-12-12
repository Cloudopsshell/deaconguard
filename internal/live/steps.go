package live

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Step is one thing to do about an alert. DeaconGuard only says it: an
// admin runs Command, if there is one, and nothing in DeaconGuard does.
type Step struct {
	// Title says what the step does, and Text when to do it and what to
	// expect.
	Title string `json:"title"`
	Text  string `json:"text,omitempty"`
	// Command is for the admin to copy.
	Command string `json:"command,omitempty"`
	// Where is where the command runs: WhereMachine or WhereCluster.
	Where string `json:"where,omitempty"`
	// Changes says the command changes something, rather than only showing it.
	Changes bool `json:"changes,omitempty"`
}

// Where a step's command runs.
const (
	// WhereMachine is the machine the alert came from; for a pod, its node.
	WhereMachine = "machine"
	// WhereCluster is anywhere kubectl reaches the cluster.
	WhereCluster = "cluster"
)

// evidenceFolder is where the steps have files moved to: only root can
// read it or run anything from it.
const evidenceFolder = "/root/deaconguard-evidence"

// maxEventPath is the longest path the watchers read. One that long may
// have been cut short, and so name another file.
const maxEventPath = 255

var (
	kubernetesName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	containerID    = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
)

// quotePath quotes a file's path for a shell. Attackers choose file names,
// and these commands are copied into a root shell, so a name is only ever
// data there: single-quoted, and refused when it isn't a whole, full path,
// or holds characters that don't show as what they are, such as a line
// break or one that reverses the text after it.
func quotePath(file string) (string, bool) {
	if !strings.HasPrefix(file, "/") || len(file) >= maxEventPath || !utf8.ValidString(file) || path.Clean(file) != file || file == "/" {
		return "", false
	}
	for _, r := range file {
		if !unicode.IsPrint(r) {
			return "", false
		}
	}
	return "'" + strings.ReplaceAll(file, "'", `'\''`) + "'", true
}

// Steps says how to check, stop and follow up what an alert found, as
// commands for an admin to run. A test alert has none.
func Steps(alert Alert) []Step {
	if alert.Test {
		return nil
	}
	switch alert.Rule {
	case RuleAccounts, RuleSudoers, RuleSSHLogins, RulePersistence, RuleWatched:
		return fileSteps(alert)
	}
	var steps []Step
	if alert.PID > 1 {
		steps = append(steps,
			Step{Title: "Check that it's still running", Where: WhereMachine, Command: fmt.Sprintf("ps -o pid,ppid,user,lstart,args -p %d", alert.PID),
				Text: "If nothing is listed under the headings, it already ended: skip stopping it. Go on only if it's the program in the alert and it started before the alert did; Linux gives an ended process's number to a new one."},
			Step{Title: "Stop it", Where: WhereMachine, Command: fmt.Sprintf("sudo kill -9 %d", alert.PID), Changes: true, Text: stopText(alert)})
	}
	switch alert.Rule {
	case RuleReverseShell, RuleMarkedOut:
		if step, ok := blockStep(alert); ok {
			steps = append(steps, step)
		}
	}
	switch alert.Rule {
	case RuleTempProgram, RuleMiner, RuleMarkedOut, RulePrivilege:
		steps = append(steps, programSteps(alert)...)
	case RuleModule:
		steps = append(steps, Step{Title: "List the loaded kernel modules", Where: WhereMachine, Command: "lsmod",
			Text: "Stopping the program doesn't unload the module. A rootkit can hide itself from this list, so don't rely on it: take the machine off the network and check its disk from another machine."})
	}
	steps = append(steps, containerSteps(alert)...)
	return append(steps, followUp(alert))
}

func stopText(alert Alert) string {
	switch alert.Rule {
	case RulePoolPort, RuleTrace, RuleMemoryWrite, RulePrivilege:
		return "Only if nobody on your team can explain it: this ends the program at once, and what it was doing is lost."
	case RuleServiceShell:
		return "This ends the shell, not the service that started it. Whoever used the service to start it can do so again until the hole is closed."
	}
	return "This ends the program at once, and can't be undone. If it starts again, something restarts it: look for a scheduled job or a service."
}

// blockStep cuts the machine off from the address a connection went to,
// when it's on the internet.
func blockStep(alert Alert) (Step, bool) {
	remote, err := netip.ParseAddrPort(alert.Remote)
	if err != nil || remote.Addr().Zone() != "" || !public(remote.Addr().Unmap()) {
		return Step{}, false
	}
	address := remote.Addr().Unmap().String()
	return Step{Title: "Block the address", Where: WhereMachine, Changes: true, Command: "sudo ip route add blackhole " + address,
		Text: fmt.Sprintf("Cuts everything on the machine off from %s until it restarts. Undo it with: sudo ip route del blackhole %s", address, address)}, true
}

// programSteps keep the program's file as evidence, out of the way. A
// program in a container has its path there, not on the machine, and one
// of the system's own programs stays where it is.
func programSteps(alert Alert) []Step {
	if alert.ContainerID != "" || systemProgram(alert.Program) || strings.HasPrefix(alert.Program, "/memfd:") || strings.HasSuffix(alert.Program, " (deleted)") {
		return nil
	}
	quoted, ok := quotePath(alert.Program)
	if !ok {
		return []Step{unsafeName("program")}
	}
	return []Step{
		{Title: "Look at the program", Where: WhereMachine, Command: "sudo ls -l -- " + quoted + "; sudo sha256sum -- " + quoted,
			Text: "Who owns the file and when it was written. If there is no such file, or it is older than the alert and belongs there, the program may have run in a container that had just started: skip the next step. Search for the SHA-256 in a malware database such as VirusTotal: it tells nobody what is in the file."},
		moveStep(quoted),
	}
}

func moveStep(quoted string) Step {
	return Step{Title: "Move the file away, keeping it as evidence", Where: WhereMachine, Changes: true,
		Command: "sudo mkdir -p -m 700 " + evidenceFolder + " && sudo mv -n -- " + quoted + " " + evidenceFolder + "/",
		Text:    "Only root can open the folder. Move the file back if it turns out to be yours."}
}

func unsafeName(what string) Step {
	return Step{Title: "Look at the " + what + " by hand",
		Text: "Its name isn't a full path, is too long, or holds characters that could trick a shell, so there is no command to copy. Find it by the process or by its folder."}
}

// fileSteps are for a changed file. The program that changed it has
// usually ended, and may well be an editor or a system tool, so stopping
// it isn't suggested.
func fileSteps(alert Alert) []Step {
	var steps []Step
	quoted, safe := quotePath(alert.Path)
	deleted := strings.Contains(alert.Title, " deleted")
	switch {
	case alert.ContainerID != "":
		steps = append(steps, Step{Title: "Look at the file in its container",
			Text: "The path is the container's own, not the machine's. Compare the file with the one in the container's image."})
	case !safe:
		steps = append(steps, unsafeName("file"))
	case deleted:
		steps = append(steps, Step{Title: "Look at what's left", Where: WhereMachine, Command: "sudo ls -la -- " + quoteFolder(alert.Path),
			Text: "The file is gone. Restore it from a backup if nobody on your team removed it."})
	default:
		steps = append(steps, Step{Title: "Look at the file", Where: WhereMachine, Command: "sudo stat -- " + quoted,
			Text: "When it last changed, and who owns it. Then read it, and compare it with a backup, your configuration management or the package it came from."})
	}
	onMachine := alert.ContainerID == ""
	switch {
	case !onMachine:
	case alert.Rule == RuleAccounts:
		steps = append(steps, Step{Title: "List the accounts with root's rights", Where: WhereMachine, Command: `awk -F: '$3 == 0 {print $1}' /etc/passwd`,
			Text: "Only root should be listed. Any other account here can do everything root can."})
	case alert.Rule == RuleSudoers:
		steps = append(steps, Step{Title: "List who may use sudo", Where: WhereMachine, Command: "sudo grep -rvE '^[[:space:]]*(#|$)' /etc/sudoers /etc/sudoers.d",
			Text: "Look for an account you don't know, and for NOPASSWD. Remove a rule with visudo, which refuses a file that would break sudo."})
	case alert.Rule == RuleSSHLogins && safe && !deleted:
		steps = append(steps, Step{Title: "Read it", Where: WhereMachine, Command: "sudo cat -v -- " + quoted,
			Text: "In authorized_keys, each line is a key that may log in: remove the ones you don't know, and end their sessions. In the SSH server's settings, look for PermitRootLogin, PasswordAuthentication and AuthorizedKeysFile."})
	case alert.Rule == RulePersistence && safe && !deleted:
		steps = append(steps, Step{Title: "See what it runs", Where: WhereMachine, Command: "sudo cat -v -- " + quoted,
			Text: "A scheduled job or a service that downloads something, or starts a program from a temporary folder, is how attackers come back."})
		if systemdUnit(path.Base(alert.Path)) && !strings.HasSuffix(alert.Path, ".conf") && strings.Contains(alert.Path, "/systemd/system/") {
			if unit, ok := quoteUnit(path.Base(alert.Path)); ok {
				steps = append(steps, Step{Title: "Stop the service, if it isn't yours", Where: WhereMachine, Changes: true, Command: "sudo systemctl disable --now -- " + unit,
					Text: "Stops it now and at the next start. Undo it with systemctl enable --now."})
			}
		}
	}
	if onMachine {
		steps = append(steps, Step{Title: "See who was logged in", Where: WhereMachine, Command: "last -n 20",
			Text: "Ask the person logged in at the time of the alert. If nobody was, the change came from a program: look at what it was."})
	}
	steps = append(steps, containerSteps(alert)...)
	return append(steps, followUp(alert))
}

func quoteFolder(file string) string {
	quoted, ok := quotePath(path.Dir(file))
	if !ok {
		return "'/'"
	}
	return quoted
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9:_.@-]+$`)

func quoteUnit(name string) (string, bool) {
	return "'" + name + "'", unitName.MatchString(name)
}

// containerSteps cut a container or pod off while it keeps running, so
// what is in its memory and files can still be looked at.
func containerSteps(alert Alert) []Step {
	switch {
	case alert.Pod != "":
		if !kubernetesName.MatchString(alert.Pod) || !kubernetesName.MatchString(alert.Namespace) {
			return nil
		}
		return []Step{
			{Title: "Cut the pod's network", Where: WhereCluster, Changes: true,
				Command: fmt.Sprintf(`kubectl -n %s label pod %s deaconguard-isolate=true --overwrite
kubectl -n %s apply -f - <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deaconguard-isolate
spec:
  podSelector:
    matchLabels:
      deaconguard-isolate: "true"
  policyTypes: [Ingress, Egress]
EOF`, alert.Namespace, alert.Pod, alert.Namespace),
				Text: "The pod keeps running, so you can look inside it. It needs a network plugin that applies network policies. Another policy that allows this pod traffic still does, and open connections may stay open, so stop the process too. Undo it by removing the label: kubectl -n " +
					alert.Namespace + " label pod " + alert.Pod + " deaconguard-isolate-"},
			{Title: "Replace the pod when you have what you need", Where: WhereCluster, Changes: true,
				Command: fmt.Sprintf("kubectl -n %s logs %s --all-containers > pod.log\nkubectl -n %s delete pod %s", alert.Namespace, alert.Pod, alert.Namespace, alert.Pod),
				Text:    "Saves its logs, then deletes it. A Deployment or another controller starts a new one from the same image, with the same hole, so fix the image first."},
		}
	case containerID.MatchString(alert.ContainerID):
		id := alert.ContainerID[:12]
		return []Step{{Title: "Pause the container", Where: WhereMachine, Changes: true, Command: "sudo docker pause " + id,
			Text: "Freezes everything in it, keeping its memory and files for a closer look; it stops answering. Undo it with docker unpause " + id + ". With Podman, use podman instead of docker."}}
	}
	return nil
}

func followUp(alert Alert) Step {
	step := Step{Title: "Find out how it got in"}
	switch alert.Rule {
	case RuleServiceShell:
		step.Text = fmt.Sprintf("Look at the requests or queries %s got just before the alert, and update the application behind it. Until then, keep it off the internet.", orUnknown(alert.Parent))
	case RuleAccounts, RuleSudoers, RuleSSHLogins, RulePersistence, RuleWatched:
		step.Title = "If the change isn't yours"
		step.Text = "Undo it, change the passwords and keys of the accounts on this machine, and look for other changes: one is rarely alone."
	case RuleTrace, RuleMemoryWrite:
		step.Text = "Whatever the other program held may be known to the attacker: change those passwords and keys, and restart that program."
	case RulePoolPort:
		step.Title = "If it's a miner"
		step.Text = "Find what started it, such as a scheduled job, a service or a container, and remove that too, or it comes back."
	default:
		step.Text = "Look at what started it, at scheduled jobs and services, and at the other alerts around the same time. If you can't explain it, rebuild the machine from a clean image and change the passwords and keys that were on it."
	}
	return step
}
