package live

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// RuleWatched is the rule for files and folders admins chose to watch.
const RuleWatched = "DG-RT-014"

// Watch is a file or folder an admin chose to watch, as the server sends
// it: a change to the file, or to anything under the folder, is an alert
// of Severity.
type Watch struct {
	ID       int64  `json:"id"`
	Path     string `json:"path"`
	Severity string `json:"severity"`
}

// Slots for chosen paths in the watchers' filter: WATCHED_MAX in
// bpf/watch.c less the built-in entries, the prefixes and /home/NAME/.ssh/.
// The watchers stop at the first empty entry, so the chosen ones follow
// straight after.
var (
	builtinSlots = len(watchedPrefixes) + 1
	watchSlots   = 48 - builtinSlots
	compatSlots  = 24 - builtinSlots
)

// covers reports whether a change to file is one the watch is for: the
// path itself, or anything under it.
func (w Watch) covers(file string) bool {
	root := strings.TrimSuffix(w.Path, "/")
	return root != "" && (file == root || strings.HasPrefix(file, root+"/"))
}

// severity is the watch's severity as alerts carry it: MEDIUM unless the
// server said otherwise.
func (w Watch) severity() string {
	switch severity := strings.ToUpper(w.Severity); severity {
	case "LOW", "MEDIUM", "HIGH", "CRITICAL":
		return severity
	}
	return "MEDIUM"
}

// watchFor returns the watch for file, the most specific one when several
// cover it.
func watchFor(watches []Watch, file string) (Watch, bool) {
	best, found := Watch{}, false
	for _, watch := range watches {
		if watch.covers(file) && (!found || len(watch.Path) > len(best.Path)) {
			best, found = watch, true
		}
	}
	return best, found
}

// kernelPaths splits the watches into the prefixes the watchers filter on,
// at most slots of them, and the paths left to the periodic check. A
// prefix is a path's first 48 bytes, as the filter compares them; the
// agent checks the whole path. Oldest watches get the slots first, and a
// path under another watched one needs none.
func kernelPaths(watches []Watch, slots int) (prefixes, left []string) {
	sorted := append([]Watch(nil), watches...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	seen := map[string]bool{}
	for _, watch := range sorted {
		root := strings.TrimSuffix(watch.Path, "/")
		prefix := root
		if len(prefix) > 48 {
			prefix = prefix[:48]
		}
		if seen[prefix] || builtinCovers(root) {
			continue
		}
		inside := false
		for _, other := range sorted {
			if other.Path != watch.Path && other.covers(root) {
				inside = true
				break
			}
		}
		if inside {
			continue
		}
		seen[prefix] = true
		if len(prefixes) < slots {
			prefixes = append(prefixes, prefix)
		} else {
			left = append(left, watch.Path)
		}
	}
	return prefixes, left
}

// builtinCovers reports whether the built-in filter already passes every
// write under path, so it needs no slot of its own.
func builtinCovers(file string) bool {
	for _, prefix := range watchedPrefixes {
		if strings.HasPrefix(file, prefix) {
			return true
		}
	}
	return false
}

// evaluateWatched turns a write the built-in rules passed over into an
// alert, when it's under a watched path. Package managers and the agent
// itself are left out, as for the built-in files.
func evaluateWatched(event Event, machine Machine, watches []Watch) (Alert, bool) {
	if event.Kind != KindWrite || len(watches) == 0 {
		return Alert{}, false
	}
	file := event.Path
	if !strings.HasPrefix(file, "/") {
		directory := machine.WorkingDirectory(event.PID)
		if directory == "" {
			return Alert{}, false
		}
		file = path.Join(directory, file)
	}
	file = path.Clean(file)
	watch, ok := watchFor(watches, file)
	if !ok || packageTools[event.Comm] || event.Comm == agentName {
		return Alert{}, false
	}
	for _, ancestor := range machine.Ancestors(event.PID) {
		if packageTools[ancestor] || ancestor == agentName {
			return Alert{}, false
		}
	}
	verb := howWritten[event.How]
	if verb == "" {
		verb = howWritten[HowOpen]
	}
	return Alert{Rule: RuleWatched, Severity: watch.severity(), PID: event.PID, User: machine.User(event.UID), Program: event.Comm, Path: file,
		Title:  fmt.Sprintf("%s %s by %s", file, verb, event.Comm),
		Detail: fmt.Sprintf("%s %s %s, which is watched (%s). If nobody on your team made this change, look at what changed and how the program got there.", event.Comm, verb, file, watch.Path),
	}, true
}
