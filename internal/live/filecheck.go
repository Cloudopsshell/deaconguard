package live

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// The periodic check looks at the watched paths' files every checkInterval
// and compares what it finds with the last look: what the live watchers
// can't see (a file deleted, its permissions or owner changed, or written
// by a relative path from inside its folder) and what changed while they
// weren't running. It reads only what stat returns, never the files.
const (
	checkInterval = 10 * time.Minute
	// maxCheckedFiles bounds the files looked at on one machine per check,
	// and maxCheckDepth how deep under a watched folder.
	maxCheckedFiles = 5000
	maxCheckDepth   = 12
	// maxCheckAlerts is how many changes one check alerts on one by one;
	// beyond that, one alert sums up the rest.
	maxCheckAlerts = 10
)

// fileState is what the check keeps of a file.
type fileState struct {
	size     int64
	mode     fs.FileMode
	uid, gid uint32
	modified time.Time
	inode    uint64
}

// snapshot is what one check found.
type snapshot struct {
	files map[string]fileState
	// full is false when maxCheckedFiles cut the look short, so files
	// missing from it may still be there.
	full bool
}

// takeSnapshot looks at every file under the watched paths, inside root
// (the host's root, when the agent runs in a container). Symbolic links
// are looked at, not followed.
func takeSnapshot(root string, watches []Watch) snapshot {
	found := snapshot{files: map[string]fileState{}, full: true}
	paths := make([]string, 0, len(watches))
	for _, watch := range watches {
		paths = append(paths, strings.TrimSuffix(watch.Path, "/"))
	}
	sort.Strings(paths)
	for _, watched := range paths {
		start := filepath.Join(root, watched)
		depth := strings.Count(start, string(filepath.Separator))
		filepath.WalkDir(start, func(at string, entry fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if len(found.files) >= maxCheckedFiles {
				found.full = false
				return filepath.SkipAll
			}
			name := "/" + strings.TrimPrefix(strings.TrimPrefix(at, root), "/")
			if _, done := found.files[name]; done {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return nil
			}
			found.files[name] = stateOf(info)
			if entry.IsDir() && strings.Count(at, string(filepath.Separator))-depth >= maxCheckDepth {
				return filepath.SkipDir
			}
			return nil
		})
	}
	return found
}

func stateOf(info fs.FileInfo) fileState {
	state := fileState{size: info.Size(), mode: info.Mode(), modified: info.ModTime()}
	if raw, ok := info.Sys().(*syscall.Stat_t); ok {
		state.uid, state.gid, state.inode = raw.Uid, raw.Gid, uint64(raw.Ino)
	}
	if state.mode.IsDir() {
		// A folder's size and time change with every file added to it; the
		// files themselves say what changed.
		state.size, state.modified = 0, time.Time{}
	}
	return state
}

// fileChange is one difference between two checks.
type fileChange struct {
	path string
	// what is "created", "deleted" or "changed", and details what changed.
	what    string
	details []string
	state   fileState
}

// compareSnapshots lists what changed from before to after, in path order.
// Files a cut-short check didn't reach aren't reported deleted.
func compareSnapshots(before, after snapshot) []fileChange {
	var changes []fileChange
	for name, now := range after.files {
		then, ok := before.files[name]
		switch {
		case !ok:
			changes = append(changes, fileChange{path: name, what: "created", state: now})
		case then != now:
			changes = append(changes, fileChange{path: name, what: "changed", details: differences(then, now), state: now})
		}
	}
	if before.full && after.full {
		for name, then := range before.files {
			if _, ok := after.files[name]; !ok {
				changes = append(changes, fileChange{path: name, what: "deleted", state: then})
			}
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].path < changes[j].path })
	return changes
}

func differences(then, now fileState) []string {
	var details []string
	if then.inode != now.inode {
		details = append(details, "replaced by a new file")
	}
	if then.size != now.size {
		details = append(details, fmt.Sprintf("size %d → %d bytes", then.size, now.size))
	} else if !then.modified.Equal(now.modified) {
		details = append(details, "contents rewritten")
	}
	if then.mode != now.mode {
		details = append(details, fmt.Sprintf("permissions %s → %s", then.mode, now.mode))
	}
	if then.uid != now.uid || then.gid != now.gid {
		details = append(details, fmt.Sprintf("owner %d:%d → %d:%d", then.uid, then.gid, now.uid, now.gid))
	}
	return details
}

// checkAlerts turns a check's changes into alerts: those the live watchers
// already alerted on since the last check are left out (written), and past
// maxCheckAlerts one alert sums up the rest.
func checkAlerts(changes []fileChange, watches []Watch, written map[string]bool, user func(uint32) string) []Alert {
	var alerts []Alert
	var rest []fileChange
	for _, change := range changes {
		if written[change.path] {
			continue
		}
		watch, ok := watchFor(watches, change.path)
		if !ok {
			continue
		}
		if len(alerts) >= maxCheckAlerts {
			rest = append(rest, change)
			continue
		}
		detail := fmt.Sprintf("The periodic check of watched files (%s) found %s %s", watch.Path, change.path, change.what)
		if len(change.details) > 0 {
			detail += ": " + strings.Join(change.details, ", ")
		}
		detail += ". It compares the files every 10 minutes, so it can't tell which program did it; if nobody on your team made this change, look at the file and the host's logs."
		alerts = append(alerts, Alert{Rule: RuleWatched, Severity: watch.severity(), Path: change.path, User: user(change.state.uid),
			Title: fmt.Sprintf("%s %s (periodic check)", change.path, change.what), Detail: detail})
	}
	if len(rest) > 0 {
		names := make([]string, 0, 5)
		for _, change := range rest[:min(len(rest), 5)] {
			names = append(names, change.path+" "+change.what)
		}
		watch, _ := watchFor(watches, rest[0].path)
		alerts = append(alerts, Alert{Rule: RuleWatched, Severity: watch.severity(), Path: rest[0].path,
			Title:  fmt.Sprintf("%d more watched files changed (periodic check)", len(rest)),
			Detail: fmt.Sprintf("The periodic check of watched files found %d more changes, among them %s.", len(rest), strings.Join(names, ", "))})
	}
	return alerts
}

// hostRootOr is the folder the host's files are under: its root, or "/".
func hostRootOr(root string) string {
	if root == "" {
		return "/"
	}
	if _, err := os.Stat(root); err != nil {
		return "/"
	}
	return root
}
