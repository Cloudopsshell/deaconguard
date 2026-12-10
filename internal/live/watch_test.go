package live

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWatchCovers(t *testing.T) {
	folder := Watch{Path: "/var/www/html/"}
	file := Watch{Path: "/opt/shop/config.yml"}
	for _, test := range []struct {
		watch Watch
		file  string
		want  bool
	}{
		{folder, "/var/www/html", true},
		{folder, "/var/www/html/shell.php", true},
		{folder, "/var/www/html/a/b/c.php", true},
		{folder, "/var/www/html2/x", false},
		{folder, "/var/www", false},
		{file, "/opt/shop/config.yml", true},
		{file, "/opt/shop/config.yml.bak", false},
		{file, "/opt/shop/other.yml", false},
	} {
		if got := test.watch.covers(test.file); got != test.want {
			t.Errorf("%s covers %s: %v", test.watch.Path, test.file, got)
		}
	}
	watches := []Watch{{ID: 1, Path: "/etc", Severity: "low"}, {ID: 2, Path: "/etc/nginx", Severity: "high"}}
	if watch, ok := watchFor(watches, "/etc/nginx/nginx.conf"); !ok || watch.ID != 2 || watch.severity() != "HIGH" {
		t.Errorf("most specific: %+v", watch)
	}
	if watch, _ := watchFor(watches, "/etc/hosts"); watch.severity() != "LOW" {
		t.Errorf("severity: %s", watch.severity())
	}
	if (Watch{Severity: "loud"}).severity() != "MEDIUM" {
		t.Error("unknown severity isn't MEDIUM")
	}
}

func TestKernelPaths(t *testing.T) {
	long := "/srv/" + strings.Repeat("a", 60) + "/config"
	watches := []Watch{
		{ID: 3, Path: "/var/www/html/"},
		{ID: 1, Path: "/opt/shop"},
		{ID: 2, Path: "/opt/shop/config.yml"}, // under /opt/shop: no slot
		{ID: 4, Path: "/etc/cron.d/backup"},   // the built-in /etc/cron covers it
		{ID: 5, Path: long},
		{ID: 6, Path: "/usr/local/bin"},
	}
	prefixes, left := kernelPaths(watches, 3)
	if strings.Join(prefixes, " ") != "/opt/shop /var/www/html "+long[:48] {
		t.Errorf("prefixes: %q", prefixes)
	}
	if strings.Join(left, " ") != "/usr/local/bin" {
		t.Errorf("left: %q", left)
	}
	if builtinSlots != 15 || watchSlots != 33 || compatSlots != 9 {
		t.Errorf("slots: %d built in, %d, %d", builtinSlots, watchSlots, compatSlots)
	}
}

func TestWatchedWrites(t *testing.T) {
	watches := []Watch{{ID: 1, Path: "/var/www/html", Severity: "HIGH"}}
	machine := fakeMachine{directory: "/var/www/html/uploads"}
	write := Event{Kind: KindWrite, PID: 10, UID: 33, Comm: "php-fpm8.2", How: HowOpen, Path: "/var/www/html/shell.php"}
	alert, ok := evaluateWatched(write, machine, watches)
	if !ok || alert.Rule != RuleWatched || alert.Severity != "HIGH" || alert.Path != "/var/www/html/shell.php" || alert.User != "www-data" {
		t.Fatalf("absolute: %+v", alert)
	}
	// A relative path is joined to the program's folder.
	write.Path = "../x.php"
	if alert, ok := evaluateWatched(write, machine, watches); !ok || alert.Path != "/var/www/html/x.php" {
		t.Fatalf("relative: %+v", alert)
	}
	// Not watched, or written by the package manager: nothing.
	write.Path = "/var/log/nginx/access.log"
	if _, ok := evaluateWatched(write, machine, watches); ok {
		t.Fatal("unwatched path alerted")
	}
	write.Path, write.Comm = "/var/www/html/index.php", "dpkg"
	if _, ok := evaluateWatched(write, machine, watches); ok {
		t.Fatal("package manager alerted")
	}
	write.Comm, machine.ancestors = "cp", []string{"sh", "apt-get"}
	if _, ok := evaluateWatched(write, machine, watches); ok {
		t.Fatal("package manager's child alerted")
	}
	// A built-in file stays with its own rule.
	if alerts := Evaluate(Event{Kind: KindWrite, Comm: "vi", How: HowOpen, Path: "/etc/shadow"}, fakeMachine{}); len(alerts) != 1 || alerts[0].Rule != RuleAccounts {
		t.Fatalf("built in: %s", rules(alerts))
	}
}

func TestPeriodicCheck(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("var/www/html/index.php", "<?php echo 1;")
	write("var/www/html/css/site.css", "body{}")
	write("opt/shop/config.yml", "port: 80")
	write("opt/shop/other.yml", "x")
	watches := []Watch{{ID: 1, Path: "/var/www/html", Severity: "HIGH"}, {ID: 2, Path: "/opt/shop/config.yml"}}
	before := takeSnapshot(root, watches)
	// The html folder, index.php, css, site.css and config.yml.
	if !before.full || len(before.files) != 5 {
		t.Fatalf("snapshot: %d files: %v", len(before.files), before.files)
	}
	if _, ok := before.files["/opt/shop/other.yml"]; ok {
		t.Fatal("unwatched file in the snapshot")
	}
	write("var/www/html/shell.php", "<?php system($_GET['c']);")
	write("opt/shop/config.yml", "port: 8080")
	os.Chmod(filepath.Join(root, "var/www/html/index.php"), 0o777)
	os.Remove(filepath.Join(root, "var/www/html/css/site.css"))
	after := takeSnapshot(root, watches)
	changes := compareSnapshots(before, after)
	var got []string
	for _, change := range changes {
		got = append(got, change.path+" "+change.what)
	}
	want := "/opt/shop/config.yml changed, /var/www/html/css/site.css deleted, /var/www/html/index.php changed, /var/www/html/shell.php created"
	if strings.Join(got, ", ") != want {
		t.Fatalf("changes:\n%s\nwant\n%s", strings.Join(got, ", "), want)
	}
	if details := strings.Join(changes[0].details, ", "); details != "size 8 → 10 bytes" {
		t.Errorf("config details: %s", details)
	}
	if details := strings.Join(changes[2].details, ", "); details != "permissions -rw-r--r-- → -rwxrwxrwx" {
		t.Errorf("index details: %s", details)
	}
	// The watchers already alerted on the shell: the check leaves it out.
	alerts := checkAlerts(changes, watches, map[string]bool{"/var/www/html/shell.php": true}, fakeMachine{}.User)
	if len(alerts) != 3 || alerts[0].Severity != "MEDIUM" || alerts[1].Severity != "HIGH" || alerts[0].Program != "" ||
		alerts[1].Title != "/var/www/html/css/site.css deleted (periodic check)" {
		t.Fatalf("alerts: %+v", alerts)
	}
	// A cut-short check doesn't report what it didn't reach as deleted.
	short := after
	short.full = false
	if changes := compareSnapshots(before, short); len(changes) != 3 {
		t.Fatalf("cut short: %d changes", len(changes))
	}
	// Many changes: ten alerts and one that sums up the rest.
	var many []fileChange
	for i := range 25 {
		many = append(many, fileChange{path: filepath.Join("/var/www/html", strings.Repeat("x", i+1)), what: "created"})
	}
	if alerts := checkAlerts(many, watches, nil, fakeMachine{}.User); len(alerts) != 11 ||
		alerts[10].Title != "15 more watched files changed (periodic check)" {
		t.Fatalf("many: %d alerts, last %+v", len(alerts), alerts[len(alerts)-1])
	}
}

func TestDetectorCheck(t *testing.T) {
	d := NewDetector("", t.Logf)
	watches := []Watch{{ID: 1, Path: "/srv"}}
	before := snapshot{files: map[string]fileState{"/srv": {mode: os.ModeDir}}, full: true}
	after := snapshot{files: map[string]fileState{"/srv": {mode: os.ModeDir}, "/srv/a": {size: 1}, "/srv/b": {size: 2}}, full: true}
	now := time.Now()
	// The first check is the baseline.
	d.checked(nil, before, watches, now)
	if _, alerts := d.Take(); len(alerts) != 0 {
		t.Fatalf("baseline alerted: %d", len(alerts))
	}
	// The watchers alerted on /srv/a: only /srv/b is left.
	d.noteForCheck(Event{Kind: KindWrite}, []Alert{{Path: "/srv/a"}})
	d.checked(&before, after, watches, now)
	if _, alerts := d.Take(); len(alerts) != 1 || alerts[0].Path != "/srv/b" {
		t.Fatalf("alerts: %+v", alerts)
	}
	// After a package manager ran, the check only takes a new baseline.
	d.noteForCheck(Event{Kind: KindExec, Comm: "apt-get"}, nil)
	d.checked(&before, after, watches, now.Add(time.Hour))
	if _, alerts := d.Take(); len(alerts) != 0 {
		t.Fatalf("after updates: %d alerts", len(alerts))
	}
	d.SetWatches(watches)
	if !d.watchesChanged {
		t.Fatal("new watches not noted")
	}
	d.watchesChanged = false
	d.SetWatches([]Watch{{ID: 1, Path: "/srv"}})
	if d.watchesChanged {
		t.Fatal("same watches noted as changed")
	}
}
