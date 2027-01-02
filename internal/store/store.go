package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"deaconguard/internal/runstate"
)

type Host struct {
	ID string `json:"id"`
	// Address is what the host is called: its display name when it has one,
	// else its machine's hostname (or a cluster's name).
	Address string `json:"address"`
	// Hostname is what its machine calls itself, which its agent reports on
	// every check-in; Name the display name someone gave it, if any.
	Hostname string `json:"hostname"`
	Name     string `json:"name"`
	Username string `json:"username"`
	// AllowSudo lets deeper checks run fixed read-only commands through sudo.
	AllowSudo bool `json:"allow_sudo"`
	// Transport is how DeaconGuard reaches the host.
	Transport string `json:"transport"`
	// AutoScanContainers scans the running containers when its agent sees
	// new ones (1.2.0 and later).
	AutoScanContainers bool `json:"auto_scan_containers"`
	// Kind is KindMachine, KindMac for a Mac (1.8.0 and later), which runs
	// the macOS checks, or KindCluster for a Kubernetes cluster enrolled with
	// a cluster agent, which runs only the Kubernetes check.
	Kind string `json:"kind"`
	// Disconnected says why the host's agent may no longer connect, when
	// the token it enrolled with was revoked with its machines (1.21.0 and
	// later); nil while it may.
	Disconnected *Disconnection `json:"disconnected,omitempty"`
	// ClusterID is the cluster a node's host belongs to, when its agent runs
	// in that cluster (1.21.0 and later).
	ClusterID string `json:"cluster_id,omitempty"`
	// Excluded leaves a node out of its cluster's scans and live detection
	// (1.28.0 and later); it keeps the cluster's tags.
	Excluded bool `json:"excluded,omitempty"`
	// LeftClusterAt is when the cluster stopped listing this node; it is
	// removed once it has been gone a while (1.28.0 and later).
	LeftClusterAt string `json:"left_cluster_at,omitempty"`
}

// Disconnection is when, by whom and why a host was disconnected.
type Disconnection struct {
	At     string `json:"at"`
	By     string `json:"by"`
	Reason string `json:"reason"`
}

// Kinds of host.
const (
	KindMachine = "machine"
	KindMac     = "mac"
	KindCluster = "cluster"
)

// IsCluster reports whether the host is a Kubernetes cluster.
func (host Host) IsCluster() bool { return host.Kind == KindCluster }

// IsNode reports whether the host is a node of a cluster, and so follows
// its settings.
func (host Host) IsNode() bool { return host.ClusterID != "" }

const (
	// TransportLocal is the machine DeaconGuard runs on; Address holds its
	// hostname and Username the account that runs the scans.
	TransportLocal = "local"
	// TransportAgent is a machine running `deaconguard agent`, enrolled with a
	// one-time token; Address holds the hostname the agent reported.
	TransportAgent = "agent"
)

const databaseName = "deaconguard.db"

var (
	databasesMu sync.Mutex
	databases   = make(map[string]*sql.DB)
)

// SystemDataDir is the deaconguard-server service's data directory. It is owned
// by the deaconguard system user the service runs as.
const SystemDataDir = "/var/lib/deaconguard"

// configuredHome is $DEACONGUARD_HOME.
func configuredHome() string { return os.Getenv("DEACONGUARD_HOME") }

// DataDir is $DEACONGUARD_HOME if set; SystemDataDir for the account that owns
// it, such as the service's; otherwise ~/.local/share/deaconguard.
func DataDir() string {
	if configured := configuredHome(); configured != "" {
		return configured
	}
	if info, err := os.Stat(SystemDataDir); err == nil {
		if owner, ok := fileOwner(info); ok && owner == os.Geteuid() {
			return SystemDataDir
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".local", "share", "deaconguard")
	}
	return filepath.Join(home, ".local", "share", "deaconguard")
}

func DatabasePath() string { return filepath.Join(DataDir(), databaseName) }

// ErrServiceData is returned when root runs a command that would change the
// server's data, which must stay owned by the service account.
var ErrServiceData = errors.New("the DeaconGuard server's data belongs to the deaconguard user; run this command as that user, for example: sudo -u deaconguard deaconguard user add admin")

// database returns a shared connection for the current data directory, creating
// the schema and importing JSON profiles and reports from earlier releases once.
func database() (*sql.DB, error) {
	if configuredHome() == "" && os.Geteuid() == 0 {
		// Root would otherwise quietly use a separate database under its own
		// home directory instead of the server's.
		if info, err := os.Stat(SystemDataDir); err == nil {
			if owner, ok := fileOwner(info); ok && owner != 0 {
				return nil, ErrServiceData
			}
		}
	}
	path := DatabasePath()
	databasesMu.Lock()
	defer databasesMu.Unlock()
	if db, ok := databases[path]; ok {
		return db, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// SQLite gives the WAL and shared-memory files the database file's mode,
	// so creating it owner-only first keeps all three private.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(path) +
		"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("prepare DeaconGuard database: %w", err)
	}
	databases[path] = db
	return db, nil
}

func migrate(db *sql.DB) error {
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 1 {
		if _, err := db.Exec(schemaV1); err != nil {
			return err
		}
	}
	if version < 2 {
		if err := execInTx(db, schemaV2); err != nil {
			return err
		}
	}
	if version < 3 {
		if err := execInTx(db, schemaV3); err != nil {
			return err
		}
	}
	if version < 4 {
		if err := execInTx(db, schemaV4); err != nil {
			return err
		}
	}
	if version < 5 {
		if err := execInTx(db, schemaV5); err != nil {
			return err
		}
	}
	if version < 6 {
		if err := execInTx(db, schemaV6); err != nil {
			return err
		}
	}
	if version < 7 {
		if err := execInTx(db, schemaV7); err != nil {
			return err
		}
	}
	if version < 8 {
		if err := execInTx(db, schemaV8); err != nil {
			return err
		}
	}
	if version < 9 {
		if err := execInTx(db, schemaV9); err != nil {
			return err
		}
	}
	if version < 10 {
		if err := execInTx(db, schemaV10); err != nil {
			return err
		}
	}
	if version < 11 {
		if err := execInTx(db, schemaV11); err != nil {
			return err
		}
	}
	if version < 12 {
		if err := execInTx(db, schemaV12); err != nil {
			return err
		}
	}
	if version < 13 {
		if err := execInTx(db, schemaV13); err != nil {
			return err
		}
	}
	if version < 14 {
		if err := execInTx(db, schemaV14); err != nil {
			return err
		}
	}
	if version < 15 {
		if err := execInTx(db, schemaV15); err != nil {
			return err
		}
	}
	if version < 16 {
		if err := execInTx(db, schemaV16); err != nil {
			return err
		}
	}
	if version < 17 {
		if err := execInTx(db, schemaV17); err != nil {
			return err
		}
	}
	if version < 18 {
		if err := execInTx(db, schemaV18); err != nil {
			return err
		}
	}
	if version < 19 {
		if err := execInTx(db, schemaV19); err != nil {
			return err
		}
	}
	if version < 20 {
		if err := execInTx(db, schemaV20); err != nil {
			return err
		}
	}
	if version < 21 {
		if err := execInTx(db, schemaV21); err != nil {
			return err
		}
	}
	if version < 22 {
		if err := execInTx(db, schemaV22); err != nil {
			return err
		}
	}
	if version < 23 {
		if err := execInTx(db, schemaV23); err != nil {
			return err
		}
	}
	if version < 24 {
		if err := execInTx(db, schemaV24); err != nil {
			return err
		}
	}
	if version < 25 {
		if err := execInTx(db, schemaV25); err != nil {
			return err
		}
	}
	if version < 26 {
		if err := execInTx(db, schemaV26); err != nil {
			return err
		}
	}
	if version < 27 {
		if err := execInTx(db, schemaV27); err != nil {
			return err
		}
	}
	if version < 28 {
		if err := execInTx(db, schemaV28); err != nil {
			return err
		}
	}
	if version < 29 {
		if err := execInTx(db, schemaV29); err != nil {
			return err
		}
	}
	if version < 30 {
		if err := execInTx(db, schemaV30); err != nil {
			return err
		}
	}
	if version < 31 {
		if err := execInTx(db, schemaV31); err != nil {
			return err
		}
	}
	if version < 32 {
		if err := execInTx(db, schemaV32); err != nil {
			return err
		}
	}
	if version < 33 {
		if err := execInTx(db, schemaV33); err != nil {
			return err
		}
		if err := moveNodeSchedules(db); err != nil {
			return err
		}
	}
	if version < 34 {
		if err := execInTx(db, schemaV34); err != nil {
			return err
		}
	}
	if version < 35 {
		if err := execInTx(db, schemaV35); err != nil {
			return err
		}
	}
	if version < 36 {
		if err := execInTx(db, schemaV36); err != nil {
			return err
		}
	}
	if version < 37 {
		if err := execInTx(db, schemaV37); err != nil {
			return err
		}
	}
	if version < 38 {
		if err := execInTx(db, schemaV38); err != nil {
			return err
		}
	}
	if version < 39 {
		if err := execInTx(db, schemaV39); err != nil {
			return err
		}
	}
	return nil
}

func execInTx(db *sql.DB, statements string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(statements); err != nil {
		return err
	}
	return tx.Commit()
}

const schemaV1 = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
	id         TEXT PRIMARY KEY,
	address    TEXT NOT NULL,
	username   TEXT NOT NULL,
	port       INTEGER NOT NULL,
	key_path   TEXT,
	created_at TEXT NOT NULL
);
-- Scans keep host_id and address without a foreign key so reports survive host removal.
CREATE TABLE IF NOT EXISTS scans (
	id                   TEXT PRIMARY KEY,
	host_id              TEXT NOT NULL,
	address              TEXT NOT NULL,
	status               TEXT NOT NULL,
	error                TEXT NOT NULL DEFAULT '',
	host_key_fingerprint TEXT NOT NULL DEFAULT '',
	started_at           TEXT NOT NULL,
	finished_at          TEXT,
	os                   TEXT NOT NULL DEFAULT '',
	finding_count        INTEGER NOT NULL DEFAULT 0,
	unsupported_count    INTEGER NOT NULL DEFAULT 0,
	critical             INTEGER NOT NULL DEFAULT 0,
	high                 INTEGER NOT NULL DEFAULT 0,
	medium               INTEGER NOT NULL DEFAULT 0,
	low                  INTEGER NOT NULL DEFAULT 0,
	unknown              INTEGER NOT NULL DEFAULT 0,
	feed_stale           INTEGER NOT NULL DEFAULT 0,
	report_json          TEXT
);
CREATE INDEX IF NOT EXISTS scans_by_host ON scans (host_id, started_at DESC);
CREATE TABLE IF NOT EXISTS findings (
	scan_id           TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
	cve               TEXT NOT NULL,
	package           TEXT NOT NULL,
	installed_version TEXT NOT NULL,
	fixed_version     TEXT NOT NULL,
	severity          TEXT NOT NULL,
	url               TEXT NOT NULL,
	title             TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_by_scan ON findings (scan_id);
CREATE INDEX IF NOT EXISTS findings_by_cve ON findings (cve);
PRAGMA user_version = 1;`

// schemaV2 adds per-host sudo consent and scans made of several checks.
// Scans stored before it only ran the package vulnerability check.
const schemaV2 = `
ALTER TABLE hosts ADD COLUMN allow_sudo INTEGER NOT NULL DEFAULT 0;
-- Comma-delimited on both ends so a check can be matched with LIKE '%,id,%'.
ALTER TABLE scans ADD COLUMN checks TEXT NOT NULL DEFAULT ',packages,';
CREATE TABLE scan_checks (
	scan_id       TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
	check_id      TEXT NOT NULL,
	status        TEXT NOT NULL,
	privileged    INTEGER NOT NULL DEFAULT 0,
	summary       TEXT NOT NULL DEFAULT '',
	notes         TEXT NOT NULL DEFAULT '[]',
	error         TEXT NOT NULL DEFAULT '',
	finding_count INTEGER NOT NULL DEFAULT 0,
	critical      INTEGER NOT NULL DEFAULT 0,
	high          INTEGER NOT NULL DEFAULT 0,
	medium        INTEGER NOT NULL DEFAULT 0,
	low           INTEGER NOT NULL DEFAULT 0,
	unknown       INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (scan_id, check_id)
);
CREATE TABLE check_findings (
	scan_id  TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
	check_id TEXT NOT NULL,
	rule     TEXT NOT NULL,
	severity TEXT NOT NULL,
	title    TEXT NOT NULL,
	detail   TEXT NOT NULL,
	evidence TEXT NOT NULL
);
CREATE INDEX check_findings_by_scan ON check_findings (scan_id, check_id);
INSERT INTO scan_checks (scan_id, check_id, status, finding_count, critical, high, medium, low, unknown)
	SELECT id, 'packages', CASE WHEN unsupported_count > 0 THEN 'partial' ELSE 'completed' END,
		finding_count, critical, high, medium, low, unknown
	FROM scans WHERE status = 'succeeded';
PRAGMA user_version = 2;`

// schemaV3 keeps each scan's activity log so it can be replayed later.
const schemaV3 = `
ALTER TABLE scans ADD COLUMN events_json TEXT;
PRAGMA user_version = 3;`

// schemaV4 records how each host is reached; hosts from before it were all
// SSH hosts, which schemaV6 removes.
const schemaV4 = `
ALTER TABLE hosts ADD COLUMN transport TEXT NOT NULL DEFAULT 'ssh';
PRAGMA user_version = 4;`

// schemaV5 adds the network server: dashboard accounts and their sessions, an
// audit log, one-time enrollment tokens, and enrolled agents. Secrets are
// stored only as SHA-256 hashes, passwords as PBKDF2 hashes.
const schemaV5 = `
CREATE TABLE users (
	id            TEXT PRIMARY KEY,
	username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
	password_hash TEXT NOT NULL,
	created_at    TEXT NOT NULL
);
CREATE TABLE sessions (
	token_hash TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE TABLE audit_log (
	id     INTEGER PRIMARY KEY AUTOINCREMENT,
	at     TEXT NOT NULL,
	actor  TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	remote TEXT NOT NULL DEFAULT ''
);
CREATE TABLE enrollment_tokens (
	id          TEXT PRIMARY KEY,
	secret_hash TEXT NOT NULL UNIQUE,
	server_url  TEXT NOT NULL,
	created_by  TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	expires_at  TEXT NOT NULL,
	used_at     TEXT,
	host_id     TEXT,
	revoked_at  TEXT
);
CREATE TABLE agents (
	host_id         TEXT PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
	credential_hash TEXT NOT NULL,
	enrolled_at     TEXT NOT NULL,
	last_seen_at    TEXT NOT NULL,
	version         TEXT NOT NULL DEFAULT '',
	os              TEXT NOT NULL DEFAULT '',
	remote          TEXT NOT NULL DEFAULT ''
);
PRAGMA user_version = 5;`

// schemaV6 removes what SSH scanning left behind in databases from before
// 0.1.0: hosts registered for SSH with their scans, scans paused for SSH
// prompts, and the columns that described SSH connections. The transport
// column keeps its old 'ssh' default, which SQLite cannot change in place;
// every insert sets it.
const schemaV6 = `
DELETE FROM scans WHERE host_id IN (SELECT id FROM hosts WHERE transport NOT IN ('local', 'agent'));
DELETE FROM hosts WHERE transport NOT IN ('local', 'agent');
UPDATE scans SET status = 'failed', error = 'scan was interrupted before it finished',
	finished_at = COALESCE(finished_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
	WHERE status IN ('needs_trust', 'needs_passphrase', 'needs_password');
ALTER TABLE hosts DROP COLUMN port;
ALTER TABLE hosts DROP COLUMN key_path;
ALTER TABLE scans DROP COLUMN host_key_fingerprint;
DELETE FROM meta WHERE key = 'legacy_import';
PRAGMA user_version = 6;`

// schemaV7 adds the log the dashboard shows: what the server and each agent
// did, kept for 7 days.
const schemaV7 = `
CREATE TABLE logs (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	at      TEXT NOT NULL,
	source  TEXT NOT NULL,
	host_id TEXT NOT NULL DEFAULT '',
	level   TEXT NOT NULL,
	message TEXT NOT NULL
);
CREATE INDEX logs_host ON logs (host_id, id);
PRAGMA user_version = 7;`

// schemaV8 records what clears each package finding (an update, a restart,
// removing old kernels, Ubuntu Pro, or no fix yet) and its CVSS rating, and
// sums them per scan. Findings from before only knew whether a fixed version
// existed, which is what the backfill uses.
const schemaV8 = `
ALTER TABLE findings ADD COLUMN fix TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN cvss_severity TEXT NOT NULL DEFAULT '';
ALTER TABLE scans ADD COLUMN fix_summary TEXT NOT NULL DEFAULT '';
ALTER TABLE scan_checks ADD COLUMN fix_summary TEXT NOT NULL DEFAULT '';
` + backfillV8 + `
PRAGMA user_version = 8;`

// schemaV9 adds scheduled scans.
const schemaV9 = `
CREATE TABLE schedules (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	enabled     INTEGER NOT NULL DEFAULT 1,
	checks      TEXT NOT NULL,
	run_as_root INTEGER NOT NULL DEFAULT 1,
	all_hosts   INTEGER NOT NULL DEFAULT 1,
	host_ids    TEXT NOT NULL DEFAULT '',
	days        TEXT NOT NULL,
	time        TEXT NOT NULL,
	timezone    TEXT NOT NULL,
	next_run_at TEXT NOT NULL DEFAULT '',
	last_run_at TEXT NOT NULL DEFAULT '',
	created_at  TEXT NOT NULL,
	created_by  TEXT NOT NULL
);
PRAGMA user_version = 9;`

// schemaV10 adds two-step sign-in (TOTP and recovery codes, which are stored
// hashed), accounts that must change their password or are disabled, and
// sessions people can see and end: each gets an ID, a stage (signed in, or
// waiting for the second step), and where and when it was last used.
const schemaV10 = `
ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_pending TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN last_login_at TEXT NOT NULL DEFAULT '';
CREATE TABLE recovery_codes (
	user_id   TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	code_hash TEXT NOT NULL,
	used_at   TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (user_id, code_hash)
);
ALTER TABLE sessions ADD COLUMN id TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN stage TEXT NOT NULL DEFAULT 'full';
ALTER TABLE sessions ADD COLUMN remote TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN last_seen_at TEXT NOT NULL DEFAULT '';
UPDATE sessions SET id = lower(hex(randomblob(8))), last_seen_at = created_at;
PRAGMA user_version = 10;`

// schemaV11 adds roles, which existing accounts get as administrators so
// nobody loses access, each account's dashboard appearance, and the server
// port each agent connects to.
const schemaV11 = `
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin';
ALTER TABLE users ADD COLUMN appearance TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN port TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 11;`

// schemaV12 adds handover audits: scans marked as audits, and the risks
// admins accepted for a host or for every host.
const schemaV12 = `
ALTER TABLE scans ADD COLUMN audit INTEGER NOT NULL DEFAULT 0;
CREATE INDEX scans_audit ON scans (audit, started_at);
CREATE TABLE audit_exceptions (
	id         TEXT PRIMARY KEY,
	host_id    TEXT NOT NULL DEFAULT '',
	control_id TEXT NOT NULL,
	reason     TEXT NOT NULL,
	expires_at TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX audit_exceptions_host ON audit_exceptions (host_id);
PRAGMA user_version = 12;`

// schemaV13 adds reports, frozen snapshots of an audit or scan that every
// download format is rendered from, and links that share one without
// sign-in until they expire. Reports outlive the scans they came from.
const schemaV13 = `
CREATE TABLE reports (
	id          TEXT PRIMARY KEY,
	scan_id     TEXT NOT NULL,
	host_id     TEXT NOT NULL,
	kind        TEXT NOT NULL,
	client      TEXT NOT NULL DEFAULT '',
	created_by  TEXT NOT NULL DEFAULT '',
	created_at  TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	snapshot    BLOB NOT NULL
);
CREATE INDEX reports_scan ON reports (scan_id);
CREATE INDEX reports_host ON reports (host_id, created_at);
CREATE TABLE report_shares (
	id         TEXT PRIMARY KEY,
	report_id  TEXT NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
	token_hash TEXT NOT NULL UNIQUE,
	expires_at TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	revoked_at TEXT NOT NULL DEFAULT '',
	views      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX report_shares_report ON report_shares (report_id);
PRAGMA user_version = 13;`

// schemaV14 adds custom policies: admins' own controls, in YAML, that
// audits test alongside the baseline.
const schemaV14 = `
CREATE TABLE policies (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	source     TEXT NOT NULL,
	enabled    INTEGER NOT NULL DEFAULT 1,
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
PRAGMA user_version = 14;`

// schemaV15 adds reusable enrollment tokens, which enroll many machines,
// such as every node of a Kubernetes DaemonSet, until they expire.
const schemaV15 = `
ALTER TABLE enrollment_tokens ADD COLUMN reusable INTEGER NOT NULL DEFAULT 0;
ALTER TABLE enrollment_tokens ADD COLUMN uses INTEGER NOT NULL DEFAULT 0;
ALTER TABLE enrollment_tokens ADD COLUMN name TEXT NOT NULL DEFAULT '';
UPDATE enrollment_tokens SET uses = 1 WHERE used_at IS NOT NULL;
PRAGMA user_version = 15;`

// schemaV16 adds what is known about each vulnerability being exploited
// (CISA KEV and EPSS) and its CVSS score, host tags, and a daily summary of
// each host's vulnerabilities for trends, filled from the scans kept so far.
const schemaV16 = `
ALTER TABLE findings ADD COLUMN cvss_score REAL NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN cvss_vector TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN kev INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN kev_added TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN kev_due TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN ransomware INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN epss REAL;
ALTER TABLE findings ADD COLUMN epss_percentile REAL;
ALTER TABLE findings ADD COLUMN priority TEXT NOT NULL DEFAULT '';
ALTER TABLE scans ADD COLUMN exploited INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN exploited_fixable INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN likely INTEGER NOT NULL DEFAULT 0;
-- exploit_data: 1 when the scan had KEV or EPSS data, so 0 exploited
-- means none rather than unknown.
ALTER TABLE scans ADD COLUMN exploit_data INTEGER NOT NULL DEFAULT 0;
CREATE TABLE host_tags (
	host_id TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	tag     TEXT NOT NULL,
	PRIMARY KEY (host_id, tag)
);
CREATE INDEX host_tags_by_tag ON host_tags (tag);
CREATE TABLE host_trends (
	host_id   TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	day       TEXT NOT NULL,
	critical  INTEGER NOT NULL DEFAULT 0,
	high      INTEGER NOT NULL DEFAULT 0,
	medium    INTEGER NOT NULL DEFAULT 0,
	low       INTEGER NOT NULL DEFAULT 0,
	unknown   INTEGER NOT NULL DEFAULT 0,
	exploited INTEGER NOT NULL DEFAULT 0,
	likely    INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (host_id, day)
);
INSERT OR REPLACE INTO host_trends (host_id, day, critical, high, medium, low, unknown)
	SELECT s.host_id, substr(s.finished_at, 1, 10), s.critical, s.high, s.medium, s.low, s.unknown
	FROM scans s JOIN hosts h ON h.id = s.host_id
	WHERE s.status = 'succeeded' AND s.finished_at IS NOT NULL AND s.checks LIKE '%,packages,%'
	ORDER BY s.finished_at, s.rowid;
PRAGMA user_version = 16;`

// schemaV17 adds notification channels (email, Slack, Teams, webhooks) and
// the log of what was sent to them.
const schemaV17 = `
CREATE TABLE notification_channels (
	id             TEXT PRIMARY KEY,
	name           TEXT NOT NULL,
	kind           TEXT NOT NULL,
	config         TEXT NOT NULL,
	enabled        INTEGER NOT NULL DEFAULT 1,
	events         TEXT NOT NULL DEFAULT '',
	tags           TEXT NOT NULL DEFAULT '',
	digest         TEXT NOT NULL DEFAULT '',
	digest_days    TEXT NOT NULL DEFAULT '',
	digest_time    TEXT NOT NULL DEFAULT '08:00',
	timezone       TEXT NOT NULL DEFAULT 'UTC',
	next_digest_at TEXT NOT NULL DEFAULT '',
	created_by     TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL,
	updated_at     TEXT NOT NULL
);
CREATE TABLE notification_deliveries (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	channel_id      TEXT NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
	event           TEXT NOT NULL,
	title           TEXT NOT NULL,
	message         TEXT NOT NULL,
	status          TEXT NOT NULL,
	attempts        INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TEXT NOT NULL,
	error           TEXT NOT NULL DEFAULT '',
	created_at      TEXT NOT NULL,
	sent_at         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX notification_deliveries_due ON notification_deliveries (status, next_attempt_at);
CREATE INDEX notification_deliveries_channel ON notification_deliveries (channel_id, id DESC);
PRAGMA user_version = 17;`

// schemaV18 adds API tokens: an account's tokens for scripts and other
// tools, with a role up to the account's own.
const schemaV18 = `
CREATE TABLE api_tokens (
	id             TEXT PRIMARY KEY,
	user_id        TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	name           TEXT NOT NULL,
	token_hash     TEXT NOT NULL UNIQUE,
	role           TEXT NOT NULL,
	created_at     TEXT NOT NULL,
	expires_at     TEXT NOT NULL DEFAULT '',
	last_used_at   TEXT NOT NULL DEFAULT '',
	last_used_from TEXT NOT NULL DEFAULT '',
	revoked_at     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);
PRAGMA user_version = 18;`

// schemaV19 adds when each host first had each vulnerability, for fix
// deadlines, filled from the scans kept so far, and maintenance windows.
const schemaV19 = `
CREATE TABLE host_cve_seen (
	host_id    TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	cve        TEXT NOT NULL,
	first_seen TEXT NOT NULL,
	last_seen  TEXT NOT NULL,
	PRIMARY KEY (host_id, cve)
);
INSERT OR IGNORE INTO host_cve_seen (host_id, cve, first_seen, last_seen)
	SELECT s.host_id, f.cve, MIN(COALESCE(s.finished_at, s.started_at)), MAX(COALESCE(s.finished_at, s.started_at))
	FROM findings f JOIN scans s ON s.id = f.scan_id JOIN hosts h ON h.id = s.host_id
	WHERE s.status = 'succeeded'
	GROUP BY s.host_id, f.cve;
CREATE TABLE maintenance_windows (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	tags       TEXT NOT NULL DEFAULT '',
	starts_at  TEXT NOT NULL,
	ends_at    TEXT NOT NULL,
	skip_scans INTEGER NOT NULL DEFAULT 0,
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
PRAGMA user_version = 19;`

// schemaV20 keeps whether each scan's release still gets security fixes, as
// the scan reported it: lifecycle.Lifecycle in JSON, or ” from scans
// before 0.19.0.
const schemaV20 = `
ALTER TABLE scans ADD COLUMN lifecycle TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 20;`

// schemaV21 lets a host's running containers be scanned when its agent sees
// new ones, at most every few minutes (last_auto_scan).
const schemaV21 = `
ALTER TABLE hosts ADD COLUMN auto_scan_containers INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN last_auto_scan TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 21;`

// schemaV26 links accounts to single sign-on: the provider's issuer and
// subject, which never change for a person, unlike their name or email.
// schemaV27 adds repository watches: a repository in a registry, scanned
// whenever an image whose tag matches a pattern is pushed, and the tags each
// watch has seen. Images it adds point back at it. history caps how many of
// them it keeps; notify_level and notify_channels say which new pushes are
// reported, and to which channels (empty: every channel subscribed).
const schemaV27 = `
CREATE TABLE repository_watches (
	id TEXT PRIMARY KEY,
	registry TEXT NOT NULL,
	repository TEXT NOT NULL,
	tag_pattern TEXT NOT NULL DEFAULT '',
	platform TEXT NOT NULL,
	keep INTEGER NOT NULL DEFAULT 5,
	history INTEGER NOT NULL DEFAULT 50,
	notify_level TEXT NOT NULL DEFAULT 'any',
	notify_channels TEXT NOT NULL DEFAULT '',
	checked_at TEXT NOT NULL DEFAULT '',
	watch_error TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE (registry, repository, tag_pattern, platform)
);
CREATE TABLE repository_tags (
	watch_id TEXT NOT NULL REFERENCES repository_watches(id) ON DELETE CASCADE,
	tag TEXT NOT NULL,
	digest TEXT NOT NULL DEFAULT '',
	pushed_at TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (watch_id, tag)
);
ALTER TABLE images ADD COLUMN repository_watch_id TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 27;`

// schemaV28 adds display names: what a host is shown as instead of its
// machine's hostname.
// schemaV29 records the token each agent enrolled with, so revoking a token
// can disconnect the machines it enrolled; when and why a host was
// disconnected; and the cluster a node's host belongs to. Agents enrolled
// before are matched to their token where that is certain: the one-time
// token that names their host, or the only reusable token that could enroll
// at the time they did.
const schemaV29 = `
ALTER TABLE agents ADD COLUMN token_id TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN disconnected_at TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN disconnected_by TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN disconnect_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN cluster_id TEXT NOT NULL DEFAULT '';
UPDATE agents SET token_id = (SELECT id FROM enrollment_tokens WHERE host_id = agents.host_id)
	WHERE EXISTS (SELECT 1 FROM enrollment_tokens WHERE host_id = agents.host_id);
UPDATE agents SET token_id = (SELECT id FROM enrollment_tokens t WHERE t.reusable = 1 AND t.uses > 0
		AND t.created_at <= agents.enrolled_at AND t.expires_at > agents.enrolled_at
		AND (t.revoked_at IS NULL OR t.revoked_at >= agents.enrolled_at))
	WHERE token_id = '' AND (SELECT count(*) FROM enrollment_tokens t WHERE t.reusable = 1 AND t.uses > 0
		AND t.created_at <= agents.enrolled_at AND t.expires_at > agents.enrolled_at
		AND (t.revoked_at IS NULL OR t.revoked_at >= agents.enrolled_at)) = 1;
PRAGMA user_version = 29;`

// schemaV30 lets network targets check the web sites they find (1.25.0).
// Existing targets keep scanning as before until web checks are turned on.
const schemaV30 = `
ALTER TABLE network_targets ADD COLUMN web INTEGER NOT NULL DEFAULT 0;
ALTER TABLE network_targets ADD COLUMN web_paths INTEGER NOT NULL DEFAULT 1;
PRAGMA user_version = 30;`

// schemaV39 keeps the admission webhook's decisions, the deploys it warned
// about or refused (1.47.0), and each cluster's admission mode.
const schemaV39 = `
CREATE TABLE admission_status (
	host_id TEXT PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
	mode TEXT NOT NULL,
	reported_at TEXT NOT NULL
);
CREATE TABLE admission_decisions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	host_id TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	at TEXT NOT NULL,
	mode TEXT NOT NULL,
	outcome TEXT NOT NULL,
	operation TEXT NOT NULL DEFAULT '',
	kind TEXT NOT NULL DEFAULT '',
	namespace TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT '',
	user TEXT NOT NULL DEFAULT '',
	dry_run INTEGER NOT NULL DEFAULT 0,
	images TEXT NOT NULL DEFAULT '',
	reasons TEXT NOT NULL DEFAULT '',
	repeats INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX admission_decisions_by_host ON admission_decisions (host_id, id);
PRAGMA user_version = 39;`

// schemaV38 keeps whether each scanned image is signed (1.43.0), so the list
// of images needn't read results. It is empty for scans before that.
const schemaV38 = `
ALTER TABLE image_scans ADD COLUMN signature TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 38;`

// schemaV37 keeps the files and folders chosen for live detection to watch
// (1.41.0), and how many of them each machine watches.
const schemaV37 = `
CREATE TABLE live_watch (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	host_id TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL,
	severity TEXT NOT NULL DEFAULT 'MEDIUM',
	note TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
ALTER TABLE live_status ADD COLUMN watched INTEGER NOT NULL DEFAULT 0;
ALTER TABLE live_status ADD COLUMN check_only TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 37;`

// schemaV36 keeps each quantum readiness result's score (1.39.0), worked
// out once when the scan is saved, so the host list needn't read reports.
const schemaV36 = `
ALTER TABLE scan_checks ADD COLUMN quantum TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 36;`

// schemaV35 keeps the container a live detection alert came from, and the
// live detection allowlist with how many alerts each rule skipped on each
// host (1.33.0). A rule's host_id is empty for every host.
const schemaV35 = `
ALTER TABLE live_alerts ADD COLUMN container_id TEXT NOT NULL DEFAULT '';
ALTER TABLE live_alerts ADD COLUMN container TEXT NOT NULL DEFAULT '';
ALTER TABLE live_alerts ADD COLUMN image TEXT NOT NULL DEFAULT '';
ALTER TABLE live_alerts ADD COLUMN namespace TEXT NOT NULL DEFAULT '';
ALTER TABLE live_alerts ADD COLUMN pod TEXT NOT NULL DEFAULT '';
CREATE TABLE live_allow (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	host_id TEXT NOT NULL DEFAULT '',
	rule TEXT NOT NULL,
	program TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	image TEXT NOT NULL DEFAULT '',
	container TEXT NOT NULL DEFAULT '',
	namespace TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE live_allow_hits (
	allow_id INTEGER NOT NULL REFERENCES live_allow (id) ON DELETE CASCADE,
	host_id TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	skipped INTEGER NOT NULL DEFAULT 0,
	last_at TEXT NOT NULL,
	PRIMARY KEY (allow_id, host_id)
);
PRAGMA user_version = 35;`

// schemaV34 keeps where a live detection alert's connection went (1.30.0).
const schemaV34 = `
ALTER TABLE live_alerts ADD COLUMN remote TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 34;`

// schemaV33 manages a Kubernetes cluster as one (1.28.0): its nodes follow
// its live detection, its scanning when it changes and its tags, and can be
// excluded. Whatever was on for any node is on for its cluster, so nothing
// turned on is turned off; node tags join the cluster's. moveNodeSchedules
// then points schedules that named a node at its cluster.
const schemaV33 = `
ALTER TABLE hosts ADD COLUMN excluded INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN left_cluster_at TEXT NOT NULL DEFAULT '';
UPDATE hosts SET live_enabled = 1
	WHERE kind = 'cluster' AND EXISTS (SELECT 1 FROM hosts n WHERE n.cluster_id = hosts.id AND n.live_enabled = 1);
UPDATE hosts SET auto_scan_containers = 1
	WHERE kind = 'cluster' AND EXISTS (SELECT 1 FROM hosts n WHERE n.cluster_id = hosts.id AND n.auto_scan_containers = 1);
INSERT OR IGNORE INTO host_tags (host_id, tag)
	SELECT n.cluster_id, t.tag FROM host_tags t JOIN hosts n ON n.id = t.host_id WHERE n.cluster_id != '';
UPDATE hosts SET
	live_enabled = (SELECT c.live_enabled FROM hosts c WHERE c.id = hosts.cluster_id),
	auto_scan_containers = (SELECT c.auto_scan_containers FROM hosts c WHERE c.id = hosts.cluster_id)
	WHERE cluster_id != '' AND EXISTS (SELECT 1 FROM hosts c WHERE c.id = hosts.cluster_id);
DELETE FROM host_tags WHERE host_id IN (SELECT id FROM hosts WHERE cluster_id != '');
INSERT OR IGNORE INTO host_tags (host_id, tag)
	SELECT n.id, t.tag FROM hosts n JOIN host_tags t ON t.host_id = n.cluster_id WHERE n.cluster_id != '';
PRAGMA user_version = 33;`

// schemaV32 keeps live detection's status and alerts, and whether it runs
// on each host (1.27.0). It's off for every host until someone turns it on.
const schemaV32 = `
ALTER TABLE hosts ADD COLUMN live_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN live_test INTEGER NOT NULL DEFAULT 0;
CREATE TABLE live_status (
	host_id TEXT PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
	state TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	since TEXT NOT NULL,
	kernel TEXT NOT NULL DEFAULT '',
	events_last_hour INTEGER NOT NULL DEFAULT 0,
	lost INTEGER NOT NULL DEFAULT 0,
	suppressed INTEGER NOT NULL DEFAULT 0,
	cpu_percent REAL NOT NULL DEFAULT 0,
	memory_bytes INTEGER NOT NULL DEFAULT 0,
	test_error TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);
CREATE TABLE live_alerts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	host_id TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	at TEXT NOT NULL,
	rule TEXT NOT NULL,
	severity TEXT NOT NULL,
	title TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	pid INTEGER NOT NULL DEFAULT 0,
	user TEXT NOT NULL DEFAULT '',
	program TEXT NOT NULL DEFAULT '',
	parent TEXT NOT NULL DEFAULT '',
	command TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	test INTEGER NOT NULL DEFAULT 0,
	repeats INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX live_alerts_by_host ON live_alerts (host_id, id);
PRAGMA user_version = 32;`

// schemaV31 keeps the SSH keys each host's accounts trust, as
// fingerprints, so a key trusted on many hosts is found (1.26.0).
const schemaV31 = `
CREATE TABLE host_ssh_keys (
	host_id TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	account TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	root INTEGER NOT NULL DEFAULT 0,
	text TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (host_id, account, fingerprint)
);
CREATE INDEX host_ssh_keys_by_fingerprint ON host_ssh_keys (fingerprint);
PRAGMA user_version = 31;`

const schemaV28 = `
ALTER TABLE hosts ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 28;`

const schemaV26 = `
ALTER TABLE users ADD COLUMN oidc_subject TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX users_by_oidc_subject ON users(oidc_subject) WHERE oidc_subject != '';
PRAGMA user_version = 26;`

// schemaV25 adds passkeys: WebAuthn credentials that sign an account in.
// Only the public key is kept.
const schemaV25 = `
CREATE TABLE passkeys (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	credential_id BLOB NOT NULL UNIQUE,
	public_key BLOB NOT NULL,
	algorithm INTEGER NOT NULL,
	sign_count INTEGER NOT NULL DEFAULT 0,
	name TEXT NOT NULL,
	transports TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	last_used_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX passkeys_by_user ON passkeys(user_id);
PRAGMA user_version = 25;`

// schemaV24 adds network targets: addresses, ranges and names the server
// scans for open ports and TLS, and their scans.
const schemaV24 = `
CREATE TABLE network_targets (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE COLLATE NOCASE,
	targets TEXT NOT NULL,
	ports TEXT NOT NULL DEFAULT '',
	tls INTEGER NOT NULL DEFAULT 1,
	interval_hours INTEGER NOT NULL DEFAULT 0,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE network_scans (
	id TEXT PRIMARY KEY,
	target_id TEXT NOT NULL REFERENCES network_targets(id) ON DELETE CASCADE,
	status TEXT NOT NULL,
	error TEXT NOT NULL DEFAULT '',
	hosts INTEGER NOT NULL DEFAULT 0,
	open_ports INTEGER NOT NULL DEFAULT 0,
	critical INTEGER NOT NULL DEFAULT 0,
	high INTEGER NOT NULL DEFAULT 0,
	medium INTEGER NOT NULL DEFAULT 0,
	low INTEGER NOT NULL DEFAULT 0,
	result TEXT NOT NULL DEFAULT '',
	started_by TEXT NOT NULL,
	started_at TEXT NOT NULL,
	finished_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX network_scans_by_target ON network_scans(target_id, started_at);
PRAGMA user_version = 24;`

// schemaV23 marks Kubernetes clusters enrolled with a cluster agent.
const schemaV23 = `
ALTER TABLE hosts ADD COLUMN kind TEXT NOT NULL DEFAULT 'machine';
PRAGMA user_version = 23;`

// schemaV22 adds registry images: saved registry logins, the images to check,
// and their scans. A scan's result is the image's checked inventory as JSON.
// A watched image is checked for a new digest every few minutes.
const schemaV22 = `
CREATE TABLE registry_logins (
	id TEXT PRIMARY KEY,
	registry TEXT NOT NULL UNIQUE,
	kind TEXT NOT NULL DEFAULT 'basic',
	username TEXT NOT NULL,
	secret TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE images (
	id TEXT PRIMARY KEY,
	reference TEXT NOT NULL,
	platform TEXT NOT NULL,
	watch INTEGER NOT NULL DEFAULT 0,
	tag_digest TEXT NOT NULL DEFAULT '',
	checked_at TEXT NOT NULL DEFAULT '',
	watch_error TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE (reference, platform)
);
CREATE TABLE image_scans (
	id TEXT PRIMARY KEY,
	image_id TEXT NOT NULL REFERENCES images(id) ON DELETE CASCADE,
	status TEXT NOT NULL,
	error TEXT NOT NULL DEFAULT '',
	digest TEXT NOT NULL DEFAULT '',
	os TEXT NOT NULL DEFAULT '',
	critical INTEGER NOT NULL DEFAULT 0,
	high INTEGER NOT NULL DEFAULT 0,
	medium INTEGER NOT NULL DEFAULT 0,
	low INTEGER NOT NULL DEFAULT 0,
	unknown INTEGER NOT NULL DEFAULT 0,
	exploited INTEGER NOT NULL DEFAULT 0,
	fixable INTEGER NOT NULL DEFAULT 0,
	result TEXT NOT NULL DEFAULT '',
	started_by TEXT NOT NULL,
	started_at TEXT NOT NULL,
	finished_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX image_scans_by_image ON image_scans(image_id, started_at);
PRAGMA user_version = 22;`

// backfillV8 sets the fix state and per-scan fix summaries of findings saved
// before schema 8.
const backfillV8 = `
UPDATE findings SET fix = CASE WHEN fixed_version = '' THEN 'none' ELSE 'available' END;
UPDATE scans SET fix_summary = json_object(
	'counts', json_object(
		'available', (SELECT COUNT(*) FROM findings f WHERE f.scan_id = scans.id AND f.fix = 'available'),
		'reboot', 0, 'old_kernel', 0, 'ubuntu_pro', 0,
		'none', (SELECT COUNT(*) FROM findings f WHERE f.scan_id = scans.id AND f.fix = 'none')),
	'actionable', json_object(
		'critical', (SELECT COUNT(*) FROM findings f WHERE f.scan_id = scans.id AND f.fix = 'available' AND f.severity = 'CRITICAL'),
		'high', (SELECT COUNT(*) FROM findings f WHERE f.scan_id = scans.id AND f.fix = 'available' AND f.severity = 'HIGH'),
		'medium', (SELECT COUNT(*) FROM findings f WHERE f.scan_id = scans.id AND f.fix = 'available' AND f.severity = 'MEDIUM'),
		'low', (SELECT COUNT(*) FROM findings f WHERE f.scan_id = scans.id AND f.fix = 'available' AND f.severity = 'LOW'),
		'unknown', (SELECT COUNT(*) FROM findings f WHERE f.scan_id = scans.id AND f.fix = 'available' AND f.severity NOT IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'))))
	WHERE status = 'succeeded' AND checks LIKE '%,packages,%';
UPDATE scan_checks SET fix_summary = (SELECT fix_summary FROM scans WHERE scans.id = scan_checks.scan_id)
	WHERE check_id = 'packages';`

func ListHosts() ([]Host, error) {
	db, err := database()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query("SELECT " + hostColumns + " FROM hosts ORDER BY created_at, rowid")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := make([]Host, 0)
	for rows.Next() {
		host, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

type rowScanner interface {
	Scan(destinations ...any) error
}

const hostColumns = "id, address, display_name, username, allow_sudo, transport, auto_scan_containers, kind, disconnected_at, disconnected_by, disconnect_reason, cluster_id, excluded, left_cluster_at"

func scanHost(row rowScanner) (Host, error) {
	var host Host
	var disconnected Disconnection
	if err := row.Scan(&host.ID, &host.Hostname, &host.Name, &host.Username, &host.AllowSudo, &host.Transport, &host.AutoScanContainers, &host.Kind,
		&disconnected.At, &disconnected.By, &disconnected.Reason, &host.ClusterID, &host.Excluded, &host.LeftClusterAt); err != nil {
		return Host{}, err
	}
	if disconnected.At != "" {
		host.Disconnected = &disconnected
	}
	host.Address = host.Hostname
	if host.Name != "" {
		host.Address = host.Name
	}
	return host, nil
}

// MaxHostName is the longest display name, in characters.
const MaxHostName = 80

// CleanHostName trims a display name and checks it: at most MaxHostName
// characters, on one line.
func CleanHostName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > MaxHostName {
		return "", fmt.Errorf("a name has at most %d characters", MaxHostName)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("a name can't have line breaks or other control characters")
		}
	}
	return name, nil
}

// SetHostName gives a host a display name, or with "" takes it away, so it
// is called by its hostname again. Its past scans are called by it too.
func SetHostName(id, name string) (Host, error) {
	name, err := CleanHostName(name)
	if err != nil {
		return Host{}, err
	}
	db, err := database()
	if err != nil {
		return Host{}, err
	}
	tx, err := db.Begin()
	if err != nil {
		return Host{}, err
	}
	defer tx.Rollback()
	result, err := tx.Exec("UPDATE hosts SET display_name = ? WHERE id = ?", name, id)
	if err != nil {
		return Host{}, err
	}
	if changed, _ := result.RowsAffected(); changed == 0 {
		return Host{}, fmt.Errorf("unknown host ID: %s", id)
	}
	if _, err := tx.Exec("UPDATE scans SET address = (SELECT COALESCE(NULLIF(display_name, ''), address) FROM hosts WHERE hosts.id = scans.host_id) WHERE host_id = ?", id); err != nil {
		return Host{}, err
	}
	if err := tx.Commit(); err != nil {
		return Host{}, err
	}
	return GetHost(id)
}

// ErrLocalHostExists is returned when this machine is already registered.
var ErrLocalHostExists = errors.New("this machine is already registered as a host")

// LocalHostKind is the kind of host this machine is: a Mac or a Linux
// machine. Tests of other packages that assume one replace it.
var LocalHostKind = func() string {
	if runtime.GOOS == "darwin" {
		return KindMac
	}
	return KindMachine
}

// AddLocalHost registers the machine DeaconGuard runs on. hostname and username
// describe it; scans run as the user running DeaconGuard.
func AddLocalHost(hostname, username string) (Host, error) {
	db, err := database()
	if err != nil {
		return Host{}, err
	}
	var existing int
	if err := db.QueryRow("SELECT COUNT(*) FROM hosts WHERE transport = ?", TransportLocal).Scan(&existing); err != nil {
		return Host{}, err
	}
	if existing > 0 {
		return Host{}, ErrLocalHostExists
	}
	id, err := newID()
	if err != nil {
		return Host{}, err
	}
	host := Host{ID: id, Address: hostname, Hostname: hostname, Username: username, Transport: TransportLocal, Kind: LocalHostKind()}
	if err := insertHost(db, host); err != nil {
		return Host{}, err
	}
	return host, nil
}

func insertHost(db *sql.DB, host Host) error {
	if host.Kind == "" {
		host.Kind = KindMachine
	}
	_, err := db.Exec(`INSERT INTO hosts (id, address, username, transport, kind, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		host.ID, host.Address, host.Username, host.Transport, host.Kind, nowText())
	return err
}

func GetHost(id string) (Host, error) {
	db, err := database()
	if err != nil {
		return Host{}, err
	}
	host, err := scanHost(db.QueryRow("SELECT "+hostColumns+" FROM hosts WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Host{}, fmt.Errorf("unknown host ID: %s", id)
	}
	return host, err
}

// SetAutoScanContainers records whether a host's running containers are
// scanned when its agent sees new ones.
func SetAutoScanContainers(id string, on bool) (Host, error) {
	db, err := database()
	if err != nil {
		return Host{}, err
	}
	result, err := db.Exec("UPDATE hosts SET auto_scan_containers = ? WHERE id = ?", on, id)
	if err != nil {
		return Host{}, err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return Host{}, err
	} else if changed == 0 {
		return Host{}, fmt.Errorf("unknown host ID: %s", id)
	}
	// A cluster's nodes scan their new containers when it scans its changes.
	if err := syncIfCluster(id); err != nil {
		return Host{}, err
	}
	return GetHost(id)
}

// TakeAutoScan claims a host's next automatic container scan, at most one
// per interval: it is true, and the time recorded, only when the last one
// was longer ago.
func TakeAutoScan(id string, now time.Time, interval time.Duration) (bool, error) {
	db, err := database()
	if err != nil {
		return false, err
	}
	result, err := db.Exec("UPDATE hosts SET last_auto_scan = ? WHERE id = ? AND auto_scan_containers = 1 AND (last_auto_scan = '' OR last_auto_scan <= ?)",
		now.UTC().Format(time.RFC3339), id, now.Add(-interval).UTC().Format(time.RFC3339))
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

// SetAllowSudo records whether deeper checks may use sudo on a host.
func SetAllowSudo(id string, allow bool) (Host, error) {
	db, err := database()
	if err != nil {
		return Host{}, err
	}
	result, err := db.Exec("UPDATE hosts SET allow_sudo = ? WHERE id = ?", allow, id)
	if err != nil {
		return Host{}, err
	}
	if changed, err := result.RowsAffected(); err != nil {
		return Host{}, err
	} else if changed == 0 {
		return Host{}, fmt.Errorf("unknown host ID: %s", id)
	}
	return GetHost(id)
}

// RemoveHost deletes a host; its scans are kept. Removing an agent host also
// revokes the agent's credential and cancels its queued scans.
func RemoveHost(id string) (Host, error) {
	host, err := GetHost(id)
	if err != nil {
		return Host{}, err
	}
	db, err := database()
	if err != nil {
		return Host{}, err
	}
	if _, err := db.Exec("DELETE FROM hosts WHERE id = ?", id); err != nil {
		return Host{}, err
	}
	if _, err := db.Exec("UPDATE scans SET status = ?, error = ?, finished_at = ? WHERE host_id = ? AND status = ?",
		ScanFailed, "the host was removed before its agent picked up the scan", nowText(), id, ScanQueued); err != nil {
		return Host{}, err
	}
	return host, nil
}

// Meta returns a stored setting, or "" if it is not set.
func Meta(key string) (string, error) {
	db, err := database()
	if err != nil {
		return "", err
	}
	var value string
	err = db.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

func SetMeta(key, value string) error {
	db, err := database()
	if err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

// metaLastStop holds how the previous run of the server ended, as JSON.
const metaLastStop = "last_stop"

// SetLastStop records how the previous run of the server ended; nil clears it.
func SetLastStop(stop *runstate.Stop) error {
	value := ""
	if stop != nil {
		encoded, err := json.Marshal(stop)
		if err != nil {
			return err
		}
		value = string(encoded)
	}
	return SetMeta(metaLastStop, value)
}

// LastStop returns how the previous run of the server ended, or nil when
// that is not known.
func LastStop() (*runstate.Stop, error) {
	value, err := Meta(metaLastStop)
	if err != nil || value == "" {
		return nil, err
	}
	var stop runstate.Stop
	if err := json.Unmarshal([]byte(value), &stop); err != nil {
		return nil, nil
	}
	return &stop, nil
}

// SaveReport stores a completed CLI scan report and returns it with its report_id.
func SaveReport(report map[string]any) (map[string]any, error) {
	db, err := database()
	if err != nil {
		return nil, err
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := insertReport(tx, id, report); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if hostID, _ := report["host_id"].(string); hostID != "" {
		if _, err := PruneScans(hostID, KeepScansPerHost); err != nil {
			return nil, err
		}
	}
	return withReportID(report, id), nil
}

// GetReport loads a scan's report as the UI, API, CLI and reports show it.
// The installed package list and the application library list, kept for the
// SBOM, are left out: sbom_available says whether GetFullReport has them.
func GetReport(id string) (map[string]any, error) {
	report, err := GetFullReport(id)
	if err != nil {
		return nil, err
	}
	packages, hasPackages := report["installed_packages"].([]any)
	delete(report, "installed_packages")
	hasLibraries := false
	if results, ok := report["check_results"].(map[string]any); ok {
		if result, ok := results["libraries"].(map[string]any); ok {
			if found, ok := result["libraries"].(map[string]any); ok {
				list, _ := found["libraries"].([]any)
				hasLibraries = len(list) > 0
				result["libraries"] = map[string]any{"count": len(list), "files": found["files"]}
			}
		}
	}
	report["sbom_available"] = (hasPackages && len(packages) > 0) || hasLibraries
	return report, nil
}

// GetFullReport loads a scan's report with everything the scan recorded.
func GetFullReport(id string) (map[string]any, error) {
	if !validID(id) {
		return nil, fmt.Errorf("invalid report ID")
	}
	db, err := database()
	if err != nil {
		return nil, err
	}
	var status string
	var contents sql.NullString
	err = db.QueryRow("SELECT status, report_json FROM scans WHERE id = ?", id).Scan(&status, &contents)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("report not found")
	}
	if err != nil {
		return nil, err
	}
	if status != ScanSucceeded || !contents.Valid {
		return nil, fmt.Errorf("scan %s did not produce a report (status %s)", id, status)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(contents.String), &report); err != nil {
		return nil, fmt.Errorf("read scan report: %w", err)
	}
	report["report_id"] = id
	return report, nil
}

func withReportID(report map[string]any, id string) map[string]any {
	result := make(map[string]any, len(report)+1)
	result["report_id"] = id
	for key, value := range report {
		result[key] = value
	}
	return result
}

func newID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return hex.EncodeToString(value), nil
}

func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func nowText() string { return time.Now().UTC().Format(time.RFC3339) }
