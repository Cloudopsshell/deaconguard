// Package licenses reads the licences packages declare and sorts them into
// a few kinds, from permissive to not open source, so a person can see which
// libraries ask something of the software that uses them. It names what a
// licence is commonly understood to require; it isn't legal advice, and the
// documentation says so.
package licenses

import (
	"sort"
	"strings"
)

// Kinds, from the least to the most a licence asks of the software that
// uses the package.
const (
	Permissive      = "permissive"
	WeakCopyleft    = "weak-copyleft"
	StrongCopyleft  = "strong-copyleft"
	NetworkCopyleft = "network-copyleft"
	NotOpenSource   = "not-open-source"
	Unknown         = "unknown"
)

// Kinds lists them in order, Unknown last.
var Kinds = []string{Permissive, WeakCopyleft, StrongCopyleft, NetworkCopyleft, NotOpenSource, Unknown}

// Describe says in a few words what a kind means.
func Describe(kind string) string {
	switch kind {
	case Permissive:
		return "Permissive: use it freely, keep the copyright notice"
	case WeakCopyleft:
		return "Weak copyleft: changes to the library itself must be shared"
	case StrongCopyleft:
		return "Strong copyleft: software you distribute with it may have to be released under the same licence"
	case NetworkCopyleft:
		return "Network copyleft: also applies when users only reach the software over a network"
	case NotOpenSource:
		return "Not open source: limits who may use it or how, such as no commercial use or no competing service"
	}
	return "Unknown: the package doesn't say, or DeaconGuard doesn't know the licence"
}

// rank orders the kinds; Unknown sits apart and never decides an OR.
var rank = map[string]int{Permissive: 1, WeakCopyleft: 2, StrongCopyleft: 3, NetworkCopyleft: 4, NotOpenSource: 5}

// AtLeast reports whether kind asks at least as much as level, for
// --fail-on-license. Unknown is never at least anything.
func AtLeast(kind, level string) bool {
	return rank[kind] > 0 && rank[kind] >= rank[level]
}

// known maps SPDX licence IDs, lower case, to their kind.
var known = map[string]string{}

func init() {
	for kind, ids := range map[string][]string{
		Permissive: {"MIT", "MIT-0", "ISC", "0BSD", "BSD-1-Clause", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear", "BSD-4-Clause",
			"Apache-1.1", "Apache-2.0", "Zlib", "Unlicense", "CC0-1.0", "WTFPL", "PSF-2.0", "Python-2.0", "Python-2.0.1", "BlueOak-1.0.0",
			"BSL-1.0", "X11", "Unicode-3.0", "Unicode-DFS-2016", "CC-BY-3.0", "CC-BY-4.0", "OpenSSL", "curl", "HPND", "NCSA",
			"Artistic-2.0", "PostgreSQL", "UPL-1.0", "MIT-CMU", "AFL-2.1", "AFL-3.0", "Beerware", "bzip2-1.0.6", "libpng-2.0", "Zlib-acknowledgement",
			"OFL-1.1", "W3C", "ICU", "JSON", "Ruby", "PHP-3.0", "PHP-3.01", "MulanPSL-2.0", "ECL-2.0", "Vim", "ZPL-2.1", "BSD"},
		WeakCopyleft: {"LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
			"LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "LGPL-2.0+", "LGPL-2.1+", "LGPL-3.0+", "LGPL",
			"MPL-1.1", "MPL-2.0", "MPL-2.0-no-copyleft-exception", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1", "CPL-1.0", "MS-RL",
			"Artistic-1.0", "Artistic-1.0-Perl", "Artistic-1.0-cl8", "APSL-2.0", "IPL-1.0", "LGPLLR"},
		StrongCopyleft: {"GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
			"GPL-1.0", "GPL-2.0", "GPL-3.0", "GPL-1.0+", "GPL-2.0+", "GPL-3.0+", "GPL", "EUPL-1.1", "EUPL-1.2", "OSL-3.0", "OSL-2.1",
			"CC-BY-SA-3.0", "CC-BY-SA-4.0", "CECILL-2.1", "Sleepycat", "QPL-1.0"},
		NetworkCopyleft: {"AGPL-1.0", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "AGPL-3.0+", "AGPL", "RPL-1.5"},
		NotOpenSource: {"SSPL-1.0", "BUSL-1.1", "Elastic-2.0", "CC-BY-NC-4.0", "CC-BY-NC-3.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0",
			"CC-BY-ND-4.0", "PolyForm-Noncommercial-1.0.0", "PolyForm-Small-Business-1.0.0", "PolyForm-Shield-1.0.0",
			"Commons-Clause", "UNLICENSED", "Proprietary", "Commercial"},
	} {
		for _, id := range ids {
			known[strings.ToLower(id)] = kind
			canonical[strings.ToLower(id)] = id
		}
	}
}

// canonical spells each known ID as SPDX does.
var canonical = map[string]string{}

// aliases are the names packages often use instead of an SPDX ID.
var aliases = map[string]string{
	"mit license": "MIT", "the mit license": "MIT", "mit/x11": "MIT", "expat": "MIT", "expat license": "MIT",
	"apache": "Apache-2.0", "apache 2": "Apache-2.0", "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache2": "Apache-2.0",
	"apache license 2.0": "Apache-2.0", "apache license, version 2.0": "Apache-2.0", "apache software license": "Apache-2.0",
	"apache license version 2.0": "Apache-2.0", "asl 2.0": "Apache-2.0", "apache-2.0 license": "Apache-2.0",
	"bsd license": "BSD", "new bsd license": "BSD-3-Clause", "new bsd": "BSD-3-Clause", "modified bsd": "BSD-3-Clause",
	"simplified bsd": "BSD-2-Clause", "3-clause bsd": "BSD-3-Clause", "2-clause bsd": "BSD-2-Clause", "bsd-3": "BSD-3-Clause", "bsd-2": "BSD-2-Clause",
	"isc license": "ISC", "isc license (iscl)": "ISC", "python software foundation license": "PSF-2.0", "psf": "PSF-2.0", "psfl": "PSF-2.0",
	"mozilla public license 2.0 (mpl 2.0)": "MPL-2.0", "mpl 2.0": "MPL-2.0", "mpl-2": "MPL-2.0",
	"gnu general public license v2 (gplv2)": "GPL-2.0", "gnu general public license v3 (gplv3)": "GPL-3.0", "gplv2": "GPL-2.0", "gplv3": "GPL-3.0",
	"gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later", "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
	"gnu lesser general public license v2 (lgplv2)": "LGPL-2.0", "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
	"gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later", "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
	"gnu library or lesser general public license (lgpl)": "LGPL", "lgplv2": "LGPL-2.0", "lgplv3": "LGPL-3.0", "lgplv2+": "LGPL-2.0-or-later",
	"gnu affero general public license v3": "AGPL-3.0", "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later", "agplv3": "AGPL-3.0",
	"gnu general public license (gpl)": "GPL", "eclipse public license 2.0 (epl-2.0)": "EPL-2.0", "eclipse public license 1.0 (epl-1.0)": "EPL-1.0",
	"european union public licence 1.2 (eupl 1.2)": "EUPL-1.2", "zlib/libpng license": "Zlib", "zlib license": "Zlib",
	"the unlicense (unlicense)": "Unlicense", "cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0", "public domain": "Unlicense",
	"boost software license 1.0 (bsl-1.0)": "BSL-1.0", "server side public license": "SSPL-1.0", "elastic license 2.0": "Elastic-2.0",
	"business source license 1.1": "BUSL-1.1", "historical permission notice and disclaimer (hpnd)": "HPND", "blue oak model license (blueoak-1.0.0)": "BlueOak-1.0.0",
	"universal permissive license (upl)": "UPL-1.0", "academic free license (afl)": "AFL-3.0", "artistic license": "Artistic-2.0",
	"other/proprietary license": "Proprietary", "proprietary license": "Proprietary",
}

// FromClassifier reads a Python trove classifier's licence, the part after
// "License ::", such as " OSI Approved :: MIT License".
func FromClassifier(value string) string {
	parts := strings.Split(value, "::")
	last := strings.TrimSpace(parts[len(parts)-1])
	if last == "OSI Approved" || last == "" {
		return ""
	}
	return last
}

// Normalize turns what a package declares into an SPDX ID or expression
// where it can, keeps other short names as they are, and returns "" for
// what says nothing: empty, "UNKNOWN", a pointer to a file, or a whole
// licence text.
func Normalize(raw string) string {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if raw == "" || len(raw) > 100 || strings.ContainsAny(raw, "\n\r") || lower == "unknown" || lower == "none" || lower == "noassertion" ||
		strings.HasPrefix(lower, "see license") || strings.HasPrefix(lower, "see licence") || strings.HasPrefix(lower, "file ") || strings.HasPrefix(lower, "license.") {
		return ""
	}
	if alias, ok := aliases[lower]; ok {
		return alias
	}
	if id, ok := canonical[lower]; ok {
		return id
	}
	// An expression: normalize each ID in it.
	if strings.Contains(raw, " ") && (strings.Contains(lower, " or ") || strings.Contains(lower, " and ") || strings.Contains(lower, " with ")) {
		fields := strings.Fields(raw)
		for index, field := range fields {
			bare := strings.Trim(field, "()")
			switch strings.ToUpper(bare) {
			case "OR", "AND", "WITH":
				fields[index] = strings.Replace(field, bare, strings.ToUpper(bare), 1)
				continue
			}
			if id, ok := canonical[strings.ToLower(bare)]; ok {
				fields[index] = strings.Replace(field, bare, id, 1)
			}
		}
		return strings.Join(fields, " ")
	}
	return raw
}

// Known reports whether every ID in an expression is a known SPDX ID or
// exception, so an SBOM can carry it as an expression rather than a name.
func Known(expression string) bool {
	if expression == "" {
		return false
	}
	afterWith := false
	for _, field := range strings.Fields(expression) {
		bare := strings.Trim(field, "()")
		switch bare {
		case "OR", "AND":
			continue
		case "WITH":
			afterWith = true
			continue
		}
		if afterWith {
			afterWith = false
			continue // an exception, such as Classpath-exception-2.0
		}
		if _, ok := known[strings.ToLower(bare)]; !ok || bare == "BSD" || bare == "GPL" || bare == "LGPL" || bare == "AGPL" ||
			bare == "Proprietary" || bare == "Commercial" || bare == "UNLICENSED" || bare == "Commons-Clause" {
			return false
		}
	}
	return true
}

// Classify says what kind of licence an expression is. Of a choice (OR)
// the least demanding counts, of a combination (AND) the most; an exception
// that lets software link to a GPL library (Classpath, GCC runtime, LLVM)
// makes it weak copyleft.
func Classify(expression string) string {
	expression = strings.TrimSpace(strings.NewReplacer("(", " ", ")", " ").Replace(expression))
	if expression == "" {
		return Unknown
	}
	best := ""
	for _, choice := range splitWord(expression, "OR") {
		worst := ""
		for _, part := range splitWord(choice, "AND") {
			id, exception, _ := strings.Cut(part, " WITH ")
			kind, ok := known[strings.ToLower(strings.TrimSpace(id))]
			if !ok {
				kind = guess(strings.TrimSpace(id))
			}
			if kind == StrongCopyleft && linkingException(exception) {
				kind = WeakCopyleft
			}
			if kind == Unknown {
				worst = Unknown
				break
			}
			if worst == "" || rank[kind] > rank[worst] {
				worst = kind
			}
		}
		if worst == "" || worst == Unknown {
			continue
		}
		if best == "" || rank[worst] < rank[best] {
			best = worst
		}
	}
	if best == "" {
		return Unknown
	}
	return best
}

func splitWord(expression, word string) []string {
	var parts []string
	for _, part := range strings.Split(expression, " "+word+" ") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

func linkingException(exception string) bool {
	lower := strings.ToLower(exception)
	return strings.Contains(lower, "classpath") || strings.Contains(lower, "gcc-exception") || strings.Contains(lower, "llvm-exception") ||
		strings.Contains(lower, "linking-exception") || strings.Contains(lower, "autoconf-exception") || strings.Contains(lower, "bison-exception")
}

// guess sorts a name that isn't an SPDX ID by the words in it.
func guess(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "affero") || strings.HasPrefix(lower, "agpl"):
		return NetworkCopyleft
	case strings.Contains(lower, "lesser") || strings.HasPrefix(lower, "lgpl") || strings.Contains(lower, "mozilla") || strings.Contains(lower, "eclipse"):
		return WeakCopyleft
	case strings.Contains(lower, "general public") || strings.HasPrefix(lower, "gpl"):
		return StrongCopyleft
	case strings.Contains(lower, "non-commercial") || strings.Contains(lower, "noncommercial") || strings.Contains(lower, "proprietary") ||
		strings.Contains(lower, "commercial") || strings.Contains(lower, "server side public"):
		return NotOpenSource
	case strings.HasPrefix(lower, "mit") || strings.HasPrefix(lower, "bsd") || strings.HasPrefix(lower, "apache") || strings.HasPrefix(lower, "isc"):
		return Permissive
	}
	return Unknown
}

// Count is how many packages have each kind of licence.
type Count map[string]int

// Summary says the counts in one line, such as "212 permissive, 3 weak
// copyleft, 9 unknown".
func (c Count) Summary() string {
	var parts []string
	for _, kind := range Kinds {
		if c[kind] > 0 {
			parts = append(parts, strings.ReplaceAll(formatCount(c[kind])+" "+kind, "-", " "))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func formatCount(n int) string {
	digits := []byte{}
	for value := n; ; value /= 10 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		if value < 10 {
			break
		}
	}
	return string(digits)
}

// Names lists the distinct licences, sorted, for a short report.
func Names(list []string) []string {
	seen := map[string]bool{}
	var names []string
	for _, name := range list {
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
