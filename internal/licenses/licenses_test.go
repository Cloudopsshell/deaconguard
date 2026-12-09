package licenses

import "testing"

func TestNormalize(t *testing.T) {
	for raw, want := range map[string]string{
		"MIT": "MIT", "mit": "MIT", "MIT License": "MIT", "Apache 2.0": "Apache-2.0", "apache software license": "Apache-2.0",
		"(MIT OR Apache-2.0)": "(MIT OR Apache-2.0)", "mit or apache-2.0": "MIT OR Apache-2.0", "UNKNOWN": "", "SEE LICENSE IN LICENSE.md": "",
		"GPL-2.0-only WITH Classpath-exception-2.0": "GPL-2.0-only WITH Classpath-exception-2.0", "Some Custom Licence": "Some Custom Licence",
	} {
		if got := Normalize(raw); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestClassify(t *testing.T) {
	for expression, want := range map[string]string{
		"MIT": Permissive, "Apache-2.0": Permissive, "LGPL-3.0-or-later": WeakCopyleft, "MPL-2.0": WeakCopyleft,
		"GPL-3.0-only": StrongCopyleft, "AGPL-3.0-only": NetworkCopyleft, "SSPL-1.0": NotOpenSource, "BUSL-1.1": NotOpenSource,
		"MIT OR GPL-3.0-only": Permissive, "MIT AND GPL-2.0-only": StrongCopyleft, "(MIT OR Apache-2.0) AND BSD-3-Clause": Permissive,
		"GPL-2.0-only WITH Classpath-exception-2.0": WeakCopyleft, "": Unknown, "Some Custom Licence": Unknown,
		"GNU Affero General Public License v3": NetworkCopyleft, "UNLICENSED": NotOpenSource, "MIT OR Something": Permissive,
	} {
		if got := Classify(expression); got != want {
			t.Errorf("Classify(%q) = %q, want %q", expression, got, want)
		}
	}
}

func TestKnown(t *testing.T) {
	for expression, want := range map[string]bool{"MIT": true, "MIT OR Apache-2.0": true, "(MIT OR Apache-2.0)": true,
		"GPL-2.0-only WITH Classpath-exception-2.0": true, "BSD": false, "Custom": false, "UNLICENSED": false, "": false} {
		if got := Known(expression); got != want {
			t.Errorf("Known(%q) = %v", expression, got)
		}
	}
}

func TestFromClassifier(t *testing.T) {
	if got := FromClassifier(" OSI Approved :: MIT License"); got != "MIT License" {
		t.Errorf("got %q", got)
	}
	if got := FromClassifier(" OSI Approved"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestCountSummary(t *testing.T) {
	if got := (Count{Permissive: 212, WeakCopyleft: 3, Unknown: 9}).Summary(); got != "212 permissive, 3 weak copyleft, 9 unknown" {
		t.Errorf("got %q", got)
	}
}
