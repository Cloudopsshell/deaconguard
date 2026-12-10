package iac

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestParseHCLSyntax(t *testing.T) {
	src := `
# comment
// another
/* block
   comment */
locals {
  a = var.enabled ? "yes" : "no"
  b = [for s in var.list : upper(s) if s != ""]
  c = { for k, v in var.map : k => v }
  d = "say \"hi\" and $${literal} %%{x}"
  e = "${var.name}"
  f = "prefix-${var.name}-${local.a}"
  g = aws_instance.web[*].id
  h = provider::aws::arn_parse("arn")
  i = (
    var.x
    + 1
  )
  j = -5
  k = !var.flag
  l = { "quoted key" = 1, plain: 2, }
  m = <<EOT
line ${var.x}
EOT
  n = "%{ if var.x }on%{ else }off%{ endif }"
  o = data.x.y["key"].z
  p = try(var.a, null)
  q = 1.5e3
  r = "é"
}
resource "x" "y" { one = 1 }
block_without_labels {
  nested "label" {
    v = true
  }
}
`
	body, comments, err := parseHCL(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(comments) != 3 {
		t.Errorf("comments = %d", len(comments))
	}
	locals := body.Blocks[0].Attributes
	want := map[string]any{
		"d": `say "hi" and ${literal} %{x}`,
		"e": hclRef{Path: "var.name"},
		"g": hclRef{Path: "aws_instance.web[*].id"},
		"j": -5.0,
		"o": hclRef{Path: `data.x.y["key"].z`},
		"q": 1500.0,
		"r": "é",
	}
	for key, value := range want {
		if locals[key] != value {
			t.Errorf("%s = %#v, want %#v", key, locals[key], value)
		}
	}
	for _, key := range []string{"a", "b", "c", "f", "h", "i", "k", "n", "p"} {
		if !isUnknown(locals[key]) {
			t.Errorf("%s = %#v, want unknown", key, locals[key])
		}
	}
	if m, ok := locals["m"].(hclUnknown); !ok || m.Text != "line ${var.x}\n" {
		t.Errorf("m = %#v", locals["m"])
	}
	if l, ok := locals["l"].(map[string]any); !ok || l["quoted key"] != 1.0 || l["plain"] != 2.0 {
		t.Errorf("l = %#v", locals["l"])
	}
	if len(body.Blocks) != 3 || body.Blocks[1].Labels[1] != "y" || body.Blocks[1].Attributes["one"] != 1.0 {
		t.Errorf("blocks = %+v", body.Blocks)
	}
	if nested := body.Blocks[2].Blocks[0]; nested.Labels[0] != "label" || nested.Attributes["v"] != true || nested.Line != 33 {
		t.Errorf("nested = %+v", nested)
	}
}

func TestParseHCLErrors(t *testing.T) {
	for _, src := range []string{
		`a = "not closed`,
		"resource \"x\" \"y\" {\n a = 1\n",
		"a = [1, 2",
		"a = <<EOT\nnever closed\n",
		"a = 1 b = 2",
		"}",
		strings.Repeat("a {\n", 100) + strings.Repeat("}\n", 100),
	} {
		if _, _, err := parseHCL(src); err == nil {
			t.Errorf("no error for %q", src)
		}
	}
	if _, _, err := parseHCL("resource \"x\" \"y\" {\n a = 1\n"); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error should name the line: %v", err)
	}
}

// rulesFound lists "file:line rule" for each finding, sorted.
func rulesFound(findings []Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, filepath.Base(f.File)+":"+strconv.Itoa(f.Line)+" "+f.Rule)
	}
	sort.Strings(out)
	return out
}

func TestTerraformRules(t *testing.T) {
	result, err := Scan([]string{"testdata/terraform"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Notes) > 0 {
		t.Errorf("notes: %v", result.Notes)
	}
	got := strings.Join(rulesFound(result.Findings), "\n")
	want := strings.Join([]string{
		"main.tf:101 DG-AWS-005", // var.encrypt_volumes = false from terraform.tfvars
		"main.tf:107 DG-AWS-006", // heredoc policy
		"main.tf:126 DG-AWS-007", // data.aws_iam_policy_document
		"main.tf:131 DG-AWS-011",
		"main.tf:151 DG-AWS-009",
		"main.tf:160 DG-AWS-010",
		"main.tf:18 DG-AWS-001",
		"main.tf:19 DG-GCP-002",
		"main.tf:23 DG-AWS-002",
		"main.tf:31 DG-AWS-001", // jsonencode policy
		"main.tf:32 DG-GCP-003",
		"main.tf:4 DG-GCP-001", // no source_ranges is 0.0.0.0/0
		"main.tf:45 DG-AZ-001",
		"main.tf:56 DG-AWS-003",
		"main.tf:70 DG-AZ-002",
		"main.tf:70 DG-AZ-003",
		"main.tf:80 DG-AZ-002",
		"main.tf:82 DG-AWS-004", // var.db_cidr = 0.0.0.0/0 from terraform.tfvars
		"main.tf:90 DG-AWS-005",
		"main.tf:90 DG-AWS-008",
		"main.tf:90 DG-CLOUD-001",
	}, "\n")
	if got != want {
		t.Errorf("findings:\n%s\nwant:\n%s", got, want)
	}
	for _, f := range result.Findings {
		if strings.Contains(f.Title+f.Detail, "Winter2026") {
			t.Errorf("the password is shown: %s", f.Title)
		}
		if f.Rule == "DG-AWS-003" && !strings.Contains(f.Title, "port 22 (SSH)") {
			t.Errorf("title: %s", f.Title)
		}
	}
	if len(result.Files) != 4 {
		t.Errorf("files = %v", result.Files)
	}
}

func TestCloudFormationRules(t *testing.T) {
	result, err := Scan([]string{"testdata/cloudformation"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rulesFound(result.Findings), "\n")
	want := strings.Join([]string{
		"queue.json:12 DG-AWS-007",
		"queue.json:4 DG-AWS-005",
		"shop.yaml:11 DG-AWS-001",
		"shop.yaml:16 DG-AWS-002",
		"shop.yaml:20 DG-AWS-001",
		"shop.yaml:39 DG-AWS-003", // !Ref AdminCidr, whose default is 0.0.0.0/0
		"shop.yaml:43 DG-AWS-003", // all protocols to ::/0
		"shop.yaml:45 DG-AWS-005",
		"shop.yaml:45 DG-AWS-008",
		"shop.yaml:54 DG-CLOUD-001", // Reports' DG-AWS-005 is accepted by a comment
		"shop.yaml:67 DG-AWS-006",
	}, "\n")
	if got != want {
		t.Errorf("findings:\n%s\nwant:\n%s", got, want)
	}
	if len(result.Files) != 2 {
		t.Errorf("package.json isn't a template: %v", result.Files)
	}
	// The same template from standard input.
	data, _ := os.ReadFile("testdata/cloudformation/shop.yaml")
	stdin, err := Scan([]string{"-"}, strings.NewReader(string(data)))
	if err != nil || len(stdin.Findings) != 9 {
		t.Errorf("stdin: %d findings, %v", len(stdin.Findings), err)
	}
}

func TestTerraformPlan(t *testing.T) {
	plan := `{"format_version":"1.2","terraform_version":"1.9.8","planned_values":{"root_module":{
	  "resources":[
	    {"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","values":{
	      "ingress":[{"from_port":3389,"to_port":3389,"protocol":"tcp","cidr_blocks":["0.0.0.0/0"],"ipv6_cidr_blocks":[]}]}},
	    {"address":"aws_ebs_volume.data","mode":"managed","type":"aws_ebs_volume","name":"data","values":{"size":10}},
	    {"address":"aws_efs_file_system.files","mode":"managed","type":"aws_efs_file_system","name":"files","values":{"encrypted":null}},
	    {"address":"aws_instance.web","mode":"managed","type":"aws_instance","name":"web","values":{"ami":"ami-1"}}
	  ],
	  "child_modules":[{"address":"module.db","resources":[
	    {"address":"module.db.aws_db_instance.this","mode":"managed","type":"aws_db_instance","name":"this","values":{"publicly_accessible":true,"storage_encrypted":false}}
	  ]}]}}}`
	result, err := Scan([]string{"-"}, strings.NewReader(plan))
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, f := range result.Findings {
		got = append(got, f.Rule+" "+strings.SplitN(f.Title, ":", 2)[0])
	}
	sort.Strings(got)
	// In a plan, a value left out isn't known, so the volume's encryption
	// and the instance's metadata options aren't reported; null is the
	// default, so the file system's is.
	want := "DG-AWS-003 aws_security_group.web,DG-AWS-005 aws_efs_file_system.files,DG-AWS-005 module.db.aws_db_instance.this,DG-AWS-008 module.db.aws_db_instance.this"
	if strings.Join(got, ",") != want {
		t.Errorf("plan findings = %v", got)
	}
}

func TestTerraformJSONAndIgnore(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.tf.json"), []byte(`{
  "variable": {"open": {"default": "0.0.0.0/0"}},
  "resource": {
    "aws_security_group_rule": {
      "ssh": {"type": "ingress", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["${var.open}"], "security_group_id": "sg-1"},
      "rdp": {"//": "deaconguard:ignore DG-AWS-003", "type": "ingress", "from_port": 3389, "to_port": 3389, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "security_group_id": "sg-1"}
    }
  }
}`), 0o644)
	os.WriteFile(filepath.Join(dir, "web.tf"), []byte(`
# deaconguard:ignore DG-AWS-005
resource "aws_efs_file_system" "shared" {}

resource "aws_efs_file_system" "other" {
  encrypted = true
}

resource "aws_ebs_volume" "x" {
  availability_zone = "a"
  size = 1
}

resource "aws_ebs_encryption_by_default" "on" {}
`), 0o644)
	result, err := Scan([]string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := rulesFound(result.Findings)
	if strings.Join(got, ",") != "main.tf.json:5 DG-AWS-003" {
		t.Errorf("findings = %v", got)
	}
	// A file named on its own is checked alone, and a broken one is a note.
	os.WriteFile(filepath.Join(dir, "broken.tf"), []byte("resource \"x\" {\n"), 0o644)
	result, err = Scan([]string{filepath.Join(dir, "broken.tf")}, nil)
	if err != nil || len(result.Notes) != 1 || !strings.Contains(result.Notes[0], "not read as Terraform") {
		t.Errorf("broken: %+v %v", result, err)
	}
}

func TestExposure(t *testing.T) {
	for _, c := range []struct {
		all      bool
		from, to int
		rule     string
		what     string
	}{
		{false, 22, 22, "A", "port 22 (SSH)"},
		{false, 443, 443, "", ""},
		{false, 5432, 5432, "D", "port 5432 (PostgreSQL)"},
		{false, 0, 65535, "A", "every port"},
		{true, 0, 0, "A", "every port"},
		{false, 3000, 3400, "A", "ports 3000-3400, with 3389 (RDP), 3306 (MySQL)"},
		{false, 6000, 7000, "D", "ports 6000-7000, with 6379 (Redis)"},
	} {
		rule, what := exposure(c.all, c.from, c.to, "A", "D")
		if rule != c.rule || what != c.what {
			t.Errorf("%d-%d: %q %q", c.from, c.to, rule, what)
		}
	}
}

func FuzzParseHCL(f *testing.F) {
	for _, seed := range []string{
		"a = 1\n", "resource \"x\" \"y\" {\n b = [1, {c = \"${d}\"}]\n}\n", "a = <<-EOT\n  x ${y}\n  EOT\n",
		"a = { for k, v in x : k => v }\n", "a = \"%{ if x }y%{ endif }\"\n", "a = (b ? c : d)\n", "/* x */ a = -1e3\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src string) {
		parseHCL(src) // must not panic
	})
}

func TestDeepNesting(t *testing.T) {
	if _, _, err := parseHCL("a = " + strings.Repeat("[", 100000)); err == nil {
		t.Error("no error for deep nesting")
	}
}
