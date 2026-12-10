package iac

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Terraform is checked a folder (module) at a time, as Terraform reads it:
// the .tf and .tf.json files in it, with variables' defaults, terraform.tfvars
// and *.auto.tfvars filled in. A plan saved as JSON (terraform show -json)
// is checked too, with every value Terraform worked out.

// IsTerraform reports whether a file is Terraform configuration or
// variables.
func IsTerraform(name string) bool {
	lower := strings.ToLower(filepath.Base(name))
	return strings.HasSuffix(lower, ".tf") || strings.HasSuffix(lower, ".tf.json") || isTFVars(lower)
}

func isTFVars(lower string) bool {
	return lower == "terraform.tfvars" || lower == "terraform.tfvars.json" ||
		strings.HasSuffix(lower, ".auto.tfvars") || strings.HasSuffix(lower, ".auto.tfvars.json")
}

type tfFile struct {
	display string
	data    []byte
}

type tfResource struct {
	mode    string // resource or data
	kind    string // such as aws_s3_bucket
	name    string
	address string // such as aws_s3_bucket.logs
	body    map[string]any
	file    string
	line    int
	ignored map[string]bool
}

type tfModule struct {
	resources []*tfResource
	variables map[string]any
	locals    map[string]any
	// plan is set for a saved plan, where a missing value is unknown
	// rather than left at its default.
	plan bool
}

var plainReference = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-\[\]"*]*$`)

var ignoreDirective = regexp.MustCompile(`(?i)deaconguard:ignore\s+(.+)`)

func ignoredRules(text string) []string {
	match := ignoreDirective.FindStringSubmatch(text)
	if match == nil {
		return nil
	}
	var ids []string
	for _, id := range strings.FieldsFunc(match[1], func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '"' }) {
		if strings.HasPrefix(strings.ToUpper(id), "DG-") {
			ids = append(ids, strings.ToUpper(id))
		}
	}
	return ids
}

// checkTerraformModule reads one folder's Terraform files and checks them.
func checkTerraformModule(files []tfFile) ([]Finding, []string) {
	module := &tfModule{variables: map[string]any{}, locals: map[string]any{}}
	var notes []string
	var tfvars []tfFile
	for _, file := range files {
		lower := strings.ToLower(filepath.Base(file.display))
		if isTFVars(lower) {
			tfvars = append(tfvars, file)
			continue
		}
		var err error
		if strings.HasSuffix(lower, ".json") {
			err = module.addJSON(file)
		} else {
			err = module.addHCL(file)
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: not read as Terraform: %v", file.display, err))
		}
	}
	// terraform.tfvars, then *.auto.tfvars in name order, override defaults.
	sort.SliceStable(tfvars, func(i, j int) bool {
		a, b := strings.ToLower(filepath.Base(tfvars[i].display)), strings.ToLower(filepath.Base(tfvars[j].display))
		if strings.HasPrefix(a, "terraform.") != strings.HasPrefix(b, "terraform.") {
			return strings.HasPrefix(a, "terraform.")
		}
		return a < b
	})
	for _, file := range tfvars {
		values, err := readTFVars(file)
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: not read as Terraform variables: %v", file.display, err))
			continue
		}
		for name, value := range values {
			module.variables[name] = value
		}
	}
	for _, r := range module.resources {
		r.body, _ = module.resolve(r.body, 0).(map[string]any)
	}
	return module.check(), notes
}

func (m *tfModule) addHCL(file tfFile) error {
	body, comments, err := parseHCL(string(file.data))
	if err != nil {
		return err
	}
	for _, block := range body.Blocks {
		switch {
		case (block.Type == "resource" || block.Type == "data") && len(block.Labels) == 2:
			r := &tfResource{mode: block.Type, kind: block.Labels[0], name: block.Labels[1], body: blockValue(block),
				file: file.display, line: block.Line, ignored: map[string]bool{}}
			r.address = r.kind + "." + r.name
			if r.mode == "data" {
				r.address = "data." + r.address
			}
			for _, comment := range comments {
				if comment.Line >= block.Line-1 && comment.Line <= block.EndLine {
					for _, id := range ignoredRules(comment.Text) {
						r.ignored[id] = true
					}
				}
			}
			m.resources = append(m.resources, r)
		case block.Type == "variable" && len(block.Labels) == 1:
			if value, ok := block.Attributes["default"]; ok {
				if _, set := m.variables[block.Labels[0]]; !set {
					m.variables[block.Labels[0]] = value
				}
			}
		case block.Type == "locals":
			for name, value := range block.Attributes {
				m.locals[name] = value
			}
		}
	}
	return nil
}

// blockValue turns a block into the map rules read: its attributes, and
// each kind of nested block as a list. A dynamic block counts as the blocks
// it makes.
func blockValue(block *hclBlock) map[string]any {
	value := map[string]any{lineKey: block.Line}
	for name, attribute := range block.Attributes {
		value[name] = attribute
	}
	for _, child := range block.Blocks {
		name, content := child.Type, child
		if child.Type == "dynamic" && len(child.Labels) == 1 {
			name, content = child.Labels[0], nil
			for _, inner := range child.Blocks {
				if inner.Type == "content" {
					content = inner
				}
			}
			if content == nil {
				continue
			}
		}
		list, _ := value[name].([]any)
		value[name] = append(list, blockValue(content))
	}
	return value
}

// addJSON reads Terraform's JSON syntax (.tf.json).
func (m *tfModule) addJSON(file tfFile) error {
	var document map[string]any
	if err := json.Unmarshal(file.data, &document); err != nil {
		return err
	}
	text := string(file.data)
	if resources, ok := document["resource"].(map[string]any); ok {
		m.addJSONResources("resource", resources, file, text)
	}
	if resources, ok := document["data"].(map[string]any); ok {
		m.addJSONResources("data", resources, file, text)
	}
	if variables, ok := document["variable"].(map[string]any); ok {
		for name, v := range variables {
			if body, ok := v.(map[string]any); ok {
				if value, ok := body["default"]; ok {
					m.variables[name] = jsonExpression(value)
				}
			}
		}
	}
	for _, locals := range maps(document["locals"]) {
		for name, value := range locals {
			m.locals[name] = jsonExpression(value)
		}
	}
	return nil
}

func (m *tfModule) addJSONResources(mode string, byType map[string]any, file tfFile, text string) {
	kinds := make([]string, 0, len(byType))
	for kind := range byType {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		byName, _ := byType[kind].(map[string]any)
		names := make([]string, 0, len(byName))
		for name := range byName {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, body := range maps(byName[name]) {
				value, _ := jsonExpression(body).(map[string]any)
				line := lineAt(text, `"`+kind+`"`, `"`+name+`"`)
				value[lineKey] = line
				r := &tfResource{mode: mode, kind: kind, name: name, address: kind + "." + name, body: value,
					file: file.display, line: line, ignored: map[string]bool{}}
				if mode == "data" {
					r.address = "data." + r.address
				}
				for _, id := range ignoredRules(fmt.Sprint(body["//"])) {
					r.ignored[id] = true
				}
				m.resources = append(m.resources, r)
			}
		}
	}
}

// lineAt finds the line of second after first in text, for files read as
// JSON.
func lineAt(text, first, second string) int {
	at := strings.Index(text, first)
	if at < 0 {
		return 1
	}
	next := strings.Index(text[at:], second)
	if next < 0 {
		return 1 + strings.Count(text[:at], "\n")
	}
	return 1 + strings.Count(text[:at+next], "\n")
}

// jsonExpression turns strings with ${...} in them into references or
// unknown values, as Terraform reads its JSON syntax.
func jsonExpression(v any) any {
	switch t := v.(type) {
	case string:
		if !hasInterpolation(t) {
			return t
		}
		if strings.HasPrefix(t, "${") && strings.HasSuffix(t, "}") && strings.Count(t, "${") == 1 {
			inner := strings.TrimSpace(t[2 : len(t)-1])
			if plainReference.MatchString(inner) {
				return hclRef{Path: inner}
			}
		}
		return hclUnknown{Text: t}
	case map[string]any:
		out := make(map[string]any, len(t))
		for key, value := range t {
			out[key] = jsonExpression(value)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, value := range t {
			out[i] = jsonExpression(value)
		}
		return out
	}
	return v
}

func readTFVars(file tfFile) (map[string]any, error) {
	if strings.HasSuffix(strings.ToLower(file.display), ".json") {
		var values map[string]any
		if err := json.Unmarshal(file.data, &values); err != nil {
			return nil, err
		}
		return values, nil
	}
	body, _, err := parseHCL(string(file.data))
	if err != nil {
		return nil, err
	}
	return body.Attributes, nil
}

// resolve fills in var.NAME and local.NAME where they are known.
func (m *tfModule) resolve(v any, depth int) any {
	if depth > 10 {
		return v
	}
	switch t := v.(type) {
	case hclRef:
		if name, ok := strings.CutPrefix(t.Path, "var."); ok {
			if value, known := m.variables[name]; known {
				return m.resolve(value, depth+1)
			}
		}
		if name, ok := strings.CutPrefix(t.Path, "local."); ok {
			if value, known := m.locals[name]; known {
				return m.resolve(value, depth+1)
			}
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for key, value := range t {
			out[key] = m.resolve(value, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, value := range t {
			out[i] = m.resolve(value, depth+1)
		}
		return out
	}
	return v
}

// Saved plans.

type planModule struct {
	Resources []struct {
		Address string         `json:"address"`
		Mode    string         `json:"mode"`
		Type    string         `json:"type"`
		Name    string         `json:"name"`
		Values  map[string]any `json:"values"`
	} `json:"resources"`
	ChildModules []planModule `json:"child_modules"`
}

// isPlanJSON reports whether data is a plan from terraform show -json.
func isPlanJSON(data []byte) bool {
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) &&
		bytes.Contains(data, []byte(`"planned_values"`)) && bytes.Contains(head, []byte(`"format_version"`))
}

// checkTerraformPlan checks a plan's planned values.
func checkTerraformPlan(display string, data []byte) ([]Finding, []string) {
	var plan struct {
		PlannedValues struct {
			RootModule planModule `json:"root_module"`
		} `json:"planned_values"`
	}
	if err := json.Unmarshal(data, &plan); err != nil {
		return nil, []string{fmt.Sprintf("%s: not read as a Terraform plan: %v", display, err)}
	}
	module := &tfModule{variables: map[string]any{}, locals: map[string]any{}, plan: true}
	var walk func(planModule)
	walk = func(pm planModule) {
		for _, r := range pm.Resources {
			mode := "resource"
			if r.Mode == "data" {
				mode = "data"
			}
			body, _ := withPlanNulls(r.Values).(map[string]any)
			if body == nil {
				body = map[string]any{}
			}
			module.resources = append(module.resources, &tfResource{mode: mode, kind: r.Type, name: r.Name, address: r.Address,
				body: body, file: display, line: 1, ignored: map[string]bool{}})
		}
		for _, child := range pm.ChildModules {
			walk(child)
		}
	}
	walk(plan.PlannedValues.RootModule)
	return module.check(), nil
}

// Checks.

func (m *tfModule) check() []Finding {
	var findings []Finding
	for _, r := range m.resources {
		for _, f := range m.checkResource(r) {
			if !r.ignored[f.Rule] {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// planNull is a value a plan gives as null: left at its default. A value a
// plan leaves out isn't known until the plan is applied.
type planNull struct{}

// unset is true for a value left at its default: left out of
// configuration, or null in a plan.
func (m *tfModule) unset(v any) bool { return (v == nil && !m.plan) || v == (planNull{}) }

// isSet is true for a value given, known or not.
func isSet(v any) bool { return v != nil && v != (planNull{}) }

// withPlanNulls marks a plan's nulls as defaults.
func withPlanNulls(v any) any {
	switch t := v.(type) {
	case nil:
		return planNull{}
	case map[string]any:
		out := make(map[string]any, len(t))
		for key, value := range t {
			out[key] = withPlanNulls(value)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, value := range t {
			out[i] = withPlanNulls(value)
		}
		return out
	}
	return v
}

// notTrue is true for a known false, or a value left out whose default is
// false.
func (m *tfModule) notTrue(v any) bool { return knownFalse(v) || m.unset(v) }

func (m *tfModule) has(kind string, test func(*tfResource) bool) bool {
	for _, r := range m.resources {
		if r.mode == "resource" && r.kind == kind && (test == nil || test(r)) {
			return true
		}
	}
	return false
}

// policyOf reads a policy given as JSON, jsonencode or a reference to an
// aws_iam_policy_document data source.
func (m *tfModule) policyOf(v any) ([]policyStatement, bool) {
	if ref, ok := v.(hclRef); ok {
		rest, found := strings.CutPrefix(ref.Path, "data.aws_iam_policy_document.")
		if !found {
			return nil, false
		}
		name, _, _ := strings.Cut(rest, ".")
		for _, r := range m.resources {
			if r.mode == "data" && r.kind == "aws_iam_policy_document" && r.name == name {
				return policyDocument(r.body), true
			}
		}
		return nil, false
	}
	return readPolicy(v)
}

// policyDocument reads an aws_iam_policy_document data source's statements.
func policyDocument(body map[string]any) []policyStatement {
	var statements []policyStatement
	for _, s := range maps(body["statement"]) {
		effect := "Allow"
		if e, ok := stringOf(s["effect"]); ok {
			effect = e
		} else if isUnknown(s["effect"]) {
			continue
		}
		statement := policyStatement{effect: effect, actions: stringsOf(s["actions"]), resources: stringsOf(s["resources"]),
			conditions: len(maps(s["condition"])) > 0}
		for _, principal := range maps(s["principals"]) {
			kind, _ := stringOf(principal["type"])
			if kind == "*" || (kind == "AWS" && contains(stringsOf(principal["identifiers"]), "*")) {
				statement.public = true
			}
		}
		statements = append(statements, statement)
	}
	return statements
}

var publicACLs = map[string]bool{"public-read": true, "public-read-write": true, "authenticated-read": true}

func (m *tfModule) checkResource(r *tfResource) []Finding {
	if r.mode != "resource" {
		return nil
	}
	b, file, line, where := r.body, r.file, r.line, r.address
	var findings []Finding
	add := func(f []Finding) { findings = append(findings, f...) }
	one := func(rule string, line int, title, detail string) {
		findings = append(findings, finding(rule, file, line, where+": "+title, detail))
	}

	// Passwords written out, in any provider.
	for _, name := range sortedKeys(b) {
		if passwordAttributes[name] && isWrittenPassword(b[name]) {
			one("DG-CLOUD-001", line, name+" is written in the configuration", passwordDetail)
		}
	}

	switch r.kind {
	// AWS: S3.
	case "aws_s3_bucket", "aws_s3_bucket_acl":
		if acl, ok := stringOf(b["acl"]); ok && publicACLs[acl] {
			one("DG-AWS-001", line, fmt.Sprintf("the ACL %q lets anyone read the bucket", acl), bucketDetail)
		}
		for _, policy := range maps(b["access_control_policy"]) {
			for _, grant := range maps(policy["grant"]) {
				for _, grantee := range maps(grant["grantee"]) {
					if uri, _ := stringOf(grantee["uri"]); strings.Contains(uri, "AllUsers") || strings.Contains(uri, "AuthenticatedUsers") {
						one("DG-AWS-001", objectLine(grant, line), "a grant gives "+uri[strings.LastIndex(uri, "/")+1:]+" access", bucketDetail)
					}
				}
			}
		}
		if statements, ok := readPolicy(b["policy"]); ok {
			add(publicPolicyFindings(statements, "DG-AWS-001", file, line, where, bucketDetail))
		}
	case "aws_s3_bucket_policy":
		if statements, ok := m.policyOf(b["policy"]); ok {
			add(publicPolicyFindings(statements, "DG-AWS-001", file, line, where, bucketDetail))
		}
	case "aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block":
		var off []string
		for _, setting := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			if m.notTrue(b[setting]) {
				off = append(off, setting)
			}
		}
		if len(off) > 0 {
			one("DG-AWS-002", line, strings.Join(off, ", ")+" "+plural(len(off), "is", "are")+" off", publicAccessDetail)
		}

	// AWS: security groups.
	case "aws_security_group":
		for _, rule := range maps(b["ingress"]) {
			add(m.openPorts(rule, file, objectLine(rule, line), where, rule["protocol"], rule["from_port"], rule["to_port"],
				append(stringsOf(rule["cidr_blocks"]), stringsOf(rule["ipv6_cidr_blocks"])...), "DG-AWS-003", "DG-AWS-004"))
		}
	case "aws_security_group_rule":
		if kind, _ := stringOf(b["type"]); kind == "ingress" {
			add(m.openPorts(b, file, line, where, b["protocol"], b["from_port"], b["to_port"],
				append(stringsOf(b["cidr_blocks"]), stringsOf(b["ipv6_cidr_blocks"])...), "DG-AWS-003", "DG-AWS-004"))
		}
	case "aws_vpc_security_group_ingress_rule":
		add(m.openPorts(b, file, line, where, b["ip_protocol"], b["from_port"], b["to_port"],
			append(stringsOf(b["cidr_ipv4"]), stringsOf(b["cidr_ipv6"])...), "DG-AWS-003", "DG-AWS-004"))

	// AWS: encryption and databases.
	case "aws_ebs_volume":
		byDefault := m.has("aws_ebs_encryption_by_default", func(d *tfResource) bool { return !knownFalse(d.body["enabled"]) })
		if m.notTrue(b["encrypted"]) && !isSet(b["snapshot_id"]) && !byDefault {
			one("DG-AWS-005", line, "the volume isn't encrypted", "Set encrypted = true, or turn on EBS encryption by default for the account and region (aws_ebs_encryption_by_default). An existing volume is encrypted by copying a snapshot of it.")
		}
	case "aws_db_instance":
		inherits := isSet(b["replicate_source_db"]) || isSet(b["snapshot_identifier"]) || isSet(b["cluster_identifier"]) || len(maps(b["restore_to_point_in_time"])) > 0
		if m.notTrue(b["storage_encrypted"]) && !inherits {
			one("DG-AWS-005", line, "storage_encrypted isn't true", databaseEncryptionDetail)
		}
		if knownTrue(b["publicly_accessible"]) {
			one("DG-AWS-008", line, "publicly_accessible = true", publicDatabaseDetail)
		}
	case "aws_rds_cluster":
		mode, _ := stringOf(b["engine_mode"])
		inherits := isSet(b["snapshot_identifier"]) || isSet(b["replication_source_identifier"]) || len(maps(b["restore_to_point_in_time"])) > 0
		if m.notTrue(b["storage_encrypted"]) && mode != "serverless" && !inherits {
			one("DG-AWS-005", line, "storage_encrypted isn't true", databaseEncryptionDetail)
		}
	case "aws_rds_cluster_instance", "aws_redshift_cluster", "aws_dms_replication_instance":
		if knownTrue(b["publicly_accessible"]) {
			one("DG-AWS-008", line, "publicly_accessible = true", publicDatabaseDetail)
		}
	case "aws_efs_file_system":
		if m.notTrue(b["encrypted"]) {
			one("DG-AWS-005", line, "the file system isn't encrypted", "Set encrypted = true. An existing file system can't be encrypted in place: make an encrypted one and copy the files across.")
		}
	case "aws_elasticache_replication_group":
		if knownFalse(b["at_rest_encryption_enabled"]) {
			one("DG-AWS-005", line, "at_rest_encryption_enabled = false", "Set at_rest_encryption_enabled = true; a new replication group is needed to change it.")
		}

	// AWS: IAM.
	case "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy":
		if statements, ok := m.policyOf(b["policy"]); ok {
			add(policyFindings(statements, file, line, where))
		}
	case "aws_iam_role":
		for _, inline := range maps(b["inline_policy"]) {
			if statements, ok := m.policyOf(inline["policy"]); ok {
				add(policyFindings(statements, file, objectLine(inline, line), where))
			}
		}
		if statements, ok := m.policyOf(b["assume_role_policy"]); ok {
			add(publicPolicyFindings(statements, "DG-AWS-011", file, line, where+" (assume_role_policy)", trustDetail))
		}

	// AWS: instances and clusters.
	case "aws_instance", "aws_launch_template", "aws_launch_configuration":
		options := maps(b["metadata_options"])
		if len(options) == 0 {
			if !m.plan {
				one("DG-AWS-009", line, "no metadata_options, so IMDSv1 is allowed unless the AMI turns it off", imdsDetail)
			}
			break
		}
		tokens, endpoint := options[0]["http_tokens"], options[0]["http_endpoint"]
		if e, _ := stringOf(endpoint); e == "disabled" {
			break
		}
		if t, ok := stringOf(tokens); (ok && t != "required") || m.unset(tokens) {
			one("DG-AWS-009", objectLine(options[0], line), "http_tokens isn't \"required\", so IMDSv1 is allowed", imdsDetail)
		}
	case "aws_eks_cluster":
		for _, vpc := range maps(b["vpc_config"]) {
			if knownFalse(vpc["endpoint_public_access"]) || isUnknown(vpc["endpoint_public_access"]) {
				continue
			}
			cidrs := vpc["public_access_cidrs"]
			if isUnknown(cidrs) {
				continue
			}
			open := m.unset(cidrs)
			for _, cidr := range stringsOf(cidrs) {
				open = open || isInternet(cidr)
			}
			if open {
				one("DG-AWS-010", objectLine(vpc, line), "the API endpoint is public and public_access_cidrs allows 0.0.0.0/0",
					"Set endpoint_public_access = false and reach the API through the VPC, or limit public_access_cidrs to your own addresses.")
			}
		}

	// Google Cloud.
	case "google_compute_firewall":
		direction, _ := stringOf(b["direction"])
		if strings.EqualFold(direction, "EGRESS") || knownTrue(b["disabled"]) || isUnknown(b["direction"]) {
			break
		}
		sources := stringsOf(b["source_ranges"])
		if m.unset(b["source_ranges"]) && m.unset(b["source_tags"]) && m.unset(b["source_service_accounts"]) {
			sources = []string{"0.0.0.0/0 (no source given)"}
		}
		for _, allow := range maps(b["allow"]) {
			protocol, _ := stringOf(allow["protocol"])
			ports := stringsOf(allow["ports"])
			if isUnknown(allow["ports"]) {
				continue
			}
			if strings.EqualFold(protocol, "all") || len(ports) == 0 && (protocol == "tcp" || protocol == "udp" || protocol == "sctp") {
				ports = []string{"*"}
			}
			for _, port := range ports {
				from, to, all, ok := portRange(port)
				if !ok {
					continue
				}
				add(m.exposed(file, objectLine(allow, line), where, all, from, to, sources, "DG-GCP-001", "DG-GCP-001", firewallDetail))
			}
		}
	case "google_storage_bucket_iam_member", "google_storage_bucket_iam_binding", "google_storage_bucket_access_control",
		"google_storage_bucket_acl", "google_storage_default_object_access_control":
		var members []string
		for _, key := range []string{"member", "members", "entity", "role_entity"} {
			members = append(members, stringsOf(b[key])...)
		}
		for _, member := range members {
			if strings.Contains(member, "allUsers") || strings.Contains(member, "allAuthenticatedUsers") {
				one("DG-GCP-002", line, "gives access to "+member, "allUsers is anyone on the internet, and allAuthenticatedUsers anyone with a Google account. Grant access to named users, groups or service accounts, and turn on public access prevention for the bucket.")
				break
			}
		}
	case "google_sql_database_instance":
		for _, settings := range maps(b["settings"]) {
			for _, ip := range maps(settings["ip_configuration"]) {
				for _, network := range maps(ip["authorized_networks"]) {
					if value, _ := stringOf(network["value"]); isInternet(value) {
						one("DG-GCP-003", objectLine(network, line), "authorized_networks allows "+value,
							"Anyone on the internet can try to sign in to the database. Allow only your own addresses, or turn off the public IP (ipv4_enabled = false) and connect through private IP or the Cloud SQL Auth Proxy.")
					}
				}
			}
		}

	// Azure.
	case "azurerm_network_security_rule":
		add(m.azureRule(b, file, line, where))
	case "azurerm_network_security_group":
		for _, rule := range maps(b["security_rule"]) {
			add(m.azureRule(rule, file, objectLine(rule, line), where))
		}
	case "azurerm_storage_container":
		if access, _ := stringOf(b["container_access_type"]); access == "blob" || access == "container" {
			one("DG-AZ-002", line, fmt.Sprintf("container_access_type = %q lets anyone read it", access), "Set container_access_type = \"private\" and give access with Azure AD roles or short-lived SAS tokens.")
		}
	case "azurerm_storage_account":
		if knownTrue(b["allow_nested_items_to_be_public"]) || knownTrue(b["allow_blob_public_access"]) {
			one("DG-AZ-002", line, "containers in it may be made public", "Set allow_nested_items_to_be_public = false, so no container in the account can be made public.")
		}
		if tls, _ := stringOf(b["min_tls_version"]); tls == "TLS1_0" || tls == "TLS1_1" {
			one("DG-AZ-003", line, "min_tls_version = "+tls, "Set min_tls_version = \"TLS1_2\"; TLS 1.0 and 1.1 have known weaknesses.")
		}
		if knownFalse(b["https_traffic_only_enabled"]) || knownFalse(b["enable_https_traffic_only"]) {
			one("DG-AZ-003", line, "plain HTTP is allowed", "Set https_traffic_only_enabled = true, so data and keys are never sent unencrypted.")
		}
	}
	return findings
}

// openPorts checks an AWS ingress rule.
func (m *tfModule) openPorts(rule map[string]any, file string, line int, where string, protocol, fromPort, toPort any, cidrs []string, adminRule, databaseRule string) []Finding {
	p, known := stringOf(protocol)
	if !known && protocol != nil {
		return nil
	}
	switch strings.ToLower(p) {
	case "icmp", "icmpv6", "1", "58":
		return nil
	case "-1", "all":
		return m.exposed(file, line, where, true, 0, 65535, cidrs, adminRule, databaseRule, securityGroupDetail)
	}
	from, okFrom := numberOf(fromPort)
	to, okTo := numberOf(toPort)
	if !okFrom || !okTo {
		return nil
	}
	return m.exposed(file, line, where, false, from, to, cidrs, adminRule, databaseRule, securityGroupDetail)
}

// exposed reports ports open to the internet.
func (m *tfModule) exposed(file string, line int, where string, all bool, from, to int, sources []string, adminRule, databaseRule, detail string) []Finding {
	var internet []string
	for _, source := range sources {
		if isInternet(strings.Fields(source + " x")[0]) {
			internet = append(internet, source)
		}
	}
	if len(internet) == 0 {
		return nil
	}
	rule, what := exposure(all, from, to, adminRule, databaseRule)
	if rule == "" {
		return nil
	}
	return []Finding{finding(rule, file, line, fmt.Sprintf("%s: %s open to %s", where, what, strings.Join(internet, ", ")), detail)}
}

func (m *tfModule) azureRule(rule map[string]any, file string, line int, where string) []Finding {
	direction, _ := stringOf(rule["direction"])
	access, _ := stringOf(rule["access"])
	protocol, _ := stringOf(rule["protocol"])
	if !strings.EqualFold(direction, "Inbound") || !strings.EqualFold(access, "Allow") || strings.EqualFold(protocol, "Icmp") {
		return nil
	}
	sources := append(stringsOf(rule["source_address_prefix"]), stringsOf(rule["source_address_prefixes"])...)
	ports := append(stringsOf(rule["destination_port_range"]), stringsOf(rule["destination_port_ranges"])...)
	var findings []Finding
	for _, port := range ports {
		from, to, all, ok := portRange(port)
		if !ok {
			continue
		}
		findings = append(findings, m.exposed(file, line, where, all, from, to, sources, "DG-AZ-001", "DG-AZ-001",
			"Allow only your own addresses or a VPN's, or reach machines through Azure Bastion; keep databases on private endpoints.")...)
	}
	return findings
}

func sortedKeys(object map[string]any) []string {
	keys := make([]string, 0, len(object))
	for key := range object {
		if key != lineKey {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

const (
	bucketDetail             = "Anyone on the internet can read (or change) what the bucket holds. Remove the public ACL or policy statement, keep the S3 Block Public Access settings on, and share files with presigned URLs or through CloudFront with origin access control."
	publicAccessDetail       = "S3 Block Public Access is what stops a bucket being made public by mistake, by an ACL or a policy. Turn all four settings on, unless the bucket is meant to serve public files."
	securityGroupDetail      = "Anyone on the internet can try to log in or reach the service, and scanners will within minutes. Allow only your own addresses or a VPN's, or reach machines through AWS Systems Manager Session Manager; keep databases in private subnets."
	firewallDetail           = "Anyone on the internet can try to log in or reach the service. Allow only your own addresses, or reach machines through Identity-Aware Proxy (35.235.240.0/20) instead; keep databases on private IPs."
	databaseEncryptionDetail = "The database's storage, backups and snapshots are unencrypted. Set storage_encrypted = true; an existing database is encrypted by restoring an encrypted copy of a snapshot."
	publicDatabaseDetail     = "The database gets a public address, so anyone the security group lets in can reach it from the internet. Set publicly_accessible = false and connect from inside the VPC."
	trustDetail              = "Any AWS account can assume the role and get its permissions. Name the accounts, roles or services that may assume it, or add a condition such as sts:ExternalId or aws:PrincipalOrgID."
	imdsDetail               = "With IMDSv1, a server-side request forgery bug in an application on the instance can read the instance role's credentials. Set metadata_options { http_tokens = \"required\" } to allow only IMDSv2."
)
