package iac

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// CloudFormation templates, in YAML or JSON, are checked with the same
// rules as Terraform. Intrinsic functions (!Ref, !Sub, Fn::GetAtt ...) are
// unknown, except a Ref to a parameter with a default, which is the
// default.

// cfnRef is a Ref to a parameter or resource.
type cfnRef struct{ Name string }

// isCloudFormation reports whether a YAML or JSON document is a
// CloudFormation template.
func isCloudFormation(root *yaml.Node) bool {
	if root == nil || root.Kind != yaml.MappingNode {
		return false
	}
	if get(root, "AWSTemplateFormatVersion") != nil {
		return true
	}
	resources := get(root, "Resources")
	if resources == nil || resources.Kind != yaml.MappingNode {
		return false
	}
	for i := 1; i < len(resources.Content); i += 2 {
		if kind := text(get(resources.Content[i], "Type")); strings.HasPrefix(kind, "AWS::") {
			return true
		}
	}
	return false
}

// looksLikeCloudFormationJSON is a quick test before a JSON file is read.
func looksLikeCloudFormationJSON(data []byte) bool {
	return bytes.Contains(data, []byte(`"AWSTemplateFormatVersion"`)) ||
		(bytes.Contains(data, []byte(`"Resources"`)) && bytes.Contains(data, []byte(`"AWS::`)))
}

// cfnValue turns a YAML node into the values rules read.
func cfnValue(node *yaml.Node, depth int) any {
	if node == nil || depth > 64 {
		return nil
	}
	if node.Kind == yaml.AliasNode {
		return cfnValue(node.Alias, depth+1)
	}
	if strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
		if node.Tag == "!Ref" && node.Kind == yaml.ScalarNode {
			return cfnRef{Name: node.Value}
		}
		return hclUnknown{Text: node.Tag}
	}
	switch node.Kind {
	case yaml.ScalarNode:
		switch node.Tag {
		case "!!bool":
			b, _ := strconv.ParseBool(strings.ToLower(node.Value))
			return b
		case "!!int", "!!float":
			if n, err := strconv.ParseFloat(node.Value, 64); err == nil {
				return n
			}
		case "!!null":
			return nil
		}
		return node.Value
	case yaml.SequenceNode:
		list := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			list = append(list, cfnValue(item, depth+1))
		}
		return list
	case yaml.MappingNode:
		if len(node.Content) == 2 {
			key := node.Content[0].Value
			if key == "Ref" {
				return cfnRef{Name: node.Content[1].Value}
			}
			if strings.HasPrefix(key, "Fn::") {
				return hclUnknown{Text: key}
			}
		}
		object := map[string]any{lineKey: node.Line}
		for i := 0; i+1 < len(node.Content); i += 2 {
			object[node.Content[i].Value] = cfnValue(node.Content[i+1], depth+1)
		}
		return object
	case yaml.DocumentNode:
		if len(node.Content) > 0 {
			return cfnValue(node.Content[0], depth+1)
		}
	}
	return nil
}

type cfnTemplate struct {
	parameters map[string]any // defaults
}

// fill replaces Refs to parameters with their defaults.
func (t cfnTemplate) fill(v any, depth int) any {
	if depth > 64 {
		return v
	}
	switch value := v.(type) {
	case cfnRef:
		if d, ok := t.parameters[value.Name]; ok {
			return d
		}
		return value
	case map[string]any:
		out := make(map[string]any, len(value))
		for key, item := range value {
			out[key] = t.fill(item, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = t.fill(item, depth+1)
		}
		return out
	}
	return v
}

// checkCloudFormation checks one template.
func checkCloudFormation(file string, root *yaml.Node, data []byte) []Finding {
	template := cfnTemplate{parameters: map[string]any{}}
	if parameters := get(root, "Parameters"); parameters != nil && parameters.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(parameters.Content); i += 2 {
			if d := get(parameters.Content[i+1], "Default"); d != nil {
				template.parameters[parameters.Content[i].Value] = cfnValue(d, 0)
			}
		}
	}
	resources := get(root, "Resources")
	if resources == nil || resources.Kind != yaml.MappingNode {
		return nil
	}
	// A comment "# deaconguard:ignore DG-AWS-003" from a resource's name to
	// the next resource's accepts the rules for it.
	type span struct {
		name  string
		start int
	}
	var spans []span
	for i := 0; i+1 < len(resources.Content); i += 2 {
		spans = append(spans, span{resources.Content[i].Value, resources.Content[i].Line})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	ignored := map[string]map[string]bool{}
	for number, lineText := range strings.Split(string(data), "\n") {
		hash := strings.Index(lineText, "#")
		if hash < 0 {
			continue
		}
		ids := ignoredRules(lineText[hash:])
		if len(ids) == 0 {
			continue
		}
		owner := ""
		for _, s := range spans {
			if s.start <= number+2 { // a comment on the line above counts too
				owner = s.name
			}
		}
		if owner == "" {
			continue
		}
		if ignored[owner] == nil {
			ignored[owner] = map[string]bool{}
		}
		for _, id := range ids {
			ignored[owner][id] = true
		}
	}

	var findings []Finding
	for i := 0; i+1 < len(resources.Content); i += 2 {
		name, node := resources.Content[i].Value, resources.Content[i+1]
		resource, _ := template.fill(cfnValue(node, 0), 0).(map[string]any)
		if resource == nil {
			continue
		}
		kind, _ := stringOf(resource["Type"])
		properties, _ := resource["Properties"].(map[string]any)
		if properties == nil {
			properties = map[string]any{}
		}
		if metadata, ok := resource["Metadata"].(map[string]any); ok {
			for _, id := range ignoredRules("deaconguard:ignore " + strings.Join(stringsOf(metadata["deaconguard.io/ignore"]), " ")) {
				if ignored[name] == nil {
					ignored[name] = map[string]bool{}
				}
				ignored[name][id] = true
			}
		}
		for _, f := range cfnResourceFindings(file, resources.Content[i].Line, name, kind, properties) {
			if !ignored[name][f.Rule] {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func cfnResourceFindings(file string, line int, name, kind string, p map[string]any) []Finding {
	where := name + " (" + kind + ")"
	var findings []Finding
	add := func(f []Finding) { findings = append(findings, f...) }
	one := func(rule string, at int, title, detail string) {
		findings = append(findings, finding(rule, file, at, where+": "+title, detail))
	}
	for _, key := range sortedKeys(p) {
		if passwordAttributes[key] && isWrittenPassword(p[key]) && !strings.HasPrefix(p[key].(string), "{{resolve:") {
			one("DG-CLOUD-001", line, key+" is written in the template", passwordDetail)
		}
	}
	missingOrFalse := func(v any) bool { return v == nil || knownFalse(v) }

	switch kind {
	case "AWS::S3::Bucket":
		if acl, _ := stringOf(p["AccessControl"]); acl == "PublicRead" || acl == "PublicReadWrite" || acl == "AuthenticatedRead" {
			one("DG-AWS-001", line, fmt.Sprintf("AccessControl %s lets anyone read the bucket", acl), bucketDetail)
		}
		if block, ok := p["PublicAccessBlockConfiguration"].(map[string]any); ok {
			var off []string
			for _, setting := range []string{"BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"} {
				if missingOrFalse(block[setting]) {
					off = append(off, setting)
				}
			}
			if len(off) > 0 {
				one("DG-AWS-002", objectLine(block, line), strings.Join(off, ", ")+" "+plural(len(off), "is", "are")+" off", publicAccessDetail)
			}
		}
	case "AWS::S3::BucketPolicy":
		if statements, ok := readPolicy(p["PolicyDocument"]); ok {
			add(publicPolicyFindings(statements, "DG-AWS-001", file, line, where, bucketDetail))
		}
	case "AWS::EC2::SecurityGroup":
		for _, rule := range maps(p["SecurityGroupIngress"]) {
			add(cfnIngress(file, objectLine(rule, line), where, rule))
		}
	case "AWS::EC2::SecurityGroupIngress":
		add(cfnIngress(file, line, where, p))
	case "AWS::EC2::Volume":
		if missingOrFalse(p["Encrypted"]) && p["SnapshotId"] == nil {
			one("DG-AWS-005", line, "the volume isn't encrypted", "Set Encrypted: true, or turn on EBS encryption by default for the account and region.")
		}
	case "AWS::RDS::DBInstance":
		inherits := p["DBClusterIdentifier"] != nil || p["SourceDBInstanceIdentifier"] != nil || p["DBSnapshotIdentifier"] != nil
		if missingOrFalse(p["StorageEncrypted"]) && !inherits {
			one("DG-AWS-005", line, "StorageEncrypted isn't true", "The database's storage, backups and snapshots are unencrypted. Set StorageEncrypted: true; an existing database is encrypted by restoring an encrypted copy of a snapshot.")
		}
		if knownTrue(p["PubliclyAccessible"]) {
			one("DG-AWS-008", line, "PubliclyAccessible: true", "The database gets a public address, so anyone the security group lets in can reach it from the internet. Set PubliclyAccessible: false and connect from inside the VPC.")
		}
	case "AWS::RDS::DBCluster":
		mode, _ := stringOf(p["EngineMode"])
		inherits := p["SnapshotIdentifier"] != nil || p["SourceDBClusterIdentifier"] != nil || p["ReplicationSourceIdentifier"] != nil
		if missingOrFalse(p["StorageEncrypted"]) && mode != "serverless" && !inherits {
			one("DG-AWS-005", line, "StorageEncrypted isn't true", "The cluster's storage, backups and snapshots are unencrypted. Set StorageEncrypted: true; an existing cluster is encrypted by restoring an encrypted copy of a snapshot.")
		}
	case "AWS::Redshift::Cluster":
		if knownTrue(p["PubliclyAccessible"]) {
			one("DG-AWS-008", line, "PubliclyAccessible: true", "Set PubliclyAccessible: false and connect from inside the VPC.")
		}
	case "AWS::EFS::FileSystem":
		if missingOrFalse(p["Encrypted"]) {
			one("DG-AWS-005", line, "the file system isn't encrypted", "Set Encrypted: true. An existing file system can't be encrypted in place: make an encrypted one and copy the files across.")
		}
	case "AWS::ElastiCache::ReplicationGroup":
		if knownFalse(p["AtRestEncryptionEnabled"]) {
			one("DG-AWS-005", line, "AtRestEncryptionEnabled: false", "Set AtRestEncryptionEnabled: true; a new replication group is needed to change it.")
		}
	case "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy":
		if statements, ok := readPolicy(p["PolicyDocument"]); ok {
			add(policyFindings(statements, file, line, where))
		}
	case "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group":
		for _, inline := range maps(p["Policies"]) {
			if statements, ok := readPolicy(inline["PolicyDocument"]); ok {
				add(policyFindings(statements, file, objectLine(inline, line), where))
			}
		}
		if statements, ok := readPolicy(p["AssumeRolePolicyDocument"]); ok {
			add(publicPolicyFindings(statements, "DG-AWS-011", file, line, where+" (AssumeRolePolicyDocument)", trustDetail))
		}
	case "AWS::EC2::LaunchTemplate":
		data, _ := p["LaunchTemplateData"].(map[string]any)
		if data == nil {
			break
		}
		options, _ := data["MetadataOptions"].(map[string]any)
		if options == nil {
			one("DG-AWS-009", line, "no MetadataOptions, so IMDSv1 is allowed unless the AMI turns it off", "Set MetadataOptions: {HttpTokens: required} in LaunchTemplateData to allow only IMDSv2.")
			break
		}
		if endpoint, _ := stringOf(options["HttpEndpoint"]); endpoint == "disabled" {
			break
		}
		if tokens, ok := stringOf(options["HttpTokens"]); (ok && tokens != "required") || options["HttpTokens"] == nil {
			one("DG-AWS-009", objectLine(options, line), "HttpTokens isn't required, so IMDSv1 is allowed", "Set HttpTokens: required to allow only IMDSv2.")
		}
	case "AWS::EKS::Cluster":
		vpc, _ := p["ResourcesVpcConfig"].(map[string]any)
		if vpc == nil || knownFalse(vpc["EndpointPublicAccess"]) || isUnknown(vpc["EndpointPublicAccess"]) || isUnknown(vpc["PublicAccessCidrs"]) {
			break
		}
		open := vpc["PublicAccessCidrs"] == nil
		for _, cidr := range stringsOf(vpc["PublicAccessCidrs"]) {
			open = open || isInternet(cidr)
		}
		if open {
			one("DG-AWS-010", objectLine(vpc, line), "the API endpoint is public to 0.0.0.0/0", "Set EndpointPublicAccess: false and reach the API through the VPC, or limit PublicAccessCidrs to your own addresses.")
		}
	}
	return findings
}

func cfnIngress(file string, line int, where string, rule map[string]any) []Finding {
	cidrs := append(stringsOf(rule["CidrIp"]), stringsOf(rule["CidrIpv6"])...)
	m := &tfModule{plan: true}
	return m.openPorts(rule, file, line, where, rule["IpProtocol"], rule["FromPort"], rule["ToPort"], cidrs, "DG-AWS-003", "DG-AWS-004")
}
