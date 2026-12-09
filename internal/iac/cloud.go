package iac

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Rules for cloud resources, read from Terraform and CloudFormation. They
// look for the mistakes that most often expose a cloud account: storage
// anyone can read, firewalls open to the internet, data stored unencrypted
// and permissions that allow everything.

const (
	awsSource   = "AWS"
	gcpSource   = "Google Cloud"
	azureSource = "Azure"
	anySource   = "Any cloud"
)

var cloudRules = []Rule{
	{ID: "DG-AWS-001", Severity: "HIGH", Title: "An S3 bucket is open to everyone", Source: awsSource},
	{ID: "DG-AWS-002", Severity: "MEDIUM", Title: "An S3 public access block is turned off", Source: awsSource},
	{ID: "DG-AWS-003", Severity: "HIGH", Title: "A security group opens SSH, RDP or every port to the internet", Source: awsSource},
	{ID: "DG-AWS-004", Severity: "HIGH", Title: "A security group opens a database port to the internet", Source: awsSource},
	{ID: "DG-AWS-005", Severity: "MEDIUM", Title: "Stored data isn't encrypted", Source: awsSource},
	{ID: "DG-AWS-006", Severity: "HIGH", Title: "An IAM policy allows every action on every resource", Source: awsSource},
	{ID: "DG-AWS-007", Severity: "MEDIUM", Title: "An IAM policy allows all of a service's actions on every resource", Source: awsSource},
	{ID: "DG-AWS-008", Severity: "HIGH", Title: "A database is reachable from the internet", Source: awsSource},
	{ID: "DG-AWS-009", Severity: "MEDIUM", Title: "An instance allows the old metadata service (IMDSv1)", Source: awsSource},
	{ID: "DG-AWS-010", Severity: "MEDIUM", Title: "An EKS cluster's API is open to the whole internet", Source: awsSource},
	{ID: "DG-AWS-011", Severity: "HIGH", Title: "Anyone can assume an IAM role", Source: awsSource},
	{ID: "DG-GCP-001", Severity: "HIGH", Title: "A firewall rule opens SSH, RDP, a database port or every port to the internet", Source: gcpSource},
	{ID: "DG-GCP-002", Severity: "HIGH", Title: "A Cloud Storage bucket is open to everyone", Source: gcpSource},
	{ID: "DG-GCP-003", Severity: "HIGH", Title: "A Cloud SQL instance accepts connections from the whole internet", Source: gcpSource},
	{ID: "DG-AZ-001", Severity: "HIGH", Title: "A network security rule opens SSH, RDP, a database port or every port to the internet", Source: azureSource},
	{ID: "DG-AZ-002", Severity: "HIGH", Title: "A storage container is open to everyone", Source: azureSource},
	{ID: "DG-AZ-003", Severity: "MEDIUM", Title: "A storage account accepts plain HTTP or old TLS", Source: azureSource},
	{ID: "DG-CLOUD-001", Severity: "HIGH", Title: "A password is written in the template", Source: anySource},
}

// adminPorts and databasePorts are the ports that must not be open to the
// whole internet.
var adminPorts = map[int]string{22: "SSH", 3389: "RDP"}

var databasePorts = map[int]string{
	1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 5984: "CouchDB",
	6379: "Redis", 9042: "Cassandra", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

// isInternet reports whether an address range is the whole internet.
func isInternet(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "0.0.0.0/0", "::/0", "*", "internet", "any", "0.0.0.0":
		return true
	}
	return false
}

// exposure says what an open port range exposes: the rule and words such as
// "port 22 (SSH)", or "" when it exposes nothing listed. all is every port.
func exposure(all bool, from, to int, adminRule, databaseRule string) (rule, what string) {
	if all || (from <= 0 && to >= 65535) {
		return adminRule, "every port"
	}
	if from > to {
		from, to = to, from
	}
	var admin, database []string
	for _, port := range sortedPorts(adminPorts) {
		if port >= from && port <= to {
			admin = append(admin, fmt.Sprintf("%d (%s)", port, adminPorts[port]))
		}
	}
	for _, port := range sortedPorts(databasePorts) {
		if port >= from && port <= to {
			database = append(database, fmt.Sprintf("%d (%s)", port, databasePorts[port]))
		}
	}
	span := fmt.Sprintf("ports %d-%d", from, to)
	if from == to {
		span = "port"
	}
	switch {
	case len(admin) > 0:
		list := append(admin, database...)
		if from == to {
			return adminRule, "port " + list[0]
		}
		return adminRule, span + ", with " + strings.Join(list, ", ")
	case len(database) > 0:
		if from == to {
			return databaseRule, "port " + database[0]
		}
		return databaseRule, span + ", with " + strings.Join(database, ", ")
	}
	return "", ""
}

func sortedPorts(ports map[int]string) []int {
	list := make([]int, 0, len(ports))
	for port := range ports {
		list = append(list, port)
	}
	sort.Ints(list)
	return list
}

// portRange reads "22", "1000-2000" or "*".
func portRange(value string) (from, to int, all, ok bool) {
	value = strings.TrimSpace(value)
	if value == "*" || value == "" {
		return 0, 65535, true, value == "*"
	}
	a, b, isRange := strings.Cut(value, "-")
	x, err1 := strconv.Atoi(strings.TrimSpace(a))
	y := x
	var err2 error
	if isRange {
		y, err2 = strconv.Atoi(strings.TrimSpace(b))
	}
	if err1 != nil || err2 != nil {
		return 0, 0, false, false
	}
	return x, y, false, true
}

// Values read from Terraform, a plan or CloudFormation.

// isUnknown reports whether a value is only known when the template is
// applied.
func isUnknown(v any) bool {
	switch v.(type) {
	case hclRef, hclUnknown, cfnRef:
		return true
	}
	return false
}

// stringOf gives a known string, or a number written as one.
func stringOf(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case int:
		return strconv.Itoa(t), true
	case bool:
		return strconv.FormatBool(t), true
	}
	return "", false
}

// numberOf gives a known number, or a string holding one.
func numberOf(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		if t != math.Trunc(t) {
			return 0, false
		}
		return int(t), true
	case int:
		return t, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		return n, err == nil
	}
	return 0, false
}

// boolOf gives a known true or false. Terraform and CloudFormation both take
// "true" and "false" as strings too.
func boolOf(v any) (value, known bool) {
	switch t := v.(type) {
	case bool:
		return t, true
	case string:
		switch strings.ToLower(t) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

// isTrue and isFalse are true only for a known value.
func knownTrue(v any) bool  { b, ok := boolOf(v); return ok && b }
func knownFalse(v any) bool { b, ok := boolOf(v); return ok && !b }

// strings of a value that is one string or a list of them; unknown items
// are left out.
func stringsOf(v any) []string {
	switch t := v.(type) {
	case []any:
		var out []string
		for _, item := range t {
			if s, ok := stringOf(item); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		if s, ok := stringOf(v); ok {
			return []string{s}
		}
	}
	return nil
}

// maps gives the objects in a list, or the object itself.
func maps(v any) []map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return []map[string]any{t}
	case []any:
		var out []map[string]any
		for _, item := range t {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

// lineOf is the line an object starts on, or fallback.
func objectLine(object map[string]any, fallback int) int {
	if line, ok := object[lineKey].(int); ok && line > 0 {
		return line
	}
	return fallback
}

// IAM policies.

// policyStatement is a policy statement's parts that rules read.
type policyStatement struct {
	effect     string
	actions    []string
	resources  []string
	public     bool // Principal is everyone
	conditions bool
}

// readPolicy reads a policy document from a map, a JSON string or a
// template with ${...} in it. ok is false when it can't be read.
func readPolicy(v any) (statements []policyStatement, ok bool) {
	var document map[string]any
	switch t := v.(type) {
	case map[string]any:
		document = t
	case string:
		if json.Unmarshal([]byte(t), &document) != nil {
			return nil, false
		}
	case hclUnknown:
		if t.Text == "" || json.Unmarshal([]byte(withPlaceholders(t.Text)), &document) != nil {
			return nil, false
		}
	default:
		return nil, false
	}
	for _, statement := range maps(fieldAny(document, "Statement")) {
		effect, _ := stringOf(fieldAny(statement, "Effect"))
		s := policyStatement{
			effect:     effect,
			actions:    stringsOf(fieldAny(statement, "Action")),
			resources:  stringsOf(fieldAny(statement, "Resource")),
			public:     principalIsEveryone(fieldAny(statement, "Principal")),
			conditions: !emptyValue(fieldAny(statement, "Condition")),
		}
		statements = append(statements, s)
	}
	return statements, true
}

// fieldAny reads a key whatever its case, as policies written in
// Terraform's jsonencode sometimes lower-case them.
func fieldAny(object map[string]any, key string) any {
	if v, ok := object[key]; ok {
		return v
	}
	for k, v := range object {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return nil
}

func emptyValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case map[string]any:
		for key := range t {
			if key != lineKey {
				return false
			}
		}
		return true
	case []any:
		return len(t) == 0
	}
	return false
}

func principalIsEveryone(v any) bool {
	if s, ok := v.(string); ok {
		return s == "*"
	}
	if m, ok := v.(map[string]any); ok {
		for key, value := range m {
			if key == lineKey {
				continue
			}
			for _, s := range stringsOf(value) {
				if s == "*" {
					return true
				}
			}
		}
	}
	return false
}

var serviceWildcard = regexp.MustCompile(`^[A-Za-z0-9-]+:\*$`)

// policyFindings checks an identity policy: Allow on every action and
// resource, or on all of a service's actions on every resource.
func policyFindings(statements []policyStatement, file string, line int, where string) []Finding {
	var everything bool
	var services []string
	for _, s := range statements {
		if !strings.EqualFold(s.effect, "Allow") || !contains(s.resources, "*") {
			continue
		}
		for _, action := range s.actions {
			if action == "*" || action == "*:*" {
				everything = true
			} else if serviceWildcard.MatchString(action) && !contains(services, action) {
				services = append(services, action)
			}
		}
	}
	if everything {
		return []Finding{finding("DG-AWS-006", file, line, where+": allows every action (\"*\") on every resource",
			"This is full administrator access. Name the actions and resources the role, user or group needs instead, and keep administrator access for a few people who sign in with MFA.")}
	}
	if len(services) > 0 {
		sort.Strings(services)
		return []Finding{finding("DG-AWS-007", file, line, fmt.Sprintf("%s: allows %s on every resource", where, strings.Join(services, ", ")),
			"A service's every action includes deleting data and changing who can reach it. Name the actions needed, and the resources (ARNs) they act on.")}
	}
	return nil
}

// publicPolicyFindings checks a resource policy, such as a bucket policy or
// a role's trust policy, for an Allow to everyone with no condition.
func publicPolicyFindings(statements []policyStatement, rule, file string, line int, where, detail string) []Finding {
	for _, s := range statements {
		if strings.EqualFold(s.effect, "Allow") && s.public && !s.conditions {
			return []Finding{finding(rule, file, line, where+": the policy allows everyone (Principal \"*\") with no condition", detail)}
		}
	}
	return nil
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// passwordAttributes are attributes that hold a password or a key.
var passwordAttributes = map[string]bool{
	"password": true, "master_password": true, "admin_password": true, "auth_token": true,
	"master_user_password": true, "root_password": true, "administrator_login_password": true,
	"MasterUserPassword": true, "Password": true, "AuthToken": true, "AdminPassword": true,
}

// isWrittenPassword reports whether a password value is written out, rather
// than read from a variable, a secret store or a generated value.
func isWrittenPassword(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != ""
}

const passwordDetail = "Anyone who can read the repository, or the state, can read it. Read it from a secret store (AWS Secrets Manager, SSM Parameter Store, Google Secret Manager, Azure Key Vault), let the service manage it (manage_master_user_password, ManageMasterUserPassword), or pass it in as a sensitive variable at run time, and change the password that was written here."
