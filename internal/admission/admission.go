// Package admission is the cluster agent's Kubernetes validating webhook. It
// checks each workload and role as it is created or changed, with the
// manifest rules, and the images it runs against what the server already
// knows about them. In warn mode it always allows the object and answers
// with warnings, which kubectl and other clients show. In block mode
// (1.47.0 and later) it refuses an object whose findings reach the block
// severity, or whose image has vulnerabilities known to be exploited, and
// warns about the rest. It answers from what it holds, without reading
// images or asking the server, so an answer takes milliseconds.
package admission

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"deaconguard/internal/iac"
)

// maxWarnings bounds the warnings of one answer; maxWarningLength keeps each
// within what the API server passes on; maxMessage bounds a refusal's
// message, which kubectl prints whole.
const (
	maxWarnings      = 10
	maxWarningLength = 240
	maxMessage       = 1500
	maxReasons       = 8
	maxRequestBytes  = 3 << 20
)

// The modes. Off has no webhook at all: the chart doesn't register one.
const (
	ModeWarn  = "warn"
	ModeBlock = "block"
)

// Outcomes of a decision.
const (
	OutcomeWarned = "warned"
	OutcomeDenied = "denied"
)

var severityRank = map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

// Verdict is what the server knows about an image: how many of its
// vulnerabilities are known to be exploited, and the most urgent of them.
type Verdict struct {
	Exploited int      `json:"exploited"`
	Urgent    []string `json:"urgent,omitempty"`
}

// Images looks up what is known about an image reference, as written in the
// object. A reference the server hasn't checked yet isn't found: it is
// allowed, and the lookup asks the server to check it.
type Images interface {
	Lookup(reference string) (Verdict, bool)
}

// Decision is one answer that warned or refused, for the server to keep.
type Decision struct {
	At        time.Time `json:"at"`
	Mode      string    `json:"mode"`
	Outcome   string    `json:"outcome"`
	Operation string    `json:"operation,omitempty"`
	Kind      string    `json:"kind"`
	Namespace string    `json:"namespace,omitempty"`
	Name      string    `json:"name,omitempty"`
	User      string    `json:"user,omitempty"`
	// DryRun is a server-side test run, such as kubectl apply
	// --dry-run=server or the first step of a Flux apply.
	DryRun  bool     `json:"dry_run,omitempty"`
	Images  []string `json:"images,omitempty"`
	Reasons []string `json:"reasons"`
	// Repeats counts the same decision again since it was last kept.
	Repeats int `json:"repeats,omitempty"`
}

// Config sets how the webhook answers.
type Config struct {
	// Mode is ModeWarn or ModeBlock; anything else warns.
	Mode string
	// WarnSeverity is the least severity that warns, BlockSeverity the least
	// that refuses in block mode: critical, high, medium or low.
	WarnSeverity  string
	BlockSeverity string
	// BlockExploited refuses, in block mode, an image with vulnerabilities
	// known to be exploited; otherwise they warn.
	BlockExploited bool
	// Images answers what is known about each image; nil checks no images.
	Images Images
	// Record keeps each decision that warned or refused; nil keeps none.
	Record func(Decision)
	// Details is a link to where the cluster's decisions are shown, put in
	// each refusal; empty leaves it out.
	Details string
	Logf    func(format string, arguments ...any)
	now     func() time.Time
}

type review struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Request    *struct {
		UID       string `json:"uid"`
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Operation string `json:"operation"`
		DryRun    *bool  `json:"dryRun"`
		Kind      struct {
			Group   string `json:"group"`
			Version string `json:"version"`
			Kind    string `json:"kind"`
		} `json:"kind"`
		UserInfo struct {
			Username string `json:"username"`
		} `json:"userInfo"`
		Object json.RawMessage `json:"object"`
	} `json:"request"`
}

func rank(severity, fallback string) int {
	if r := severityRank[strings.ToUpper(strings.TrimSpace(severity))]; r > 0 {
		return r
	}
	return severityRank[fallback]
}

// Handler answers AdmissionReview requests for warn mode, with warnings for
// findings at or above minimum severity. It is New for ModeWarn.
func Handler(minimum string, logf func(format string, arguments ...any)) http.Handler {
	return New(Config{Mode: ModeWarn, WarnSeverity: minimum, Logf: logf})
}

// New answers AdmissionReview requests as config says.
func New(config Config) http.Handler {
	if config.now == nil {
		config.now = time.Now
	}
	block := config.Mode == ModeBlock
	warnAt := rank(config.WarnSeverity, "MEDIUM")
	blockAt := rank(config.BlockSeverity, "CRITICAL")
	mode := ModeWarn
	if block {
		mode = ModeBlock
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST an AdmissionReview", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var in review
		if err := json.Unmarshal(body, &in); err != nil || in.Request == nil {
			http.Error(w, "not an AdmissionReview", http.StatusBadRequest)
			return
		}
		request := in.Request
		object := Inspect(request.Object, request.Namespace)
		if object.Name == "" {
			object.Name = request.Name
		}
		if object.Kind == "" {
			object.Kind = request.Kind.Kind
		}
		var warnings, reasons []string
		for _, f := range object.Findings {
			severity := severityRank[strings.ToUpper(f.Severity)]
			line := fmt.Sprintf("%s %s: %s", f.Rule, strings.ToLower(f.Severity), f.Title)
			if block && severity >= blockAt {
				reasons = append(reasons, line+fixOf(f.Detail))
			} else if severity >= warnAt {
				warnings = append(warnings, "DeaconGuard "+line)
			}
		}
		if config.Images != nil {
			for _, image := range object.Images {
				verdict, found := config.Images.Lookup(image)
				if !found || verdict.Exploited == 0 {
					continue
				}
				line := exploitedLine(image, verdict)
				if block && config.BlockExploited {
					reasons = append(reasons, line+". Use a newer build of the image")
				} else {
					warnings = append(warnings, "DeaconGuard: "+line)
				}
			}
		}
		warnings = bound(warnings)
		response := map[string]any{"uid": request.UID, "allowed": len(reasons) == 0}
		if len(warnings) > 0 {
			response["warnings"] = warnings
		}
		title := strings.TrimPrefix(object.Kind+" "+qualified(object.Namespace, object.Name), " ")
		if len(reasons) > 0 {
			response["status"] = map[string]any{"code": http.StatusForbidden, "reason": "Forbidden",
				"message": refusal(title, reasons, config.Details)}
		}
		if (len(reasons) > 0 || len(warnings) > 0) && !object.Owned {
			outcome := OutcomeWarned
			kept := warnings
			if len(reasons) > 0 {
				outcome, kept = OutcomeDenied, reasons
			}
			if config.Logf != nil {
				verb := "warned about"
				if outcome == OutcomeDenied {
					verb = "refused"
				}
				config.Logf("Admission %s %s (%s)", verb, title, plural(len(kept), "reason", "reasons"))
			}
			if config.Record != nil {
				decision := Decision{At: config.now().UTC(), Mode: mode, Outcome: outcome, Operation: request.Operation,
					Kind: object.Kind, Namespace: object.Namespace, Name: object.Name, User: request.UserInfo.Username,
					DryRun: request.DryRun != nil && *request.DryRun, Images: object.Images}
				for _, reason := range kept {
					decision.Reasons = append(decision.Reasons, strings.TrimPrefix(strings.TrimPrefix(reason, "DeaconGuard: "), "DeaconGuard "))
				}
				if len(decision.Reasons) > maxReasons {
					decision.Reasons = append(decision.Reasons[:maxReasons], fmt.Sprintf("and %d more", len(decision.Reasons)-maxReasons))
				}
				config.Record(decision)
			}
		}
		apiVersion := in.APIVersion
		if apiVersion == "" {
			apiVersion = "admission.k8s.io/v1"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"apiVersion": apiVersion, "kind": "AdmissionReview", "response": response})
	})
}

func qualified(namespace, name string) string {
	if namespace == "" {
		return name
	}
	return namespace + "/" + name
}

func fixOf(detail string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return ""
	}
	// A rule's detail says why it matters, then how to fix it: both help
	// whoever was refused.
	return ". " + strings.TrimSuffix(detail, ".")
}

func exploitedLine(image string, verdict Verdict) string {
	line := fmt.Sprintf("image %s has %s known to be exploited", image, plural(verdict.Exploited, "vulnerability", "vulnerabilities"))
	if len(verdict.Urgent) > 0 {
		line += "; most urgent to fix: " + strings.Join(verdict.Urgent[:min(3, len(verdict.Urgent))], ", ")
	}
	return line
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// bound keeps at most maxWarnings, each at most maxWarningLength long.
func bound(warnings []string) []string {
	var out []string
	for index, warning := range warnings {
		if index == maxWarnings {
			out = append(out, fmt.Sprintf("DeaconGuard: and %d more", len(warnings)-maxWarnings))
			break
		}
		if len(warning) > maxWarningLength {
			warning = warning[:maxWarningLength-3] + "…"
		}
		out = append(out, warning)
	}
	return out
}

// refusal is the message kubectl, Helm, Argo CD and Flux show for a refused
// object: what DeaconGuard found, that the cluster's admins chose to block
// it, and where to read more.
func refusal(title string, reasons []string, details string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "DeaconGuard blocked %s:", title)
	for index, reason := range reasons {
		if index == maxReasons {
			fmt.Fprintf(&b, "\n- and %d more", len(reasons)-maxReasons)
			break
		}
		b.WriteString("\n- " + reason)
	}
	b.WriteString("\nYour cluster's admins set DeaconGuard to block these; ask them if you need an exception.")
	if details != "" {
		b.WriteString(" Details: " + details)
	}
	message := b.String()
	if len(message) > maxMessage {
		message = message[:maxMessage-3] + "…"
	}
	return message
}

// Object is what the webhook read of an object.
type Object struct {
	Kind      string
	Namespace string
	Name      string
	// Owned is a pod, ReplicaSet or Job that a controller made: it was
	// checked through the controller, so it is neither checked again nor
	// recorded.
	Owned    bool
	Images   []string
	Findings []iac.Finding
}

// Inspect reads an object's kind, name, images and manifest findings, most
// severe first.
func Inspect(object json.RawMessage, namespace string) Object {
	var node yaml.Node
	if len(object) == 0 || yaml.Unmarshal(object, &node) != nil || len(node.Content) == 0 {
		return Object{Namespace: namespace}
	}
	root := node.Content[0]
	var meta struct {
		Metadata struct {
			Name            string `json:"name"`
			GenerateName    string `json:"generateName"`
			Namespace       string `json:"namespace"`
			OwnerReferences []any  `json:"ownerReferences"`
		} `json:"metadata"`
		Kind string          `json:"kind"`
		Spec json.RawMessage `json:"spec"`
	}
	json.Unmarshal(object, &meta)
	out := Object{Kind: meta.Kind, Namespace: meta.Metadata.Namespace, Name: meta.Metadata.Name}
	if out.Name == "" {
		out.Name = meta.Metadata.GenerateName
	}
	if out.Namespace == "" {
		out.Namespace = namespace
	}
	// A controller's pods, ReplicaSets and Jobs were checked through it.
	if (meta.Kind == "Pod" || meta.Kind == "ReplicaSet" || meta.Kind == "Job") && len(meta.Metadata.OwnerReferences) > 0 {
		out.Owned = true
		return out
	}
	out.Images = imagesOf(meta.Kind, meta.Spec)
	// Objects being created may not carry their namespace yet.
	if meta.Metadata.Namespace == "" && namespace != "" {
		setNamespace(root, namespace)
	}
	out.Findings = iac.CheckObject("admission", root)
	slices.SortStableFunc(out.Findings, func(a, b iac.Finding) int {
		return severityRank[strings.ToUpper(b.Severity)] - severityRank[strings.ToUpper(a.Severity)]
	})
	return out
}

// Warnings checks one object and returns its findings at or above
// threshold as warnings, most severe first.
func Warnings(object json.RawMessage, namespace string, threshold int) []string {
	var warnings []string
	for _, f := range Inspect(object, namespace).Findings {
		if severityRank[strings.ToUpper(f.Severity)] >= threshold {
			warnings = append(warnings, fmt.Sprintf("DeaconGuard %s %s: %s", f.Rule, strings.ToLower(f.Severity), f.Title))
		}
	}
	return bound(warnings)
}

type podSpec struct {
	Containers          []struct{ Image string } `json:"containers"`
	InitContainers      []struct{ Image string } `json:"initContainers"`
	EphemeralContainers []struct{ Image string } `json:"ephemeralContainers"`
}

// imagesOf lists the images a workload's pods run, each once, in order.
func imagesOf(kind string, spec json.RawMessage) []string {
	var pod podSpec
	switch kind {
	case "Pod":
		json.Unmarshal(spec, &pod)
	case "CronJob":
		var cron struct {
			JobTemplate struct {
				Spec struct {
					Template struct {
						Spec podSpec `json:"spec"`
					} `json:"template"`
				} `json:"spec"`
			} `json:"jobTemplate"`
		}
		json.Unmarshal(spec, &cron)
		pod = cron.JobTemplate.Spec.Template.Spec
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "ReplicationController":
		var workload struct {
			Template struct {
				Spec podSpec `json:"spec"`
			} `json:"template"`
		}
		json.Unmarshal(spec, &workload)
		pod = workload.Template.Spec
	default:
		return nil
	}
	var images []string
	for _, list := range [][]struct{ Image string }{pod.InitContainers, pod.Containers, pod.EphemeralContainers} {
		for _, c := range list {
			if image := strings.TrimSpace(c.Image); image != "" && !slices.Contains(images, image) {
				images = append(images, image)
			}
		}
	}
	return images
}

func setNamespace(root *yaml.Node, namespace string) {
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value == "metadata" && root.Content[index+1].Kind == yaml.MappingNode {
			metadata := root.Content[index+1]
			metadata.Content = append(metadata.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "namespace"}, &yaml.Node{Kind: yaml.ScalarNode, Value: namespace})
			return
		}
	}
}
