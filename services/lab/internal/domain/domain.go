// Package domain holds pf-labd's resource model: lab environments and
// their lifecycle, experiments and findings, and the validation of what
// researchers submit.
package domain

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/commonvtake/parallelf/services/lab/internal/isolation"
)

// Errors the API maps to problems.
var (
	ErrNotFound      = errors.New("not found")
	ErrInvalidState  = errors.New("invalid state for this operation")
	ErrSensorDown    = errors.New("lab sensor unhealthy")
	ErrNoFreeNetwork = errors.New("no free lab network range")
)

// Environment states. An environment becomes READY only after its
// isolation has been verified; any failure tears it down.
const (
	EnvRequested    = "REQUESTED"
	EnvProvisioning = "PROVISIONING"
	EnvVerifying    = "VERIFYING"
	EnvReady        = "READY"
	EnvDestroying   = "DESTROYING"
	EnvDestroyed    = "DESTROYED"
	EnvFailed       = "FAILED"
)

// Active reports whether an environment still holds Cloud resources or
// may soon.
func Active(state string) bool {
	return state != EnvDestroyed && state != EnvFailed
}

// Actor performs an audited change.
type Actor struct {
	Type      string
	ID        string
	Name      string
	RequestID string
}

// Label is how an actor appears in records.
func (a Actor) Label() string {
	if a.Name != "" {
		return a.Name
	}
	return a.ID
}

// Workload is a Cloud workload belonging to an environment.
type Workload struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Role  string `json:"role"` // probe
	IP    string `json:"ip"`
	State string `json:"state"`
}

// Isolation is the verdict of an environment's isolation check.
type Isolation struct {
	Status     string            `json:"status"` // pending, passed, failed
	Checks     []isolation.Check `json:"checks"`
	VerifiedAt *time.Time        `json:"verified_at,omitempty"`
	Alerts     []string          `json:"alerts,omitempty"` // NetGuard alerts the probe raised
}

// Environment is a set of VMs on one lab network.
type Environment struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	ProjectID     string `json:"project_id"`
	Profile       string `json:"profile"`
	State         string `json:"state"`
	StatusMessage string `json:"status_message"`
	// Failure is why the environment ended early; it ends FAILED once torn down.
	Failure    string     `json:"failure,omitempty"`
	TTLSeconds int        `json:"ttl_seconds"`
	ExpiresAt  time.Time  `json:"expires_at"`
	NetworkID  string     `json:"network_id,omitempty"`
	CIDR       string     `json:"cidr,omitempty"`
	Workloads  []Workload `json:"workloads"`
	Isolation  Isolation  `json:"isolation"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	StateSince time.Time  `json:"state_since"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
}

// Profiles available in this phase.
var Profiles = []string{"isolated-vm"}

// EnvironmentInput starts an environment.
type EnvironmentInput struct {
	Name       string `json:"name"`
	ProjectID  string `json:"project_id"`
	Profile    string `json:"profile"`
	TTLSeconds int    `json:"ttl_seconds"`
}

// TTL bounds (the Cloud backstop is 24 h).
const (
	MinTTL     = 120
	DefaultTTL = 4 * 3600
	MaxTTL     = 24 * 3600
)

var (
	namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`)
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	cwePattern  = regexp.MustCompile(`^CWE-[0-9]{1,4}$`)
	cvssPattern = regexp.MustCompile(`^CVSS:4\.0(/[A-Z]{1,3}:[A-Z]{1,2}){11,}$`)
)

// FieldError describes one invalid field.
type FieldError struct{ Field, Code, Message string }

// ValidationError carries field errors.
type ValidationError struct{ Errors []FieldError }

func (e *ValidationError) Error() string {
	if len(e.Errors) == 0 {
		return "invalid request"
	}
	return e.Errors[0].Field + ": " + e.Errors[0].Message
}

func (e *ValidationError) add(f, c, m string) { e.Errors = append(e.Errors, FieldError{f, c, m}) }

func (e *ValidationError) orNil() error {
	if len(e.Errors) == 0 {
		return nil
	}
	return e
}

// ValidateEnvironment normalises and checks a new environment.
func ValidateEnvironment(in *EnvironmentInput) error {
	v := &ValidationError{}
	in.Name = strings.TrimSpace(in.Name)
	if !namePattern.MatchString(in.Name) {
		v.add("name", "format", "3-24 characters: lower-case letters, digits and hyphens; starts with a letter.")
	}
	if !uuidPattern.MatchString(in.ProjectID) {
		v.add("project_id", "format", "A project id.")
	}
	if in.Profile == "" {
		in.Profile = Profiles[0]
	}
	if !slices.Contains(Profiles, in.Profile) {
		v.add("profile", "enum", "One of: "+strings.Join(Profiles, ", ")+".")
	}
	if in.TTLSeconds == 0 {
		in.TTLSeconds = DefaultTTL
	}
	if in.TTLSeconds < MinTTL || in.TTLSeconds > MaxTTL {
		v.add("ttl_seconds", "range", "Between 120 seconds and 24 hours.")
	}
	return v.orNil()
}

// Experiment statuses.
const (
	ExperimentOpen      = "open"
	ExperimentConcluded = "concluded"
)

// Technique categories (what kind of work, never how to attack something).
var Techniques = []string{"static-analysis", "dynamic-analysis", "fuzzing", "sanitizer-run", "mitigation-test",
	"server-validation", "network-observation", "isolation-test"}

// Experiment records hypothesis → method → observation → result.
type Experiment struct {
	ID            string    `json:"id"`
	Title         string    `json:"title"`
	EnvironmentID string    `json:"environment_id,omitempty"`
	TargetID      string    `json:"target_id,omitempty"`
	TargetSHA256  string    `json:"target_sha256,omitempty"`
	Technique     string    `json:"technique"`
	Hypothesis    string    `json:"hypothesis"`
	Method        string    `json:"method"`
	Observations  string    `json:"observations"`
	Result        string    `json:"result"`
	Status        string    `json:"status"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	FindingCount  int       `json:"finding_count"`
}

// ExperimentInput starts an experiment.
type ExperimentInput struct {
	Title         string `json:"title"`
	EnvironmentID string `json:"environment_id"`
	TargetID      string `json:"target_id"`
	Technique     string `json:"technique"`
	Hypothesis    string `json:"hypothesis"`
	Method        string `json:"method"`
}

// ExperimentUpdate records observations or concludes an experiment.
type ExperimentUpdate struct {
	Observations *string `json:"observations,omitempty"`
	Result       *string `json:"result,omitempty"`
	Status       string  `json:"status,omitempty"`
}

func text(v *ValidationError, field, s string, minLen, maxLen int) {
	n := utf8.RuneCountInString(strings.TrimSpace(s))
	if n < minLen || n > maxLen {
		if minLen == 0 {
			v.add(field, "length", "At most "+itoa(maxLen)+" characters.")
		} else {
			v.add(field, "length", itoa(minLen)+" to "+itoa(maxLen)+" characters.")
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// ValidateExperiment checks a new experiment.
func ValidateExperiment(in ExperimentInput) error {
	v := &ValidationError{}
	text(v, "title", in.Title, 3, 200)
	text(v, "hypothesis", in.Hypothesis, 10, 5000)
	text(v, "method", in.Method, 10, 10000)
	if !slices.Contains(Techniques, in.Technique) {
		v.add("technique", "enum", "One of: "+strings.Join(Techniques, ", ")+".")
	}
	if in.EnvironmentID != "" && !uuidPattern.MatchString(in.EnvironmentID) {
		v.add("environment_id", "format", "An environment id.")
	}
	if in.TargetID == "" && in.EnvironmentID == "" {
		v.add("target_id", "required", "Name the target or the environment the experiment uses.")
	}
	return v.orNil()
}

// ValidateExperimentUpdate checks an update.
func ValidateExperimentUpdate(u ExperimentUpdate) error {
	v := &ValidationError{}
	if u.Observations != nil {
		text(v, "observations", *u.Observations, 0, 20000)
	}
	if u.Result != nil {
		text(v, "result", *u.Result, 0, 10000)
	}
	if u.Status != "" && u.Status != ExperimentConcluded {
		v.add("status", "enum", "Only concluded.")
	}
	if u.Status == ExperimentConcluded && (u.Result == nil || strings.TrimSpace(*u.Result) == "") {
		v.add("result", "required", "A concluded experiment states its result.")
	}
	if u.Observations == nil && u.Result == nil && u.Status == "" {
		v.add("observations", "required", "Nothing to change.")
	}
	return v.orNil()
}

// Finding statuses: open → mitigated → verified.
const (
	FindingOpen      = "open"
	FindingMitigated = "mitigated"
	FindingVerified  = "verified"
)

// Severities.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// Finding is the lesson an experiment produced.
type Finding struct {
	ID           string    `json:"id"`
	ExperimentID string    `json:"experiment_id"`
	Title        string    `json:"title"`
	CWE          string    `json:"cwe,omitempty"`
	Severity     string    `json:"severity"`
	CVSSVector   string    `json:"cvss_vector,omitempty"`
	Description  string    `json:"description"`
	Mitigation   string    `json:"mitigation"`
	Verification string    `json:"verification"`
	Status       string    `json:"status"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// FindingInput records a finding.
type FindingInput struct {
	Title       string `json:"title"`
	CWE         string `json:"cwe"`
	Severity    string `json:"severity"`
	CVSSVector  string `json:"cvss_vector"`
	Description string `json:"description"`
	Mitigation  string `json:"mitigation"`
}

// FindingUpdate moves a finding forward.
type FindingUpdate struct {
	Status       string `json:"status"`
	Mitigation   string `json:"mitigation"`
	Verification string `json:"verification"`
}

// ValidateFinding checks a new finding.
func ValidateFinding(in FindingInput) error {
	v := &ValidationError{}
	text(v, "title", in.Title, 3, 200)
	text(v, "description", in.Description, 10, 10000)
	text(v, "mitigation", in.Mitigation, 0, 5000)
	if in.CWE != "" && !cwePattern.MatchString(in.CWE) {
		v.add("cwe", "format", "Like CWE-121.")
	}
	if !slices.Contains(Severities, in.Severity) {
		v.add("severity", "enum", "One of info, low, medium, high or critical.")
	}
	if in.CVSSVector != "" && !cvssPattern.MatchString(in.CVSSVector) {
		v.add("cvss_vector", "format", "A CVSS v4.0 base vector, e.g. CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N.")
	}
	return v.orNil()
}

// CanAdvanceFinding reports whether a finding may move from one status to
// another; it only moves forward.
func CanAdvanceFinding(from, to string) bool {
	return (from == FindingOpen && to == FindingMitigated) || (from == FindingMitigated && to == FindingVerified)
}

// ValidateFindingUpdate checks an update. Mitigated needs the mitigation;
// verified needs how it was verified (a test, a commit, a detection).
func ValidateFindingUpdate(u FindingUpdate, current Finding) error {
	v := &ValidationError{}
	if !CanAdvanceFinding(current.Status, u.Status) {
		v.add("status", "transition", "A finding moves open → mitigated → verified.")
	}
	mitigation := strings.TrimSpace(u.Mitigation)
	if mitigation == "" {
		mitigation = strings.TrimSpace(current.Mitigation)
	}
	if u.Status == FindingMitigated && utf8.RuneCountInString(mitigation) < 10 {
		v.add("mitigation", "required", "Describe the mitigation (at least 10 characters).")
	}
	if u.Status == FindingVerified && utf8.RuneCountInString(strings.TrimSpace(u.Verification)) < 10 {
		v.add("verification", "required", "Say how the fix was verified: a test, a commit or a detection (at least 10 characters).")
	}
	text(v, "mitigation", u.Mitigation, 0, 5000)
	text(v, "verification", u.Verification, 0, 5000)
	return v.orNil()
}
