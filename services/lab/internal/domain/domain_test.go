package domain

import (
	"errors"
	"testing"
)

func codes(err error) map[string]string {
	out := map[string]string{}
	var v *ValidationError
	if errors.As(err, &v) {
		for _, e := range v.Errors {
			out[e.Field] = e.Code
		}
	}
	return out
}

func TestValidateEnvironment(t *testing.T) {
	in := EnvironmentInput{Name: "probe-1", ProjectID: "01900000-0000-7000-8000-000000000001"}
	if err := ValidateEnvironment(&in); err != nil || in.TTLSeconds != DefaultTTL || in.Profile != "isolated-vm" {
		t.Fatalf("%+v %v", in, err)
	}
	bad := EnvironmentInput{Name: "X", ProjectID: "nope", Profile: "kali", TTLSeconds: 30}
	got := codes(ValidateEnvironment(&bad))
	for _, f := range []string{"name", "project_id", "profile", "ttl_seconds"} {
		if got[f] == "" {
			t.Errorf("no error for %s", f)
		}
	}
	long := EnvironmentInput{Name: "long-one", ProjectID: in.ProjectID, TTLSeconds: 25 * 3600}
	if codes(ValidateEnvironment(&long))["ttl_seconds"] != "range" {
		t.Error("TTL is capped at 24 h")
	}
}

func TestExperimentsAndFindings(t *testing.T) {
	ok := ExperimentInput{Title: "Canary vs vt-01", TargetID: "vt-01-stack", Technique: "mitigation-test",
		Hypothesis: "A stack canary stops the overflow before return.", Method: "Run the hardened build with the trigger input."}
	if err := ValidateExperiment(ok); err != nil {
		t.Fatal(err)
	}
	if codes(ValidateExperiment(ExperimentInput{Title: "x", Technique: "exploit"}))["technique"] != "enum" {
		t.Error("techniques are an allowlist")
	}
	empty := ""
	if codes(ValidateExperimentUpdate(ExperimentUpdate{Status: ExperimentConcluded, Result: &empty}))["result"] != "required" {
		t.Error("a concluded experiment states its result")
	}

	f := FindingInput{Title: "Stack overflow in parser", CWE: "CWE-121", Severity: "high", Description: "strcpy into a 32-byte field."}
	if err := ValidateFinding(f); err != nil {
		t.Fatal(err)
	}
	f.CWE, f.CVSSVector = "121", "CVSS:3.1/AV:N"
	got := codes(ValidateFinding(f))
	if got["cwe"] != "format" || got["cvss_vector"] != "format" {
		t.Errorf("%v", got)
	}
	cur := Finding{Status: FindingOpen}
	if codes(ValidateFindingUpdate(FindingUpdate{Status: FindingVerified}, cur))["status"] != "transition" {
		t.Error("findings cannot skip mitigated")
	}
	if codes(ValidateFindingUpdate(FindingUpdate{Status: FindingMitigated}, cur))["mitigation"] != "required" {
		t.Error("mitigated needs a mitigation")
	}
	cur = Finding{Status: FindingMitigated, Mitigation: "Bounded copy with a length check."}
	if err := ValidateFindingUpdate(FindingUpdate{Status: FindingVerified, Verification: "lab/targets vt-01 exploit-check passes"}, cur); err != nil {
		t.Fatal(err)
	}
}
