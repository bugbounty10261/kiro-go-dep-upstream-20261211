package depupstream

import (
	"strings"
	"testing"
)

func TestValidStatusStrictSimulationShape(t *testing.T) {
	vector := strings.TrimSuffix(strings.Repeat("implicitDeny,", 12), ",")
	for name, value := range map[string]string{
		"fixed vector":                vector,
		"bounded failure":             "denied",
		"conditional simulation skip": "skipped_simulation_denied",
	} {
		if !validStatus("simulateCrossService", value) {
			t.Fatalf("%s rejected: %q", name, value)
		}
	}
	for name, value := range map[string]string{
		"bare success": "allowed",
		"missing":      "missing",
		"short vector": "allowed,implicitDeny",
		"arbitrary":    "arn:aws:iam::123456789012:role/example",
	} {
		if validStatus("simulateCrossService", value) {
			t.Fatalf("%s accepted: %q", name, value)
		}
	}
}

func TestValidStatusFieldSpecificCategories(t *testing.T) {
	accepted := map[string]string{
		"iamRuntimeCredential":   "available",
		"iamStsIdentity":         "assumed_role",
		"iamListAttached":        "allowed",
		"simulateAssumeUploader": "skipped_no_exact_role",
		"simulateOwnS3":          "skipped_no_exact_prefix",
		"simulateOwnEc2":         "skipped_no_exact_instance",
		"simulateOwnSsm":         "skipped_no_exact_target",
		"simulateEcr":            "skipped_no_exact_repo",
	}
	for field, value := range accepted {
		if !validStatus(field, value) {
			t.Fatalf("expected %s=%s to pass", field, value)
		}
	}
	if validStatus("iamRuntimeCredential", "allowed") {
		t.Fatal("runtime credential accepted unrelated status")
	}
	if validStatus("simulateOwnS3", "skipped_no_exact_repo") {
		t.Fatal("S3 field accepted ECR-specific skip")
	}
}
