package gate

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
)

type GateResult struct {
	ExitCode int    `json:"exitCode"`
	Status   string `json:"status"` // pass, fail, waived, target_unavailable
	Reason   string `json:"reason"`
	Profile  string `json:"profile"`
	Risk     float64 `json:"riskScore"`
}

// EvaluateGate enforces OpenPQC fail-closed exit code semantics (SPEC-003).
func EvaluateGate(out contracts.PolicyOutput, maxRisk float64, failOnWarning bool, failClosedTargets bool) GateResult {
	if failClosedTargets {
		for _, f := range out.Findings {
			if f.RuleID == "PROBE-UNREACHABLE" && !f.Waived {
				return GateResult{
					ExitCode: contracts.ExitTargetUnavail,
					Status:   "target_unavailable",
					Reason:   fmt.Sprintf("required target unavailable in fail-closed mode: %s", f.Location),
					Profile:  out.Profile,
					Risk:     out.RiskScore,
				}
			}
		}
	}
	if out.Summary.BlockingErrors > 0 {
		return GateResult{
			ExitCode: contracts.ExitPolicyViolation,
			Status:   "fail",
			Reason:   fmt.Sprintf("%d blocking policy violation(s) under %s", out.Summary.BlockingErrors, out.Profile),
			Profile:  out.Profile,
			Risk:     out.RiskScore,
		}
	}
	if failOnWarning && out.Summary.Warnings > 0 {
		return GateResult{
			ExitCode: contracts.ExitPolicyViolation,
			Status:   "fail",
			Reason:   fmt.Sprintf("%d warning(s) treated as violation under --fail-on-warning", out.Summary.Warnings),
			Profile:  out.Profile,
			Risk:     out.RiskScore,
		}
	}
	if maxRisk > 0 && out.RiskScore > maxRisk {
		return GateResult{
			ExitCode: contracts.ExitPolicyViolation,
			Status:   "fail",
			Reason:   fmt.Sprintf("risk score %.1f exceeds threshold %.1f", out.RiskScore, maxRisk),
			Profile:  out.Profile,
			Risk:     out.RiskScore,
		}
	}
	if out.Summary.WaivedCount > 0 {
		return GateResult{
			ExitCode: contracts.ExitPass,
			Status:   "waived",
			Reason:   fmt.Sprintf("pass with %d active documented waiver(s)", out.Summary.WaivedCount),
			Profile:  out.Profile,
			Risk:     out.RiskScore,
		}
	}
	return GateResult{
		ExitCode: contracts.ExitPass,
		Status:   "pass",
		Reason:   fmt.Sprintf("policy %s satisfied (risk score %.1f)", out.Profile, out.RiskScore),
		Profile:  out.Profile,
		Risk:     out.RiskScore,
	}
}

// GenerateMigrationPRPlan generates an approval-gated remediation PR markdown (never silently mutates prod crypto!).
func GenerateMigrationPRPlan(out contracts.PolicyOutput) string {
	var b strings.Builder
	b.WriteString("# Approval-Gated PQC Migration Proposal\n\n")
	b.WriteString(fmt.Sprintf("- **Profile:** `%s` (v%s)\n", out.Profile, out.PolicyVersion))
	b.WriteString(fmt.Sprintf("- **Decision:** `%s` | **Risk Score:** `%.1f / 100`\n", out.Decision, out.RiskScore))
	b.WriteString("- **Safety Guarantee:** No production cryptography is auto-modified without explicit human approval.\n\n")
	if len(out.MigrationPlan) == 0 {
		b.WriteString("No migration actions required.\n")
		return b.String()
	}
	b.WriteString("| Priority | Algorithm | Severity | Occurrences | Deadline | Recommended Action |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, s := range out.MigrationPlan {
		b.WriteString(fmt.Sprintf("| P%d | `%s` | %s | %d | %s | %s |\n", s.Priority, s.Algorithm, s.Severity, s.Count, s.Deadline, s.Action))
	}
	b.WriteString("\n## Approval Checklist\n")
	b.WriteString("- [ ] Security Lead reviewed hybrid/PQC parameter sets\n")
	b.WriteString("- [ ] Interop & downgrade tests passed in `pqcconform`\n")
	b.WriteString("- [ ] Fresh `pqcevidence` DSSE attestation attached\n")
	return b.String()
}

// AdmissionReviewHandler handles Kubernetes ValidatingAdmissionWebhook (AdmissionReview v1).
type admissionReview struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Request    *admissionReq    `json:"request,omitempty"`
	Response   *admissionResp   `json:"response,omitempty"`
}

type admissionReq struct {
	UID       string          `json:"uid"`
	Kind      struct{ Kind string `json:"kind"` } `json:"kind"`
	Namespace string          `json:"namespace"`
	Name      string          `json:"name"`
	Object    json.RawMessage `json:"object"`
}

type admissionResp struct {
	UID     string           `json:"uid"`
	Allowed bool             `json:"allowed"`
	Status  *admissionStatus `json:"status,omitempty"`
}

type admissionStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func NewWebhookMux(requiredProfile string) *http.ServeMux {
	return NewWebhookMuxWithTrustRoots(requiredProfile, nil)
}

// NewWebhookMuxWithTrustRoots creates a hardened Kubernetes ValidatingAdmissionWebhook mux.
// When trustRootPaths is non-empty, admission also verifies a base64 DSSE envelope in annotation `openpqc.dev/envelope`.
func NewWebhookMuxWithTrustRoots(requiredProfile string, trustRootPaths []string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/validate", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var rev admissionReview
		if err := json.NewDecoder(r.Body).Decode(&rev); err != nil || rev.Request == nil {
			http.Error(w, "invalid AdmissionReview", http.StatusBadRequest)
			return
		}
		var obj struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		}
		_ = json.Unmarshal(rev.Request.Object, &obj)
		ann := obj.Metadata.Annotations

		allowed := true
		msg := "OpenPQC admission passed"
		switch {
		case len(trustRootPaths) > 0:
			envB64 := ann["openpqc.dev/envelope"]
			if envB64 == "" {
				allowed = false
				msg = "OpenPQC fail-closed: trust-root verification enabled but annotation openpqc.dev/envelope is missing"
				break
			}
			envJSON, decErr := base64.StdEncoding.DecodeString(envB64)
			if decErr != nil {
				allowed = false
				msg = "OpenPQC denied: invalid base64 in annotation openpqc.dev/envelope"
				break
			}
			vr, stmt := evidence.VerifyRawEnvelopeWithTrustRoots(envJSON, trustRootPaths)
			if !vr.Valid {
				allowed = false
				msg = "OpenPQC denied: DSSE verification failed: " + strings.Join(vr.Errors, "; ")
				break
			}
			if stmt.Predicate.Decision == "fail" {
				allowed = false
				msg = fmt.Sprintf("OpenPQC denied: attested decision is fail (profile=%s)", stmt.Predicate.PolicyProfile)
				break
			}
			if requiredProfile != "" && !strings.EqualFold(stmt.Predicate.PolicyProfile, requiredProfile) {
				allowed = false
				msg = fmt.Sprintf("OpenPQC denied: attested profile %q does not match required %q", stmt.Predicate.PolicyProfile, requiredProfile)
				break
			}
			msg = fmt.Sprintf("OpenPQC admission verified (keyid=%s profile=%s decision=%s)", vr.KeyID, vr.Profile, vr.Decision)
		case ann["openpqc.dev/decision"] == "":
			allowed = false
			msg = "OpenPQC fail-closed: missing annotation openpqc.dev/decision (attach verified attestation)"
		case ann["openpqc.dev/decision"] == "fail":
			allowed = false
			msg = fmt.Sprintf("OpenPQC denied: policy decision is fail (profile=%s)", ann["openpqc.dev/profile"])
		case requiredProfile != "" && ann["openpqc.dev/profile"] != "" && !strings.EqualFold(ann["openpqc.dev/profile"], requiredProfile):
			allowed = false
			msg = fmt.Sprintf("OpenPQC denied: profile %q does not match required %q", ann["openpqc.dev/profile"], requiredProfile)
		case ann["openpqc.dev/evidence-verified"] != "true":
			allowed = false
			msg = "OpenPQC denied: annotation openpqc.dev/evidence-verified must be 'true'"
		}

		uid := rev.Request.UID
		rev.Request = nil
		rev.Response = &admissionResp{
			UID:     uid,
			Allowed: allowed,
			Status:  &admissionStatus{Code: http.StatusOK, Message: msg},
		}
		if !allowed {
			rev.Response.Status.Code = http.StatusForbidden
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rev)
	})
	return mux
}
