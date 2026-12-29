package gate_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
	"github.com/openpqc/openpqc/internal/gate"
)

func TestWebhookCryptographicDSSEVerification(t *testing.T) {
	dir := t.TempDir()
	kp, err := evidence.GenerateKeyPair(dir, "k8s", "cluster trust root")
	if err != nil {
		t.Fatal(err)
	}
	cbomPath := filepath.Join(dir, "cbom.json")
	polPath := filepath.Join(dir, "policy.json")
	_ = contracts.WriteJSONFile(cbomPath, contracts.CBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1})
	_ = contracts.WriteJSONFile(polPath, contracts.PolicyOutput{PolicyVersion: "2026.1", Profile: "nist-ir-8547", Decision: "pass", Timestamp: contracts.NowRFC3339()})

	env, _, err := evidence.Sign(evidence.SignRequest{
		ArtifactName: "api-deploy", CBOMPath: cbomPath, PolicyPath: polPath, PrivateKeyPath: kp.PrivateKeyPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	envJSON, _ := json.Marshal(env)
	envB64 := base64.StdEncoding.EncodeToString(envJSON)

	mux := gate.NewWebhookMuxWithTrustRoots("nist-ir-8547", []string{kp.TrustRootPath})

	// Missing DSSE envelope annotation must fail closed.
	rec1 := httptest.NewRecorder()
	body1 := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u1","object":{"metadata":{"annotations":{"openpqc.dev/decision":"pass","openpqc.dev/evidence-verified":"true"}}}}}`
	mux.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString(body1)))
	if !strings.Contains(rec1.Body.String(), `"allowed":false`) {
		t.Fatalf("expected denied when openpqc.dev/envelope missing: %s", rec1.Body.String())
	}

	// Valid signed DSSE envelope annotation must succeed.
	rec2 := httptest.NewRecorder()
	body2 := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u2","object":{"metadata":{"annotations":{"openpqc.dev/envelope":"` + envB64 + `"}}}}}`
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString(body2)))
	if !strings.Contains(rec2.Body.String(), `"allowed":true`) {
		t.Fatalf("expected allowed with valid signed DSSE envelope: %s", rec2.Body.String())
	}
}
