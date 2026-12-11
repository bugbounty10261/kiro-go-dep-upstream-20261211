package depupstream

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunListUsesOneExactMachineRequestAndRedactsOutput(t *testing.T) {
	const token = "owned-test-token-not-a-real-secret"
	const requestID = "owned-request-id-1"
	const responseSecret = "unrelated-document-name-content-id"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.Method != http.MethodPost {
			t.Fatalf("unexpected method %q", request.Method)
		}
		if request.URL.Path != "/service/KiroWebBearerService/operation/ListSteeringDocuments" {
			t.Fatalf("unexpected path %q", request.URL.Path)
		}
		if request.Header.Get("Authorization") != "Bearer "+token ||
			request.Header.Get("TokenType") != "KIRO_MACHINE_TOKEN" ||
			request.Header.Get("Content-Type") != "application/cbor" ||
			request.Header.Get("Accept") != "application/cbor" ||
			request.Header.Get("Smithy-Protocol") != "rpc-v2-cbor" {
			t.Fatal("unexpected machine RPC headers")
		}
		body, err := io.ReadAll(request.Body)
		if err != nil || !bytes.Equal(body, []byte{0xa0}) {
			t.Fatalf("unexpected CBOR body %x, %v", body, err)
		}
		writer.Header().Set("x-amzn-requestid", requestID)
		writer.Header().Set("Content-Type", "application/cbor")
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte(responseSecret))
	}))
	defer server.Close()

	output, ok := runWithToken(t, server, token, 2*time.Second)
	if !ok || calls.Load() != 1 {
		t.Fatalf("control failed or sent wrong request count: calls=%d output=%s", calls.Load(), output)
	}
	for _, expected := range []string{
		"go_dependency_init=true",
		"token_file_readable=true",
		"token_file_valid=true",
		"list_request_sent=true",
		"list_http_status_200=true",
		"list_request_id_present=true",
		"control_complete=true",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("missing %q in output", expected)
		}
	}
	assertRedacted(t, output, token, requestID, responseSecret, server.URL)
}

func TestInvalidTokenStopsBeforeRequest(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	output, ok := runWithToken(t, server, "invalid\ntoken", time.Second)
	if ok || calls.Load() != 0 {
		t.Fatalf("invalid token reached service: calls=%d output=%s", calls.Load(), output)
	}
	if !strings.Contains(output, "token_file_valid=false") || !strings.Contains(output, "control_complete=false") {
		t.Fatalf("unexpected failure output: %s", output)
	}
	assertRedacted(t, output, "invalid", server.URL)
}

func TestNon200AndBodyAreBoundedAndRedacted(t *testing.T) {
	const bodySecret = "private-steering-body"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		writer.Header().Set("x-amzn-requestid", "request-non-200")
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write([]byte(bodySecret))
	}))
	defer server.Close()

	output, ok := runWithToken(t, server, "owned-token", time.Second)
	if ok || calls.Load() != 1 {
		t.Fatalf("unexpected non-200 result: calls=%d output=%s", calls.Load(), output)
	}
	if !strings.Contains(output, "list_request_sent=true") || !strings.Contains(output, "list_http_status_200=false") {
		t.Fatalf("missing status-only evidence: %s", output)
	}
	assertRedacted(t, output, bodySecret, "request-non-200", server.URL)
}

func TestTimeoutIsBoundedAndDoesNotRetry(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		time.Sleep(80 * time.Millisecond)
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	started := time.Now()
	output, ok := runWithToken(t, server, "owned-token", 15*time.Millisecond)
	if ok || calls.Load() != 1 || time.Since(started) > time.Second {
		t.Fatalf("timeout was not bounded: calls=%d output=%s", calls.Load(), output)
	}
	assertRedacted(t, output, server.URL)
}

func TestWorkspaceGateAndEvidenceMode(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if eligibleWorkspace(missing) {
		t.Fatal("missing workspace passed gate")
	}
	filePath := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if eligibleWorkspace(filePath) {
		t.Fatal("ordinary file passed workspace gate")
	}
	directory := t.TempDir()
	if !eligibleWorkspace(directory) {
		t.Fatal("directory failed workspace gate")
	}
	evidencePath := filepath.Join(directory, "evidence.txt")
	file, err := openEvidence(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	info, err := os.Stat(evidencePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected evidence mode: %v, %v", info.Mode().Perm(), err)
	}
	if _, err := openEvidence(evidencePath); err == nil {
		t.Fatal("evidence file was overwritten")
	}
}

func TestLoadEndpointRejectsUnownedDestinations(t *testing.T) {
	for _, value := range []string{
		"http://service.kiro.dev/base",
		"https://example.com/base",
		"https://service.kiro.dev/base?query=1",
		"https://user@service.kiro.dev/base",
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(`{"cloudConfigEndpoint":"`+value+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if endpoint, ok := loadEndpoint(path); ok || endpoint != "" {
			t.Fatalf("accepted endpoint %q", value)
		}
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"cloudConfigEndpoint":"https://config.us-east-1.kiro.dev/base"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if endpoint, ok := loadEndpoint(path); !ok || endpoint != "https://config.us-east-1.kiro.dev/base" {
		t.Fatalf("rejected owned endpoint: %q %v", endpoint, ok)
	}
}

func runWithToken(t *testing.T, server *httptest.Server, token string, timeout time.Duration) (string, bool) {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	ok := runList(controlConfig{
		endpoint:       server.URL,
		tokenFile:      tokenFile,
		client:         server.Client(),
		requestTimeout: timeout,
	}, &output, true)
	return output.String(), ok
}

func assertRedacted(t *testing.T, output string, values ...string) {
	t.Helper()
	for _, value := range values {
		if value != "" && strings.Contains(output, value) {
			t.Fatalf("sensitive or verbose value leaked in output")
		}
	}
}
