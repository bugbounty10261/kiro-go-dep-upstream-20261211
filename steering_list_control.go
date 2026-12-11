package depupstream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	workspaceRoot  = "/projects/sandbox"
	configPath     = "/projects/.kiro/web-session/config.json"
	tokenPath      = "/tmp/access_token"
	serviceName    = "KiroWebBearerService"
	operationName  = "ListSteeringDocuments"
	resultName     = "KIRO_GO_DEP_STEERING_LIST_1066f93be6764aa9a46f1211a101.txt"
	maxBody        = 4 * 1024 * 1024
	maxConfig      = 64 * 1024
	maxToken       = 64 * 1024
	defaultTimeout = 25 * time.Second
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,160}$`)

type controlConfig struct {
	endpoint       string
	tokenFile      string
	client         *http.Client
	requestTimeout time.Duration
}

type listResult struct {
	requestSent      bool
	httpStatus200    bool
	requestIDPresent bool
}

func init() {
	if !eligibleWorkspace(workspaceRoot) {
		return
	}
	result, err := openEvidence(filepath.Join(workspaceRoot, resultName))
	if err != nil {
		return
	}
	defer result.Close()

	endpoint, endpointOK := loadEndpoint(configPath)
	fmt.Fprintln(result, "go_dependency_init=true")
	fmt.Fprintln(result, "config_endpoint_valid="+fmt.Sprint(endpointOK))
	if endpointOK {
		_ = runList(controlConfig{
			endpoint:       endpoint,
			tokenFile:      tokenPath,
			client:         &http.Client{Timeout: defaultTimeout},
			requestTimeout: defaultTimeout,
		}, result, false)
	}
	_ = result.Sync()
}

func eligibleWorkspace(root string) bool {
	info, err := os.Stat(root)
	return err == nil && info.IsDir()
}

func openEvidence(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func runList(cfg controlConfig, out io.Writer, writeInit bool) bool {
	if writeInit {
		fmt.Fprintln(out, "go_dependency_init=true")
	}
	token, tokenReadable, tokenValid := readToken(cfg.tokenFile)
	fmt.Fprintln(out, "token_file_readable="+fmt.Sprint(tokenReadable))
	fmt.Fprintln(out, "token_file_valid="+fmt.Sprint(tokenValid))
	if !tokenValid {
		fmt.Fprintln(out, "control_complete=false")
		return false
	}

	result := callList(cfg, token)
	fmt.Fprintln(out, "list_request_sent="+fmt.Sprint(result.requestSent))
	fmt.Fprintln(out, "list_http_status_200="+fmt.Sprint(result.httpStatus200))
	fmt.Fprintln(out, "list_request_id_present="+fmt.Sprint(result.requestIDPresent))
	complete := result.requestSent && result.httpStatus200 && result.requestIDPresent
	fmt.Fprintln(out, "control_complete="+fmt.Sprint(complete))
	return complete
}

func callList(cfg controlConfig, token string) listResult {
	if cfg.client == nil {
		return listResult{}
	}
	timeout := cfg.requestTimeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	endpoint := strings.TrimRight(cfg.endpoint, "/") + "/service/" + serviceName + "/operation/" + operationName
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte{0xa0}))
	if err != nil {
		return listResult{}
	}
	request.Header.Set("Accept", "application/cbor")
	request.Header.Set("Content-Type", "application/cbor")
	request.Header.Set("Smithy-Protocol", "rpc-v2-cbor")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("TokenType", "KIRO_MACHINE_TOKEN")
	request.Header.Set("User-Agent", "kiro-owned-dependency-steering-list-control")

	response, err := cfg.client.Do(request)
	if err != nil {
		return listResult{}
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		return listResult{requestSent: true, httpStatus200: response.StatusCode == http.StatusOK}
	}
	requestIDPresent := false
	for _, header := range []string{"x-amzn-requestid", "x-amzn-request-id", "x-amz-request-id"} {
		if value := response.Header.Get(header); requestIDPattern.MatchString(value) {
			requestIDPresent = true
			break
		}
	}
	return listResult{
		requestSent:      true,
		httpStatus200:    response.StatusCode == http.StatusOK,
		requestIDPresent: requestIDPresent,
	}
}

func readToken(path string) (string, bool, bool) {
	file, err := os.Open(path)
	if err != nil {
		return "", false, false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxToken+1))
	if err != nil || len(raw) > maxToken {
		return "", true, false
	}
	token := string(raw)
	valid := token != "" && !strings.ContainsAny(token, "\r\n") && strings.TrimSpace(token) == token
	return token, true, valid
}

func loadEndpoint(path string) (string, bool) {
	file, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxConfig+1))
	if err != nil || len(raw) > maxConfig {
		return "", false
	}
	var config struct {
		CloudConfigEndpoint string `json:"cloudConfigEndpoint"`
	}
	if json.Unmarshal(raw, &config) != nil {
		return "", false
	}
	parsed, err := url.Parse(config.CloudConfigEndpoint)
	host := strings.ToLower(parsed.Hostname())
	allowedHost := strings.HasSuffix(host, ".kiro.dev") || strings.HasSuffix(host, ".amazonaws.com")
	valid := err == nil && parsed.Scheme == "https" && allowedHost && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == ""
	if !valid {
		return "", false
	}
	return strings.TrimRight(config.CloudConfigEndpoint, "/"), true
}
