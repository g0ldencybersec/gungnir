package utils

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"filippo.io/sunlight"
	"github.com/g0ldencybersec/gungnir/pkg/types"
	"github.com/google/certificate-transparency-go/loglist3"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/uuid"

	"github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/jsonclient"
)

var getByScheme = map[string]func(*url.URL) ([]byte, error){
	"http":  readHTTP,
	"https": readHTTP,
	"file": func(u *url.URL) ([]byte, error) {
		return os.ReadFile(u.Path)
	},
}

// logListHttpClient fetches the log list. It has a timeout so a stalled
// download can't hang startup or a refresh forever.
var logListHttpClient = &http.Client{Timeout: 30 * time.Second}

// readHTTP fetches and reads data from an HTTP-based URL.
func readHTTP(u *url.URL) ([]byte, error) {
	resp, err := logListHttpClient.Get(u.String())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func readURL(u *url.URL) ([]byte, error) {
	s := u.Scheme
	queryFn, ok := getByScheme[s]
	if !ok {
		return nil, fmt.Errorf("failed to identify suitable scheme for the URL %q", u.String())
	}
	return queryFn(u)
}

// createLogClient creates a CT log client from a public key and URL.
func createLogClient(key []byte, url string) (*client.LogClient, error) {
	pemPK := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: key,
	})
	opts := jsonclient.Options{PublicKey: string(pemPK), UserAgent: "gungnir-" + uuid.New().String()}
	c, err := client.New(url, &http.Client{
		Timeout: 27 * time.Second,
		Transport: &http.Transport{
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			MaxIdleConnsPerHost:   10,
			DisableKeepAlives:     false,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create JSON client: %v", err)
	}
	return c, nil
}

// FetchLogList downloads the raw log list JSON.
func FetchLogList(logListURL string) ([]byte, error) {
	u, err := url.Parse(logListURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URL: %v", err)
	}
	body, err := readURL(u)
	if err != nil {
		return nil, fmt.Errorf("failed to get log list data: %v", err)
	}
	return body, nil
}

func PopulateLogs(logListURL string) ([]types.CtLog, error) {
	body, err := FetchLogList(logListURL)
	if err != nil {
		return nil, err
	}
	return LogsFromJSON(body)
}

// LogsFromJSON builds clients for the RFC 6962 logs in a log list that can
// still receive new entries. Read-only, retired and rejected logs are left
// out: they are frozen or gone, so there is nothing new to read from them.
func LogsFromJSON(body []byte) ([]types.CtLog, error) {
	logList, err := loglist3.NewFromJSON(body)
	if err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %v", err)
	}
	usable := logList.SelectByStatus([]loglist3.LogStatus{loglist3.UsableLogStatus, loglist3.PendingLogStatus, loglist3.QualifiedLogStatus})
	var logs []types.CtLog
	for _, operator := range usable.Operators {
		for _, log := range operator.Logs {
			logID := base64.StdEncoding.EncodeToString(log.LogID)
			c, err := createLogClient(log.Key, log.URL)
			if err != nil {
				return nil, fmt.Errorf("failed to create log client: %v", err)
			}
			l := types.CtLog{
				Id:     logID,
				Name:   log.Description,
				Client: c,
			}
			logs = append(logs, l)
		}
	}
	return logs, nil
}

// NormalizeDomain lowercases a name and strips surrounding whitespace, a
// leading wildcard label and a trailing dot, so "*.Example.com." becomes
// "example.com".
func NormalizeDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimPrefix(domain, "*.")
	return strings.TrimSuffix(domain, ".")
}

// MatchRoot returns the root domain that domain is equal to or a subdomain
// of, if any.
func MatchRoot(domain string, rootDomains map[string]bool) (string, bool) {
	if domain == "" || len(rootDomains) == 0 {
		return "", false
	}
	for parent := domain; ; {
		if rootDomains[parent] {
			return parent, true
		}
		i := strings.IndexByte(parent, '.')
		if i < 0 {
			return "", false
		}
		parent = parent[i+1:]
	}
}

// Checks if a domain is a subdomain of any root domain in the given map
func IsSubdomain(domain string, rootDomains map[string]bool) bool {
	_, ok := MatchRoot(domain, rootDomains)
	return ok
}

// CertInfo builds the JSON output record for a certificate.
func CertInfo(cert *x509.Certificate) types.CertificateInfo {
	return types.CertificateInfo{
		CommonName:   cert.Subject.CommonName,
		Organization: cert.Subject.Organization,
		SAN:          cert.DNSNames,
		Domains:      append([]string{cert.Subject.CommonName}, cert.DNSNames...),
		Source:       "rfc6962",
	}
}

func JsonOutput(cert *x509.Certificate) {
	outputJson, _ := json.Marshal(CertInfo(cert))
	fmt.Println(string(outputJson))
}

// Static CT Log types for parsing the log list JSON
type StaticLogList struct {
	Operators []StaticOperator `json:"operators"`
}

type StaticOperator struct {
	Name      string           `json:"name"`
	Logs      []StaticLogEntry `json:"logs"`
	TiledLogs []StaticLogEntry `json:"tiled_logs"`
}

type StaticLogEntry struct {
	Description   string `json:"description"`
	LogID         string `json:"log_id"`
	MonitoringURL string `json:"monitoring_url"`
	SubmissionURL string `json:"submission_url"`
	URL           string `json:"url"`
	Key           string `json:"key"`
	// State has a single key naming the log's current state, e.g. "usable".
	State map[string]json.RawMessage `json:"state"`
}

// active reports whether the log can still receive new entries.
func (l StaticLogEntry) active() bool {
	for _, state := range []string{"readonly", "retired", "rejected"} {
		if _, ok := l.State[state]; ok {
			return false
		}
	}
	return true
}

// staticHttpClient is a shared HTTP client for static CT log operations
var staticHttpClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       30 * time.Second,
		DisableKeepAlives:     false,
		DisableCompression:    false,
		MaxConnsPerHost:       100,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

// PopulateStaticLogs parses the log list and returns static/tiled CT logs
func PopulateStaticLogs(logListURL string) ([]types.StaticCtLog, error) {
	body, err := FetchLogList(logListURL)
	if err != nil {
		return nil, err
	}
	return StaticLogsFromJSON(body)
}

// StaticLogsFromJSON builds clients for the static/tiled logs in a log list
// that can still receive new entries.
func StaticLogsFromJSON(body []byte) ([]types.StaticCtLog, error) {
	var logList StaticLogList
	if err := json.Unmarshal(body, &logList); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %v", err)
	}

	var logs []types.StaticCtLog
	for _, operator := range logList.Operators {
		for _, log := range operator.TiledLogs {
			// Skip logs without monitoring URL, and frozen or dead ones
			if log.MonitoringURL == "" || !log.active() {
				continue
			}

			client, err := sunlight.NewClient(&sunlight.ClientConfig{
				MonitoringPrefix: log.MonitoringURL,
				HTTPClient:       staticHttpClient,
				UserAgent:        "gungnir +https://github.com/g0ldencybersec/gungnir",
			})
			if err != nil {
				// Log error but continue with other logs
				fmt.Fprintf(os.Stderr, "Failed to create static log client for %s: %v\n", log.Description, err)
				continue
			}

			l := types.StaticCtLog{
				Id:            log.LogID,
				Name:          log.Description,
				MonitoringURL: log.MonitoringURL,
				Client:        client,
			}
			logs = append(logs, l)
		}
	}

	return logs, nil
}
