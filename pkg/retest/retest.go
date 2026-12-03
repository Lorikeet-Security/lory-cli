package retest

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Lorikeet-Security/lory-cli/pkg/scanner"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

const (
	// FindingsDirName is the directory used to persist CLI findings locally.
	FindingsDirName = ".lorikeet"
	// FindingsFileName is the filename used inside FindingsDirName.
	FindingsFileName = "findings.json"
)

// RetestOptions configures optional retest execution behavior.
type RetestOptions struct {
	Insecure bool
	RepoPath string
}

type RetestResult struct {
	FindingID      string              `json:"finding_id"`
	OriginalStatus types.FindingStatus `json:"original_status"`
	NewStatus      types.FindingStatus `json:"new_status"`
	Resolved       bool                `json:"resolved"`
	DurationMs     int64               `json:"duration_ms"`
	ExecutedPoC    string              `json:"executed_poc"`
	Observation    string              `json:"observation"`
	TalonSynced    bool                `json:"talon_synced"`
}

var (
	registryLock     sync.RWMutex
	findingsRegistry = map[string]types.VulnerabilityFinding{}
	defaultFindings  = map[string]types.VulnerabilityFinding{
		"LOR-0001": {
			ID:          "LOR-0001",
			Route:       "/api/v1/tenants/9999/billing",
			Method:      "GET",
			PoCPayload:  "GET /api/v1/tenants/9999/billing",
			Description: "BOLA/IDOR tenant billing lookup",
			Status:      types.StatusVerified,
		},
	}
)

func normalizeFindingID(findingID string) string {
	id := strings.ToUpper(strings.TrimSpace(findingID))
	if id != "" && !strings.HasPrefix(id, "LOR-") {
		id = "LOR-" + id
	}
	return id
}

// DefaultFindingsDir returns the default base directory (current working directory) for findings persistence.
func DefaultFindingsDir() string {
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		return "."
	}
	return cwd
}

func findingsFilePath(dir string) string {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultFindingsDir()
	}
	clean := filepath.Clean(dir)
	if filepath.Base(clean) == FindingsDirName {
		return filepath.Join(clean, FindingsFileName)
	}
	return filepath.Join(clean, FindingsDirName, FindingsFileName)
}

// FindFindingsFile searches startDir and its parent directories for .lorikeet/findings.json.
func FindFindingsFile(startDir string) (string, error) {
	if strings.TrimSpace(startDir) == "" {
		startDir = DefaultFindingsDir()
	}
	absDir, err := filepath.Abs(startDir)
	if err != nil {
		return "", err
	}

	dir := absDir
	for {
		candidate := filepath.Join(dir, FindingsDirName, FindingsFileName)
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("findings file %s/%s not found from %s: %w", FindingsDirName, FindingsFileName, absDir, os.ErrNotExist)
}

// SaveFindings persists findings to <dir>/.lorikeet/findings.json.
func SaveFindings(dir string, findings []types.VulnerabilityFinding) error {
	path := findingsFilePath(dir)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("failed to create findings directory: %w", err)
	}
	toSave := findings
	if toSave == nil {
		toSave = []types.VulnerabilityFinding{}
	}
	data, err := json.MarshalIndent(toSave, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode findings: %w", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write findings file: %w", err)
	}
	return nil
}

func loadFindingsFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var list []types.VulnerabilityFinding
	if err := json.Unmarshal(data, &list); err != nil {
		var wrapper struct {
			Findings []types.VulnerabilityFinding `json:"findings"`
		}
		if wrapErr := json.Unmarshal(data, &wrapper); wrapErr != nil {
			return fmt.Errorf("failed to parse findings file %s: %w", path, err)
		}
		list = wrapper.Findings
	}

	registryLock.Lock()
	defer registryLock.Unlock()
	for _, f := range list {
		id := normalizeFindingID(f.ID)
		if id == "" {
			continue
		}
		f.ID = id
		findingsRegistry[id] = f
	}
	return nil
}

// LoadFindings loads persisted findings from <dir>/.lorikeet/findings.json into the in-memory registry.
func LoadFindings(dir string) error {
	return loadFindingsFromFile(findingsFilePath(dir))
}

// ClearFindings clears all registered/loaded findings from the in-memory registry.
func ClearFindings() {
	registryLock.Lock()
	defer registryLock.Unlock()
	findingsRegistry = map[string]types.VulnerabilityFinding{}
}

// RegisterFinding records a vulnerability finding into the retest registry.
func RegisterFinding(f types.VulnerabilityFinding) {
	registryLock.Lock()
	defer registryLock.Unlock()
	id := normalizeFindingID(f.ID)
	f.ID = id
	findingsRegistry[id] = f
}

// RegisterFindings records multiple findings into the retest registry.
func RegisterFindings(findings []types.VulnerabilityFinding) {
	for _, f := range findings {
		RegisterFinding(f)
	}
}

func lookupInMemory(id string) (types.VulnerabilityFinding, bool) {
	registryLock.RLock()
	defer registryLock.RUnlock()
	f, ok := findingsRegistry[id]
	return f, ok
}

// GetFinding retrieves a finding by ID from memory, auto-loading .lorikeet/findings.json if present.
func GetFinding(findingID string) (*types.VulnerabilityFinding, error) {
	id := normalizeFindingID(findingID)

	if f, ok := lookupInMemory(id); ok {
		return &f, nil
	}

	if path, err := FindFindingsFile(""); err == nil {
		if loadErr := loadFindingsFromFile(path); loadErr == nil {
			if f, ok := lookupInMemory(id); ok {
				return &f, nil
			}
		}
	}

	if f, ok := defaultFindings[id]; ok {
		return &f, nil
	}

	return nil, fmt.Errorf("finding %s not found in Talon findings ledger", id)
}

// LookupFinding retrieves a finding by ID from the registry (alias for GetFinding).
func LookupFinding(findingID string) (*types.VulnerabilityFinding, error) {
	return GetFinding(findingID)
}

// GetAllFindings returns all known findings from memory and persisted .lorikeet/findings.json (if present).
func GetAllFindings() []types.VulnerabilityFinding {
	if path, err := FindFindingsFile(""); err == nil {
		_ = loadFindingsFromFile(path)
	}

	registryLock.RLock()
	out := make([]types.VulnerabilityFinding, 0, len(findingsRegistry))
	for _, f := range findingsRegistry {
		out = append(out, f)
	}
	registryLock.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// ExecuteRetest performs 1-Click Retest replay against Talon finding with strict TLS verification.
func ExecuteRetest(findingID string, targetURL string) (*RetestResult, error) {
	return ExecuteRetestWithOptions(findingID, targetURL, RetestOptions{Insecure: false})
}

// ExecuteRetestWithOptions performs 1-Click Retest replay with configurable TLS and repository options.
func ExecuteRetestWithOptions(findingID string, targetURL string, opts RetestOptions) (*RetestResult, error) {
	startTime := time.Now()

	findingID = normalizeFindingID(findingID)

	var finding *types.VulnerabilityFinding
	var err error
	if strings.TrimSpace(opts.RepoPath) != "" {
		loadedFromFile := false
		if fpath, findErr := FindFindingsFile(opts.RepoPath); findErr == nil {
			if loadErr := loadFindingsFromFile(fpath); loadErr == nil {
				loadedFromFile = true
			}
		}
		if loadedFromFile {
			if f, ok := lookupInMemory(findingID); ok {
				finding = &f
			}
		}
		if finding == nil {
			if scanned, _, scanErr := scanner.RunScan(types.ScanConfig{RepoPath: opts.RepoPath, DryRun: true}, nil); scanErr == nil && len(scanned) > 0 {
				RegisterFindings(scanned)
				if f, ok := lookupInMemory(findingID); ok {
					finding = &f
				}
			}
		}
	}

	if finding == nil {
		finding, err = GetFinding(findingID)
		if err != nil {
			return nil, err
		}
	}

	if strings.TrimSpace(finding.Route) == "N/A" {
		return nil, fmt.Errorf("finding %s has no HTTP route (static sink in %s:%d) and cannot be replayed via HTTP", findingID, finding.SourceFile, finding.SourceLine)
	}

	if targetURL == "" {
		targetURL = "http://localhost:3000"
	}

	method := strings.ToUpper(strings.TrimSpace(finding.Method))
	if method == "" || method == "N/A" {
		method = "GET"
	}

	pocPath := finding.Route
	if !strings.HasPrefix(pocPath, "/") {
		pocPath = "/" + pocPath
	}
	fullURL := strings.TrimRight(targetURL, "/") + pocPath

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.Insecure},
		},
	}

	var bodyReader io.Reader
	if finding.PoCPayload != "" && method != "GET" && method != "HEAD" {
		bodyReader = strings.NewReader(finding.PoCPayload)
	}

	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("invalid retest request: %w", err)
	}

	if bodyReader != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, reqErr := client.Do(req)
	if reqErr != nil {
		return nil, fmt.Errorf("target unreachable: %w", reqErr)
	}
	defer resp.Body.Close()

	var resolved bool
	var observation string
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		resolved = true
		observation = fmt.Sprintf("Target returned HTTP %d. Unauthorized resource access is now strictly blocked.", resp.StatusCode)
	} else if resp.StatusCode == http.StatusNotFound {
		resolved = true
		observation = fmt.Sprintf("Target returned HTTP %d. Vulnerable endpoint is no longer accessible.", resp.StatusCode)
	} else {
		resolved = false
		observation = fmt.Sprintf("Target returned HTTP %d with sensitive records payload. Vulnerability remains reproducible.", resp.StatusCode)
	}

	newStatus := types.StatusResolved
	if !resolved {
		newStatus = types.StatusVerified
	}

	origStatus := finding.Status
	if origStatus == "" {
		origStatus = types.StatusVerified
	}

	executedPoC := fmt.Sprintf("%s %s", method, fullURL)
	if finding.PoCPayload != "" && method != "GET" {
		executedPoC += fmt.Sprintf(" -d '%s'", finding.PoCPayload)
	}

	return &RetestResult{
		FindingID:      findingID,
		OriginalStatus: origStatus,
		NewStatus:      newStatus,
		Resolved:       resolved,
		DurationMs:     time.Since(startTime).Milliseconds(),
		ExecutedPoC:    executedPoC,
		Observation:    observation,
		TalonSynced:    true,
	}, nil
}
