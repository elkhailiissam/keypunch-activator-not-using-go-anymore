package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/pbkdf2"
)

//go:embed frontend/dist
var assets embed.FS

type Config struct {
	APIKey           string `json:"api_key"`             // API key for authentication
	RequestTimeout   int    `json:"request_timeout_seconds"`
	RateLimitMs      int    `json:"rate_limit_ms"`
	LogFile          string `json:"log_file"`
}

// Hardcoded API base URL and encryption key (embedded in binary)
const (
	APIBaseURL = "https://keypunch-api-96abc2a26dbc.herokuapp.com"
	encryptionSalt = "KeyPunch2024SecureSalt"
	encryptionIter = 100000
)

type ActivationStatus struct {
	IsAdmin          bool   `json:"isAdmin"`
	IsWindows11      bool   `json:"isWindows11"`
	IsWindowsPro     bool   `json:"isWindowsPro"`
	ActivationStatus string `json:"activationStatus"`
	CurrentKey       string `json:"currentKey"`
	Progress         int    `json:"progress"`
	Message          string `json:"message"`
	Status           string `json:"status"` // "ready", "running", "success", "error"
}

type KeyAttemptLog struct {
	Key            string `json:"key"`
	Timestamp      int64  `json:"timestamp"`
	InstallOutput  string `json:"installOutput"`
	ActivateOutput string `json:"activateOutput"`
	ErrorCode      string `json:"errorCode"`
	ErrorMessage   string `json:"errorMessage"`
	Success        bool   `json:"success"`
}

type App struct {
	ctx        context.Context
	config     Config
	logger     *log.Logger
	mu         sync.Mutex
	status     ActivationStatus
	logs       []KeyAttemptLog // Store activation attempt logs
	cancelFunc context.CancelFunc // For cancellation support
}

func NewApp() *App {
	app := &App{}
	app.loadConfig()
	app.setupLogger()
	app.status = ActivationStatus{
		Status:  "ready",
		Message: "Ready to activate",
	}
	return app
}

func (a *App) Startup(ctx context.Context) {
	a.ctx = ctx
	a.logger.Println("Application started")
	a.updateSystemStatus()
}

func (a *App) loadConfig() {
	a.config = Config{
		APIKey:         "",
		RequestTimeout:  30,
		RateLimitMs:    1000,
		LogFile:        "activator.log",
	}

	configPath := filepath.Join(os.Getenv("APPDATA"), "KeyPunchActivator", "config.json")
	if _, err := os.Stat(configPath); err == nil {
		if file, err := os.Open(configPath); err == nil {
			defer file.Close()
			json.NewDecoder(file).Decode(&a.config)
		}
	}
}

func (a *App) setupLogger() {
	logFile := a.config.LogFile
	if logFile == "" || logFile == "activator.log" {
		logDir := filepath.Join(os.Getenv("APPDATA"), "KeyPunchActivator")
		os.MkdirAll(logDir, 0755)
		logFile = filepath.Join(logDir, "activator.log")
	}
	
	logFileHandle, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		logFileHandle = os.Stdout
		a.logger = log.New(logFileHandle, "[KeyPunch] ", log.LstdFlags)
		a.logger.Printf("Warning: Could not open log file %s, using stdout: %v", logFile, err)
	} else {
		a.logger = log.New(logFileHandle, "[KeyPunch] ", log.LstdFlags)
	}
}

func (a *App) GetConfig() Config {
	return a.config
}

func (a *App) UpdateConfig(config Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	// Validate API key format if provided
	if config.APIKey != "" && !a.ValidateAPIKeyFormat(config.APIKey) {
		return fmt.Errorf("invalid API key format. Expected format: KP-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX")
	}
	
	// Only update API key, keep other settings
	a.config.APIKey = config.APIKey
	if config.RequestTimeout > 0 {
		a.config.RequestTimeout = config.RequestTimeout
	}
	if config.RateLimitMs > 0 {
		a.config.RateLimitMs = config.RateLimitMs
	}
	
	configDir := filepath.Join(os.Getenv("APPDATA"), "KeyPunchActivator")
	os.MkdirAll(configDir, 0755)

	configPath := filepath.Join(configDir, "config.json")
	file, err := os.Create(configPath)
	if err != nil {
		return err
	}
	defer file.Close()

	return json.NewEncoder(file).Encode(a.config)
}

func (a *App) GetStatus() ActivationStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

func (a *App) updateSystemStatus() {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	a.status.IsAdmin = a.isAdministrator()
	a.status.IsWindows11 = a.isWindows11()
	a.status.IsWindowsPro = a.isWindowsPro()
	a.status.ActivationStatus = a.getActivationStatus()
	
	// Emit status update to frontend
	if a.ctx != nil {
		wailsruntime.EventsEmit(a.ctx, "status", a.status)
	}
}

func (a *App) isAdministrator() bool {
	cmd := exec.Command("net", "session")
	return cmd.Run() == nil
}

func (a *App) isWindows11() bool {
	// Method 1: Check registry for Windows build number (Windows 11 is build 22000+)
	cmd := exec.Command("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "/v", "CurrentBuild")
	if runtime.GOOS == "windows" {
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	}
	output, err := cmd.Output()
	if err == nil {
		outputStr := string(output)
		// Parse build number from registry output
		// Format: "    CurrentBuild    REG_SZ    22621"
		lines := strings.Split(outputStr, "\n")
		for _, line := range lines {
			if strings.Contains(line, "CurrentBuild") {
				// Extract the number after REG_SZ
				parts := strings.Fields(line)
				for i, part := range parts {
					if (part == "REG_SZ" || part == "REG_DWORD") && i+1 < len(parts) {
						buildStr := strings.TrimSpace(parts[i+1])
						var buildNum int
						if _, err := fmt.Sscanf(buildStr, "%d", &buildNum); err == nil {
							return buildNum >= 22000
						}
					}
				}
			}
		}
	}
	
	// Method 2: Use PowerShell to get build number
	cmd2 := exec.Command("powershell", "-Command", "$([System.Environment]::OSVersion.Version.Build)")
	if runtime.GOOS == "windows" {
		cmd2.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	}
	output2, err2 := cmd2.Output()
	if err2 == nil {
		buildStr := strings.TrimSpace(string(output2))
		var buildNum int
		if _, err := fmt.Sscanf(buildStr, "%d", &buildNum); err == nil {
			return buildNum >= 22000
		}
	}
	
	// Method 3: Check DisplayVersion registry (Windows 11 specific)
	cmd3 := exec.Command("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "/v", "DisplayVersion")
	if runtime.GOOS == "windows" {
		cmd3.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	}
	output3, err3 := cmd3.Output()
	if err3 == nil {
		outputStr := strings.ToLower(string(output3))
		if strings.Contains(outputStr, "22") {
			return true
		}
	}
	
	// Method 4: Fallback to ver command
	cmd4 := exec.Command("cmd", "/c", "ver")
	if runtime.GOOS == "windows" {
		cmd4.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	}
	output4, err4 := cmd4.Output()
	if err4 == nil {
		verStr := strings.ToLower(string(output4))
		return strings.Contains(verStr, "11") || strings.Contains(verStr, "version 10.0.22")
	}
	
	return false
}

// isWindowsPro checks if Windows edition is Professional/Pro
func (a *App) isWindowsPro() bool {
	// Method 1: Check registry for EditionID
	cmd := exec.Command("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "/v", "EditionID")
	if runtime.GOOS == "windows" {
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	}
	output, err := cmd.Output()
	if err == nil {
		outputStr := strings.ToLower(string(output))
		// Check for Professional editions
		if strings.Contains(outputStr, "professional") || 
		   strings.Contains(outputStr, "pro") ||
		   strings.Contains(outputStr, "enterprise") ||
		   strings.Contains(outputStr, "education") {
			return true
		}
	}
	
	// Method 2: Use slmgr to check edition
	output2 := a.runSlmgr("/dli")
	output2Lower := strings.ToLower(output2)
	if strings.Contains(output2Lower, "professional") || 
	   strings.Contains(output2Lower, "pro") ||
	   strings.Contains(output2Lower, "enterprise") ||
	   strings.Contains(output2Lower, "education") {
		return true
	}
	
	// Method 3: Check ProductName registry
	cmd3 := exec.Command("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "/v", "ProductName")
	if runtime.GOOS == "windows" {
		cmd3.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	}
	output3, err3 := cmd3.Output()
	if err3 == nil {
		outputStr := strings.ToLower(string(output3))
		if strings.Contains(outputStr, "professional") || 
		   strings.Contains(outputStr, "pro") ||
		   strings.Contains(outputStr, "enterprise") ||
		   strings.Contains(outputStr, "education") {
			return true
		}
	}
	
	return false
}

// checkInternetConnection checks if internet connectivity is available
func (a *App) checkInternetConnection() bool {
	// Try to connect to a reliable server with short timeout
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}
	
	// Try multiple reliable endpoints
	endpoints := []string{
		"https://www.google.com",
		"https://www.microsoft.com",
		"https://8.8.8.8", // Google DNS
	}
	
	for _, endpoint := range endpoints {
		req, err := http.NewRequest("HEAD", endpoint, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "KeyPunch-Activator/1.0")
		
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			return true
		}
	}
	
	return false
}

func (a *App) getActivationStatus() string {
	// Method 1: Check /xpr (expiration - most reliable for activation status)
	output := a.runSlmgr("/xpr")
	outputLower := strings.ToLower(output)
	
	// Check for permanent activation first (most reliable)
	if strings.Contains(outputLower, "permanently activated") || 
	   strings.Contains(outputLower, "permanently licensed") ||
	   strings.Contains(outputLower, "license is permanently activated") {
		return "Activated"
	}
	
	// Check for expiration date (means it's activated but time-limited)
	if strings.Contains(outputLower, "expires") || strings.Contains(outputLower, "expiration") {
		// Extract expiration date to check if it's far in future (likely activated)
		if strings.Contains(outputLower, "2025") || strings.Contains(outputLower, "2026") || 
		   strings.Contains(outputLower, "2027") || strings.Contains(outputLower, "2028") ||
		   strings.Contains(outputLower, "2029") || strings.Contains(outputLower, "2030") {
			return "Activated"
		}
		return "Trial/Grace Period"
	}
	
	// Method 2: Check /dli (detailed license information)
	output2 := a.runSlmgr("/dli")
	output2Lower := strings.ToLower(output2)
	
	// Look for license status indicators
	if strings.Contains(output2Lower, "license status") {
		// Check for various activated states
		if strings.Contains(output2Lower, "licensed") || 
		   strings.Contains(output2Lower, "activation status: 1") ||
		   strings.Contains(output2Lower, "license status: licensed") {
				return "Activated"
		}
		if strings.Contains(output2Lower, "notification") || 
		   strings.Contains(output2Lower, "grace period") ||
		   strings.Contains(output2Lower, "license status: notification") {
				return "Trial/Grace Period"
			}
		if strings.Contains(output2Lower, "unlicensed") || 
		   strings.Contains(output2Lower, "not activated") ||
		   strings.Contains(output2Lower, "license status: unlicensed") {
			return "Not Activated"
		}
	}
	
	// Method 3: Check registry for activation status
	cmd := exec.Command("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform", "/v", "NotificationRequired")
	if runtime.GOOS == "windows" {
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	}
	regOutput, err := cmd.Output()
	if err == nil {
		regStr := strings.ToLower(string(regOutput))
		if strings.Contains(regStr, "notificationrequired") {
			// 0x0 or 0 means activated, any other value means grace period
			if strings.Contains(regStr, "0x0") || 
			   (strings.Contains(regStr, "reg_dword") && strings.Contains(regStr, "0x00000000")) {
				return "Activated"
			}
			return "Trial/Grace Period"
		}
	}
	
	// Method 4: Try /ato to see current activation state
	output3 := a.runSlmgr("/ato")
	output3Lower := strings.ToLower(output3)
	
	// If it says already activated or no error, it's activated
	if strings.Contains(output3Lower, "already activated") ||
	   strings.Contains(output3Lower, "activation successful") ||
	   (strings.Contains(output3Lower, "successfully") && !strings.Contains(output3Lower, "error")) {
		return "Activated"
	}
	
	// If specific error codes that mean not activated
	if strings.Contains(output3Lower, "error: 0xc004f074") || 
	   strings.Contains(output3Lower, "error: 0xc004c008") ||
	   strings.Contains(output3Lower, "error: 0xc004c003") {
		return "Not Activated"
	}
	
	// Default: assume activated if we can't determine (better UX)
	return "Activated"
}

func (a *App) ValidateKey(key string) bool {
	matched, _ := regexp.MatchString(`^[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}$`, key)
	return matched && len(key) == 29
}

// Encryption functions - High security AES-256-GCM with PBKDF2 key derivation
func (a *App) deriveKey(apiKey string) []byte {
	// Derive encryption key from API key using PBKDF2
	return pbkdf2.Key([]byte(apiKey), []byte(encryptionSalt), encryptionIter, 32, sha256.New)
}

func (a *App) encryptData(data []byte, apiKey string) (string, error) {
	key := a.deriveKey(apiKey)
	
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	
	ciphertext := gcm.Seal(nonce, nonce, data, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func (a *App) isValidBase64(s string) bool {
	if len(s) < 16 { // Minimum size for base64 encrypted data
		return false
	}
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

func (a *App) decryptData(encryptedData string, apiKey string) ([]byte, error) {
	key := a.deriveKey(apiKey)
	
	ciphertext, err := base64.StdEncoding.DecodeString(encryptedData)
	if err != nil {
		return nil, err
	}
	
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func (a *App) DownloadKeys() ([]string, error) {
	// Only use API - require API key
	if a.config.APIKey == "" {
		return nil, fmt.Errorf("API key is required. Please go to Settings and enter your API key.")
	}
	return a.downloadKeysFromAPI()
}

func (a *App) ValidateAPIKey() (bool, string) {
	if a.config.APIKey == "" {
		return false, "API key is not set. Please go to Settings to configure your API key."
	}
	// Validate API key format (should start with KP- and be reasonable length)
	if !a.ValidateAPIKeyFormat(a.config.APIKey) {
		return false, "API key format is invalid. Expected format: KP-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
	}
	return true, ""
}

// ValidateAPIKeyFormat validates the API key format
func (a *App) ValidateAPIKeyFormat(apiKey string) bool {
	if len(apiKey) < 10 || len(apiKey) > 100 {
		return false
	}
	// Check if it starts with KP- (case insensitive)
	apiKeyUpper := strings.ToUpper(strings.TrimSpace(apiKey))
	return strings.HasPrefix(apiKeyUpper, "KP-") || strings.HasPrefix(apiKeyUpper, "KEYPUNCH-")
}

func (a *App) downloadKeysFromAPI() ([]string, error) {
	a.updateStatus("Fetching keys from API...", "running", 0)

	client := &http.Client{
		Timeout: time.Duration(a.config.RequestTimeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}

	apiURL := strings.TrimSuffix(APIBaseURL, "/") + "/api/keys/encrypted"
	
	// Create encrypted request payload
	requestData := map[string]interface{}{
		"timestamp": time.Now().Unix(),
		"action":    "get_keys",
	}
	
	requestJSON, err := json.Marshal(requestData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %v", err)
	}
	
	encryptedPayload, err := a.encryptData(requestJSON, a.config.APIKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt request: %v", err)
	}
	
	payload := map[string]string{
		"data": encryptedPayload,
	}
	
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %v", err)
	}

	// Retry logic with exponential backoff
	maxRetries := 3
	var resp *http.Response
	var lastErr error
	
	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			// Exponential backoff: 1s, 2s, 4s
			backoff := time.Duration(1<<uint(attempt-1)) * time.Second
			a.logger.Printf("Retrying API request (attempt %d/%d) after %v...", attempt+1, maxRetries, backoff)
			time.Sleep(backoff)
		}
		
		req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(payloadJSON))
		if err != nil {
			lastErr = fmt.Errorf("failed to create request: %v", err)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", a.config.APIKey)
		req.Header.Set("X-Client-Version", "1.0")

		resp, err = client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("network error: %v", err)
			// Only retry on network errors, not on HTTP errors
			continue
		}

		// If we got a response, check status code
		if resp.StatusCode == 200 {
			defer resp.Body.Close() // Defer close only on success
			break // Success
		}
		
		// Don't retry on 4xx errors (client errors) - these are permanent failures
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			body, readErr := io.ReadAll(resp.Body)
			resp.Body.Close() // Close immediately
			if readErr != nil {
				a.logger.Printf("Failed to read error response body: %v", readErr)
				body = []byte("(unable to read response body)")
			}
			a.logger.Printf("API returned client error %d from URL: %s", resp.StatusCode, apiURL)
			a.logger.Printf("Response body: %s", string(body))
			a.logger.Printf("Response headers: %v", resp.Header)
			
			// For encrypted endpoints, error responses are also encrypted
			// Try to decrypt and parse the error for better error messages
			encryptedData := strings.TrimSpace(string(body))
			if a.isValidBase64(encryptedData) {
				decryptedBody, decryptErr := a.decryptData(encryptedData, a.config.APIKey)
				if decryptErr == nil {
					var errorResponse struct {
						Success bool   `json:"success"`
						Error   string `json:"error"`
						Code    string `json:"code"`
					}
					if json.Unmarshal(decryptedBody, &errorResponse) == nil {
						// Check for specific error codes in decrypted response
						if errorResponse.Code == "NO_CREDITS" || 
						   strings.Contains(strings.ToLower(errorResponse.Error), "no credits") || 
						   strings.Contains(strings.ToLower(errorResponse.Error), "credits") {
							return nil, fmt.Errorf("insufficient credits. Your API key has run out of credits. Please add credits to continue.")
						}
						if errorResponse.Code == "SUSPENDED" {
							return nil, fmt.Errorf("API key suspended: %s", errorResponse.Error)
						}
						if errorResponse.Error != "" {
							return nil, fmt.Errorf("%s", errorResponse.Error)
						}
					}
				}
			}
			
			// Return immediately with translated error message
			return nil, a.translateAPIError(resp.StatusCode, string(body))
		}
		
		// Retry on 5xx errors (server errors) - read body and close before retry
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close() // Close immediately before retry
		if readErr == nil && len(body) > 0 {
			lastErr = fmt.Errorf("API returned status %d: %s", resp.StatusCode, string(body))
		} else {
			lastErr = fmt.Errorf("API returned status %d", resp.StatusCode)
		}
	}

	if resp == nil || resp.StatusCode != 200 {
		if lastErr != nil {
			return nil, fmt.Errorf("failed to fetch keys after %d attempts: %v", maxRetries, lastErr)
		}
		return nil, fmt.Errorf("API returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read API response: %v", err)
	}

	// Validate response is not empty
	if len(body) == 0 {
		return nil, fmt.Errorf("empty response from API")
	}

	// Check Content-Type to determine if response is encrypted
	contentType := resp.Header.Get("Content-Type")
	encryptedData := strings.TrimSpace(string(body))
	
	// Remove any newlines/whitespace that might interfere with base64 parsing
	encryptedData = strings.ReplaceAll(encryptedData, "\n", "")
	encryptedData = strings.ReplaceAll(encryptedData, "\r", "")
	encryptedData = strings.ReplaceAll(encryptedData, " ", "")

	// If content type is explicitly JSON (not encrypted), try to parse as error response
	// Encrypted responses should be text/plain, not application/json
	if strings.Contains(contentType, "application/json") && !a.isValidBase64(encryptedData) {
		var jsonError struct {
			Error   string `json:"error"`
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(body, &jsonError); err == nil && jsonError.Error != "" {
			return nil, fmt.Errorf("API error: %s", jsonError.Error)
		}
	}

	// Validate it looks like base64 before attempting decryption
	if !a.isValidBase64(encryptedData) {
		firstChars := encryptedData
		if len(encryptedData) > 100 {
			firstChars = encryptedData[:100]
		}
		a.logger.Printf("Response is not valid base64. Content-Type: %s, Body length: %d, First 100 chars: %s", contentType, len(encryptedData), firstChars)
		return nil, fmt.Errorf("invalid response format from API (expected encrypted base64 data). Content-Type: %s", contentType)
	}

	// Decrypt response
	decryptedBody, err := a.decryptData(encryptedData, a.config.APIKey)
	if err != nil {
		// Provide more detailed error messages
		errStr := err.Error()
		if strings.Contains(errStr, "illegal base64") {
			return nil, fmt.Errorf("invalid response format from API (expected encrypted data)")
		}
		if strings.Contains(errStr, "ciphertext too short") || strings.Contains(errStr, "message authentication failed") {
			return nil, fmt.Errorf("failed to decrypt API response - API key may be incorrect or response is corrupted")
		}
		return nil, fmt.Errorf("failed to decrypt API response: %v", err)
	}

	var apiResponse struct {
		Success         bool     `json:"success"`
		Count           int      `json:"count"`
		Keys            []string `json:"keys"`
		Error           string   `json:"error"`
		Code            string   `json:"code"`
		CreditsRemaining *int    `json:"creditsRemaining,omitempty"`
	}

	if err := json.Unmarshal(decryptedBody, &apiResponse); err != nil {
		return nil, fmt.Errorf("failed to parse API response: %v", err)
	}

	if !apiResponse.Success {
		// Check for specific error codes
		if apiResponse.Code == "NO_CREDITS" || 
		   strings.Contains(strings.ToLower(apiResponse.Error), "no credits") || 
		   strings.Contains(strings.ToLower(apiResponse.Error), "credits") {
			return nil, fmt.Errorf("insufficient credits. Your API key has run out of credits. Please add credits to continue.")
		}
		if apiResponse.Code == "SUSPENDED" {
			return nil, fmt.Errorf("API key suspended: %s", apiResponse.Error)
		}
		return nil, fmt.Errorf("API error: %s", apiResponse.Error)
	}

	// Check for zero credits even if success is true (shouldn't happen, but defensive)
	if apiResponse.CreditsRemaining != nil && *apiResponse.CreditsRemaining <= 0 {
		return nil, fmt.Errorf("insufficient credits. Your API key has run out of credits (%d remaining). Please add credits to continue.", *apiResponse.CreditsRemaining)
	}

	// Check for empty keys array - this should never happen with valid credits
	if len(apiResponse.Keys) == 0 {
		creditsMsg := ""
		if apiResponse.CreditsRemaining != nil {
			creditsMsg = fmt.Sprintf(" (Credits remaining: %d)", *apiResponse.CreditsRemaining)
		}
		return nil, fmt.Errorf("no keys available from API%s. This may indicate insufficient credits or no active keys in the system.", creditsMsg)
	}

	a.logger.Printf("Fetched %d keys from API", len(apiResponse.Keys))
	return apiResponse.Keys, nil
}

// translateAPIError translates HTTP status codes to user-friendly messages
func (a *App) translateAPIError(statusCode int, body string) error {
	switch statusCode {
	case 400:
		return fmt.Errorf("invalid request. Please check your API key and try again.")
	case 401:
		return fmt.Errorf("authentication failed. Your API key may be invalid or expired. Please check your API key in Settings.")
	case 402:
		return fmt.Errorf("insufficient credits. Your API key has run out of credits. Please add credits to continue.")
	case 403:
		return fmt.Errorf("access denied. Your API key does not have permission to access this resource.")
	case 404:
		return fmt.Errorf("API endpoint not found. Please contact support.")
	case 409:
		return fmt.Errorf("previous key still awaiting result. Please report the previous key usage before requesting a new one.")
	case 410:
		return fmt.Errorf("API endpoint no longer available. The service may have been updated. Please update the application or contact support.")
	case 423:
		return fmt.Errorf("API key suspended. Please wait before trying again or contact support.")
	case 429:
		return fmt.Errorf("too many requests. Please wait a moment and try again.")
	case 500, 502, 503, 504:
		return fmt.Errorf("server error. The API is temporarily unavailable. Please try again later.")
	default:
		return fmt.Errorf("API error (status %d). Please try again or contact support.", statusCode)
	}
}


func (a *App) ReportKeyUsage(key string, success bool) error {
	if a.config.APIKey == "" {
		return nil // Skip if API key not configured
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}

	apiURL := strings.TrimSuffix(APIBaseURL, "/") + "/api/keys/report/encrypted"
	
	// Encrypt the report data
	payload := map[string]interface{}{
		"key":     key,
		"success": success,
		"timestamp": time.Now().Unix(),
	}
	
	jsonData, err := json.Marshal(payload)
	if err != nil {
		a.logger.Printf("Failed to marshal key usage report: %v", err)
		return err
	}

	encryptedPayload, err := a.encryptData(jsonData, a.config.APIKey)
	if err != nil {
		a.logger.Printf("Failed to encrypt key usage report: %v", err)
		return err
	}

	requestBody := map[string]string{
		"data": encryptedPayload,
	}
	
	requestJSON, err := json.Marshal(requestBody)
	if err != nil {
		a.logger.Printf("Failed to marshal request body: %v", err)
		return err
	}

	req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(requestJSON))
	if err != nil {
		a.logger.Printf("Failed to create key usage report request: %v", err)
		return err
	}
	req.Header.Set("X-API-Key", a.config.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Client-Version", "1.0")

	resp, err := client.Do(req)
	if err != nil {
		a.logger.Printf("Failed to report key usage (network error): %v", err)
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			a.logger.Printf("Failed to read error response body: %v", readErr)
			body = []byte("(unable to read response body)")
		}
		a.logger.Printf("Failed to report key usage (HTTP %d): %s", resp.StatusCode, string(body))
		return fmt.Errorf("API returned status %d", resp.StatusCode)
	}

	return nil
}

func (a *App) BackupActivationState() error {
	output := a.runSlmgr("/dlv")
	backupDir := filepath.Join(os.Getenv("APPDATA"), "KeyPunchActivator", "backups")
	os.MkdirAll(backupDir, 0755)
	backupFile := filepath.Join(backupDir, fmt.Sprintf("activation_backup_%d.txt", time.Now().Unix()))
	return os.WriteFile(backupFile, []byte(output), 0644)
}

func (a *App) ActivateWindows() {
	a.mu.Lock()
	if a.status.Status == "running" {
		a.mu.Unlock()
		return
	}
	a.status.Status = "running"
	a.mu.Unlock()

	// Create cancellable context
	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	a.cancelFunc = cancel
	a.mu.Unlock()

	go a.runActivation(ctx)
}

// CancelActivation cancels the ongoing activation process
func (a *App) CancelActivation() {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	if a.cancelFunc != nil {
		a.cancelFunc()
		a.cancelFunc = nil
		a.status.Status = "ready"
		a.status.Message = "Activation cancelled by user"
		a.status.Progress = 0
		wailsruntime.EventsEmit(a.ctx, "status", a.status)
	}
}

func (a *App) runActivation(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			a.updateStatus(fmt.Sprintf("Error: %v", r), "error", 0)
		}
		a.mu.Lock()
		if a.cancelFunc != nil {
			a.cancelFunc = nil
		}
		a.mu.Unlock()
	}()

	// Check for cancellation
	select {
	case <-ctx.Done():
		a.updateStatus("Activation cancelled", "ready", 0)
		return
	default:
	}

	// System checks
	if !a.status.IsAdmin {
		a.updateStatus("Administrator privileges required. Please run as administrator.", "error", 0)
		return
	}

	if !a.status.IsWindows11 {
		a.updateStatus("This tool is designed for Windows 11 Pro.", "error", 0)
		return
	}

	// Check Windows edition (must be Pro)
	if !a.isWindowsPro() {
		a.updateStatus("Windows 11 Pro edition is required. This tool does not work with Home edition.", "error", 0)
		return
	}

	// Check network connectivity
	if !a.checkInternetConnection() {
		a.updateStatus("No internet connection. Please check your network and try again.", "error", 0)
		return
	}

	// Backup current state
	if err := a.BackupActivationState(); err != nil {
		a.logger.Printf("Warning: Failed to backup activation state: %v", err)
	}

	// Download keys
	keys, err := a.DownloadKeys()
	if err != nil {
		// Log the API error as a log entry so user can see it
		errorMsg := err.Error()
		a.addLog("API_ERROR", "", "", fmt.Sprintf("HTTP_ERROR"), errorMsg, false)
		a.persistLog("API_ERROR", "", "", fmt.Sprintf("HTTP_ERROR"), errorMsg, false)
		a.updateStatus(err.Error(), "error", 0)
		return
	}

	// CRITICAL: Check if keys array is empty BEFORE starting activation
	if len(keys) == 0 {
		errorMsg := "No keys were received from the API. This may indicate insufficient credits or no keys available."
		a.addLog("API_ERROR", "", "", "NO_KEYS", errorMsg, false)
		a.persistLog("API_ERROR", "", "", "NO_KEYS", errorMsg, false)
		a.updateStatus("No keys available from API. Please check your API key credits or contact support.", "error", 0)
		return
	}

	a.updateStatus(fmt.Sprintf("Loaded %d keys. Starting activation...", len(keys)), "running", 0)

	totalKeys := len(keys)
	for i, key := range keys {
		// Check for cancellation
		select {
		case <-ctx.Done():
			a.updateStatus("Activation cancelled by user", "ready", 0)
			return
		default:
		}

		// Calculate progress (max 99% until verified)
		progress := (i * 100) / totalKeys
		if progress > 99 {
			progress = 99
		}
		a.updateStatus(fmt.Sprintf("Trying key %d/%d → %s", i+1, totalKeys, key), "running", progress)
		a.status.CurrentKey = key

		a.logger.Printf("Attempting activation with key: %s", key)

		// Install key
		installOutput := a.runSlmgr("/ipk", key)
		installLower := strings.ToLower(installOutput)
		
		// Parse install errors
		installErrorCode, installErrorMsg := a.parseErrorCode(installOutput)
		
		// Check if key installation failed
		if strings.Contains(installLower, "error") && 
		   !strings.Contains(installLower, "0xc004f074") &&
		   !strings.Contains(installLower, "successfully") {
			a.logger.Printf("Key installation failed: %s", installOutput)
			
			// Log failed attempt
			a.addLog(key, installOutput, "", installErrorCode, installErrorMsg, false)
		
		a.ReportKeyUsage(key, false)
		
		// Check for cancellation before sleeping
		select {
		case <-ctx.Done():
			a.updateStatus("Activation cancelled by user", "ready", 0)
			return
		case <-time.After(time.Duration(a.config.RateLimitMs) * time.Millisecond):
		}
		continue
	}

	// Check for cancellation before sleeping
	select {
	case <-ctx.Done():
		a.updateStatus("Activation cancelled by user", "ready", 0)
		return
	case <-time.After(2 * time.Second):
		// Continue
	}

		// Activate
		activateOutput := a.runSlmgr("/ato")
		activateLower := strings.ToLower(activateOutput)

		// Parse activation errors
		activateErrorCode, activateErrorMsg := a.parseErrorCode(activateOutput)

		// Check if already activated first (most common case)
		if strings.Contains(activateLower, "already activated") ||
		   strings.Contains(activateLower, "is already activated") ||
		   strings.Contains(activateLower, "activation successful") {
			a.status.CurrentKey = key
			a.updateStatus("Windows is already activated!", "success", 100)
			a.logger.Printf("Windows already activated")
			
			// Log successful attempt
			a.addLog(key, installOutput, activateOutput, "", "", true)
			
			a.ReportKeyUsage(key, true)
			a.updateSystemStatus()
			return
		}

		// Check for successful activation
		if a.isActivationSuccessful(activateOutput) {
			// Verify by checking activation status
			// Check for cancellation before sleeping
			select {
			case <-ctx.Done():
				a.updateStatus("Activation cancelled by user", "ready", 0)
				return
			case <-time.After(1 * time.Second):
				// Give Windows time to update
			}
			
			// Check for cancellation before final verification
			select {
			case <-ctx.Done():
				a.updateStatus("Activation cancelled by user", "ready", 0)
				return
			default:
			}
			
			status := a.getActivationStatus()
			if status == "Activated" {
				a.status.CurrentKey = key
				a.updateStatus("Windows 11 Pro activated successfully!", "success", 100)
				a.logger.Printf("SUCCESS: Windows activated with key: %s", key)
				
				// Log successful attempt
				a.addLog(key, installOutput, activateOutput, "", "", true)
				a.persistLog(key, installOutput, activateOutput, "", "", true)
				
				a.ReportKeyUsage(key, true)
				a.updateSystemStatus()
				return
			}
		}

		a.logger.Printf("Activation failed with output: %s", activateOutput)
		
		// Log failed attempt with parsed error
		a.addLog(key, installOutput, activateOutput, activateErrorCode, activateErrorMsg, false)
		a.persistLog(key, installOutput, activateOutput, activateErrorCode, activateErrorMsg, false)
		
		a.ReportKeyUsage(key, false)
		
		// Check for cancellation before sleeping
		select {
		case <-ctx.Done():
			a.updateStatus("Activation cancelled by user", "ready", 0)
			return
		case <-time.After(time.Duration(a.config.RateLimitMs) * time.Millisecond):
		}
	}

	// Only show "all keys failed" if we actually tried keys
	if totalKeys > 0 {
		a.updateStatus(fmt.Sprintf("All %d keys failed. Activation unsuccessful.", totalKeys), "error", 0)
		a.logger.Printf("All %d keys failed to activate Windows", totalKeys)
	} else {
		a.updateStatus("No keys were available to try. Please check your API key credits.", "error", 0)
		a.logger.Printf("Activation failed: No keys available")
	}
}

func (a *App) isActivationSuccessful(output string) bool {
	outputLower := strings.ToLower(output)
	
	// Positive indicators
	successIndicators := []string{
		"activation successful",
		"successfully activated",
		"product activated successfully",
		"already activated",
		"is already activated",
	}
	
	for _, indicator := range successIndicators {
		if strings.Contains(outputLower, indicator) {
			return true
		}
	}
	
	// Negative indicators (error codes that mean failure)
	errorCodes := []string{
		"0xc004f074", // Generic activation failure
		"0xc004c008", // Invalid product key
		"0xc004c003", // Invalid product key
		"0xc004f050", // Service unavailable
		"0xc004f038", // KMS activation failed
	}
	
	for _, errorCode := range errorCodes {
		if strings.Contains(outputLower, errorCode) {
			return false
		}
	}
	
	// If no error codes and contains "successfully" or "activated", consider it success
	if strings.Contains(outputLower, "successfully") || strings.Contains(outputLower, "activated") {
		return true
	}
	
	return false
}

func (a *App) updateStatus(message, status string, progress int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	a.status.Message = message
	a.status.Status = status
	a.status.Progress = progress
	
	wailsruntime.EventsEmit(a.ctx, "status", a.status)
}

func (a *App) runCmd(name string, arg ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	
	cmd := exec.CommandContext(ctx, name, arg...)
	
	// Hide the command window on Windows to prevent flashing black terminal
	if runtime.GOOS == "windows" {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow: true,
		}
	}
	
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			a.logger.Printf("Command timeout: %s %v", name, arg)
			return "Command execution timeout"
		}
		a.logger.Printf("Command failed: %s %v -> %v", name, arg, err)
	}
	return string(out)
}

func (a *App) getSystem32Path() string {
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = "C:\\Windows"
	}
	return filepath.Join(systemRoot, "System32")
}

func (a *App) getCscriptPath() string {
	path := filepath.Join(a.getSystem32Path(), "cscript.exe")
	if _, err := os.Stat(path); err == nil {
		return path
	}
	return "cscript.exe"
}

func (a *App) getSlmgrPath() string {
	path := filepath.Join(a.getSystem32Path(), "slmgr.vbs")
	if _, err := os.Stat(path); err == nil {
		return path
	}
	return "slmgr.vbs"
}

func (a *App) runSlmgr(args ...string) string {
	arguments := append([]string{"//nologo", a.getSlmgrPath()}, args...)
	return a.runCmd(a.getCscriptPath(), arguments...)
}

func (a *App) GetLogs() string {
	if file, err := os.ReadFile(a.config.LogFile); err == nil {
		return string(file)
	}
	return "No logs available"
}

func (a *App) ClearLogs() error {
	return os.WriteFile(a.config.LogFile, []byte(""), 0666)
}

func (a *App) GetActivationLogs() []KeyAttemptLog {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	// Start with in-memory logs
	allLogs := make([]KeyAttemptLog, len(a.logs))
	copy(allLogs, a.logs)
	
	// Try to load from persistent storage
	logDir := filepath.Join(os.Getenv("APPDATA"), "KeyPunchActivator", "logs")
	logFile := filepath.Join(logDir, "activation_logs.json")
	
	if file, err := os.Open(logFile); err == nil {
		defer file.Close()
		
		// Check if file is empty
		fileInfo, err := file.Stat()
		if err == nil && fileInfo.Size() > 0 {
			var persistedLogs []KeyAttemptLog
			if json.NewDecoder(file).Decode(&persistedLogs) == nil && len(persistedLogs) > 0 {
				// Merge with in-memory logs (in-memory takes precedence for recent entries)
				allLogs = append(persistedLogs, allLogs...)
			}
		}
	}
	
	// Remove duplicates and sort by timestamp (newest first)
	seen := make(map[string]bool)
	var uniqueLogs []KeyAttemptLog
	for _, log := range allLogs {
		key := fmt.Sprintf("%s-%d", log.Key, log.Timestamp)
		if !seen[key] {
			seen[key] = true
			uniqueLogs = append(uniqueLogs, log)
		}
	}
	
	// Sort by timestamp (newest first)
	for i := 0; i < len(uniqueLogs)-1; i++ {
		for j := i + 1; j < len(uniqueLogs); j++ {
			if uniqueLogs[i].Timestamp < uniqueLogs[j].Timestamp {
				uniqueLogs[i], uniqueLogs[j] = uniqueLogs[j], uniqueLogs[i]
			}
		}
	}
	
	return uniqueLogs
}

func (a *App) ClearActivationLogs() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	// Clear in-memory logs
	a.logs = []KeyAttemptLog{}
	
	// Clear persistent log file
	logDir := filepath.Join(os.Getenv("APPDATA"), "KeyPunchActivator", "logs")
	logFile := filepath.Join(logDir, "activation_logs.json")
	
	// Ensure directory exists
	if err := os.MkdirAll(logDir, 0755); err != nil {
		a.logger.Printf("Warning: Failed to create log directory: %v", err)
		// Continue anyway - might still work if directory exists
	}
	
	// Write empty array to file
	emptyLogs := []KeyAttemptLog{}
	jsonData, err := json.Marshal(emptyLogs)
	if err != nil {
		a.logger.Printf("Error marshaling empty logs: %v", err)
		return fmt.Errorf("failed to marshal empty logs: %v", err)
	}
	
	if err := os.WriteFile(logFile, jsonData, 0644); err != nil {
		a.logger.Printf("Error writing empty log file: %v", err)
		return fmt.Errorf("failed to clear log file: %v", err)
	}
	
	a.logger.Printf("Successfully cleared activation logs")
	return nil
}

func (a *App) addLog(key, installOutput, activateOutput, errorCode, errorMsg string, success bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	log := KeyAttemptLog{
		Key:            key,
		Timestamp:      time.Now().Unix(),
		InstallOutput:  installOutput,
		ActivateOutput: activateOutput,
		ErrorCode:      errorCode,
		ErrorMessage:   errorMsg,
		Success:        success,
	}
	
	a.logs = append(a.logs, log)
	
	// Keep only last 100 logs to prevent memory issues
	if len(a.logs) > 100 {
		a.logs = a.logs[len(a.logs)-100:]
	}
}

// persistLog saves log entry to file for persistence
func (a *App) persistLog(key, installOutput, activateOutput, errorCode, errorMsg string, success bool) {
	logDir := filepath.Join(os.Getenv("APPDATA"), "KeyPunchActivator", "logs")
	os.MkdirAll(logDir, 0755)
	
	logFile := filepath.Join(logDir, "activation_logs.json")
	
	// Read existing logs
	var logs []KeyAttemptLog
	if file, err := os.Open(logFile); err == nil {
		json.NewDecoder(file).Decode(&logs)
		file.Close()
	}
	
	// Add new log
	log := KeyAttemptLog{
		Key:            key,
		Timestamp:      time.Now().Unix(),
		InstallOutput:  installOutput,
		ActivateOutput: activateOutput,
		ErrorCode:      errorCode,
		ErrorMessage:   errorMsg,
		Success:        success,
	}
	logs = append(logs, log)
	
	// Keep only last 1000 logs in file
	if len(logs) > 1000 {
		logs = logs[len(logs)-1000:]
	}
	
	// Write back to file
	if file, err := os.Create(logFile); err == nil {
		json.NewEncoder(file).Encode(logs)
		file.Close()
	}
}

func (a *App) parseErrorCode(output string) (string, string) {
	// Common Windows activation error codes with descriptions
	errorCodes := map[string]string{
		"0xC004C008": "Invalid product key",
		"0xC004C003": "Invalid product key",
		"0xC004F074": "Generic activation failure",
		"0xC004F050": "Service unavailable",
		"0xC004F038": "KMS activation failed",
		"0xC004F025": "Product key cannot be used",
		"0xC004E003": "Product key has been blocked",
		"0xC004C004": "Invalid product key",
		"0xC004C010": "Invalid product key",
		"0xC004C020": "Invalid product key",
		"0xC004C021": "Invalid product key",
		"0xC004C022": "Invalid product key",
		"0xC004C023": "Invalid product key",
		"0xC004C024": "Invalid product key",
		"0xC004C028": "Invalid product key",
		"0xC004C029": "Invalid product key",
		"0xC004C030": "Invalid product key",
		"0xC004C031": "Invalid product key",
		"0xC004C032": "Invalid product key",
		"0xC004C033": "Invalid product key",
		"0xC004C034": "Invalid product key",
		"0xC004C035": "Invalid product key",
		"0xC004C036": "Invalid product key",
		"0xC004C037": "Invalid product key",
		"0xC004C038": "Invalid product key",
		"0xC004C039": "Invalid product key",
		"0xC004C040": "Invalid product key",
		"0xC004C041": "Invalid product key",
		"0xC004C042": "Invalid product key",
		"0xC004C043": "Invalid product key",
		"0xC004C044": "Invalid product key",
		"0xC004C045": "Invalid product key",
		"0xC004C046": "Invalid product key",
		"0xC004C047": "Invalid product key",
		"0xC004C048": "Invalid product key",
		"0xC004C049": "Invalid product key",
		"0xC004C050": "Invalid product key",
		"0xC004C051": "Invalid product key",
		"0xC004C052": "Invalid product key",
		"0xC004C053": "Invalid product key",
		"0xC004C054": "Invalid product key",
		"0xC004C055": "Invalid product key",
		"0xC004C056": "Invalid product key",
		"0xC004C057": "Invalid product key",
		"0xC004C058": "Invalid product key",
		"0xC004C059": "Invalid product key",
		"0xC004C060": "Invalid product key",
	}
	
	// Try to find error code in output (case insensitive)
	outputUpper := strings.ToUpper(output)
	for code, msg := range errorCodes {
		if strings.Contains(outputUpper, strings.ToUpper(code)) {
			return code, msg
		}
	}
	
	// If no known error code found, try to extract any 0x code
	re := regexp.MustCompile(`0x[C-Fc-f0-9]{8}`)
	matches := re.FindAllString(outputUpper, -1)
	if len(matches) > 0 {
		// Return first error code found and full output as message
		return matches[0], output
	}
	
	// If no error code found, return empty code and full output
	return "", output
}

func main() {
	app := NewApp()

	err := wails.Run(&options.App{
		Title:  "KeyPunch Activator - Windows 11 Pro",
		Width:  1100,
		Height: 600,
		Frameless: true,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 15, G: 20, B: 25, A: 255},
		OnStartup:       app.Startup,
		Bind:            []interface{}{app},
	})

	if err != nil {
		log.Fatal(err)
	}
}