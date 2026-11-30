package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"html/template"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	reCode            = regexp.MustCompile(`\b\d{4,8}\b`)
	reDashedCode      = regexp.MustCompile(`\b(\d{3})[\s-](\d{3})\b`)
	reOTPKeyword      = regexp.MustCompile(`(?i)(?:code|otp|pin|passcode|token|verif(?:ication)?|confirm(?:ation)?|کد|تأیید|تایید)[^0-9]{0,24}(\d{3}[\s-]?\d{3}|\d{4,8})\b`)
	reLink            = regexp.MustCompile(`https?://[^\s<>"'\)]+`)
	reAnchor          = regexp.MustCompile(`(?is)<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	reHTMLStyleScript = regexp.MustCompile(`(?is)<(style|script|head)\b[^>]*>.*?</(style|script|head)>`)
	reHTMLTag         = regexp.MustCompile(`<[^>]+>`)
	reVerifyLabel     = regexp.MustCompile(`(?i)verif|confirm|activat|validat|sign.?in|log.?in|magic|continue|click\s+here|open|تأیید|تایید|فعال.?سازی|ورود|ادامه`)
)

type AccountRecord struct {
	Email     string `json:"email"`
	Password  string `json:"password"`
	Token     string `json:"token"`
	CreatedAt string `json:"created_at"`
}

type BatchGenState struct {
	sync.Mutex
	IsRunning bool            `json:"is_running"`
	Target    int             `json:"target"`
	Done      int             `json:"done"`
	Successes []AccountRecord `json:"successes"`
	Errors    []string        `json:"errors"`
	cancel    context.CancelFunc
}

var (
	mu           sync.RWMutex
	accountCache = make(map[string]*AccountRecord)
	tokenCache   = make(map[string]string)
	mailTmCache  sync.Map
	mailTmGate   struct {
		sync.Mutex
		nextRequest time.Time
		blockedTill time.Time
	}
	credFilePath string
	batchState   BatchGenState
)

func doMailTmRequest(client *http.Client, request *http.Request) (*http.Response, error) {
	mailTmGate.Lock()
	defer mailTmGate.Unlock()
	if wait := time.Until(mailTmGate.blockedTill); wait > 0 {
		return nil, fmt.Errorf("mail.tm rate limit cooldown (%s remaining)", wait.Round(time.Second))
	}
	if wait := time.Until(mailTmGate.nextRequest); wait > 0 {
		time.Sleep(wait)
	}
	response, err := client.Do(request)
	mailTmGate.nextRequest = time.Now().Add(500 * time.Millisecond)
	if response != nil && response.StatusCode == http.StatusTooManyRequests {
		cooldown := 30 * time.Second
		if value := response.Header.Get("Retry-After"); value != "" {
			if seconds, parseErr := strconv.Atoi(value); parseErr == nil && seconds > 0 {
				cooldown = time.Duration(seconds) * time.Second
			} else if date, parseErr := http.ParseTime(value); parseErr == nil && time.Until(date) > 0 {
				cooldown = time.Until(date)
			}
		}
		mailTmGate.blockedTill = time.Now().Add(cooldown)
	}
	return response, err
}

type DisplayMessage struct {
	ID      string   `json:"id"`
	From    string   `json:"from"`
	Subject string   `json:"subject"`
	Date    string   `json:"date"`
	Text    string   `json:"text"`
	HTML    string   `json:"html"`
	OTP     string   `json:"otp"`
	Links   []string `json:"links"`
}

type MailboxResult struct {
	Email      string           `json:"email"`
	Messages   []DisplayMessage `json:"messages"`
	LastOTP    string           `json:"last_otp"`
	LastLink   string           `json:"last_link"`
	LastOTPAt  string           `json:"last_otp_at"`
	LastLinkAt string           `json:"last_link_at"`
}

func highlightDates(messages []DisplayMessage, otp, link string) (string, string) {
	var otpAt, linkAt string
	otpFound, linkFound := false, false
	for _, message := range messages {
		if !otpFound && otp != "" && message.OTP == otp {
			otpAt, otpFound = message.Date, true
		}
		if !linkFound && link != "" {
			for _, value := range message.Links {
				if value == link {
					linkAt, linkFound = message.Date, true
					break
				}
			}
		}
	}
	return otpAt, linkAt
}

func randomString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		num, _ := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		b[i] = letters[num.Int64()]
	}
	return string(b)
}

var guerrillaDomains = []string{
	"sharklasers.com",
	"guerrillamail.com",
	"grr.la",
	"spam4.me",
	"pokemail.net",
	"guerrillamailblock.com",
	"guerrillamail.net",
	"guerrillamail.org",
	"guerrillamail.biz",
}

type DomainOption struct {
	Domain   string `json:"domain"`
	Provider string `json:"provider"`
	Label    string `json:"label"`
}

func isGuerrillaDomain(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, d := range guerrillaDomains {
		if d == domain {
			return true
		}
	}
	return false
}

func emailDomain(email string) string {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(email)), "@", 2)
	if len(parts) == 2 {
		return parts[1]
	}
	return ""
}

func getMailTmDomains() ([]string, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "https://api.mail.tm/domains", nil)
	resp, err := doMailTmRequest(client, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mail.tm domains returned HTTP %d", resp.StatusCode)
	}

	var data struct {
		Members []struct {
			Domain    string `json:"domain"`
			IsActive  bool   `json:"isActive"`
			IsPrivate bool   `json:"isPrivate"`
		} `json:"hydra:member"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	var domains []string
	for _, member := range data.Members {
		if domain := strings.TrimSpace(member.Domain); domain != "" && member.IsActive && !member.IsPrivate {
			domains = append(domains, domain)
		}
	}
	if len(domains) == 0 {
		return nil, errors.New("mail.tm returned no active public domains")
	}
	return domains, nil
}

func getMailTmDomain() (string, error) {
	domains, err := getMailTmDomains()
	if err != nil {
		return "", err
	}
	return domains[0], nil
}

func sanitizePrefix(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
		if b.Len() >= 20 {
			break
		}
	}
	res := strings.Trim(b.String(), "._-")
	if res == "" {
		return "iii85iii"
	}
	return res
}

func newMailTmAddress(preferredDomain, prefix string) (string, string, error) {
	domain := strings.TrimSpace(preferredDomain)
	if domain == "" {
		var err error
		domain, err = getMailTmDomain()
		if err != nil {
			return "", "", err
		}
	}
	prefix = sanitizePrefix(prefix)
	for attempt := 0; attempt < 3; attempt++ {
		randID := randomString(10)
		email := fmt.Sprintf("%s_%s@%s", prefix, randID, domain)
		password := fmt.Sprintf("III85III_%s@2026", randomString(18))
		if err := createMailTmAccount(email, password); err == nil {
			return email, password, nil
		} else if !strings.Contains(strings.ToLower(err.Error()), "already exists") && !strings.Contains(err.Error(), "HTTP 422") {
			return "", "", err
		}
	}
	return "", "", errors.New("could not create a unique mail.tm account")
}

func newCatchmailAddress(prefix string) (string, string, error) {
	email := fmt.Sprintf("%s_%s@catchmail.io", sanitizePrefix(prefix), randomString(10))
	return email, "", nil
}

func getTempMailIoDomains() ([]string, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "https://api.internal.temp-mail.io/api/v3/domains", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("temp-mail.io domains returned HTTP %d", resp.StatusCode)
	}
	var data struct {
		Domains []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"domains"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	var domains []string
	for _, d := range data.Domains {
		name := strings.ToLower(strings.TrimSpace(d.Name))
		if name != "" && (d.Type == "" || d.Type == "public") {
			domains = append(domains, name)
		}
	}
	if len(domains) == 0 {
		return nil, errors.New("temp-mail.io returned no public domains")
	}
	return domains, nil
}

func newTempMailIoAddress(domain, prefix string) (string, string, error) {
	if domain == "" {
		domains, err := getTempMailIoDomains()
		if err != nil {
			return "", "", err
		}
		domain = domains[0]
	}
	name := sanitizePrefix(prefix) + "_" + randomString(10)
	body, _ := json.Marshal(map[string]string{
		"name":   name,
		"domain": domain,
	})
	client := &http.Client{Timeout: 10 * time.Second}
	req, _ := http.NewRequest(http.MethodPost, "https://api.internal.temp-mail.io/api/v3/email/new", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		return "", "", fmt.Errorf("temp-mail.io create failed (%d): %s", resp.StatusCode, string(raw))
	}
	var res struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", "", err
	}
	if res.Email == "" {
		res.Email = name + "@" + domain
	}
	return strings.ToLower(res.Email), "", nil
}

func newGuerrillaAddress(domain, prefix string) (string, string, error) {
	if !isGuerrillaDomain(domain) {
		domain = guerrillaDomains[0]
	}
	user := sanitizePrefix(prefix) + "_" + randomString(8)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("https://api.guerrillamail.com/ajax.php?f=get_email_address")
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var initRes struct {
		SidToken string `json:"sid_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&initRes); err != nil || initRes.SidToken == "" {
		return "", "", errors.New("guerrillamail session failed")
	}
	setURL := fmt.Sprintf("https://api.guerrillamail.com/ajax.php?f=set_email_user&email_user=%s&sid_token=%s", url.QueryEscape(user), url.QueryEscape(initRes.SidToken))
	setResp, err := client.Get(setURL)
	if err != nil {
		return "", "", err
	}
	defer setResp.Body.Close()
	if setResp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("guerrillamail returned HTTP %d", setResp.StatusCode)
	}
	return strings.ToLower(user + "@" + domain), "", nil
}

func listAvailableDomains() []DomainOption {
	var options []DomainOption
	options = append(options, DomainOption{
		Domain:   "catchmail.io",
		Provider: "catchmail",
		Label:    "catchmail.io (پیشنهادی)",
	})
	for _, d := range guerrillaDomains {
		options = append(options, DomainOption{
			Domain:   d,
			Provider: "guerrilla",
			Label:    d + " (GuerrillaMail)",
		})
	}
	if tmIoDomains, err := getTempMailIoDomains(); err == nil {
		for _, d := range tmIoDomains {
			options = append(options, DomainOption{
				Domain:   d,
				Provider: "tempmailio",
				Label:    d + " (TempMail.io)",
			})
		}
	}
	if mailTmDomains, err := getMailTmDomains(); err == nil {
		for _, d := range mailTmDomains {
			options = append(options, DomainOption{
				Domain:   d,
				Provider: "mailtm",
				Label:    d + " (Mail.tm)",
			})
		}
	} else {
		options = append(options, DomainOption{
			Domain:   "euploading.com",
			Provider: "mailtm",
			Label:    "euploading.com (Mail.tm)",
		})
	}
	return options
}

func newEmailBySelection(domain, provider, prefix string) (string, string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	provider = strings.ToLower(strings.TrimSpace(provider))
	if domain != "" {
		switch {
		case domain == "catchmail.io":
			return newCatchmailAddress(prefix)
		case isGuerrillaDomain(domain):
			return newGuerrillaAddress(domain, prefix)
		case provider == "tempmailio":
			return newTempMailIoAddress(domain, prefix)
		case provider == "mailtm":
			return newMailTmAddress(domain, prefix)
		default:
			if tmIoDomains, err := getTempMailIoDomains(); err == nil {
				for _, d := range tmIoDomains {
					if d == domain {
						return newTempMailIoAddress(domain, prefix)
					}
				}
			}
			return newMailTmAddress(domain, prefix)
		}
	}
	switch provider {
	case "catchmail":
		return newCatchmailAddress(prefix)
	case "guerrilla":
		return newGuerrillaAddress(guerrillaDomains[0], prefix)
	case "tempmailio":
		return newTempMailIoAddress("", prefix)
	default:
		return newMailTmAddress("", prefix)
	}
}

func newEmailWithFallback(domain, provider, prefix string, allowFallback bool) (string, string, error) {
	email, pass, err := newEmailBySelection(domain, provider, prefix)
	if err == nil || !allowFallback {
		return email, pass, err
	}
	fallbacks := []struct {
		domain   string
		provider string
	}{
		{"catchmail.io", "catchmail"},
		{"sharklasers.com", "guerrilla"},
		{"", "tempmailio"},
	}
	for _, fb := range fallbacks {
		if strings.EqualFold(fb.domain, domain) && fb.domain != "" {
			continue
		}
		if e, p, fErr := newEmailBySelection(fb.domain, fb.provider, prefix); fErr == nil {
			return e, p, nil
		}
	}
	return "", "", err
}

type ProviderHealth struct {
	Provider  string `json:"provider"`
	Label     string `json:"label"`
	Status    string `json:"status"`
	LatencyMs int64  `json:"latency_ms"`
}

func checkProvidersHealth() []ProviderHealth {
	type probe struct {
		provider string
		label    string
		url      string
	}
	probes := []probe{
		{"catchmail", "catchmail.io", "https://api.catchmail.io/api/v1/mailbox?address=healthcheck@catchmail.io"},
		{"guerrilla", "GuerrillaMail", "https://api.guerrillamail.com/ajax.php?f=get_email_address"},
		{"tempmailio", "TempMail.io", "https://api.internal.temp-mail.io/api/v3/domains"},
		{"mailtm", "Mail.tm", "https://api.mail.tm/domains"},
	}
	results := make([]ProviderHealth, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func(idx int, pr probe) {
			defer wg.Done()
			start := time.Now()
			client := &http.Client{Timeout: 4 * time.Second}
			req, _ := http.NewRequest(http.MethodGet, pr.url, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			resp, err := client.Do(req)
			lat := time.Since(start).Milliseconds()
			status := "down"
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					status = "ok"
				} else if resp.StatusCode == http.StatusTooManyRequests {
					status = "rate_limited"
				}
			}
			results[idx] = ProviderHealth{
				Provider:  pr.provider,
				Label:     pr.label,
				Status:    status,
				LatencyMs: lat,
			}
		}(i, p)
	}
	wg.Wait()
	return results
}

func createMailTmAccount(email, password string) error {
	client := &http.Client{Timeout: 10 * time.Second}
	body, _ := json.Marshal(map[string]string{
		"address":  strings.ToLower(email),
		"password": password,
	})
	req, _ := http.NewRequest(http.MethodPost, "https://api.mail.tm/accounts", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := doMailTmRequest(client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("create account failed (%d): %s", resp.StatusCode, string(raw))
	}
	return nil
}

func getMailTmToken(email, password string) (string, error) {
	email = strings.ToLower(email)
	mu.RLock()
	if t, ok := tokenCache[email]; ok && t != "" {
		mu.RUnlock()
		return t, nil
	}
	mu.RUnlock()

	client := &http.Client{Timeout: 10 * time.Second}
	body, _ := json.Marshal(map[string]string{
		"address":  email,
		"password": password,
	})
	req, _ := http.NewRequest(http.MethodPost, "https://api.mail.tm/token", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := doMailTmRequest(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var res struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", err
	}
	if res.Token == "" {
		return "", errors.New("empty token returned")
	}

	mu.Lock()
	tokenCache[email] = res.Token
	mu.Unlock()
	return res.Token, nil
}

func extractOTP(text string) string {
	if m := reOTPKeyword.FindStringSubmatch(text); len(m) >= 2 {
		cleaned := strings.NewReplacer(" ", "", "-", "").Replace(m[1])
		if len(cleaned) >= 4 && len(cleaned) <= 8 {
			return cleaned
		}
	}
	if m := reDashedCode.FindStringSubmatch(text); len(m) == 3 {
		return m[1] + m[2]
	}
	matches := reCode.FindAllString(text, -1)
	fallback := ""
	for _, m := range matches {
		if len(m) >= 4 && len(m) <= 8 {
			if n, err := strconv.Atoi(m); err == nil && len(m) == 4 && n >= 2020 && n <= 2035 {
				if fallback == "" {
					fallback = m
				}
				continue
			}
			return m
		}
	}
	return fallback
}

func htmlToPlainText(rawHTML string) string {
	if rawHTML == "" {
		return ""
	}
	cleaned := reHTMLStyleScript.ReplaceAllString(rawHTML, " ")
	cleaned = reHTMLTag.ReplaceAllString(cleaned, " ")
	return html.UnescapeString(cleaned)
}

func extractMessageOTP(subject, text, rawHTML string) string {
	if otp := extractOTP(subject + "\n" + text); otp != "" {
		return otp
	}
	if rawHTML != "" {
		return extractOTP(htmlToPlainText(rawHTML))
	}
	return ""
}

func extractVerificationLinks(text string) []string {
	matches := reLink.FindAllString(text, -1)
	var links []string
	seen := make(map[string]bool)
	add := func(value string, labeled bool) {
		value = html.UnescapeString(strings.TrimRight(value, ".,;)\"'>]}"))
		parsed, err := url.Parse(value)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
			return
		}
		switch strings.ToLower(filepath.Ext(parsed.Path)) {
		case ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".woff", ".woff2":
			return
		}
		lower := strings.ToLower(parsed.Path + "?" + parsed.RawQuery)
		actionable := reVerifyLabel.MatchString(lower) ||
			strings.Contains(lower, "token=") ||
			strings.Contains(lower, "code=") ||
			strings.Contains(lower, "key=") ||
			strings.Contains(lower, "ticket=") ||
			strings.Contains(lower, "otp=") ||
			strings.Contains(lower, "hash=") ||
			strings.Contains(lower, "sig=") ||
			strings.Contains(lower, "oobcode=") ||
			strings.Contains(lower, "auth/") ||
			strings.Contains(lower, "callback")
		if (labeled || actionable) && !seen[value] {
			seen[value] = true
			links = append(links, value)
		}
	}
	for _, value := range matches {
		add(value, false)
	}
	for _, anchor := range reAnchor.FindAllStringSubmatch(text, -1) {
		label := html.UnescapeString(reHTMLTag.ReplaceAllString(anchor[2], " "))
		add(anchor[1], reVerifyLabel.MatchString(label))
	}
	return links
}

// Providers do not guarantee that the inbox is returned newest first.
func latestMessageValues(messages []DisplayMessage) (string, string) {
	sort.SliceStable(messages, func(i, j int) bool {
		return messageTime(messages[i].Date).After(messageTime(messages[j].Date))
	})
	var otp, link string
	for _, message := range messages {
		if otp == "" && message.OTP != "" {
			otp = message.OTP
		}
		if link == "" && len(message.Links) > 0 {
			link = message.Links[0]
		}
	}
	return otp, link
}

func messageTime(value string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, time.RFC1123Z, time.RFC1123, time.RFC822Z, "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed
		}
	}
	if epoch, err := strconv.ParseInt(value, 10, 64); err == nil {
		if epoch > 1e12 {
			return time.UnixMilli(epoch)
		}
		return time.Unix(epoch, 0)
	}
	return time.Time{}
}

func normalizedMessageDate(value string) string {
	parsed := messageTime(value)
	if parsed.IsZero() {
		return ""
	}
	return parsed.UTC().Format(time.RFC3339Nano)
}

type messageDates struct {
	CreatedAt  string `json:"createdAt"`
	Created    string `json:"created_at"`
	Received   string `json:"received_at"`
	ReceivedAt string `json:"receivedAt"`
	Date       string `json:"date"`
}

func (dates messageDates) value() string {
	for _, value := range []string{dates.Received, dates.ReceivedAt, dates.CreatedAt, dates.Created, dates.Date} {
		if value != "" {
			return value
		}
	}
	return ""
}

// Fetch several message bodies at once, without letting a large inbox overwhelm
// the provider. Results stay in their original slots until they are sorted.
func fetchMessageDetails(count int, fetch func(int) error) error {
	var wg sync.WaitGroup
	var once sync.Once
	var firstError error
	jobs := make(chan int)
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if err := fetch(index); err != nil {
					once.Do(func() { firstError = err })
				}
			}
		}()
	}
	for index := 0; index < count; index++ {
		jobs <- index
	}
	close(jobs)
	wg.Wait()
	return firstError
}

func fetchMailTmMessages(email, password, token string) ([]DisplayMessage, string, string, error) {
	email = strings.ToLower(email)
	if token == "" && password != "" {
		var err error
		token, err = getMailTmToken(email, password)
		if err != nil {
			return nil, "", "", err
		}
	}
	if token == "" {
		return nil, "", "", errors.New("no auth token or password found for account")
	}

	client := &http.Client{Timeout: 10 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "https://api.mail.tm/messages?page=1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := doMailTmRequest(client, req)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		mu.Lock()
		delete(tokenCache, email)
		mu.Unlock()
		if password != "" {
			token, err = getMailTmToken(email, password)
			if err == nil {
				resp.Body.Close()
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err = doMailTmRequest(client, req)
				if err != nil {
					return nil, "", "", err
				}
				defer resp.Body.Close()
			}
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("mail.tm inbox returned HTTP %d", resp.StatusCode)
	}

	var data struct {
		Members []struct {
			ID   string `json:"id"`
			From struct {
				Address string `json:"address"`
				Name    string `json:"name"`
			} `json:"from"`
			Subject   string `json:"subject"`
			Intro     string `json:"intro"`
			CreatedAt string `json:"createdAt"`
		} `json:"hydra:member"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, "", "", err
	}

	sort.SliceStable(data.Members, func(i, j int) bool {
		return messageTime(data.Members[i].CreatedAt).After(messageTime(data.Members[j].CreatedAt))
	})
	messages := make([]DisplayMessage, len(data.Members))
	for index, item := range data.Members {
		msg := DisplayMessage{
			ID:      item.ID,
			From:    item.From.Address,
			Subject: item.Subject,
			Date:    normalizedMessageDate(item.CreatedAt),
			Text:    item.Intro,
		}
		if item.From.Name != "" {
			msg.From = fmt.Sprintf("%s <%s>", item.From.Name, item.From.Address)
		}
		msg.OTP = extractOTP(msg.Subject + " " + msg.Text)
		msg.Links = extractVerificationLinks(msg.Subject + " " + msg.Text)
		messages[index] = msg
	}
	detailCount := len(data.Members)
	if detailCount > 5 {
		detailCount = 5
	}
	err = fetchMessageDetails(detailCount, func(index int) error {
		item := data.Members[index]
		msg := DisplayMessage{
			ID:      item.ID,
			From:    item.From.Address,
			Subject: item.Subject,
			Date:    normalizedMessageDate(item.CreatedAt),
			Text:    item.Intro,
		}
		if item.From.Name != "" {
			msg.From = fmt.Sprintf("%s <%s>", item.From.Name, item.From.Address)
		}
		cacheKey := email + ":" + item.ID
		if cached, ok := mailTmCache.Load(cacheKey); ok {
			messages[index] = cached.(DisplayMessage)
			return nil
		}

		detailReq, _ := http.NewRequest(http.MethodGet, "https://api.mail.tm/messages/"+item.ID, nil)
		detailReq.Header.Set("Authorization", "Bearer "+token)
		dResp, dErr := doMailTmRequest(client, detailReq)
		if dErr != nil {
			return dErr
		}
		defer dResp.Body.Close()
		if dResp.StatusCode != http.StatusOK {
			return fmt.Errorf("mail.tm message returned HTTP %d", dResp.StatusCode)
		}
		{
			var detail struct {
				Text string   `json:"text"`
				HTML []string `json:"html"`
			}
			if err := json.NewDecoder(dResp.Body).Decode(&detail); err != nil {
				return err
			}
			if detail.Text != "" {
				msg.Text = detail.Text
			}
			if len(detail.HTML) > 0 {
				msg.HTML = strings.Join(detail.HTML, "\n")
			}
		}

		msg.OTP = extractMessageOTP(msg.Subject, msg.Text, msg.HTML)
		contentForScan := msg.Subject + " " + msg.Text + " " + msg.HTML
		msg.Links = extractVerificationLinks(contentForScan)
		messages[index] = msg
		mailTmCache.Store(cacheKey, msg)
		return nil
	})
	_ = err
	lastOTP, lastLink := latestMessageValues(messages)
	return messages, lastOTP, lastLink, nil
}

func fetchCatchmailMessages(email string) ([]DisplayMessage, string, string, error) {
	mailboxURL := fmt.Sprintf("https://api.catchmail.io/api/v1/mailbox?address=%s", url.QueryEscape(email))
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(mailboxURL)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("catchmail inbox returned HTTP %d", resp.StatusCode)
	}

	var mBox struct {
		Messages []struct {
			ID      string `json:"id"`
			From    string `json:"from"`
			Subject string `json:"subject"`
			messageDates
		} `json:"messages"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&mBox); err != nil {
		return nil, "", "", err
	}
	list := make([]DisplayMessage, len(mBox.Messages))
	err = fetchMessageDetails(len(mBox.Messages), func(index int) error {
		m := mBox.Messages[index]
		list[index] = DisplayMessage{
			ID:      m.ID,
			From:    m.From,
			Subject: m.Subject,
			Date:    normalizedMessageDate(m.messageDates.value()),
			Text:    m.Subject,
		}
		detailURL := fmt.Sprintf("https://api.catchmail.io/api/v1/message/%s?mailbox=%s", url.PathEscape(m.ID), url.QueryEscape(email))
		dResp, err := client.Get(detailURL)
		bodyText := m.Subject
		bodyHTML := ""
		date := m.messageDates.value()
		if err != nil {
			return err
		}
		defer dResp.Body.Close()
		if dResp.StatusCode != http.StatusOK {
			return fmt.Errorf("catchmail message returned HTTP %d", dResp.StatusCode)
		}
		{
			var detail struct {
				messageDates
				Body struct {
					Text string `json:"text"`
					HTML string `json:"html"`
				} `json:"body"`
			}
			if err := json.NewDecoder(dResp.Body).Decode(&detail); err != nil {
				return err
			}
			if value := detail.messageDates.value(); value != "" {
				date = value
			}
			if detail.Body.Text != "" {
				bodyText = detail.Body.Text
			}
			if detail.Body.HTML != "" {
				bodyHTML = detail.Body.HTML
			}
		}

		otp := extractMessageOTP(m.Subject, bodyText, bodyHTML)
		content := m.Subject + " " + bodyText + " " + bodyHTML
		links := extractVerificationLinks(content)
		list[index] = DisplayMessage{
			ID:      m.ID,
			From:    m.From,
			Subject: m.Subject,
			Date:    normalizedMessageDate(date),
			Text:    bodyText,
			HTML:    bodyHTML,
			OTP:     otp,
			Links:   links,
		}
		return nil
	})
	_ = err
	lastOTP, lastLink := latestMessageValues(list)
	return list, lastOTP, lastLink, nil
}

func fetchGuerrillaMessages(email string) ([]DisplayMessage, string, string, error) {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(email)), "@", 2)
	if len(parts) != 2 || parts[0] == "" {
		return nil, "", "", errors.New("invalid guerrillamail address")
	}
	user := parts[0]
	client := &http.Client{Timeout: 10 * time.Second}

	initResp, err := client.Get("https://api.guerrillamail.com/ajax.php?f=get_email_address")
	if err != nil {
		return nil, "", "", err
	}
	defer initResp.Body.Close()
	var initData struct {
		SidToken string `json:"sid_token"`
	}
	if err := json.NewDecoder(initResp.Body).Decode(&initData); err != nil || initData.SidToken == "" {
		return nil, "", "", errors.New("guerrillamail session failed")
	}

	setURL := fmt.Sprintf("https://api.guerrillamail.com/ajax.php?f=set_email_user&email_user=%s&sid_token=%s", url.QueryEscape(user), url.QueryEscape(initData.SidToken))
	setResp, err := client.Get(setURL)
	if err != nil {
		return nil, "", "", err
	}
	defer setResp.Body.Close()
	var setData struct {
		SidToken string `json:"sid_token"`
	}
	_ = json.NewDecoder(setResp.Body).Decode(&setData)
	sid := initData.SidToken
	if setData.SidToken != "" {
		sid = setData.SidToken
	}

	listURL := fmt.Sprintf("https://api.guerrillamail.com/ajax.php?f=get_email_list&offset=0&sid_token=%s", url.QueryEscape(sid))
	listResp, err := client.Get(listURL)
	if err != nil {
		return nil, "", "", err
	}
	defer listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("guerrillamail returned HTTP %d", listResp.StatusCode)
	}

	var listData struct {
		List []struct {
			MailID      json.Number `json:"mail_id"`
			MailFrom    string      `json:"mail_from"`
			MailSubject string      `json:"mail_subject"`
			MailExcerpt string      `json:"mail_excerpt"`
			MailBody    string      `json:"mail_body"`
			MailDate    string      `json:"mail_date"`
			MailTs      json.Number `json:"mail_timestamp"`
			ContentType string      `json:"content_type"`
		} `json:"list"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listData); err != nil {
		return nil, "", "", err
	}

	var messages []DisplayMessage
	for _, item := range listData.List {
		idStr := item.MailID.String()
		if idStr == "1" && strings.EqualFold(item.MailFrom, "no-reply@guerrillamail.com") && strings.Contains(item.MailSubject, "Welcome to Guerrilla Mail") {
			continue
		}
		body := item.MailBody
		if body == "" {
			fetchURL := fmt.Sprintf("https://api.guerrillamail.com/ajax.php?f=fetch_email&email_id=%s&sid_token=%s", url.QueryEscape(idStr), url.QueryEscape(sid))
			if fResp, fErr := client.Get(fetchURL); fErr == nil {
				var detail struct {
					MailBody string `json:"mail_body"`
				}
				if json.NewDecoder(fResp.Body).Decode(&detail) == nil && detail.MailBody != "" {
					body = detail.MailBody
				}
				fResp.Body.Close()
			}
		}
		if body == "" {
			body = item.MailExcerpt
		}
		bodyText, bodyHTML := body, ""
		if strings.Contains(strings.ToLower(item.ContentType), "html") || strings.Contains(body, "<html") || strings.Contains(body, "<div") || strings.Contains(body, "<p>") || strings.Contains(body, "<a ") {
			bodyHTML = body
			bodyText = htmlToPlainText(body)
		}
		ts := item.MailTs.String()
		if ts == "" || ts == "0" {
			ts = item.MailDate
		}
		otp := extractMessageOTP(item.MailSubject, bodyText, bodyHTML)
		links := extractVerificationLinks(item.MailSubject + " " + bodyText + " " + bodyHTML)
		messages = append(messages, DisplayMessage{
			ID:      idStr,
			From:    item.MailFrom,
			Subject: item.MailSubject,
			Date:    normalizedMessageDate(ts),
			Text:    bodyText,
			HTML:    bodyHTML,
			OTP:     otp,
			Links:   links,
		})
	}
	lastOTP, lastLink := latestMessageValues(messages)
	return messages, lastOTP, lastLink, nil
}

func fetchTempMailIoMessages(email string) ([]DisplayMessage, string, string, error) {
	msgURL := fmt.Sprintf("https://api.internal.temp-mail.io/api/v3/email/%s/messages", url.PathEscape(strings.ToLower(strings.TrimSpace(email))))
	client := &http.Client{Timeout: 10 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, msgURL, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("temp-mail.io inbox returned HTTP %d", resp.StatusCode)
	}
	var rawMsgs []struct {
		ID        string `json:"id"`
		From      string `json:"from"`
		Subject   string `json:"subject"`
		BodyText  string `json:"body_text"`
		BodyHTML  string `json:"body_html"`
		CreatedAt string `json:"created_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rawMsgs); err != nil {
		return nil, "", "", err
	}
	messages := make([]DisplayMessage, 0, len(rawMsgs))
	for _, item := range rawMsgs {
		otp := extractMessageOTP(item.Subject, item.BodyText, item.BodyHTML)
		links := extractVerificationLinks(item.Subject + " " + item.BodyText + " " + item.BodyHTML)
		messages = append(messages, DisplayMessage{
			ID:      item.ID,
			From:    item.From,
			Subject: item.Subject,
			Date:    normalizedMessageDate(item.CreatedAt),
			Text:    item.BodyText,
			HTML:    item.BodyHTML,
			OTP:     otp,
			Links:   links,
		})
	}
	lastOTP, lastLink := latestMessageValues(messages)
	return messages, lastOTP, lastLink, nil
}

func loadCredentials(path string) {
	mu.Lock()
	defer mu.Unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		parts := strings.Split(l, "|")
		authPart := strings.TrimSpace(parts[0])
		colonIdx := strings.Index(authPart, ":")
		if colonIdx == -1 {
			continue
		}
		email := strings.ToLower(strings.TrimSpace(authPart[:colonIdx]))
		pass := strings.TrimSpace(authPart[colonIdx+1:])

		token := ""
		created := ""
		for _, p := range parts[1:] {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(p, "Token:") {
				token = strings.TrimSpace(strings.TrimPrefix(p, "Token:"))
			} else if strings.HasPrefix(p, "RefreshToken:") {
				// RefreshToken
			} else if strings.HasPrefix(p, "Created:") {
				created = strings.TrimSpace(strings.TrimPrefix(p, "Created:"))
			}
		}

		rec := &AccountRecord{
			Email:     email,
			Password:  pass,
			Token:     token,
			CreatedAt: created,
		}
		accountCache[email] = rec
		if token != "" {
			tokenCache[email] = token
		}
	}
}

func saveNewAccountToFile(path string, rec *AccountRecord) error {
	mu.Lock()
	defer mu.Unlock()
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	line := fmt.Sprintf("%s:%s\n", rec.Email, rec.Password)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

func removeSavedAccount(path, email string) error {
	mu.Lock()
	defer mu.Unlock()
	if _, exists := accountCache[email]; !exists {
		return os.ErrNotExist
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		auth := strings.TrimSpace(strings.SplitN(line, "|", 2)[0])
		address, _, found := strings.Cut(auth, ":")
		if found && strings.EqualFold(strings.TrimSpace(address), email) {
			continue
		}
		kept = append(kept, line)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".accounts-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.WriteString(strings.Join(kept, "\n")); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	delete(accountCache, email)
	delete(tokenCache, email)
	return nil
}

func clearAllSavedAccounts(path string) error {
	mu.Lock()
	defer mu.Unlock()
	file, err := os.CreateTemp(filepath.Dir(path), ".accounts-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	accountCache = make(map[string]*AccountRecord)
	tokenCache = make(map[string]string)
	return nil
}

func startBatchGeneration(count int, domain, provider, prefix string, allowFallback bool) {
	batchState.Lock()
	if batchState.IsRunning {
		batchState.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	batchState.cancel = cancel
	batchState.IsRunning = true
	batchState.Target = count
	batchState.Done = 0
	batchState.Successes = []AccountRecord{}
	batchState.Errors = []string{}
	batchState.Unlock()

	go func() {
		workers := 3
		if workers > count {
			workers = count
		}
		tasks := make(chan int, count)
		for i := 1; i <= count; i++ {
			tasks <- i
		}
		close(tasks)

		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(wID int) {
				defer wg.Done()
				for item := range tasks {
					select {
					case <-ctx.Done():
						return
					default:
					}

					email, pass, cErr := newEmailWithFallback(domain, provider, prefix, allowFallback)
					if cErr != nil {
						errMsg := fmt.Sprintf("[%s] خطا در ایجاد اکانت %d: %v", time.Now().Format("15:04:05"), item, cErr)
						batchState.Lock()
						batchState.Errors = append(batchState.Errors, errMsg)
						batchState.Done++
						batchState.Unlock()
						continue
					}

					token := ""
					if pass != "" {
						token, _ = getMailTmToken(email, pass)
					}
					rec := AccountRecord{
						Email:     email,
						Password:  pass,
						Token:     token,
						CreatedAt: time.Now().Format("2006-01-02 15:04:05"),
					}

					mu.Lock()
					accountCache[email] = &rec
					mu.Unlock()

					_ = saveNewAccountToFile(credFilePath, &rec)

					batchState.Lock()
					batchState.Successes = append(batchState.Successes, rec)
					batchState.Done++
					batchState.Unlock()
				}
			}(w)
		}

		wg.Wait()
		batchState.Lock()
		batchState.IsRunning = false
		batchState.Unlock()
	}()
}

const uiTemplate = `<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MailPulse — Disposable Email & Live OTP Hub</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%232dd4bf'/%3E%3Cstop offset='55%25' stop-color='%2338bdf8'/%3E%3Cstop offset='100%25' stop-color='%23a78bfa'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='64' height='64' rx='16' fill='%23060a14'/%3E%3Ccircle cx='32' cy='32' r='24' fill='none' stroke='url(%23g)' stroke-width='2.5' stroke-dasharray='96 24'/%3E%3Crect x='17' y='22' width='30' height='20' rx='5' fill='none' stroke='url(%23g)' stroke-width='3'/%3E%3Cpath d='M19 24l13 10 13-10' fill='none' stroke='url(%23g)' stroke-width='3' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
    <style>
        :root {
            --bg-color: #060a14;
            --bg-radial-1: rgba(45, 212, 191, 0.11);
            --bg-radial-2: rgba(139, 92, 246, 0.11);
            --surface: rgba(13, 21, 38, 0.72);
            --surface-solid: #0d1526;
            --surface-hover: rgba(26, 38, 64, 0.82);
            --border: rgba(148, 163, 184, 0.15);
            --border-strong: rgba(45, 212, 191, 0.42);
            --primary: #38bdf8;
            --primary-teal: #2dd4bf;
            --primary-deep: #0284c7;
            --primary-glow: rgba(45, 212, 191, 0.22);
            --success: #34d399;
            --success-bg: rgba(16, 185, 129, 0.11);
            --error: #fb7185;
            --error-bg: rgba(244, 63, 94, 0.10);
            --text-main: #eef2ff;
            --text-muted: #94a3b8;
            --accent: #a78bfa;
            --radius-lg: 16px;
            --radius-md: 11px;
            --radius-sm: 8px;
        }
        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: "Vazirmatn", Tahoma, "Segoe UI", system-ui, -apple-system, sans-serif;
        }
        html { scroll-behavior: smooth; }
        body {
            background: var(--bg-color);
            color: var(--text-main);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            line-height: 1.6;
            overflow-x: hidden;
            position: relative;
        }

        /* Live Rotating Ambient Illusion Stage */
        .ambient-stage {
            position: fixed;
            inset: 0;
            z-index: 0;
            pointer-events: none;
            overflow: hidden;
        }
        .illusion-orb {
            position: absolute;
            border-radius: 50%;
            filter: blur(75px);
            opacity: 0.42;
            will-change: transform;
        }
        .illusion-orb-1 {
            width: 760px;
            height: 760px;
            top: -260px;
            right: -180px;
            background: conic-gradient(from 0deg, rgba(45, 212, 191, 0.32), rgba(56, 189, 248, 0.22), rgba(139, 92, 246, 0.26), rgba(45, 212, 191, 0.32));
            animation: slowSpin 42s linear infinite;
        }
        .illusion-orb-2 {
            width: 680px;
            height: 680px;
            bottom: -240px;
            left: -180px;
            background: conic-gradient(from 180deg, rgba(167, 139, 250, 0.28), rgba(56, 189, 248, 0.22), rgba(16, 185, 129, 0.22), rgba(167, 139, 250, 0.28));
            animation: reverseSpin 54s linear infinite;
        }
        .illusion-ring {
            position: absolute;
            top: 50%;
            left: 50%;
            border-radius: 50%;
            transform: translate(-50%, -50%);
            will-change: transform;
        }
        .illusion-ring-outer {
            width: 980px;
            height: 980px;
            border: 1px dashed rgba(56, 189, 248, 0.12);
            box-shadow: inset 0 0 80px rgba(45, 212, 191, 0.04);
            animation: slowSpinCentered 75s linear infinite;
        }
        .illusion-ring-inner {
            width: 640px;
            height: 640px;
            border: 1px solid rgba(167, 139, 250, 0.10);
            border-top-color: rgba(45, 212, 191, 0.32);
            border-right-color: rgba(56, 189, 248, 0.22);
            animation: reverseSpinCentered 48s linear infinite;
        }
        header, .app-layout, .toast { position: relative; z-index: 1; }
        @keyframes slowSpin {
            from { transform: rotate(0deg) scale(1); }
            50% { transform: rotate(180deg) scale(1.06); }
            to { transform: rotate(360deg) scale(1); }
        }
        @keyframes reverseSpin {
            from { transform: rotate(360deg) scale(1); }
            50% { transform: rotate(180deg) scale(1.05); }
            to { transform: rotate(0deg) scale(1); }
        }
        @keyframes slowSpinCentered {
            from { transform: translate(-50%, -50%) rotate(0deg); }
            to { transform: translate(-50%, -50%) rotate(360deg); }
        }
        @keyframes reverseSpinCentered {
            from { transform: translate(-50%, -50%) rotate(360deg); }
            to { transform: translate(-50%, -50%) rotate(0deg); }
        }

        /* Custom Scrollbars */
        ::-webkit-scrollbar { width: 7px; height: 7px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.22); border-radius: 999px; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(56, 189, 248, 0.45); }

        /* Keyframes */
        @keyframes fadeSlideUp {
            from { opacity: 0; transform: translateY(8px); }
            to { opacity: 1; transform: translateY(0); }
        }
        @keyframes pulseRing {
            0% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.65); }
            70% { box-shadow: 0 0 0 8px rgba(52, 211, 153, 0); }
            100% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0); }
        }
        @keyframes sheen {
            0% { transform: translateX(-100%); }
            100% { transform: translateX(200%); }
        }
        @keyframes glowFloat {
            0%, 100% { box-shadow: 0 10px 30px -10px rgba(56, 189, 248, 0.25); }
            50% { box-shadow: 0 14px 36px -8px rgba(56, 189, 248, 0.42); }
        }

        /* Header */
        header {
            background: rgba(11, 18, 32, 0.82);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border-bottom: 1px solid var(--border);
            padding: 13px 26px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            position: sticky;
            top: 0;
            z-index: 100;
        }
        .logo-area { display: flex; align-items: center; gap: 12px; }
        .logo-badge {
            background: linear-gradient(135deg, #38bdf8, #818cf8);
            color: #061224;
            font-weight: 900;
            font-size: 13px;
            padding: 6px 12px;
            border-radius: 9px;
            letter-spacing: 1px;
            box-shadow: 0 4px 14px rgba(56, 189, 248, 0.35);
        }
        .logo-title { font-size: 17px; font-weight: 800; color: #f8fafc; letter-spacing: -0.2px; }
        .pulse-dot {
            width: 9px;
            height: 9px;
            border-radius: 50%;
            background: var(--success);
            animation: pulseRing 2s cubic-bezier(0.4, 0, 0.6, 1) infinite;
        }

        /* Layout */
        .app-layout {
            display: flex;
            flex: 1;
            max-width: 1680px;
            margin: 0 auto;
            width: 100%;
            padding: 20px 24px;
            gap: 22px;
        }

        /* Sidebar */
        .sidebar {
            width: 300px;
            flex-shrink: 0;
            background: var(--surface);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border: 1px solid var(--border);
            border-radius: var(--radius-lg);
            display: flex;
            flex-direction: column;
            height: calc(100vh - 104px);
            position: sticky;
            top: 80px;
            overflow: hidden;
            box-shadow: 0 18px 40px -24px rgba(0, 0, 0, 0.75);
        }
        .sidebar-header {
            padding: 16px;
            border-bottom: 1px solid var(--border);
            background: rgba(15, 23, 42, 0.55);
        }
        .sidebar-header input,
        .sidebar-header select {
            transition: border-color 0.2s ease, box-shadow 0.2s ease, background 0.2s ease;
        }
        .sidebar-header input:focus,
        .sidebar-header select:focus {
            outline: none;
            border-color: var(--primary) !important;
            box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.16);
        }

        .btn-new-email {
            width: 100%;
            position: relative;
            overflow: hidden;
            background: linear-gradient(135deg, #38bdf8, #2563eb);
            color: #ffffff;
            border: none;
            padding: 12px 14px;
            border-radius: var(--radius-md);
            font-weight: 800;
            font-size: 14px;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            transition: transform 0.18s ease, box-shadow 0.2s ease, filter 0.2s ease;
            box-shadow: 0 8px 22px -6px rgba(37, 99, 235, 0.55);
        }
        .btn-new-email::after {
            content: "";
            position: absolute;
            inset: 0;
            width: 45%;
            background: linear-gradient(90deg, transparent, rgba(255,255,255,0.22), transparent);
            transform: translateX(-120%);
            transition: transform 0.6s ease;
        }
        .btn-new-email:hover { transform: translateY(-1.5px); filter: brightness(1.08); }
        .btn-new-email:hover::after { transform: translateX(260%); }
        .btn-new-email:active { transform: scale(0.985); }

        .accounts-list { overflow-y: auto; flex: 1; padding: 10px; }
        .account-card {
            background: rgba(30, 41, 59, 0.52);
            border: 1px solid var(--border);
            border-radius: var(--radius-md);
            padding: 11px 12px;
            margin-bottom: 8px;
            cursor: pointer;
            transition: transform 0.16s ease, border-color 0.2s ease, background 0.2s ease, box-shadow 0.2s ease;
            direction: ltr;
            text-align: left;
            animation: fadeSlideUp 0.22s ease both;
        }
        .account-card:hover {
            border-color: rgba(56, 189, 248, 0.45);
            background: rgba(30, 41, 59, 0.86);
            transform: translateY(-1px);
        }
        .account-card.active {
            border-color: var(--primary);
            background: linear-gradient(135deg, rgba(56, 189, 248, 0.14), rgba(129, 140, 248, 0.08));
            box-shadow: 0 6px 20px -8px var(--primary-glow);
        }
        .account-email { font-size: 12.5px; font-weight: 700; color: #f8fafc; word-break: break-all; font-family: Consolas, monospace; }
        .account-date { font-size: 11px; color: var(--text-muted); margin-top: 4px; }

        /* Workspace */
        .workspace { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 16px; }

        /* Buttons */
        .btn-copy {
            background: rgba(30, 41, 59, 0.82);
            color: #e2e8f0;
            border: 1px solid var(--border);
            padding: 7px 13px;
            min-height: 34px;
            border-radius: var(--radius-sm);
            font-size: 12.5px;
            font-weight: 600;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            transition: transform 0.14s ease, background 0.18s ease, border-color 0.18s ease, color 0.18s ease;
        }
        .btn-copy:hover { background: rgba(51, 65, 85, 0.9); border-color: var(--primary); color: #fff; transform: translateY(-1px); }
        .btn-copy:active { transform: scale(0.97); }
        .btn-remove { background: rgba(244, 63, 94, 0.08); color: #fda4af; border-color: rgba(244, 63, 94, 0.3); }
        .btn-remove:hover { background: rgba(244, 63, 94, 0.2); border-color: var(--error); color: #fff; }

        .btn-start {
            background: linear-gradient(135deg, #38bdf8, #34d399);
            color: #06211a;
            border: none;
            padding: 10px 20px;
            border-radius: var(--radius-md);
            font-weight: 800;
            font-size: 13.5px;
            cursor: pointer;
            transition: transform 0.16s ease, filter 0.18s ease, box-shadow 0.2s ease;
            box-shadow: 0 6px 18px -6px rgba(52, 211, 153, 0.45);
        }
        .btn-start:hover { transform: translateY(-1px); filter: brightness(1.06); }
        .btn-start:active { transform: scale(0.98); }
        .btn-stop {
            background: linear-gradient(135deg, #fb7185, #e11d48);
            color: #fff;
            border: none;
            padding: 10px 18px;
            border-radius: var(--radius-md);
            font-weight: 700;
            font-size: 13.5px;
            cursor: pointer;
            transition: transform 0.16s ease;
        }
        .btn-stop:hover { transform: translateY(-1px); }

        /* Active Account Banner */
        .active-account-banner {
            order: 0;
            background: var(--surface);
            backdrop-filter: blur(16px);
            border: 1px solid var(--border);
            border-radius: var(--radius-lg);
            padding: 20px 22px;
            display: flex;
            flex-direction: column;
            gap: 14px;
            box-shadow: 0 16px 36px -24px rgba(0, 0, 0, 0.7);
            animation: fadeSlideUp 0.25s ease both;
        }
        .banner-row { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
        .email-display {
            font-size: 19px;
            font-weight: 800;
            color: var(--primary);
            direction: ltr;
            font-family: "JetBrains Mono", Consolas, monospace;
            overflow-wrap: anywhere;
        }
        .actions-group { display: flex; gap: 8px; flex-wrap: wrap; }

        /* OTP & Link Banners */
        .otp-banner {
            order: 1;
            position: relative;
            overflow: hidden;
            background: linear-gradient(135deg, rgba(14, 165, 233, 0.16), rgba(99, 102, 241, 0.16));
            border: 1px solid rgba(56, 189, 248, 0.5);
            border-radius: var(--radius-lg);
            padding: 16px 22px;
            text-align: right;
            display: none;
            animation: fadeSlideUp 0.28s ease both, glowFloat 3.5s ease-in-out infinite;
        }
        .otp-content { display: flex; align-items: center; justify-content: space-between; gap: 20px; flex-wrap: wrap; }
        .otp-number {
            display: inline-block;
            background: rgba(7, 11, 20, 0.65);
            border: 1px solid rgba(56, 189, 248, 0.4);
            border-radius: 12px;
            padding: 8px 20px;
            color: #e0f2fe;
            font-size: 34px;
            font-weight: 900;
            letter-spacing: 7px;
            font-family: "JetBrains Mono", Consolas, monospace;
            direction: ltr;
            cursor: pointer;
            transition: transform 0.16s ease, border-color 0.2s ease, background 0.2s ease;
        }
        .otp-number:hover { transform: scale(1.03); border-color: var(--primary); background: rgba(15, 23, 42, 0.9); }
        .otp-number:active { transform: scale(0.98); }

        .link-banner {
            order: 2;
            background: linear-gradient(135deg, rgba(16, 185, 129, 0.14), rgba(6, 182, 212, 0.1));
            border: 1px solid rgba(52, 211, 153, 0.45);
            border-radius: var(--radius-lg);
            padding: 16px 22px;
            display: none;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            animation: fadeSlideUp 0.28s ease both;
        }
        .link-copy { min-width: 0; flex: 1; }
        .link-address {
            display: block;
            direction: ltr;
            text-align: left;
            overflow-wrap: anywhere;
            color: #d1fae5;
            font-size: 12.5px;
            font-family: Consolas, monospace;
            margin-top: 8px;
            line-height: 1.65;
        }
        .received-time { display: block; color: #cbd5e1; font-size: 12px; line-height: 1.7; margin-top: 4px; }
        .btn-open-link {
            background: linear-gradient(135deg, #34d399, #10b981);
            color: #052e22;
            font-weight: 800;
            font-size: 13px;
            padding: 10px 18px;
            border-radius: var(--radius-md);
            text-decoration: none;
            white-space: nowrap;
            transition: transform 0.16s ease, filter 0.18s ease;
            box-shadow: 0 6px 18px -6px rgba(16, 185, 129, 0.5);
        }
        .btn-open-link:hover { transform: translateY(-1px); filter: brightness(1.06); }

        /* Messages Container & Reader */
        .messages-container {
            order: 3;
            background: var(--surface);
            backdrop-filter: blur(16px);
            border: 1px solid var(--border);
            border-radius: var(--radius-lg);
            padding: 0;
            min-height: 460px;
            overflow: hidden;
            box-shadow: 0 20px 44px -26px rgba(0, 0, 0, 0.75);
        }
        .inbox-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            padding: 16px 22px;
            border-bottom: 1px solid var(--border);
            background: rgba(15, 23, 42, 0.55);
        }
        .inbox-heading h1 { margin: 0; font-size: 18px; font-weight: 800; }
        #mailboxStatus {
            font-size: 12px;
            color: var(--text-muted);
            min-height: 22px;
            padding: 8px 22px;
            border-bottom: 1px solid rgba(148, 163, 184, 0.08);
            background: rgba(7, 11, 20, 0.35);
        }
        .mail-layout { display: grid; grid-template-columns: 280px minmax(0, 1fr); min-height: 460px; }
        .message-list { border-inline-end: 1px solid var(--border); max-height: 680px; overflow-y: auto; padding: 10px; }
        .message-item {
            width: 100%;
            display: block;
            text-align: right;
            border: 1px solid transparent;
            border-radius: var(--radius-md);
            background: transparent;
            color: #e2e8f0;
            padding: 13px 12px;
            cursor: pointer;
            margin-bottom: 6px;
            font: inherit;
            transition: background 0.16s ease, border-color 0.16s ease, transform 0.14s ease;
            animation: fadeSlideUp 0.2s ease both;
        }
        .message-item:hover { background: rgba(30, 41, 59, 0.72); transform: translateX(-2px); }
        .message-item.selected {
            background: linear-gradient(135deg, rgba(56, 189, 248, 0.16), rgba(30, 41, 59, 0.92));
            border-color: rgba(56, 189, 248, 0.5);
        }
        .message-item strong { display: block; font-size: 13.5px; line-height: 1.7; color: #f8fafc; }
        .message-sender { display: block; direction: ltr; text-align: right; overflow-wrap: anywhere; font-size: 11px; color: #94a3b8; margin-top: 5px; }
        .message-item time { display: block; font-size: 11px; color: #64748b; line-height: 1.7; margin-top: 4px; }
        .message-tag {
            display: inline-block;
            font-size: 10.5px;
            font-weight: 700;
            color: #bae6fd;
            background: rgba(56, 189, 248, 0.15);
            border: 1px solid rgba(56, 189, 248, 0.3);
            padding: 2px 8px;
            border-radius: 999px;
            margin-top: 7px;
        }

        .message-reader { min-width: 0; background: #f8fafc; color: #0f172a; padding: 28px 32px; }
        .reader-title { font-size: 21px; font-weight: 800; line-height: 1.7; margin: 0 0 12px; overflow-wrap: anywhere; color: #0f172a; }
        .reader-meta { font-size: 12px; color: #475569; line-height: 1.9; padding-bottom: 16px; border-bottom: 1px solid #e2e8f0; overflow-wrap: anywhere; }
        .reader-meta time { display: block; }
        .reader-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; margin: 18px 0; }
        .reader-actions a, .reader-actions button {
            border: 1px solid #cbd5e1;
            border-radius: var(--radius-sm);
            background: #eff6ff;
            color: #1e3a8a;
            padding: 8px 14px;
            font: inherit;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            transition: background 0.15s ease, transform 0.14s ease;
        }
        .reader-actions a:hover, .reader-actions button:hover { background: #dbeafe; transform: translateY(-1px); }
        .reader-body { max-width: 72ch; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 15.5px; line-height: 1.95; margin: 22px 0; color: #1e293b; }
        .original-message { margin-top: 22px; border-top: 1px solid #e2e8f0; padding-top: 14px; }
        .original-message summary { cursor: pointer; color: #1d4ed8; font-size: 13px; font-weight: 600; }
        .original-frame { width: 100%; min-height: 480px; border: 1px solid #e2e8f0; border-radius: 10px; margin-top: 12px; background: #ffffff; }
        .mail-empty { text-align: center; padding: 64px 20px; line-height: 2; color: var(--text-muted); font-size: 13.5px; }
        .message-reader .mail-empty { color: #64748b; }

        /* Batch Generator Card */
        .generator-card {
            order: 4;
            background: var(--surface);
            backdrop-filter: blur(16px);
            border: 1px solid var(--border);
            border-radius: var(--radius-lg);
            padding: 18px 22px;
        }
        .generator-card > summary { cursor: pointer; font-size: 14px; font-weight: 700; color: #e2e8f0; }
        .generator-card[open] > summary { margin-bottom: 18px; }
        .gen-controls { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }
        .input-count {
            background: #070b14;
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 9px 12px;
            color: #fff;
            font-size: 14px;
            width: 90px;
            text-align: center;
        }
        .progress-bar-bg { width: 100%; height: 10px; background: #070b14; border-radius: 999px; overflow: hidden; margin-bottom: 16px; border: 1px solid var(--border); }
        .progress-bar-fill {
            height: 100%;
            width: 0%;
            background: linear-gradient(90deg, #38bdf8, #34d399);
            transition: width 0.35s cubic-bezier(0.22, 1, 0.36, 1);
        }
        .results-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
        .box-success { background: var(--success-bg); border: 1px solid rgba(52, 211, 153, 0.3); border-radius: var(--radius-md); padding: 14px; max-height: 280px; overflow-y: auto; }
        .box-error { background: var(--error-bg); border: 1px solid rgba(251, 113, 133, 0.3); border-radius: var(--radius-md); padding: 14px; max-height: 280px; overflow-y: auto; }
        .box-title { font-size: 13.5px; font-weight: 700; margin-bottom: 10px; display: flex; justify-content: space-between; align-items: center; }
        .title-success { color: var(--success); }
        .title-error { color: var(--error); }
        .item-card { background: rgba(7, 11, 20, 0.72); border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 9px 12px; margin-bottom: 8px; font-size: 12px; direction: ltr; text-align: left; display: flex; justify-content: space-between; align-items: center; }
        .err-item { background: rgba(7, 11, 20, 0.72); border-left: 3px solid var(--error); padding: 8px 12px; margin-bottom: 6px; font-size: 12px; color: #fecdd3; direction: ltr; text-align: left; border-radius: 4px; }

        /* Toast */
        .toast {
            position: fixed;
            bottom: 24px;
            left: 24px;
            padding: 12px 20px;
            background: linear-gradient(135deg, #34d399, #10b981);
            color: #052e22;
            font-weight: 800;
            font-size: 13px;
            border-radius: 12px;
            box-shadow: 0 12px 30px rgba(0, 0, 0, 0.45);
            z-index: 200;
            animation: fadeSlideUp 0.2s ease both;
        }

        button, a, summary { -webkit-tap-highlight-color: transparent; }
        button:focus-visible, a:focus-visible, summary:focus-visible, input:focus-visible, select:focus-visible {
            outline: 2px solid var(--primary);
            outline-offset: 2px;
        }

        /* Day / Light Mode (toggled via Night Mode button) */
        body.light-mode {
            --bg-color: #eef3f9;
            --surface: rgba(255, 255, 255, 0.82);
            --surface-solid: #ffffff;
            --surface-hover: rgba(226, 232, 240, 0.72);
            --border: rgba(15, 23, 42, 0.12);
            --border-strong: rgba(2, 132, 199, 0.45);
            --primary: #0284c7;
            --primary-teal: #0d9488;
            --primary-glow: rgba(2, 132, 199, 0.18);
            --success: #059669;
            --error: #e11d48;
            --text-main: #0f172a;
            --text-muted: #475569;
        }
        body.light-mode header { background: rgba(255, 255, 255, 0.85); }
        body.light-mode .sidebar-header { background: rgba(248, 250, 252, 0.75); }
        body.light-mode .sidebar-header input,
        body.light-mode .sidebar-header select,
        body.light-mode #manualEmailInput,
        body.light-mode .input-count {
            background: #ffffff !important;
            color: #0f172a !important;
        }
        body.light-mode .account-card { background: rgba(241, 245, 249, 0.85); }
        body.light-mode .account-email { color: #0f172a; }
        body.light-mode .btn-copy { background: #f1f5f9; color: #0f172a; }
        body.light-mode .btn-copy:hover { background: #e2e8f0; color: #0284c7; }
        body.light-mode .inbox-heading { background: rgba(248, 250, 252, 0.8); }
        body.light-mode #mailboxStatus { background: rgba(241, 245, 249, 0.65); }
        body.light-mode .message-item { color: #1e293b; }
        body.light-mode .message-item strong { color: #0f172a; }
        body.light-mode .message-item:hover { background: rgba(226, 232, 240, 0.7); }
        body.light-mode .otp-number { background: #ffffff; color: #0369a1; }
        body.light-mode .link-address { color: #065f46; }
        body.light-mode .illusion-orb { opacity: 0.25; }
        body.light-mode .header-select { background: #ffffff; color: #0f172a; }
        .header-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
        .header-select {
            background: rgba(15, 23, 42, 0.85);
            color: var(--text-main);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 6px 10px;
            font-size: 12px;
            cursor: pointer;
            max-width: 190px;
        }

        @media (max-width: 1150px) {
            .app-layout { gap: 14px; padding: 14px; }
            .sidebar { width: 250px; }
            .mail-layout { grid-template-columns: 220px minmax(0, 1fr); }
            .message-reader { padding: 20px; }
        }
        @media (max-width: 850px) {
            .app-layout { flex-direction: column; }
            .sidebar { width: 100%; height: auto; position: static; }
            .accounts-list { max-height: 200px; }
            .mail-layout { grid-template-columns: 1fr; }
            .message-list { max-height: 250px; border-left: 0; border-bottom: 1px solid var(--border); }
            .link-banner { flex-wrap: wrap; }
            .link-copy { flex-basis: 100%; }
            .email-display { font-size: 16px; }
            #manualEmailInput { min-width: 0 !important; width: 100%; }
            .results-grid { grid-template-columns: 1fr; }
        }
        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after { animation: none !important; transition: none !important; }
        }
    </style>
</head>
<body>
    <div class="ambient-stage" aria-hidden="true">
        <div class="illusion-orb illusion-orb-1"></div>
        <div class="illusion-orb illusion-orb-2"></div>
        <div class="illusion-ring illusion-ring-outer"></div>
        <div class="illusion-ring illusion-ring-inner"></div>
    </div>
    <header>
        <div class="logo-area">
            <svg width="38" height="38" viewBox="0 0 64 64" aria-hidden="true" style="flex-shrink:0; filter: drop-shadow(0 4px 12px rgba(56,189,248,0.35));">
                <defs>
                    <linearGradient id="mpGrad" x1="0" y1="0" x2="1" y2="1">
                        <stop offset="0%" stop-color="#2dd4bf"/>
                        <stop offset="55%" stop-color="#38bdf8"/>
                        <stop offset="100%" stop-color="#a78bfa"/>
                    </linearGradient>
                </defs>
                <rect width="64" height="64" rx="16" fill="#0d1526" stroke="rgba(148,163,184,0.22)" stroke-width="2"/>
                <circle cx="32" cy="32" r="24" fill="none" stroke="url(#mpGrad)" stroke-width="2.2" stroke-dasharray="90 28" stroke-linecap="round"/>
                <rect x="17" y="22" width="30" height="20" rx="5" fill="none" stroke="url(#mpGrad)" stroke-width="2.8"/>
                <path d="M19 24l13 10 13-10" fill="none" stroke="url(#mpGrad)" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <div style="display:flex; flex-direction:column; line-height:1.25;">
                <span class="logo-title">MailPulse</span>
                <span style="font-size:11px; color:var(--text-muted); direction:ltr; text-align:right;">Pool-Gen · by III85III</span>
            </div>
        </div>
        <div class="header-controls">
            <select id="langSelect" class="header-select" aria-label="Language" onchange="setLanguage(this.value)"></select>
            <button type="button" id="themeToggleBtn" class="btn-copy" onclick="toggleTheme()" aria-label="Toggle Night Mode">🌙 Night</button>
            <div style="display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--success);">
                <span class="pulse-dot"></span>
                <span data-i18n="live_monitoring">Live monitoring active</span>
            </div>
        </div>
    </header>

    <div class="app-layout">
        <!-- Sidebar -->
        <aside class="sidebar">
            <div class="sidebar-header">
                <input type="text" id="prefixInput" aria-label="Custom prefix" style="width: 100%; margin-bottom: 6px; background: #0b0f17; border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; color: #fff; font-size: 12px; direction: ltr;" data-i18n-placeholder="prefix_placeholder" placeholder="Custom prefix (default: iii85iii)">
                <select id="domainSelect" aria-label="Temp mail domain" style="width: 100%; margin-bottom: 8px; background: #0b0f17; border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; color: #fff; font-size: 12px; direction: ltr;">
                    <option value="catchmail.io" data-provider="catchmail">catchmail.io (Recommended)</option>
                    <option value="sharklasers.com" data-provider="guerrilla">sharklasers.com (GuerrillaMail)</option>
                    <option value="guerrillamail.com" data-provider="guerrilla">guerrillamail.com (GuerrillaMail)</option>
                    <option value="grr.la" data-provider="guerrilla">grr.la (GuerrillaMail)</option>
                    <option value="spam4.me" data-provider="guerrilla">spam4.me (GuerrillaMail)</option>
                    <option value="pokemail.net" data-provider="guerrilla">pokemail.net (GuerrillaMail)</option>
                    <option value="euploading.com" data-provider="mailtm">euploading.com (Mail.tm)</option>
                </select>
                <button class="btn-new-email" onclick="createNewEmail()">
                    <span>＋</span>
                    <span data-i18n="new_email_btn">New Temp Email</span>
                </button>
                <button class="btn-copy" style="width: 100%; margin-top: 8px; justify-content: center;" onclick="copyAllAccounts()">
                    <span data-i18n="copy_all_btn">Copy All Accounts</span>
                </button>
                <div style="display: flex; gap: 6px; margin-top: 6px;">
                    <button class="btn-copy" style="flex: 1; justify-content: center; font-size: 11px; padding: 5px 6px;" onclick="exportAccounts('txt')" data-i18n="export_txt">Export TXT</button>
                    <button class="btn-copy" style="flex: 1; justify-content: center; font-size: 11px; padding: 5px 6px;" onclick="exportAccounts('json')" data-i18n="export_json">Export JSON</button>
                    <button class="btn-copy btn-remove" style="justify-content: center; font-size: 11px; padding: 5px 8px;" onclick="clearAllAccounts()" data-i18n="clear_all">Clear All</button>
                </div>
                <input type="text" id="sidebarSearch" style="width: 100%; margin-top: 8px; background: #0b0f17; border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; color: #fff; font-size: 12px; direction: ltr;" data-i18n-placeholder="search_placeholder" placeholder="Search accounts..." oninput="filterAccounts(this.value)">
            </div>
            <div class="accounts-list" id="accountsList"></div>
        </aside>

        <!-- Main Workspace -->
        <main class="workspace">
            <!-- Batch Generator Panel with Success / Error -->
            <details class="generator-card">
                <summary data-i18n="batch_title">Batch Account Generator & Logs</summary>
                <div class="gen-controls">
                    <label style="font-size: 13px; color: var(--text-muted);" data-i18n="batch_count">Count:</label>
                    <input type="number" id="batchCountInput" class="input-count" value="5" min="1" max="100">
                    <label style="font-size: 12px; color: var(--text-muted); display: inline-flex; align-items: center; gap: 5px; cursor: pointer;">
                        <input type="checkbox" id="autoFallbackCheck" checked>
                        <span data-i18n="auto_fallback">Auto-fallback on error</span>
                    </label>
                    <button class="btn-start" id="btnStartBatch" onclick="startBatch()" data-i18n="start_batch">🚀 Start Batch</button>
                    <button class="btn-stop" id="btnStopBatch" onclick="stopBatch()" style="display: none;" data-i18n="stop_batch">⏹ Stop</button>
                    <span id="genStatusText" style="font-size: 13px; color: var(--text-muted);" data-i18n="ready">Ready</span>
                </div>

                <div class="progress-bar-bg">
                    <div class="progress-bar-fill" id="progressBarFill"></div>
                </div>

                <!-- Real-time Success and Error sections -->
                <div class="results-grid">
                    <div class="box-success">
                        <div class="box-title title-success">
                            <span data-i18n="created_accounts">Created Accounts</span>
                            <span id="successCountBadge">0</span>
                        </div>
                        <div id="successListContainer">
                            <div style="text-align: center; color: var(--text-muted); font-size: 12px; padding: 20px;" data-i18n="no_created_yet">No accounts created yet.</div>
                        </div>
                    </div>

                    <div class="box-error">
                        <div class="box-title title-error">
                            <span data-i18n="generation_errors">Errors</span>
                            <span id="errorCountBadge">0</span>
                        </div>
                        <div id="errorListContainer">
                            <div style="text-align: center; color: var(--text-muted); font-size: 12px; padding: 20px;" data-i18n="no_errors">No errors recorded.</div>
                        </div>
                    </div>
                </div>
            </details>

            <!-- Active Account Banner & Input Box -->
            <div class="active-account-banner">
                <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;">
                    <span style="font-size: 14px; font-weight: 800;" data-i18n="inspect_heading">Which email inbox do you want to inspect?</span>
                    <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 12px; color: var(--text-muted);">
                        <label style="display: inline-flex; align-items: center; gap: 4px; cursor: pointer;"><input type="checkbox" id="notifyToggle" onchange="onNotifyToggleChange()"> <span data-i18n="notify_toggle">Sound / Desktop Alert</span></label>
                        <label style="display: inline-flex; align-items: center; gap: 4px; cursor: pointer;"><input type="checkbox" id="autoCopyToggle" onchange="saveTogglePrefs()"> <span data-i18n="autocopy_toggle">Auto-copy OTP</span></label>
                    </div>
                </div>
                <div id="healthBar" style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; font-size: 11px; color: var(--text-muted);">
                    <span data-i18n="health_checking">Providers status: checking…</span>
                </div>
                <div style="display: flex; gap: 10px; flex-wrap: wrap;">
                    <input type="text" id="manualEmailInput" style="flex: 1; min-width: 280px; background: #0b0f17; border: 2px solid var(--primary); border-radius: 8px; padding: 12px 16px; color: #fff; font-size: 15px; direction: ltr; font-family: monospace; font-weight: 700;" data-i18n-placeholder="manual_placeholder" placeholder="Paste or enter any email address here..." onkeydown="if(event.key==='Enter') applyManualEmail()">
                    <button class="btn-start" style="padding: 12px 22px; font-size: 14px;" onclick="applyManualEmail()" data-i18n="open_inbox">Open Inbox</button>
                </div>
                <div class="banner-row" style="margin-top: 4px; padding-top: 12px; border-top: 1px solid var(--border);">
                    <div>
                        <div style="font-size: 11px; color: var(--text-muted); margin-bottom: 2px;" data-i18n="active_email_label">Active Email:</div>
                        <div class="email-display" id="activeEmailDisplay">Loading...</div>
                    </div>
                    <div class="actions-group">
                        <button class="btn-copy" onclick="copyActiveEmail()" data-i18n="copy_email">📋 Copy Email</button>
                        <button class="btn-copy" onclick="copyActivePassword()" data-i18n="copy_password">🔑 Copy Password</button>
                    </div>
                </div>
                <div style="font-size: 12px; color: var(--text-muted);">
                    <span data-i18n="password_label">Password:</span> <code id="activePassDisplay" style="color: var(--primary);">-</code>
                </div>
            </div>

            <!-- OTP Highlight Card -->
            <div class="otp-banner" id="otpBanner">
                <div class="otp-content">
                    <div><div style="font-size: 14px; margin-bottom: 6px;" data-i18n="latest_otp">Latest Verification Code</div><time class="received-time" id="otpReceivedAt"></time><div style="font-size: 12px; color: var(--text-muted);" data-i18n="click_to_copy">Click the code to copy</div></div>
                    <button type="button" class="otp-number" id="otpValue" onclick="copyOTP()" aria-label="Copy OTP">------</button>
                </div>
            </div>

            <!-- Verification Link Banner -->
            <div class="link-banner" id="linkBanner">
                <div class="link-copy">
                    <div style="font-size: 15px; font-weight: 700;" data-i18n="verif_link">Verification Link</div>
                    <time class="received-time" id="linkReceivedAt"></time>
                    <div class="link-address" id="linkUrlDisplay"></div>
                </div>
                <a href="#" target="_blank" rel="noopener noreferrer" class="btn-open-link" id="btnOpenLink" data-i18n="open_link">Open Link</a>
                <button class="btn-copy" onclick="copyText(document.getElementById('btnOpenLink').href, t('link_label'))" data-i18n="copy_link">Copy Link</button>
            </div>

            <!-- Messages Area -->
            <div class="messages-container">
                <div class="inbox-heading">
                    <h1 data-i18n="inbox_title">Inbox</h1>
                    <div><span id="msgCountBadge" style="font-size: 12px; color: var(--text-muted);">0 messages</span> <button class="btn-copy" onclick="checkMessages()" data-i18n="refresh_btn">Refresh</button></div>
                </div>
                <div id="mailboxStatus" role="status" aria-live="polite"></div>
                <div class="mail-layout">
                    <div class="message-list" id="messagesArea" aria-label="Messages list"><div class="mail-empty" data-i18n="waiting_msg">Waiting for messages...</div></div>
                    <article class="message-reader" id="messageReader" aria-label="Message content"><div class="mail-empty" data-i18n="select_msg">Select a message to read.</div></article>
                </div>
            </div>
        </main>
    </div>

    <div class="toast" id="copyNotice" role="status" hidden></div>
    <script>
        var currentEmail = "";
        var currentPassword = "";
        var pollTimer = null;
        var batchPollTimer = null;
        var accounts = [];
        var mailboxVersion = 0;
        var mailboxController = null;
        var lastMailboxSignature = null;
        var batchAccountsSignature = null;
        var mailboxMessages = [];
        var selectedMessageID = null;
        var noticeTimer = null;
        var currentLang = 'en';

        var RTL_LANGS = { fa:1, ar:1, ur:1, he:1, ps:1, ku:1, sd:1, ug:1, yi:1, dv:1 };
        var LANG_LIST = [
            ['en','English (Global)'],
            ['fa','Persian (فارسی)'],
            ['ar','Arabic (العربية)'],
            ['es','Spanish (Español)'],
            ['fr','French (Français)'],
            ['de','German (Deutsch)'],
            ['tr','Turkish (Türkçe)'],
            ['ru','Russian (Русский)'],
            ['zh','Chinese (中文)'],
            ['ja','Japanese (日本語)'],
            ['ko','Korean (한국어)'],
            ['pt','Portuguese (Português)'],
            ['it','Italian (Italiano)'],
            ['hi','Hindi (हिन्दी)'],
            ['ur','Urdu (اردو)'],
            ['nl','Dutch (Nederlands)'],
            ['pl','Polish (Polski)'],
            ['sv','Swedish (Svenska)'],
            ['no','Norwegian (Norsk)'],
            ['da','Danish (Dansk)'],
            ['fi','Finnish (Suomi)'],
            ['el','Greek (Ελληνικά)'],
            ['cs','Czech (Čeština)'],
            ['ro','Romanian (Română)'],
            ['hu','Hungarian (Magyar)'],
            ['uk','Ukrainian (Українська)'],
            ['he','Hebrew (עברית)'],
            ['th','Thai (ไทย)'],
            ['vi','Vietnamese (Tiếng Việt)'],
            ['id','Indonesian (Bahasa Indonesia)'],
            ['ms','Malay (Bahasa Melayu)'],
            ['bn','Bengali (বাংলা)'],
            ['pa','Punjabi (ਪੰਜਾਬੀ)'],
            ['ta','Tamil (தமிழ்)'],
            ['te','Telugu (తెలుగు)'],
            ['mr','Marathi (मराठी)'],
            ['gu','Gujarati (ગુજરાતી)'],
            ['kn','Kannada (ಕನ್ನಡ)'],
            ['ml','Malayalam (മലയാളം)'],
            ['sw','Swahili (Kiswahili)'],
            ['am','Amharic (አማርኛ)'],
            ['yo','Yoruba (Yorùbá)'],
            ['ig','Igbo'],
            ['ha','Hausa'],
            ['zu','Zulu (isiZulu)'],
            ['af','Afrikaans'],
            ['az','Azerbaijani (Azərbaycan)'],
            ['ka','Georgian (ქართული)'],
            ['hy','Armenian (Հայերեն)'],
            ['kk','Kazakh (Қазақша)'],
            ['uz','Uzbek (Oʻzbek)'],
            ['tg','Tajik (Тоҷикӣ)'],
            ['ps','Pashto (پښتو)'],
            ['ku','Kurdish (کوردی)'],
            ['sq','Albanian (Shqip)'],
            ['sr','Serbian (Српски)'],
            ['hr','Croatian (Hrvatski)'],
            ['bs','Bosnian (Bosanski)'],
            ['bg','Bulgarian (Български)'],
            ['sk','Slovak (Slovenčina)'],
            ['sl','Slovenian (Slovenščina)'],
            ['lt','Lithuanian (Lietuvių)'],
            ['lv','Latvian (Latviešu)'],
            ['et','Estonian (Eesti)'],
            ['is','Icelandic (Íslenska)'],
            ['ga','Irish (Gaeilge)'],
            ['cy','Welsh (Cymraeg)'],
            ['ca','Catalan (Català)'],
            ['eu','Basque (Euskara)'],
            ['gl','Galician (Galego)'],
            ['mt','Maltese (Malti)'],
            ['lb','Luxembourgish'],
            ['be','Belarusian (Беларуская)'],
            ['mk','Macedonian (Македонски)'],
            ['mn','Mongolian (Монгол)'],
            ['ne','Nepali (नेपाली)'],
            ['si','Sinhala (සිංහල)'],
            ['my','Burmese (မြန်မာ)'],
            ['km','Khmer (ខ្មែរ)'],
            ['lo','Lao (ລາວ)'],
            ['fil','Filipino (Tagalog)'],
            ['mi','Maori (Māori)'],
            ['sm','Samoan'],
            ['haw','Hawaiian'],
            ['eo','Esperanto'],
            ['la','Latin'],
            ['yi','Yiddish (ייִדיש)'],
            ['so','Somali (Soomaali)'],
            ['om','Oromo'],
            ['ti','Tigrinya (ትግርኛ)'],
            ['rw','Kinyarwanda'],
            ['sn','Shona'],
            ['mg','Malagasy'],
            ['ceb','Cebuano'],
            ['jv','Javanese'],
            ['su','Sundanese'],
            ['hmn','Hmong'],
            ['tt','Tatar (Татар)'],
            ['ba','Bashkir'],
            ['tk','Turkmen (Türkmen)'],
            ['ky','Kyrgyz (Кыргызча)'],
            ['ug','Uyghur (ئۇيغۇرچە)'],
            ['bo','Tibetan (བོད་ཡིག)'],
            ['dz','Dzongkha'],
            ['as','Assamese'],
            ['or','Odia'],
            ['sd','Sindhi (سنڌي)'],
            ['dv','Dhivehi'],
            ['fj','Fijian'],
            ['to','Tongan']
        ];

        var I18N = {
            en: {
                live_monitoring: 'Live monitoring active',
                prefix_placeholder: 'Custom prefix (default: iii85iii)',
                new_email_btn: 'New Temp Email',
                copy_all_btn: 'Copy All Accounts',
                export_txt: 'Export TXT',
                export_json: 'Export JSON',
                clear_all: 'Clear All',
                search_placeholder: 'Search accounts...',
                batch_title: 'Batch Account Generator & Logs',
                batch_count: 'Count:',
                auto_fallback: 'Auto-fallback on error',
                start_batch: '🚀 Start Batch',
                stop_batch: '⏹ Stop',
                ready: 'Ready',
                created_accounts: 'Created Accounts',
                no_created_yet: 'No accounts created yet.',
                generation_errors: 'Errors',
                no_errors: 'No errors recorded.',
                inspect_heading: 'Which email inbox do you want to inspect?',
                notify_toggle: 'Sound / Desktop Alert',
                autocopy_toggle: 'Auto-copy OTP',
                health_checking: 'Providers status: checking…',
                providers_status: 'Providers:',
                check_status: 'Check',
                manual_placeholder: 'Paste or enter any email address here...',
                open_inbox: 'Open Inbox',
                active_email_label: 'Active Email:',
                copy_email: '📋 Copy Email',
                copy_password: '🔑 Copy Password',
                password_label: 'Password:',
                latest_otp: 'Latest Verification Code',
                click_to_copy: 'Click the code to copy',
                verif_link: 'Verification Link',
                open_link: 'Open Link',
                copy_link: 'Copy Link',
                inbox_title: 'Inbox',
                refresh_btn: 'Refresh',
                waiting_msg: 'Waiting for messages...',
                select_msg: 'Select a message to read.',
                messages_word: 'messages',
                no_email_selected: 'No email selected',
                select_or_create: 'Select an account or create a new temp email.',
                loading_msgs: 'Fetching messages…',
                last_checked: 'Last checked:',
                auto_refreshing: 'Auto-refreshing',
                fetch_failed: 'Failed to load messages:',
                retrying: 'Retrying…',
                copied: 'copied',
                email_label: 'Email',
                pass_word: 'Password',
                link_label: 'Link',
                otp_label: 'OTP',
                night_btn: '🌙 Night',
                day_btn: '☀️ Light',
                remove_btn: 'Delete',
                no_accounts_found: 'No accounts found.',
                no_msgs_yet: 'No messages yet.<br>Inbox refreshes automatically.',
                select_msg_hint: 'Incoming messages and codes will appear here.'
            },
            fa: {
                live_monitoring: 'مانیتورینگ زنده فعال است',
                prefix_placeholder: 'پیشوند دلخواه (پیش‌فرض: iii85iii)',
                new_email_btn: 'ساخت ایمیل موقت',
                copy_all_btn: 'کپی همه حساب‌ها',
                export_txt: 'خروجی TXT',
                export_json: 'خروجی JSON',
                clear_all: 'حذف همه',
                search_placeholder: 'جستجو در اکانت‌ها...',
                batch_title: 'ساخت دسته‌ای حساب و گزارش ساخت',
                batch_count: 'تعداد ساخت:',
                auto_fallback: 'سوئیچ خودکار در خطا',
                start_batch: '🚀 شروع ساخت دسته‌ای',
                stop_batch: '⏹ توقف',
                ready: 'آماده به کار',
                created_accounts: 'حساب‌های ساخته‌شده',
                no_created_yet: 'هنوز اکانتی ساخته نشده است.',
                generation_errors: 'خطاهای ساخت',
                no_errors: 'خطایی ثبت نشده است.',
                inspect_heading: 'صندوق کدام ایمیل را می‌خواهید ببینید؟',
                notify_toggle: 'اعلان صوتی/دسکتاپ',
                autocopy_toggle: 'کپی خودکار OTP',
                health_checking: 'وضعیت سرویس‌ها: در حال بررسی…',
                providers_status: 'وضعیت سرویس‌ها:',
                check_status: 'بررسی',
                manual_placeholder: 'آدرس ایمیل مورد نظر را اینجا وارد یا پیست کنید...',
                open_inbox: 'باز کردن صندوق',
                active_email_label: 'ایمیل در حال بررسی:',
                copy_email: '📋 کپی ایمیل',
                copy_password: '🔑 کپی رمز عبور',
                password_label: 'رمز عبور:',
                latest_otp: 'آخرین کد تأیید',
                click_to_copy: 'برای کپی، روی کد بزنید',
                verif_link: 'لینک تایید ایمیل',
                open_link: 'باز کردن لینک',
                copy_link: 'کپی لینک',
                inbox_title: 'صندوق ورودی',
                refresh_btn: 'بررسی دوباره',
                waiting_msg: 'در انتظار پیام...',
                select_msg: 'یک پیام را برای خواندن انتخاب کنید.',
                messages_word: 'پیام',
                no_email_selected: 'ایمیلی انتخاب نشده است',
                select_or_create: 'یک حساب انتخاب کنید یا ایمیل موقت بسازید.',
                loading_msgs: 'در حال دریافت پیام‌ها…',
                last_checked: 'آخرین بررسی:',
                auto_refreshing: 'دریافت خودکار پیام‌ها',
                fetch_failed: 'دریافت پیام‌ها ناموفق بود:',
                retrying: 'تلاش مجدد…',
                copied: 'کپی شد',
                email_label: 'ایمیل',
                pass_word: 'رمز عبور',
                link_label: 'لینک',
                otp_label: 'کد تایید',
                night_btn: '🌙 شب',
                day_btn: '☀️ روز',
                remove_btn: 'حذف',
                no_accounts_found: 'موردی یافت نشد.',
                no_msgs_yet: 'هنوز پیامی نرسیده است.<br>صندوق به‌صورت خودکار بررسی می‌شود.',
                select_msg_hint: 'پیام که برسد، متن و کد آن اینجا نمایش داده می‌شود.'
            }
        };

        function t(key) {
            var dict = I18N[currentLang] || I18N.en;
            return dict[key] || I18N.en[key] || key;
        }

        function populateLanguages() {
            var sel = document.getElementById('langSelect');
            if (!sel) return;
            sel.innerHTML = '';
            for (var i = 0; i < LANG_LIST.length; i++) {
                var opt = document.createElement('option');
                opt.value = LANG_LIST[i][0];
                opt.textContent = LANG_LIST[i][1];
                sel.appendChild(opt);
            }
            var saved = localStorage.getItem('mailpulse_lang') || 'en';
            sel.value = saved;
            if (!sel.value) sel.value = 'en';
            setLanguage(sel.value, true);
        }

        function setLanguage(lang, skipSave) {
            currentLang = lang || 'en';
            if (!skipSave) localStorage.setItem('mailpulse_lang', currentLang);
            var isRTL = !!RTL_LANGS[currentLang];
            document.documentElement.lang = currentLang;
            document.documentElement.dir = isRTL ? 'rtl' : 'ltr';

            var nodes = document.querySelectorAll('[data-i18n]');
            for (var i = 0; i < nodes.length; i++) {
                nodes[i].innerText = t(nodes[i].getAttribute('data-i18n'));
            }
            var phs = document.querySelectorAll('[data-i18n-placeholder]');
            for (var j = 0; j < phs.length; j++) {
                phs[j].placeholder = t(phs[j].getAttribute('data-i18n-placeholder'));
            }
            updateThemeButton();
            renderAccountsList();
            if (mailboxMessages.length) renderMessages(mailboxMessages);
            loadHealth();
        }

        function updateThemeButton() {
            var btn = document.getElementById('themeToggleBtn');
            if (!btn) return;
            var isLight = document.body.classList.contains('light-mode');
            btn.innerText = isLight ? t('night_btn') : t('day_btn');
        }

        function applySavedTheme() {
            var mode = localStorage.getItem('mailpulse_theme') || 'night';
            if (mode === 'light') document.body.classList.add('light-mode');
            else document.body.classList.remove('light-mode');
            updateThemeButton();
        }

        function toggleTheme() {
            var isLight = document.body.classList.toggle('light-mode');
            localStorage.setItem('mailpulse_theme', isLight ? 'light' : 'night');
            updateThemeButton();
        }

        function updateHTML(element, html) {
            if (element.renderedHTML === html) return;
            var scrollTop = element.scrollTop;
            element.innerHTML = html;
            element.renderedHTML = html;
            element.scrollTop = scrollTop;
        }

        function loadDomains() {
            fetch('/api/domains')
                .then(function(res) { return res.json(); })
                .then(function(items) {
                    var sel = document.getElementById('domainSelect');
                    if (!sel || !Array.isArray(items) || !items.length) return;
                    var prev = sel.value;
                    sel.innerHTML = '';
                    for (var i = 0; i < items.length; i++) {
                        var opt = document.createElement('option');
                        opt.value = items[i].domain;
                        opt.setAttribute('data-provider', items[i].provider || '');
                        opt.textContent = items[i].label || items[i].domain;
                        sel.appendChild(opt);
                    }
                    if (prev) sel.value = prev;
                    if (!sel.value && sel.options.length) sel.selectedIndex = 0;
                })
                .catch(function() {});
        }

        var lastNotifiedOTP = '';
        var lastNotifiedLink = '';
        var hasBaselineSnapshot = false;

        function loadTogglePrefs() {
            var n = document.getElementById('notifyToggle');
            var a = document.getElementById('autoCopyToggle');
            if (n) n.checked = localStorage.getItem('poolgen_notify') === '1';
            if (a) a.checked = localStorage.getItem('poolgen_autocopy') === '1';
        }

        function saveTogglePrefs() {
            var n = document.getElementById('notifyToggle');
            var a = document.getElementById('autoCopyToggle');
            if (n) localStorage.setItem('poolgen_notify', n.checked ? '1' : '0');
            if (a) localStorage.setItem('poolgen_autocopy', a.checked ? '1' : '0');
        }

        function onNotifyToggleChange() {
            saveTogglePrefs();
            var n = document.getElementById('notifyToggle');
            if (n && n.checked && 'Notification' in window && Notification.permission === 'default') {
                Notification.requestPermission().catch(function() {});
            }
        }

        function playNotifyBeep() {
            try {
                var Ctx = window.AudioContext || window.webkitAudioContext;
                if (!Ctx) return;
                var ctx = new Ctx();
                var osc = ctx.createOscillator();
                var gain = ctx.createGain();
                osc.type = 'sine';
                osc.frequency.setValueAtTime(880, ctx.currentTime);
                gain.gain.setValueAtTime(0.08, ctx.currentTime);
                gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.25);
                osc.connect(gain);
                gain.connect(ctx.destination);
                osc.start();
                osc.stop(ctx.currentTime + 0.25);
            } catch (e) {}
        }

        function handleNewArrival(otp, link) {
            var newOTP = otp && otp !== lastNotifiedOTP;
            var newLink = link && link !== lastNotifiedLink;
            if (!hasBaselineSnapshot) {
                hasBaselineSnapshot = true;
                lastNotifiedOTP = otp || '';
                lastNotifiedLink = link || '';
                return;
            }
            if (!newOTP && !newLink) return;
            lastNotifiedOTP = otp || lastNotifiedOTP;
            lastNotifiedLink = link || lastNotifiedLink;

            var autoCopy = document.getElementById('autoCopyToggle');
            if (newOTP && autoCopy && autoCopy.checked && navigator.clipboard) {
                navigator.clipboard.writeText(otp).then(function() {
                    showNotice('کد تایید (' + otp + ') خودکار کپی شد');
                }).catch(function() {});
            }
            var notify = document.getElementById('notifyToggle');
            if (notify && notify.checked) {
                playNotifyBeep();
                if ('Notification' in window && Notification.permission === 'granted') {
                    var body = newOTP ? ('کد تایید: ' + otp) : 'لینک تایید جدید دریافت شد';
                    try { new Notification('MailPulse', { body: body }); } catch (e) {}
                }
            }
        }

        function loadHealth() {
            var bar = document.getElementById('healthBar');
            if (!bar) return;
            fetch('/api/health')
                .then(function(res) { return res.json(); })
                .then(function(list) {
                    if (!Array.isArray(list)) return;
                    var html = '<span>' + escapeHtml(t('providers_status')) + '</span>';
                    for (var i = 0; i < list.length; i++) {
                        var it = list[i];
                        var dot = it.status === 'ok' ? '#10b981' : (it.status === 'rate_limited' ? '#f59e0b' : '#ef4444');
                        var stateTxt = it.status === 'ok' ? (it.latency_ms + 'ms') : (it.status === 'rate_limited' ? '429' : 'down');
                        html += '<span style="display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;background:rgba(15,23,42,0.55);border:1px solid var(--border);direction:ltr;">' +
                            '<span style="width:7px;height:7px;border-radius:50%;background:' + dot + ';display:inline-block;"></span>' +
                            '<span>' + escapeHtml(it.label) + '</span>' +
                            '<span style="color:var(--text-muted);font-size:10px;">' + escapeHtml(stateTxt) + '</span>' +
                            '</span>';
                    }
                    html += '<button class="btn-copy" style="padding:2px 8px;font-size:10px;" onclick="loadHealth()">' + escapeHtml(t('check_status')) + '</button>';
                    updateHTML(bar, html);
                })
                .catch(function() {});
        }

        function exportAccounts(format) {
            if (!accounts || !accounts.length) {
                showNotice('هیچ حسابی برای خروجی وجود ندارد.');
                return;
            }
            var content = '';
            var mime = 'text/plain;charset=utf-8';
            var ext = 'txt';
            if (format === 'json') {
                content = JSON.stringify(accounts, null, 2);
                mime = 'application/json;charset=utf-8';
                ext = 'json';
            } else {
                content = accounts.map(function(a) { return a.email + ':' + (a.password || ''); }).join('\n');
            }
            var blob = new Blob([content], { type: mime });
            var a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = 'pool-gen-accounts.' + ext;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(a.href);
        }

        async function clearAllAccounts() {
            if (!accounts || !accounts.length) return;
            if (!confirm('همهٔ ' + accounts.length + ' حساب ذخیره‌شده حذف شوند؟')) return;
            try {
                var res = await fetch('/api/accounts?all=1', { method: 'DELETE' });
                if (!res.ok) throw new Error('failed');
                accounts = [];
                renderAccountsList();
                clearSelectedMailbox();
                showNotice('همه حساب‌ها حذف شدند.');
            } catch (e) {
                showNotice('حذف دسته‌ای ناموفق بود.');
            }
        }

        function init() {
            applySavedTheme();
            populateLanguages();
            loadTogglePrefs();
            loadDomains();
            loadHealth();
            loadAccounts().then(function() {
                if (accounts.length > 0) {
                    selectEmail(accounts[0].email, accounts[0].password);
                } else {
                    clearSelectedMailbox();
                }
            });
            batchPollTimer = setInterval(pollBatchStatus, 1500);
        }

        function loadAccounts() {
            return fetch('/api/accounts')
                .then(function(res) { return res.json(); })
                .then(function(data) {
                    accounts = data || [];
                    renderAccountsList();
                })
                .catch(function(e) { console.error(e); });
        }

        function copyText(val, label) {
            if (!val) return;
            navigator.clipboard.writeText(val).then(function() {
                showNotice(label + ' کپی شد');
            }).catch(function() { showNotice('کپی انجام نشد؛ متن را انتخاب و کپی کنید.'); });
        }

        function showNotice(text) {
            var notice = document.getElementById('copyNotice');
            notice.innerText = text;
            notice.hidden = false;
            if (noticeTimer) clearTimeout(noticeTimer);
            noticeTimer = setTimeout(function() { notice.hidden = true; }, 2600);
        }

        function receivedDate(value) {
            if (!value) return null;
            var number = /^\d+$/.test(String(value)) ? Number(value) : NaN;
            var date = new Date(Number.isNaN(number) ? value : (number < 1e12 ? number * 1000 : number));
            return Number.isNaN(date.getTime()) ? null : date;
        }

        function receivedLabel(value) {
            var date = receivedDate(value);
            if (!date) return 'زمان دریافت مشخص نیست';
            return 'دریافت: ' + new Intl.DateTimeFormat('fa-IR', {
                timeZone: 'Asia/Tehran', year: 'numeric', month: 'short', day: 'numeric',
                hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
            }).format(date) + ' (تهران)';
        }

        function updateReceivedTime(id, value) {
            var element = document.getElementById(id);
            element.innerText = receivedLabel(value);
            var date = receivedDate(value);
            if (date) element.dateTime = date.toISOString();
            else element.removeAttribute('datetime');
        }

        function messageKey(message, index) {
            return message.id || [message.date, message.from, message.subject, index].join('|');
        }

        function selectMessage(index) {
            if (!mailboxMessages[index]) return;
            selectedMessageID = messageKey(mailboxMessages[index], index);
            renderMessages(mailboxMessages);
        }

        function copyMessageLink(index, linkIndex) {
            if (mailboxMessages[index]) copyText(mailboxMessages[index].links[linkIndex], 'لینک');
        }

        function renderMessages(messages) {
            var previousLatest = mailboxMessages.length ? messageKey(mailboxMessages[0], 0) : null;
            var followLatest = !selectedMessageID || selectedMessageID === previousLatest;
            mailboxMessages = messages;
            var selectedIndex = messages.findIndex(function(message, index) { return messageKey(message, index) === selectedMessageID; });
            if (followLatest || selectedIndex < 0) selectedIndex = messages.length ? 0 : -1;
            selectedMessageID = selectedIndex >= 0 ? messageKey(messages[selectedIndex], selectedIndex) : null;
            document.getElementById('msgCountBadge').innerText = messages.length + ' ' + t('messages_word');
            var list = '';
            for (var i = 0; i < messages.length; i++) {
                var message = messages[i];
                list += '<button type="button" class="message-item ' + (i === selectedIndex ? 'selected' : '') + '" aria-pressed="' + (i === selectedIndex) + '" onclick="selectMessage(' + i + ')">';
                list += '<strong dir="auto">' + escapeHtml(message.subject || '(بدون موضوع)') + '</strong>';
                list += '<span class="message-sender">' + escapeHtml(message.from || 'فرستنده نامشخص') + '</span>';
                list += '<time>' + escapeHtml(receivedLabel(message.date)) + '</time>';
                if (message.otp) list += '<span class="message-tag">دارای کد تأیید</span>';
                else if (message.links && message.links.length) list += '<span class="message-tag">دارای لینک تایید</span>';
                list += '</button>';
            }
            updateHTML(document.getElementById('messagesArea'), list || '<div class="mail-empty">' + t('no_msgs_yet') + '</div>');
            var reader = document.getElementById('messageReader');
            if (selectedIndex < 0) {
                updateHTML(reader, '<div class="mail-empty">' + escapeHtml(t('select_msg_hint')) + '</div>');
                return;
            }
            var m = messages[selectedIndex];
            var html = '<h2 class="reader-title" dir="auto">' + escapeHtml(m.subject || '(بدون موضوع)') + '</h2>';
            html += '<div class="reader-meta"><div>از: <bdi>' + escapeHtml(m.from || 'فرستنده نامشخص') + '</bdi></div><time>' + escapeHtml(receivedLabel(m.date)) + '</time></div>';
            html += '<div class="reader-actions">';
            for (var j = 0; j < (m.links || []).length; j++) {
                html += '<a href="' + escapeHtml(m.links[j]) + '" target="_blank" rel="noopener noreferrer">باز کردن لینک' + (m.links.length > 1 ? ' ' + (j + 1) : '') + '</a>';
                html += '<button onclick="copyMessageLink(' + selectedIndex + ',' + j + ')">کپی لینک</button>';
            }
            html += '</div>';
            if (m.text) html += '<div class="reader-body" dir="auto">' + escapeHtml(m.text) + '</div>';
            if (m.html) {
                var policy = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">';
                var frame = '<iframe class="original-frame" sandbox="" referrerpolicy="no-referrer" title="نسخه اصلی پیام" srcdoc="' + escapeHtml(policy + m.html) + '"></iframe>';
                html += m.text ? '<details class="original-message"><summary>نمایش نسخهٔ اصلی ایمیل</summary>' + frame + '</details>' : frame;
            } else if (!m.text) html += '<div class="reader-body">این پیام متن قابل نمایشی ندارد.</div>';
            updateHTML(reader, html);
        }

        function copyAllAccounts() {
            if (!accounts || accounts.length === 0) {
                alert('هیچ اکانتی برای کپی وجود ندارد.');
                return;
            }
            var lines = accounts.map(function(a) { return a.email + ':' + a.password; }).join('\n');
            copyText(lines, accounts.length + ' حساب');
        }

        function applyManualEmail(val) {
            var input = document.getElementById('manualEmailInput');
            var emailVal = (val !== undefined ? val : (input ? input.value : "")).trim();
            if (!emailVal) {
                alert('لطفاً آدرس ایمیل را وارد کنید.');
                return;
            }
            var pass = "";
            var m = emailVal.match(/iii85iii_([a-z0-9]+)@/i);
            if (m) {
                pass = "III85III_" + m[1] + "@2026";
            }
            selectEmail(emailVal, pass);
        }

        function filterAccounts(query) {
            query = (query || "").toLowerCase().trim();
            if (!accounts || accounts.length === 0) return;
            var filtered = accounts.filter(function(a) {
                return a.email.toLowerCase().indexOf(query) !== -1;
            });
            renderAccountsList(filtered);
        }

        function renderAccountsList(customList) {
            var list = customList !== undefined ? customList : accounts;
            var listEl = document.getElementById('accountsList');
            if (!list || list.length === 0) {
                updateHTML(listEl, '<div style="text-align: center; color: var(--text-muted); font-size: 12px; padding: 20px;">' + escapeHtml(t('no_accounts_found')) + '</div>');
                return;
            }
            var html = '';
            for (var i = 0; i < list.length; i++) {
                var acc = list[i];
                var isActive = acc.email.toLowerCase() === currentEmail.toLowerCase();
                html += '<div class="account-card ' + (isActive ? 'active' : '') + '">';
                html += '<div style="cursor: pointer;" onclick="selectEmail(\'' + acc.email + '\', \'' + (acc.password || '') + '\')">';
                html += '<div class="account-email">' + (i + 1) + '. ' + acc.email + '</div>';
                html += '<div style="font-size: 11px; color: var(--primary); margin-top: 3px;">' + escapeHtml(t('password_label')) + ' ' + (acc.password || '') + '</div>';
                html += '</div>';
                html += '<div style="display: flex; gap: 6px; margin-top: 6px;">';
                html += '<button class="btn-copy" style="padding: 2px 8px; font-size: 11px; flex: 1;" onclick="copyText(\'' + acc.email + '\', t(\'email_label\'))">' + escapeHtml(t('copy_email')) + '</button>';
                html += '<button class="btn-copy" style="padding: 2px 8px; font-size: 11px; flex: 1;" onclick="copyText(\'' + acc.password + '\', t(\'pass_word\'))">' + escapeHtml(t('copy_password')) + '</button>';
                html += '<button class="btn-copy btn-remove" style="padding: 2px 8px; font-size: 11px;" onclick="removeAccount(\'' + acc.email + '\')">' + escapeHtml(t('remove_btn')) + '</button>';
                html += '</div>';
                html += '</div>';
            }
            updateHTML(listEl, html);
        }

        function clearSelectedMailbox() {
            mailboxVersion++;
            if (pollTimer) clearTimeout(pollTimer);
            if (mailboxController) mailboxController.abort();
            pollTimer = null;
            mailboxController = null;
            currentEmail = '';
            currentPassword = '';
            mailboxMessages = [];
            selectedMessageID = null;
            hasBaselineSnapshot = false;
            lastNotifiedOTP = '';
            lastNotifiedLink = '';
            lastMailboxSignature = null;
            document.getElementById('activeEmailDisplay').innerText = t('no_email_selected');
            document.getElementById('activePassDisplay').innerText = '—';
            document.getElementById('manualEmailInput').value = '';
            document.getElementById('otpBanner').style.display = 'none';
            document.getElementById('otpValue').innerText = '------';
            document.getElementById('linkBanner').style.display = 'none';
            document.getElementById('btnOpenLink').removeAttribute('href');
            document.getElementById('linkUrlDisplay').innerText = '';
            document.getElementById('linkReceivedAt').innerText = '';
            document.getElementById('otpReceivedAt').innerText = '';
            document.getElementById('mailboxStatus').innerText = t('select_or_create');
            renderMessages([]);
        }

        async function removeAccount(email) {
            if (!confirm('این ایمیل از فهرست برنامه حذف شود؟\n' + email)) return;
            try {
                var response = await fetch('/api/accounts?email=' + encodeURIComponent(email), { method: 'DELETE' });
                if (!response.ok) throw new Error('remove failed');
                var selected = currentEmail === email.toLowerCase();
                accounts = accounts.filter(function(account) { return account.email.toLowerCase() !== email.toLowerCase(); });
                renderAccountsList();
                if (selected) clearSelectedMailbox();
                await loadAccounts();
                if (selected && accounts.length) selectEmail(accounts[0].email, accounts[0].password);
                showNotice('حساب از فهرست حذف شد');
            } catch (error) {
                showNotice('حذف انجام نشد؛ دوباره تلاش کنید.');
            }
        }

        function selectEmail(email, password) {
            if (!email) return;
            var previousEmail = currentEmail;
            var previousPassword = currentPassword;
            currentEmail = email.toLowerCase().trim();
            for (var i = 0; i < accounts.length; i++) {
                if (accounts[i].email.toLowerCase() === currentEmail) {
                    password = accounts[i].password;
                    break;
                }
            }
            if (!password) {
                var m = currentEmail.match(/iii85iii_([a-z0-9]+)@/i);
                if (m) {
                    password = "III85III_" + m[1] + "@2026";
                }
            }
            currentPassword = password || "";

            if (previousEmail === currentEmail && previousPassword === currentPassword) {
                checkMessages();
                return;
            }
            mailboxVersion++;
            if (pollTimer) clearTimeout(pollTimer);
            if (mailboxController) mailboxController.abort();
            mailboxController = null;
            lastMailboxSignature = null;
            mailboxMessages = [];
            selectedMessageID = null;
            hasBaselineSnapshot = false;
            lastNotifiedOTP = '';
            lastNotifiedLink = '';
            updateHTML(document.getElementById('messageReader'), '<div class="mail-empty">در حال دریافت پیام‌ها…</div>');
            document.getElementById('otpBanner').style.display = 'none';
            document.getElementById('otpValue').innerText = '------';
            document.getElementById('linkBanner').style.display = 'none';
            document.getElementById('btnOpenLink').removeAttribute('href');
            document.getElementById('linkUrlDisplay').innerText = '';
            document.getElementById('linkReceivedAt').innerText = '';
            document.getElementById('otpReceivedAt').innerText = '';
            document.getElementById('msgCountBadge').innerText = '0 ' + t('messages_word');
            document.getElementById('mailboxStatus').innerText = t('loading_msgs');
            updateHTML(document.getElementById('messagesArea'), '<div style="text-align: center; color: var(--text-muted); padding: 30px;">' + escapeHtml(t('loading_msgs')) + '</div>');

            document.getElementById('activeEmailDisplay').innerText = currentEmail;
            document.getElementById('activePassDisplay').innerText = currentPassword || '(خودکار/بدون رمز)';
            var inp = document.getElementById('manualEmailInput');
            if (inp) inp.value = currentEmail;

            renderAccountsList();
            checkMessages();
        }

        function selectedDomainOption() {
            var el = document.getElementById('domainSelect');
            if (!el || !el.options.length) return { domain: 'catchmail.io', provider: 'catchmail' };
            var opt = el.options[el.selectedIndex];
            return {
                domain: el.value || 'catchmail.io',
                provider: (opt && opt.getAttribute('data-provider')) || ''
            };
        }

        function selectedPrefix() {
            var el = document.getElementById('prefixInput');
            return el ? el.value.trim() : '';
        }

        function createNewEmail() {
            var status = document.getElementById('genStatusText');
            status.innerText = 'در حال ساخت ایمیل و اتصال به صندوق…';
            var sel = selectedDomainOption();
            fetch('/api/new-email?domain=' + encodeURIComponent(sel.domain) + '&provider=' + encodeURIComponent(sel.provider) + '&prefix=' + encodeURIComponent(selectedPrefix()), { method: 'POST' })
                .then(function(res) {
                    return res.json().then(function(data) {
                        if (!res.ok || !data.success) throw new Error(data.error || 'ساخت ایمیل ناموفق بود.');
                        return data;
                    });
                })
                .then(function(data) {
                    status.innerText = 'ایمیل ساخته شد؛ صندوق در حال بررسی است.';
                    loadAccounts().then(function() { selectEmail(data.email, data.password); });
                })
                .catch(function(error) { status.innerText = 'خطا: ' + error.message; });
        }

        function startBatch() {
            var count = parseInt(document.getElementById('batchCountInput').value) || 5;
            var sel = selectedDomainOption();
            var fbEl = document.getElementById('autoFallbackCheck');
            var fb = (!fbEl || fbEl.checked) ? '1' : '0';
            fetch('/api/start-batch?count=' + count + '&domain=' + encodeURIComponent(sel.domain) + '&provider=' + encodeURIComponent(sel.provider) + '&prefix=' + encodeURIComponent(selectedPrefix()) + '&fallback=' + fb, { method: 'POST' })
                .then(function(res) { return res.json(); })
                .then(function() {
                    pollBatchStatus();
                });
        }

        function stopBatch() {
            fetch('/api/stop-batch', { method: 'POST' });
        }

        function pollBatchStatus() {
            fetch('/api/batch-status')
                .then(function(res) { return res.json(); })
                .then(function(data) {
                    var btnStart = document.getElementById('btnStartBatch');
                    var btnStop = document.getElementById('btnStopBatch');
                    var statusText = document.getElementById('genStatusText');
                    var fill = document.getElementById('progressBarFill');

                    if (data.is_running) {
                        btnStart.style.display = 'none';
                        btnStop.style.display = 'inline-block';
                        var pct = data.target > 0 ? Math.round((data.done / data.target) * 100) : 0;
                        fill.style.width = pct + '%';
                        statusText.innerText = 'در حال ساخت... (' + data.done + ' از ' + data.target + ') ' + pct + '%';
                    } else {
                        btnStart.style.display = 'inline-block';
                        btnStop.style.display = 'none';
                        if (data.target > 0 && data.done >= data.target) {
                            fill.style.width = '100%';
                            statusText.innerText = 'تکمیل شد (' + data.done + ' اکانت)';
                        }
                    }

                    var accountsSignature = JSON.stringify(data.successes || []);
                    if (accountsSignature !== batchAccountsSignature) {
                        batchAccountsSignature = accountsSignature;
                        if (data.successes && data.successes.length) loadAccounts();
                    }

                    // Render Successes
                    document.getElementById('successCountBadge').innerText = (data.successes ? data.successes.length : 0);
                    var sContainer = document.getElementById('successListContainer');
                    if (data.successes && data.successes.length > 0) {
                        var sHtml = '';
                        for (var i = data.successes.length - 1; i >= 0; i--) {
                            var s = data.successes[i];
                            sHtml += '<div class="item-card" style="flex-direction: column; gap: 4px;">';
                            sHtml += '<div style="display: flex; justify-content: space-between; align-items: center; width: 100%;">';
                            sHtml += '<strong style="color: #fff; font-size: 13px;">' + s.email + '</strong>';
                            sHtml += '<button class="btn-copy" style="padding: 2px 8px; font-size: 11px;" onclick="selectEmail(\'' + s.email + '\', \'' + s.password + '\')">اینباکس</button>';
                            sHtml += '</div>';
                            sHtml += '<div style="display: flex; justify-content: space-between; align-items: center; width: 100%; color: var(--primary); font-size: 11px;">';
                            sHtml += '<span>رمز: ' + s.password + '</span>';
                            sHtml += '<button class="btn-copy" style="padding: 2px 6px; font-size: 10px;" onclick="copyText(\'' + s.email + ':' + s.password + '\', \'اکانت\')">📋 کپی</button>';
                            sHtml += '</div>';
                            sHtml += '</div>';
                        }
                        updateHTML(sContainer, sHtml);
                    }

                    // Render Errors
                    document.getElementById('errorCountBadge').innerText = (data.errors ? data.errors.length : 0);
                    var eContainer = document.getElementById('errorListContainer');
                    if (data.errors && data.errors.length > 0) {
                        var eHtml = '';
                        for (var j = data.errors.length - 1; j >= 0; j--) {
                            eHtml += '<div class="err-item">' + data.errors[j] + '</div>';
                        }
                        updateHTML(eContainer, eHtml);
                    }
                });
        }

        async function checkMessages() {
            if (!currentEmail || mailboxController) return;
            if (pollTimer) clearTimeout(pollTimer);
            var email = currentEmail;
            var version = mailboxVersion;
            var controller = new AbortController();
            mailboxController = controller;
            var timeout = setTimeout(function() { controller.abort(); }, 45000);
            var retryDelay = 15000;
            try {
                    var res = await fetch('/api/messages?email=' + encodeURIComponent(email) + '&password=' + encodeURIComponent(currentPassword), { cache: 'no-store', signal: controller.signal });
                    var data = await res.json();
                    if (!res.ok) throw new Error(data.error || 'mailbox unavailable');
                    if (version !== mailboxVersion || email !== currentEmail) return;
                    if (data.error || data.email !== email || !Array.isArray(data.messages)) throw new Error('invalid mailbox response');
                    document.getElementById('mailboxStatus').innerText = t('last_checked') + ' ' + new Date().toLocaleTimeString(currentLang || 'en') + ' • ' + t('auto_refreshing');
                    var signature = JSON.stringify([data.last_otp, data.last_link, data.last_otp_at, data.last_link_at, data.messages]);
                    if (signature === lastMailboxSignature) return;
                    lastMailboxSignature = signature;
                    var otpBanner = document.getElementById('otpBanner');
                    if (data.last_otp) {
                        otpBanner.style.display = 'block';
                        document.getElementById('otpValue').innerText = data.last_otp;
                        updateReceivedTime('otpReceivedAt', data.last_otp_at);
                    } else {
                        otpBanner.style.display = 'none';
                        document.getElementById('otpValue').innerText = '------';
                    }

                    var linkBanner = document.getElementById('linkBanner');
                    if (data.last_link) {
                        linkBanner.style.display = 'flex';
                        document.getElementById('linkUrlDisplay').innerText = data.last_link;
                        document.getElementById('btnOpenLink').href = data.last_link;
                        updateReceivedTime('linkReceivedAt', data.last_link_at);
                    } else {
                        linkBanner.style.display = 'none';
                        document.getElementById('linkUrlDisplay').innerText = '';
                        document.getElementById('btnOpenLink').removeAttribute('href');
                    }

                    renderMessages(data.messages);
                    handleNewArrival(data.last_otp, data.last_link);
            } catch (error) {
                if (version === mailboxVersion && email === currentEmail) {
                    document.getElementById('mailboxStatus').innerText = t('fetch_failed') + ' ' + error.message + ' • ' + t('retrying');
                    if (/429|rate limit/i.test(error.message)) retryDelay = 60000;
                }
            } finally {
                clearTimeout(timeout);
                if (version === mailboxVersion && mailboxController === controller) {
                    mailboxController = null;
                    pollTimer = setTimeout(checkMessages, retryDelay);
                }
            }
        }

        function copyActiveEmail() {
            if (!currentEmail) return;
            copyText(currentEmail, t('email_label'));
        }

        function copyActivePassword() {
            if (!currentPassword) return;
            copyText(currentPassword, t('pass_word'));
        }

        function copyOTP() {
            var val = document.getElementById('otpValue').innerText;
            if (val && val !== '------') {
                copyText(val, t('otp_label'));
            }
        }

        function escapeHtml(text) {
            if (!text) return "";
            return text
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#039;");
        }

        window.onload = init;
    </script>
</body>
</html>
`

func main() {
	port := flag.Int("port", 8585, "Port to listen on")
	credFile := flag.String("creds", "accounts_credentials.txt", "Path to accounts credentials file")
	openOnStart := flag.Bool("open-browser", true, "Open dashboard in browser on startup")
	flag.Parse()

	credFilePath = *credFile
	if credFilePath == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			log.Fatal(err)
		}
		credFilePath = filepath.Join(dir, "TempMail-OTP-Hub", "accounts_credentials.txt")
	}
	if err := os.MkdirAll(filepath.Dir(credFilePath), 0700); err != nil {
		log.Fatal(err)
	}
	if _, err := os.Stat(credFilePath); os.IsNotExist(err) {
		if err := os.WriteFile(credFilePath, []byte(""), 0600); err != nil {
			log.Fatal(err)
		}
	}

	loadCredentials(credFilePath)
	log.Printf("Loaded credentials from %s (accounts: %d)", credFilePath, len(accountCache))

	tmpl := template.Must(template.New("ui").Parse(uiTemplate))

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_ = tmpl.Execute(w, nil)
	})

	http.HandleFunc("/api/accounts", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		loadCredentials(credFilePath)
		if r.Method == http.MethodDelete {
			if r.URL.Query().Get("all") == "1" {
				if err := clearAllSavedAccounts(credFilePath); err != nil {
					http.Error(w, `{"error":"accounts could not be cleared"}`, http.StatusInternalServerError)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
				return
			}
			email := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
			if email == "" {
				http.Error(w, `{"error":"email required"}`, http.StatusBadRequest)
				return
			}
			if err := removeSavedAccount(credFilePath, email); err != nil {
				status := http.StatusInternalServerError
				if errors.Is(err, os.ErrNotExist) {
					status = http.StatusNotFound
				}
				http.Error(w, `{"error":"account could not be removed"}`, status)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, DELETE")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.RLock()
		var list []*AccountRecord
		for _, acc := range accountCache {
			list = append(list, acc)
		}
		mu.RUnlock()

		sort.Slice(list, func(i, j int) bool {
			return list[i].CreatedAt > list[j].CreatedAt
		})

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	})

	http.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(checkProvidersHealth())
	})

	http.HandleFunc("/api/domains", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(listAvailableDomains())
	})

	http.HandleFunc("/api/new-email", func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimSpace(r.URL.Query().Get("domain"))
		provider := strings.TrimSpace(r.URL.Query().Get("provider"))
		prefix := strings.TrimSpace(r.URL.Query().Get("prefix"))
		allowFallback := r.URL.Query().Get("fallback") == "1"
		email, pass, err := newEmailWithFallback(domain, provider, prefix, allowFallback)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "ایجاد ایمیل موقت ناموفق بود: " + err.Error()})
			return
		}

		token := ""
		if pass != "" {
			token, _ = getMailTmToken(email, pass)
		}
		rec := &AccountRecord{
			Email:     email,
			Password:  pass,
			Token:     token,
			CreatedAt: time.Now().Format("2006-01-02 15:04:05"),
		}

		mu.Lock()
		accountCache[email] = rec
		mu.Unlock()

		_ = saveNewAccountToFile(credFilePath, rec)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":    true,
			"email":      email,
			"password":   pass,
			"token":      token,
			"created_at": rec.CreatedAt,
		})
	})

	http.HandleFunc("/api/start-batch", func(w http.ResponseWriter, r *http.Request) {
		countStr := r.URL.Query().Get("count")
		domain := strings.TrimSpace(r.URL.Query().Get("domain"))
		provider := strings.TrimSpace(r.URL.Query().Get("provider"))
		prefix := strings.TrimSpace(r.URL.Query().Get("prefix"))
		allowFallback := r.URL.Query().Get("fallback") != "0"
		c, err := strconv.Atoi(countStr)
		if err != nil || c <= 0 {
			c = 5
		}
		startBatchGeneration(c, domain, provider, prefix, allowFallback)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})

	http.HandleFunc("/api/stop-batch", func(w http.ResponseWriter, r *http.Request) {
		batchState.Lock()
		if batchState.cancel != nil {
			batchState.cancel()
		}
		batchState.IsRunning = false
		batchState.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})

	http.HandleFunc("/api/batch-status", func(w http.ResponseWriter, r *http.Request) {
		batchState.Lock()
		defer batchState.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&batchState)
	})

	http.HandleFunc("/api/messages", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		email := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
		password := strings.TrimSpace(r.URL.Query().Get("password"))

		mu.RLock()
		rec := accountCache[email]
		mu.RUnlock()

		token := ""
		if rec != nil {
			if password == "" {
				password = rec.Password
			}
			token = rec.Token
		}

		var msgs []DisplayMessage
		var lastOTP, lastLink string
		var err error

		dom := emailDomain(email)
		switch {
		case dom == "catchmail.io":
			msgs, lastOTP, lastLink, err = fetchCatchmailMessages(email)
		case isGuerrillaDomain(dom):
			msgs, lastOTP, lastLink, err = fetchGuerrillaMessages(email)
		case password == "" && token == "":
			msgs, lastOTP, lastLink, err = fetchTempMailIoMessages(email)
		default:
			msgs, lastOTP, lastLink, err = fetchMailTmMessages(email, password, token)
		}

		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			status := http.StatusBadGateway
			if strings.Contains(err.Error(), "HTTP 429") || strings.Contains(err.Error(), "rate limit cooldown") {
				status = http.StatusTooManyRequests
				w.Header().Set("Retry-After", "30")
			}
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"email": email, "error": "mailbox temporarily unavailable: " + err.Error()})
			return
		}

		otpAt, linkAt := highlightDates(msgs, lastOTP, lastLink)
		_ = json.NewEncoder(w).Encode(MailboxResult{
			Email:      email,
			Messages:   msgs,
			LastOTP:    lastOTP,
			LastLink:   lastLink,
			LastOTPAt:  otpAt,
			LastLinkAt: linkAt,
		})
	})

	serverURL := fmt.Sprintf("http://127.0.0.1:%d", *port)
	log.Printf("MailPulse (Pool-Gen) started at: %s", serverURL)

	if *openOnStart {
		go func() {
			time.Sleep(600 * time.Millisecond)
			openBrowser(serverURL)
		}()
	}

	if err := http.ListenAndServe(fmt.Sprintf(":%d", *port), nil); err != nil {
		log.Fatalf("Server exited: %v", err)
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
