// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package updater implements a pure-Go, zero-CGO GitHub Releases update checker,
// concise visual changelog parser, SHA-256-verified in-app streaming downloader,
// and cross-platform atomic binary self-updater for PackVector.
package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// AppVersion is the current PackVector semantic version (overridable at build time via -ldflags -X).
var AppVersion = "0.6.0"

const (
	AppName           = "PackVector"
	AppAuthor         = "scriptk1d"
	AppGitHubHandle   = "scriptk1d"
	AppGitHubURL      = "https://github.com/scriptk1d"
	AppGitHubRepoSlug = "scriptk1d/packvector"
	AppGitHubRepoURL  = "https://github.com/scriptk1d/packvector"
	AppXHandle        = "scriptk1d"
	AppXURL           = "https://x.com/scriptk1d"
	AppCopyright      = "Copyright (c) 2026 scriptk1d. All rights reserved."
	AppLicenseName    = "MIT & MITNC-1.0"

	DefaultOwner       = "scriptk1d"
	DefaultRepo        = "packvector"
	DefaultRepoURL     = "https://github.com/scriptk1d/packvector"
	DefaultReleasesURL = "https://github.com/scriptk1d/packvector/releases"
	DefaultAPILatest   = "https://api.github.com/repos/scriptk1d/packvector/releases/latest"
	DefaultAPIReleases = "https://api.github.com/repos/scriptk1d/packvector/releases?per_page=15"
	DefaultHTMLLatest  = "https://github.com/scriptk1d/packvector/releases/latest"
	DefaultTimeout     = 10 * time.Second
)

// Channel selects whether update checks target formal Stable releases or include Pre-release (Beta) builds.
type Channel string

const (
	ChannelStable     Channel = "stable"
	ChannelPrerelease Channel = "prerelease"
)

// NormalizeChannel normalizes config or user strings into ChannelStable or ChannelPrerelease.
func NormalizeChannel(raw string) Channel {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "prerelease", "pre-release", "beta", "test", "testing", "preview", "rc", "nightly":
		return ChannelPrerelease
	default:
		return ChannelStable
	}
}

// IsPrereleaseVersion reports whether v carries a SemVer pre-release suffix (e.g. "0.6.0-beta.1").
func IsPrereleaseVersion(v string) bool {
	return parseSemver(v).pre != ""
}

// Status classifies the outcome of an online update check.
type Status string

const (
	StatusIdle            Status = "idle"
	StatusChecking        Status = "checking"
	StatusUpToDate        Status = "up_to_date"
	StatusUpdateAvailable Status = "update_available"
	StatusNoReleaseYet    Status = "no_release_yet"
	StatusError           Status = "error"
)

// ReleaseAsset describes a downloadable artifact attached to a GitHub release.
type ReleaseAsset struct {
	Name        string `json:"name"`
	DownloadURL string `json:"browser_download_url"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
}

// Result holds the structured, UI-ready result of checking for the latest PackVector release.
type Result struct {
	Status               Status
	Channel              Channel
	CurrentVersion       string
	LatestVersion        string
	Prerelease           bool
	IsChannelRollback    bool
	AltPrereleaseVersion string
	AltPrereleaseHTMLURL string
	ReleaseTitle         string
	ReleaseNotes         string
	Changelog            ParsedChangelog
	PublishedAt          string
	HTMLURL              string
	DownloadURL          string
	AssetName            string
	AssetSize            int64
	ChecksumsURL         string
	GOOS                 string
	GOARCH               string
	CheckedAt            string
	ErrorMessage         string
}

// Config configures endpoints, channel, target platform, and HTTP client (overridable in unit tests).
type Config struct {
	APILatestURL   string
	APIReleasesURL string
	HTMLLatestURL  string
	ReleasesURL    string
	Channel        Channel
	GOOS           string
	GOARCH         string
	Client         *http.Client
}

type githubReleasePayload struct {
	TagName     string         `json:"tag_name"`
	Name        string         `json:"name"`
	Body        string         `json:"body"`
	HTMLURL     string         `json:"html_url"`
	PublishedAt string         `json:"published_at"`
	Draft       bool           `json:"draft"`
	Prerelease  bool           `json:"prerelease"`
	Assets      []ReleaseAsset `json:"assets"`
}

var htmlReleaseTagRe = regexp.MustCompile(`/releases/tag/(v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z._-]+)?)`)

// CheckLatest queries GitHub Releases for the latest published Stable release.
func CheckLatest(ctx context.Context, currentVersion string) Result {
	return CheckLatestWithConfig(ctx, currentVersion, Config{})
}

// CheckLatestWithConfig queries the configured release endpoints on the requested update channel
// and compares against currentVersion using SemVer 2.0.0 rules.
func CheckLatestWithConfig(ctx context.Context, currentVersion string, cfg Config) Result {
	ch := NormalizeChannel(string(cfg.Channel))
	releasesURL := strings.TrimSpace(cfg.ReleasesURL)
	if releasesURL == "" {
		releasesURL = DefaultReleasesURL
	}
	htmlURL := strings.TrimSpace(cfg.HTMLLatestURL)
	if htmlURL == "" {
		htmlURL = DefaultHTMLLatest
	}

	apiURL := strings.TrimSpace(cfg.APIReleasesURL)
	if apiURL == "" {
		if strings.TrimSpace(cfg.APILatestURL) != "" {
			apiURL = strings.TrimSpace(cfg.APILatestURL)
		} else {
			apiURL = DefaultAPIReleases
		}
	}

	goos := strings.TrimSpace(cfg.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(cfg.GOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	curNorm := NormalizeVersion(currentVersion)
	if curNorm == "" {
		curNorm = NormalizeVersion(AppVersion)
	}
	nowText := time.Now().Format("15:04:05")

	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}

	httpClient := cfg.Client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "packvector-updater/"+curNorm)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := httpClient.Do(req)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		if readErr != nil {
			return Result{
				Status:         StatusError,
				Channel:        ch,
				CurrentVersion: curNorm,
				HTMLURL:        releasesURL,
				GOOS:           goos,
				GOARCH:         goarch,
				CheckedAt:      nowText,
				ErrorMessage:   readErr.Error(),
			}
		}
		releases, parseErr := decodeReleasePayloads(bodyBytes)
		if parseErr != nil {
			return Result{
				Status:         StatusError,
				Channel:        ch,
				CurrentVersion: curNorm,
				HTMLURL:        releasesURL,
				GOOS:           goos,
				GOARCH:         goarch,
				CheckedAt:      nowText,
				ErrorMessage:   fmt.Sprintf("invalid release json: %v", parseErr),
			}
		}
		chosen, altPreVer, altPreURL, ok := selectReleaseForChannel(releases, ch, curNorm)
		if !ok {
			return Result{
				Status:               StatusNoReleaseYet,
				Channel:              ch,
				CurrentVersion:       curNorm,
				AltPrereleaseVersion: altPreVer,
				AltPrereleaseHTMLURL: altPreURL,
				HTMLURL:              releasesURL,
				GOOS:                 goos,
				GOARCH:               goarch,
				CheckedAt:            nowText,
			}
		}
		tag := NormalizeVersion(chosen.TagName)
		res := buildComparisonResult(curNorm, tag, chosen, ch, releasesURL, goos, goarch, nowText)
		res.AltPrereleaseVersion = altPreVer
		res.AltPrereleaseHTMLURL = altPreURL
		return res

	case http.StatusNotFound:
		return Result{
			Status:         StatusNoReleaseYet,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
		}

	case http.StatusForbidden, http.StatusTooManyRequests:
		if ch == ChannelPrerelease {
			return checkPrereleaseViaHTMLPage(ctx, httpClient, curNorm, releasesURL, goos, goarch, nowText)
		}
		return checkViaHTMLRedirect(ctx, httpClient, curNorm, ch, htmlURL, releasesURL, goos, goarch, nowText)

	default:
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
			ErrorMessage:   fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}
}

func decodeReleasePayloads(raw []byte) ([]githubReleasePayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty response body")
	}
	if trimmed[0] == '[' {
		var list []githubReleasePayload
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var single githubReleasePayload
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	return []githubReleasePayload{single}, nil
}

func isPayloadPrerelease(p githubReleasePayload) bool {
	return p.Prerelease || IsPrereleaseVersion(p.TagName)
}

func selectReleaseForChannel(list []githubReleasePayload, ch Channel, curNorm string) (chosen githubReleasePayload, altPreVer string, altPreURL string, ok bool) {
	var bestStable *githubReleasePayload
	var bestStableVer string
	var bestAny *githubReleasePayload
	var bestAnyVer string
	var bestPre *githubReleasePayload
	var bestPreVer string

	for i := range list {
		p := list[i]
		if p.Draft {
			continue
		}
		ver := NormalizeVersion(p.TagName)
		if ver == "" {
			continue
		}
		isPre := isPayloadPrerelease(p)
		if bestAny == nil || CompareVersions(bestAnyVer, ver) < 0 {
			cp := p
			bestAny = &cp
			bestAnyVer = ver
		}
		if isPre {
			if bestPre == nil || CompareVersions(bestPreVer, ver) < 0 {
				cp := p
				bestPre = &cp
				bestPreVer = ver
			}
		} else {
			if bestStable == nil || CompareVersions(bestStableVer, ver) < 0 {
				cp := p
				bestStable = &cp
				bestStableVer = ver
			}
		}
	}

	if ch == ChannelPrerelease {
		if bestAny == nil {
			return githubReleasePayload{}, "", "", false
		}
		return *bestAny, "", "", true
	}

	// On Stable channel: also advertise any newer Pre-release build if newer than both current & latest stable.
	if bestPre != nil {
		baseline := curNorm
		if bestStable != nil && CompareVersions(baseline, bestStableVer) < 0 {
			baseline = bestStableVer
		}
		if CompareVersions(baseline, bestPreVer) < 0 {
			altPreVer = bestPreVer
			altPreURL = strings.TrimSpace(bestPre.HTMLURL)
		}
	}
	if bestStable == nil {
		return githubReleasePayload{}, altPreVer, altPreURL, false
	}
	return *bestStable, altPreVer, altPreURL, true
}

func checkViaHTMLRedirect(ctx context.Context, baseClient *http.Client, curNorm string, ch Channel, htmlURL, releasesURL, goos, goarch, nowText string) Result {
	noRedirect := &http.Client{
		Transport: baseClient.Transport,
		Timeout:   baseClient.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, htmlURL, nil)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	req.Header.Set("User-Agent", "packvector-updater/"+curNorm)
	resp, err := noRedirect.Do(req)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	loc := resp.Header.Get("Location")
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if m := htmlReleaseTagRe.FindStringSubmatch(loc); len(m) >= 2 {
		latest := NormalizeVersion(m[1])
		payload := githubReleasePayload{
			TagName: m[1],
			Name:    "PackVector v" + latest,
			HTMLURL: strings.TrimRight(releasesURL, "/") + "/tag/" + m[1],
		}
		return buildComparisonResult(curNorm, latest, payload, ch, releasesURL, goos, goarch, nowText)
	}
	return Result{
		Status:         StatusNoReleaseYet,
		Channel:        ch,
		CurrentVersion: curNorm,
		HTMLURL:        releasesURL,
		GOOS:           goos,
		GOARCH:         goarch,
		CheckedAt:      nowText,
	}
}

func checkPrereleaseViaHTMLPage(ctx context.Context, httpClient *http.Client, curNorm, releasesURL, goos, goarch, nowText string) Result {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releasesURL, nil)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	req.Header.Set("User-Agent", "packvector-updater/"+curNorm)
	resp, err := httpClient.Do(req)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return Result{
			Status:         StatusNoReleaseYet,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
		}
	}
	if resp.StatusCode != http.StatusOK || readErr != nil {
		return Result{
			Status:         StatusError,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
			ErrorMessage:   fmt.Sprintf("GitHub API rate-limited (HTTP %d)", resp.StatusCode),
		}
	}

	matches := htmlReleaseTagRe.FindAllStringSubmatch(string(bodyBytes), -1)
	bestTag := ""
	bestRawTag := ""
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		norm := NormalizeVersion(m[1])
		if norm == "" {
			continue
		}
		if bestTag == "" || CompareVersions(bestTag, norm) < 0 {
			bestTag = norm
			bestRawTag = m[1]
		}
	}
	if bestTag == "" {
		return Result{
			Status:         StatusNoReleaseYet,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			GOOS:           goos,
			GOARCH:         goarch,
			CheckedAt:      nowText,
		}
	}
	tagPage := strings.TrimRight(releasesURL, "/") + "/tag/" + bestRawTag
	payload := githubReleasePayload{
		TagName:    bestRawTag,
		Name:       "PackVector v" + bestTag,
		HTMLURL:    tagPage,
		Prerelease: IsPrereleaseVersion(bestTag),
	}
	return buildComparisonResult(curNorm, bestTag, payload, ChannelPrerelease, releasesURL, goos, goarch, nowText)
}

func buildComparisonResult(curNorm, latestNorm string, payload githubReleasePayload, ch Channel, fallbackURL, goos, goarch, nowText string) Result {
	pageURL := strings.TrimSpace(payload.HTMLURL)
	if pageURL == "" {
		pageURL = fallbackURL
	}
	pub := strings.TrimSpace(payload.PublishedAt)
	if len(pub) >= 10 {
		pub = pub[:10]
	}
	rawBody := strings.TrimSpace(payload.Body)
	parsedCL := ParseConciseChangelog(rawBody, latestNorm)
	notes := rawBody
	if len(notes) > 1200 {
		notes = strings.TrimSpace(notes[:1200]) + "..."
	}
	isPre := isPayloadPrerelease(payload) || IsPrereleaseVersion(latestNorm)
	res := Result{
		Channel:        ch,
		CurrentVersion: curNorm,
		LatestVersion:  latestNorm,
		Prerelease:     isPre,
		ReleaseTitle:   strings.TrimSpace(payload.Name),
		ReleaseNotes:   notes,
		Changelog:      parsedCL,
		PublishedAt:    pub,
		HTMLURL:        pageURL,
		DownloadURL:    pageURL,
		ChecksumsURL:   FindChecksumsAssetURL(payload.Assets),
		GOOS:           goos,
		GOARCH:         goarch,
		CheckedAt:      nowText,
	}
	if best := SelectBestAssetForPlatform(payload.Assets, goos, goarch); best != nil {
		if strings.TrimSpace(best.DownloadURL) != "" {
			res.DownloadURL = strings.TrimSpace(best.DownloadURL)
		}
		res.AssetName = best.Name
		res.AssetSize = best.Size
	}

	cmp := CompareVersions(curNorm, latestNorm)
	if cmp < 0 {
		res.Status = StatusUpdateAvailable
	} else if cmp > 0 && ch == ChannelStable && IsPrereleaseVersion(curNorm) && !isPre && latestNorm != "" {
		res.Status = StatusUpdateAvailable
		res.IsChannelRollback = true
	} else {
		res.Status = StatusUpToDate
	}
	return res
}

// FindChecksumsAssetURL locates SHA256SUMS.txt inside a release's asset list.
func FindChecksumsAssetURL(assets []ReleaseAsset) string {
	for _, a := range assets {
		low := strings.ToLower(strings.TrimSpace(a.Name))
		if low == "sha256sums.txt" || low == "sha256sums" || strings.Contains(low, "sha256") && strings.HasSuffix(low, ".txt") {
			return strings.TrimSpace(a.DownloadURL)
		}
	}
	return ""
}

// NormalizeVersion strips leading "v"/"V" prefixes and surrounding whitespace.
func NormalizeVersion(v string) string {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	return strings.TrimSpace(s)
}

type parsedSemver struct {
	nums [3]int
	pre  string
}

func parseSemver(v string) parsedSemver {
	clean := NormalizeVersion(v)
	if plus := strings.IndexByte(clean, '+'); plus >= 0 {
		clean = clean[:plus]
	}
	var pre string
	if dash := strings.IndexByte(clean, '-'); dash >= 0 {
		pre = clean[dash+1:]
		clean = clean[:dash]
	}
	parts := strings.Split(clean, ".")
	var out parsedSemver
	out.pre = pre
	for i := 0; i < len(parts) && i < 3; i++ {
		if n, err := strconv.Atoi(strings.TrimSpace(parts[i])); err == nil {
			out.nums[i] = n
		}
	}
	return out
}

// CompareVersions returns -1 if a < b, 0 if a == b, and +1 if a > b per SemVer 2.0.0 §11.
func CompareVersions(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa.nums[i] < pb.nums[i] {
			return -1
		}
		if pa.nums[i] > pb.nums[i] {
			return 1
		}
	}
	if pa.pre == "" && pb.pre == "" {
		return 0
	}
	if pa.pre != "" && pb.pre == "" {
		return -1
	}
	if pa.pre == "" && pb.pre != "" {
		return 1
	}
	return comparePrereleaseIdentifiers(pa.pre, pb.pre)
}

func comparePrereleaseIdentifiers(a, b string) int {
	if a == b {
		return 0
	}
	sa := strings.Split(a, ".")
	sb := strings.Split(b, ".")
	limit := min(len(sa), len(sb))
	for i := range limit {
		ia, ib := sa[i], sb[i]
		if ia == ib {
			continue
		}
		na, errA := parseDecimalIdentifier(ia)
		nb, errB := parseDecimalIdentifier(ib)
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
		case errA == nil && errB != nil:
			return -1
		case errA != nil && errB == nil:
			return 1
		default:
			return strings.Compare(ia, ib)
		}
	}
	if len(sa) < len(sb) {
		return -1
	}
	if len(sa) > len(sb) {
		return 1
	}
	return 0
}

func parseDecimalIdentifier(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func isExcludedReleaseAsset(lowerName string) bool {
	if lowerName == "" || lowerName == "pkgbuild" || strings.Contains(lowerName, "pkgbuild") {
		return true
	}
	if strings.Contains(lowerName, "sha256") || strings.Contains(lowerName, "sha512") || strings.Contains(lowerName, "checksum") {
		return true
	}
	excludedSuffixes := []string{
		".deb", ".rpm", ".dmg", ".msi", ".pkg", ".appimage", ".apk", ".ebuild",
		".sig", ".asc", ".pem", ".sbom", ".spdx", ".txt", ".json", ".pvrec", ".pvrev",
	}
	for _, suf := range excludedSuffixes {
		if strings.HasSuffix(lowerName, suf) {
			return true
		}
	}
	return false
}

func portableArchiveFormatBonus(lowerName, goos string) (int, bool) {
	isTarZst := strings.HasSuffix(lowerName, ".tar.zst") || strings.HasSuffix(lowerName, ".tzst")
	isTarGz := strings.HasSuffix(lowerName, ".tar.gz") || strings.HasSuffix(lowerName, ".tgz")
	isZip := strings.HasSuffix(lowerName, ".zip")

	if !isTarZst && !isTarGz && !isZip {
		return 0, false
	}
	if goos == "windows" {
		switch {
		case isZip:
			return 25, true
		case isTarZst:
			return 20, true
		default:
			return 15, true
		}
	}
	switch {
	case isTarZst:
		return 25, true
	case isTarGz:
		return 20, true
	default:
		return 15, true
	}
}

// SelectBestAssetForPlatform picks the best matching portable PackVector release archive
// (.tar.zst, .tzst, .tar.gz, .tgz, .zip) for goos/goarch while excluding OS installer packages.
func SelectBestAssetForPlatform(assets []ReleaseAsset, goos, goarch string) *ReleaseAsset {
	if len(assets) == 0 {
		return nil
	}
	goos = strings.ToLower(strings.TrimSpace(goos))
	goarch = strings.ToLower(strings.TrimSpace(goarch))

	bestScore := 0
	bestIdx := -1

	for i := range assets {
		name := strings.ToLower(strings.TrimSpace(assets[i].Name))
		if isExcludedReleaseAsset(name) {
			continue
		}
		fmtBonus, ok := portableArchiveFormatBonus(name, goos)
		if !ok {
			continue
		}

		score := fmtBonus
		switch goos {
		case "windows":
			if strings.Contains(name, "windows") || strings.Contains(name, "win64") || strings.Contains(name, "win32") || strings.Contains(name, "win") {
				score += 50
			} else {
				continue
			}
		case "darwin":
			if strings.Contains(name, "darwin") || strings.Contains(name, "macos") || strings.Contains(name, "osx") {
				score += 50
			} else {
				continue
			}
		case "linux":
			if strings.Contains(name, "linux") {
				score += 50
			} else {
				continue
			}
		default:
			if strings.Contains(name, goos) {
				score += 50
			} else {
				continue
			}
		}

		archMatched := false
		switch goarch {
		case "amd64":
			if strings.Contains(name, "amd64") || strings.Contains(name, "x86_64") || strings.Contains(name, "x64") {
				score += 35
				archMatched = true
			}
		case "arm64":
			if strings.Contains(name, "arm64") || strings.Contains(name, "aarch64") {
				score += 35
				archMatched = true
			}
		default:
			if goarch != "" && strings.Contains(name, goarch) {
				score += 35
				archMatched = true
			}
		}
		if !archMatched {
			if strings.Contains(name, "arm64") || strings.Contains(name, "aarch64") ||
				strings.Contains(name, "amd64") || strings.Contains(name, "x86_64") || strings.Contains(name, "x64") {
				continue
			}
		}

		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}

	if bestIdx < 0 {
		return nil
	}
	cp := assets[bestIdx]
	return &cp
}
