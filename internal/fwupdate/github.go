// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Release is what a check reads of GitHub's "latest release": its tag and
// assets. releases/latest is never a draft or a pre-release.
type Release struct {
	Tag    string  `json:"tag_name"`
	Assets []Asset `json:"assets"`
}

// Asset is one file of a release.
type Asset struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	URL  string `json:"browser_download_url"`
}

// The API errors a check reports.
var (
	ErrNoRelease   = errors.New("fwupdate: the repository has no release")
	ErrRateLimited = errors.New("fwupdate: GitHub's API rate limit")
)

// maxReleaseJSON bounds the API answer read.
const maxReleaseJSON = 1 << 20

// repoRE is an owner/name GitHub accepts.
var repoRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)

// CheckRepo refuses a repository that is not owner/name.
func CheckRepo(repo string) error {
	if !repoRE.MatchString(repo) {
		return fmt.Errorf("fwupdate: repository %q is not owner/name", repo)
	}
	if _, name, _ := strings.Cut(repo, "/"); name == "." || name == ".." {
		return fmt.Errorf("fwupdate: repository %q is not owner/name", repo)
	}
	return nil
}

// releases asks GitHub's API for a repository's latest release, without
// a token, the way the API asks unauthenticated clients to: a User-Agent,
// the conditional request with the last ETag (a 304 is free of the
// 60-an-hour limit), and no request before the reset time a rate-limit
// answer gave (X-RateLimit-Reset, Retry-After).
type releases struct {
	mu        sync.Mutex
	repo      string
	etag      string
	last      *Release
	notBefore time.Time
}

// latest is the release, and whether it is the one the last call
// returned (a 304).
func (r *releases) latest(ctx context.Context, c *http.Client, now time.Time) (*Release, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Before(r.notBefore) {
		return nil, false, fmt.Errorf("%w: no request before %s", ErrRateLimited, r.notBefore.UTC().Format(time.RFC3339))
	}
	u := "https://" + APIHost + "/repos/" + r.repo + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if r.etag != "" && r.last != nil {
		req.Header.Set("If-None-Match", r.etag)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		if r.last == nil {
			return nil, false, errors.New("fwupdate: 304 without an earlier answer")
		}
		return r.last, true, nil
	case http.StatusNotFound:
		r.etag, r.last = "", nil
		return nil, false, fmt.Errorf("%w: %s", ErrNoRelease, r.repo)
	case http.StatusForbidden, http.StatusTooManyRequests:
		r.notBefore = rateReset(resp.Header, now)
		return nil, false, fmt.Errorf("%w: HTTP %d, no request before %s", ErrRateLimited, resp.StatusCode, r.notBefore.UTC().Format(time.RFC3339))
	default:
		return nil, false, fmt.Errorf("fwupdate: %s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseJSON+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > maxReleaseJSON {
		return nil, false, fmt.Errorf("fwupdate: the release answer is over %d bytes", maxReleaseJSON)
	}
	var rel Release
	if err := json.Unmarshal(b, &rel); err != nil {
		return nil, false, fmt.Errorf("fwupdate: the release answer: %w", err)
	}
	if rel.Tag == "" {
		return nil, false, errors.New("fwupdate: the release has no tag")
	}
	same := r.last != nil && r.last.Tag == rel.Tag && sameAssets(r.last.Assets, rel.Assets)
	r.etag, r.last = resp.Header.Get("ETag"), &rel
	return &rel, same, nil
}

// rateReset is when the API takes requests again: Retry-After (seconds),
// else X-RateLimit-Reset (Unix time) when the remaining count is 0, else
// an hour (a secondary limit with neither).
func rateReset(h http.Header, now time.Time) time.Time {
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s >= 0 {
		return now.Add(time.Duration(s) * time.Second)
	}
	if h.Get("X-RateLimit-Remaining") == "0" {
		if t, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			if r := time.Unix(t, 0); r.After(now) && r.Before(now.Add(2*time.Hour)) {
				return r
			}
		}
	}
	return now.Add(time.Hour)
}

func sameAssets(a, b []Asset) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// asset is the release's asset named name, with its download URL held to
// the one GitHub gives a release asset of repo: https://github.com/<repo>/
// releases/download/<tag>/<name>.
func (rel *Release) asset(repo, name string) (Asset, error) {
	for _, a := range rel.Assets {
		if a.Name != name {
			continue
		}
		u, err := url.Parse(a.URL)
		want := "/" + repo + "/releases/download/" + url.PathEscape(rel.Tag) + "/" + name
		if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, WebHost) || u.User != nil ||
			(u.EscapedPath() != want && u.Path != want) || u.RawQuery != "" {
			return Asset{}, fmt.Errorf("fwupdate: asset %s has the download URL %q, not %s", name, a.URL, "https://"+WebHost+want)
		}
		return a, nil
	}
	return Asset{}, fmt.Errorf("fwupdate: release %s has no asset %s", rel.Tag, name)
}
