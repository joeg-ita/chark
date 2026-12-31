package benchmark

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Limits of a project: somebody must be able to read all of it.
const (
	minFiles, maxFiles = 5, 100
	maxSource          = 200 << 10
	minStars           = 500
	maxTries           = 20 // for each language and group: every one is a request
)

// Groups of projects. The ordinary ones say how often a tool sees cryptography where there is
// little or none.
var groups = []struct{ name, query string }{{"encryption", " topic:encryption"}, {"ordinary", ""}}

// Languages that are drawn unless others are asked for.
var Languages = []string{"Java", "Python", "JavaScript", "TypeScript", "Go", "C#", "C++", "Rust"}

// used are the projects already read to write the rules of chark or to compare it.
var used = []string{"cryptomator/cryptomator", "beemdevelopment/aegis", "rclone/rclone", "kopia/kopia", "trailofbits/algo", "learningcircuit/local-deep-research", "amark/gun", "tutao/tutanota", "ldqk/masuit.tools",
	"dvsekhvalnov/jose-jwt", "nilsteampassnet/teampass", "backup/backup", "build-trust/ockam", "zlib-ng/minizip-ng", "netheril96/securefs", "adamant-im/adamant-ios", "syphon-org/syphon", "danielberkompas/cloak", "capcom6/android-sms-gateway", "joeg-ita/chark"}

// Drawer chooses the projects on GitHub.
type Drawer struct {
	API    string
	Client *http.Client
	Token  string
	Pause  time.Duration // between two searches: GitHub allows few of them
	Now    time.Time
	Log    io.Writer
}

func (d *Drawer) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.API+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if d.Token != "" {
		req.Header.Set("Authorization", "Bearer "+d.Token)
	}
	res, err := d.Client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
		return json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(out)
	case http.StatusForbidden, http.StatusTooManyRequests:
		return errors.New("GitHub refuses other requests for now: set GITHUB_TOKEN, or try again in an hour")
	}
	return fmt.Errorf("%s: %s", path, res.Status)
}

type repository struct {
	FullName string `json:"full_name"`
	HTMLURL  string `json:"html_url"`
	Branch   string `json:"default_branch"`
	Stars    int    `json:"stargazers_count"`
}

// Draw takes, for each language and group, the first project that fits. The order is that of the
// SHA-256 of the seed with the name, among the hundred with the most stars: nobody can choose
// it, who writes the seed included. skip are those left out by hand, with the reason.
func (d *Drawer) Draw(ctx context.Context, seed string, languages []string, skip map[string]string) (*Selection, error) {
	if len(seed) < 8 {
		return nil, errors.New("the seed must have at least 8 characters")
	}
	out := &Selection{Seed: seed, Date: d.Now.Format(time.DateOnly)}
	taken, ids := map[string]bool{}, map[string]bool{}
	for i, lang := range languages {
		for j, g := range groups {
			if i+j > 0 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(d.Pause):
				}
			}
			q := fmt.Sprintf("language:%q stars:>=%d archived:false fork:false size:<20000 pushed:>=%s%s", lang, minStars, d.Now.AddDate(-1, 0, 0).Format(time.DateOnly), g.query)
			var found struct{ Items []repository }
			if err := d.get(ctx, "/search/repositories?sort=stars&per_page=100&q="+url.QueryEscape(q), &found); err != nil {
				return nil, err
			}
			slices.SortFunc(found.Items, func(a, b repository) int {
				x, y := sha256.Sum256([]byte(seed+" "+a.FullName)), sha256.Sum256([]byte(seed+" "+b.FullName))
				return bytes.Compare(x[:], y[:])
			})
			p, skipped, err := d.first(ctx, found.Items, taken, skip)
			out.Skipped = append(out.Skipped, skipped...)
			if err != nil {
				return nil, err
			}
			if p == nil {
				fmt.Fprintf(d.Log, "%s, %s: no project fits\n", lang, g.name)
				continue
			}
			p.Language, p.Group = lang, g.name
			if ids[p.ID] {
				owner, _, _ := strings.Cut(strings.TrimPrefix(p.URL, "https://github.com/"), "/")
				p.ID = strings.ToLower(owner) + "-" + p.ID
			}
			ids[p.ID] = true
			fmt.Fprintf(d.Log, "%s, %s: %s\n", lang, g.name, p.URL)
			out.Projects = append(out.Projects, *p)
		}
	}
	return out, nil
}

func (d *Drawer) first(ctx context.Context, all []repository, taken map[string]bool, skip map[string]string) (*Project, []Skipped, error) {
	var skipped []Skipped
	tries := 0
	for _, r := range all {
		name := strings.ToLower(r.FullName)
		if taken[name] || slices.Contains(used, name) {
			continue
		}
		if why := skip[name]; why != "" {
			skipped = append(skipped, Skipped{r.FullName, why})
			continue
		}
		if tries++; tries > maxTries {
			break
		}
		var commit struct{ SHA string }
		if err := d.get(ctx, "/repos/"+r.FullName+"/commits/"+url.PathEscape(r.Branch), &commit); err != nil {
			return nil, skipped, err
		}
		var tree struct {
			Truncated bool
			Tree      []struct {
				Path, Type string
				Size       int
			}
		}
		if err := d.get(ctx, "/repos/"+r.FullName+"/git/trees/"+commit.SHA+"?recursive=1", &tree); err != nil {
			return nil, skipped, err
		}
		files, size := 0, 0
		for _, f := range tree.Tree {
			if f.Type == "blob" && (Project{}).InScope(f.Path) {
				files++
				size += f.Size
			}
		}
		if tree.Truncated || files < minFiles || files > maxFiles || size > maxSource {
			skipped = append(skipped, Skipped{r.FullName, fmt.Sprintf("%d files to read, %d KB", files, size>>10)})
			continue
		}
		taken[name] = true
		_, id, _ := strings.Cut(name, "/")
		return &Project{ID: strings.TrimLeft(id, "._-"), URL: r.HTMLURL, Commit: commit.SHA, Stars: r.Stars}, skipped, nil
	}
	return nil, skipped, nil
}

// SaveSelection writes projects.yaml. One that has projects is not replaced: who does not like
// the draw cannot repeat it silently.
func (d Dir) SaveSelection(s *Selection) error {
	if err := d.free(); err != nil {
		return err
	}
	return save(filepath.Join(string(d), "projects.yaml"), "# Written by chark-bench draw. The rules are in README.md.\n", s)
}

func (d Dir) free() error {
	old, err := d.Selection()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(old.Projects) > 0 {
		return errors.New("projects.yaml has projects already: a new draw belongs to a new edition, after moving the old one")
	}
	return nil
}
