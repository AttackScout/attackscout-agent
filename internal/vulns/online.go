package vulns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/osv-scalibr/enricher/vulnmatch/osvdev"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	osvdevclient "osv.dev/bindings/go/osvdev"

	"github.com/attackscout/attackscout-agent/internal/inventory"
)

// Online sends package names, versions and ecosystems to the osv.dev API.
// Judge also sends the identifier of the CVE that "affected" is asked about.
// Nothing else leaves the machine: no path, host or domain name.
type Online struct {
	BaseURL string
	Client  *http.Client
}

func (o Online) client() tolerantClient {
	c := tolerantClient{OSVClient: &osvdevclient.OSVClient{HTTPClient: o.Client, Config: osvdevclient.DefaultConfig(), BaseHostURL: o.BaseURL}}
	c.Config.UserAgent = UserAgent
	return c
}

// Match implements Matcher.
func (o Online) Match(ctx context.Context, comps []inventory.Component) Result {
	r := newResult("online")
	r.unsupported(comps)
	groups := byEcosystem(comps)
	c := o.client()
	var libraries []int
	var ecos []string
	for eco, idx := range groups {
		if distros[eco] {
			r.old(olderKernels(eco, comps, idx))
			if err := c.matchDistro(ctx, eco, comps, idx, &r); err != nil {
				r.failed(GapLookup, eco, comps, idx, err)
				continue
			}
			r.Checked[eco] = true
			continue
		}
		ecos = append(ecos, eco)
		libraries = append(libraries, idx...)
	}
	if len(libraries) == 0 {
		return r
	}
	sort.Ints(libraries)
	err := runLibrary(ctx, osvdev.NewWithClient(c, 2*time.Minute), comps, libraries, &r)
	for _, eco := range ecos {
		if err != nil {
			r.failed(GapLookup, eco, comps, groups[eco], err)
			continue
		}
		r.Checked[eco] = true
	}
	return r
}

// tolerantClient reads the records of the API whatever fields they gain: the
// client of the library refuses a record with an unknown field.
type tolerantClient struct{ *osvdevclient.OSVClient }

// GetVulnByID returns one record.
func (c tolerantClient) GetVulnByID(ctx context.Context, id string) (*osvpb.Vulnerability, error) {
	data, err := c.record(ctx, id)
	if err != nil {
		return nil, err
	}
	return parseProto(data)
}

// record downloads one record, with two more attempts when the API is busy.
func (c tolerantClient) record(ctx context.Context, id string) (data []byte, err error) {
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(try) * time.Second):
			}
		}
		var again bool
		if data, again, err = c.get(ctx, id); err == nil || !again {
			return data, err
		}
	}
	return nil, err
}

var errNoRecord = errors.New("no such record")

func (c tolerantClient) get(ctx context.Context, id string) (data []byte, again bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseHostURL+osvdevclient.GetEndpoint+"/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", c.Config.UserAgent)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, fmt.Errorf("%s: %w", id, errNoRecord)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500, fmt.Errorf("%s: HTTP %d", id, resp.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return data, true, err
}

// query is one question to the API.
type query struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
	Page    string `json:"page_token,omitempty"`
}

func newQuery(name, eco, version string) query {
	q := query{Version: version}
	q.Package.Name, q.Package.Ecosystem = name, eco
	return q
}

// ids returns the identifiers found for all the queries.
func (c tolerantClient) ids(ctx context.Context, queries []query) (map[string]bool, error) {
	out := map[string]bool{}
	for len(queries) > 0 {
		batch := queries[:min(len(queries), osvdevclient.MaxQueriesPerQueryBatchRequest)]
		queries = queries[len(batch):]
		body, err := json.Marshal(map[string]any{"queries": batch})
		if err != nil {
			return nil, err
		}
		var resp struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				Next string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := c.post(ctx, body, &resp); err != nil {
			return nil, err
		}
		if len(resp.Results) != len(batch) {
			return nil, fmt.Errorf("osv.dev answered %d queries of %d", len(resp.Results), len(batch))
		}
		for i, res := range resp.Results {
			for _, v := range res.Vulns {
				out[v.ID] = true
			}
			if res.Next != "" {
				q := batch[i]
				q.Page = res.Next
				queries = append(queries, q)
			}
		}
	}
	return out, nil
}

func (c tolerantClient) post(ctx context.Context, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseHostURL+osvdevclient.QueryBatchEndpoint, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.Config.UserAgent)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv.dev: HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// apiEcosystems names a release for the API.
func apiEcosystems(eco, release string) []string {
	switch eco {
	case "Ubuntu":
		return []string{"Ubuntu:" + release, "Ubuntu:Pro:" + release + ":LTS"}
	case "Red Hat":
		return []string{"Red Hat"} // the repositories are sorted afterwards
	}
	return []string{eco + ":" + release}
}

// matchDistro asks the API for the packages of a distribution.
func (c tolerantClient) matchDistro(ctx context.Context, eco string, comps []inventory.Component, idx []int, r *Result) error {
	for _, p := range parts(eco, comps, idx, r) {
		// the API answers "nothing" for a release it does not know: ask first for a
		// package that every distribution has fixed many times
		known, err := c.ids(ctx, []query{newQuery("openssl", apiEcosystems(eco, p.release)[0], "0")})
		if err != nil {
			return err
		}
		if len(known) == 0 {
			r.gap(Gap{Code: GapRelease, Ecosystem: eco, Distro: comps[p.idx[0]].Distro}, p.idx...)
			continue
		}
		seen := map[query]bool{}
		var queries []query
		for _, i := range p.idx {
			for _, e := range apiEcosystems(eco, p.release) {
				if q := newQuery(comps[i].Package, e, comps[i].TrackedVersion); !seen[q] {
					seen[q] = true
					queries = append(queries, q)
				}
			}
		}
		ids, err := c.ids(ctx, queries)
		if err != nil {
			return err
		}
		records, err := c.records(ctx, ids, false)
		if err != nil {
			return err
		}
		names := p.names()
		d := distroData{main: map[string][]row{}, pro: map[string][]row{}, meta: func(map[string]bool) (map[string]distroMeta, error) {
			out := map[string]distroMeta{}
			for _, rec := range records {
				out[rec.ID] = rec.distroMeta()
			}
			return out, nil
		}, judged: func(ids map[string]bool) (map[string][]string, error) { return c.judged(ctx, ids) }}
		for _, rec := range records {
			if rec.Withdrawn != "" {
				continue
			}
			rows := distroRows(eco, rec)
			for _, x := range rows[p.release] {
				if names[x.pkg] {
					d.main[x.pkg] = append(d.main[x.pkg], x)
				}
			}
			for _, x := range rows[proPrefix+p.release] {
				if names[x.pkg] {
					d.pro[x.pkg] = append(d.pro[x.pkg], x)
				}
			}
		}
		p.origins(d.main, r)
		p.limits(r)
		if err := p.match(d, r); err != nil {
			return err
		}
	}
	return nil
}

// judged returns the packages named by the records that exist.
func (c tolerantClient) judged(ctx context.Context, ids map[string]bool) (map[string][]string, error) {
	records, err := c.records(ctx, ids, true)
	out := map[string][]string{}
	for _, rec := range records {
		out[rec.ID] = rec.judgedPackages().families()
	}
	return out, err
}

// records downloads the records, 25 at a time. absent: a record may not exist.
func (c tolerantClient) records(ctx context.Context, ids map[string]bool, absent bool) ([]osvRecord, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu    sync.Mutex
		out   []osvRecord
		first error
		wg    sync.WaitGroup
		slots = make(chan struct{}, 25)
	)
	for id := range ids {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			data, err := c.record(ctx, id)
			var rec osvRecord
			if err == nil {
				rec, err = parseRecord(data, "versions", "binaries")
			}
			mu.Lock()
			defer mu.Unlock()
			if absent && errors.Is(err, errNoRecord) {
				return
			}
			if err != nil {
				if first == nil {
					first = err
					cancel()
				}
				return
			}
			out = append(out, rec)
		}()
	}
	wg.Wait()
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out, first
}
