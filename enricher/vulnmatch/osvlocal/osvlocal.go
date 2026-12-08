// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package osvlocal uses the osv.dev export bucket to find vulnerabilities in inventory packages
package osvlocal

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/enricher"
	osvutil "github.com/google/osv-scalibr/enricher/vulnmatch/osvutil"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/plugin/config"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

const (
	// Name is the unique name of this Enricher.
	Name                    = "vulnmatch/osvlocal"
	version                 = 1
	sharedCacheEnabledKey   = Name + "/enabled"
	sharedMatcherCacheKey   = Name + "/matcher-pool"
	sharedDBRefreshInterval = time.Hour
)

var _ enricher.Enricher = &Enricher{}

// EnableSharedDatabaseCache configures OSV local enrichers created from cfg to
// share fully loaded ecosystem databases. Long-running servers should enable
// this once and reuse cfg across scans.
func EnableSharedDatabaseCache(cfg *config.PluginConfig) {
	if cfg == nil {
		return
	}
	if cfg.SharedCache == nil {
		cfg.SharedCache = config.NewSharedCache()
	}
	cfg.SharedCache.GetOrCreate(sharedCacheEnabledKey, func() any { return true })
}

// Enricher uses the OSV.dev zip databases to find vulnerabilities in the inventory packages
type Enricher struct {
	zippedDBRemoteHost string

	localPath  string
	download   bool
	httpClient *http.Client
	matcher    *localMatcher
}

type matcherConfig struct {
	remoteHost string
	localPath  string
	download   bool
	httpClient *http.Client
}

type matcherPool struct {
	mu       sync.Mutex
	matchers map[matcherConfig]*localMatcher
}

func (p *matcherPool) get(cfg matcherConfig) (*localMatcher, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if matcher, ok := p.matchers[cfg]; ok {
		return matcher, nil
	}
	matcher, err := newSharedLocalMatcher(cfg.localPath, cfg.download, cfg.remoteHost, cfg.httpClient, sharedDBRefreshInterval)
	if err != nil {
		return nil, err
	}
	if cfg.download {
		go matcher.keepCachedEcosystemsFresh()
	}
	p.matchers[cfg] = matcher
	return matcher, nil
}

// New makes a new osvlocal.Enricher with the given config.
func New(cfg *config.PluginConfig) (enricher.Enricher, error) {
	if cfg == nil || cfg.ClientFactories == nil {
		return nil, fmt.Errorf("client factories not configured for %s", Name)
	}
	httpClient := cfg.ClientFactories.HTTPClient()
	if httpClient == nil {
		return nil, fmt.Errorf("HTTP client is nil for %s", Name)
	}

	remoteHost := "https://osv-vulnerabilities.storage.googleapis.com"
	localPath := ""
	download := true

	specific := plugin.FindConfig(cfg.ProtoConfig, func(c *cpb.PluginSpecificConfig) *cpb.OSVLocalConfig { return c.GetOsvlocal() })
	if specific != nil {
		remoteHost = specific.RemoteHost
		localPath = specific.LocalPath
		download = specific.Download
	}

	e := &Enricher{
		zippedDBRemoteHost: remoteHost,
		localPath:          localPath,
		download:           download,
		httpClient:         httpClient,
	}
	sharedCacheEnabled := false
	if cfg.SharedCache != nil {
		value, ok := cfg.SharedCache.Get(sharedCacheEnabledKey)
		sharedCacheEnabled, _ = value.(bool)
		sharedCacheEnabled = ok && sharedCacheEnabled
	}
	if sharedCacheEnabled {
		pool := cfg.SharedCache.GetOrCreate(sharedMatcherCacheKey, func() any {
			return &matcherPool{matchers: make(map[matcherConfig]*localMatcher)}
		}).(*matcherPool)
		matcher, err := pool.get(matcherConfig{remoteHost, localPath, download, httpClient})
		if err != nil {
			return nil, err
		}
		e.matcher = matcher
	}
	return e, nil
}

func newForTesting(zippedDBRemoteHost string) enricher.Enricher {
	return &Enricher{
		zippedDBRemoteHost: zippedDBRemoteHost,
		localPath:          "",
		download:           true,
		httpClient:         http.DefaultClient,
	}
}

// Name of the Enricher.
func (Enricher) Name() string {
	return Name
}

// Version of the Enricher.
func (Enricher) Version() int {
	return version
}

// Requirements of the Enricher.
// Needs network access if database downloading is enabled.
// Otherwise, defaults to NetworkAny because this enricher does not require the whole scan to be offline.
func (e Enricher) Requirements() *plugin.Capabilities {
	network := plugin.NetworkAny

	if e.download {
		network = plugin.NetworkOnline
	}

	return &plugin.Capabilities{
		Network: network,
	}
}

// RequiredPlugins returns the plugins that are required to be enabled for this
// Enricher to run. While it works on the results of other extractors,
// the Enricher itself can run independently.
func (Enricher) RequiredPlugins() []string {
	return []string{}
}

// Enrich checks for vulnerabilities in the inventory packages using zip files exported by osv.dev
func (e *Enricher) Enrich(ctx context.Context, _ *enricher.ScanInput, inv *inventory.Inventory) error {
	if e.httpClient == nil {
		return fmt.Errorf("client not configured for %s", Name)
	}
	dbs := e.matcher
	if dbs == nil {
		var err error
		dbs, err = newlocalMatcher(e.localPath, e.download, e.zippedDBRemoteHost, e.httpClient)
		if err != nil {
			return err
		}
	}

	// The matcher may be shared across scans, so failures are tracked per call.
	// A shared database that failed to load is not cached as failed, so the
	// rest of its ecosystem is skipped rather than retrying for every package.
	failedDBs := make(map[osvconstants.Ecosystem]error)
	for _, pkg := range inv.Packages {
		eco := osvutil.ParsePackage(pkg).Ecosystem.Ecosystem
		if failedDBs[eco] != nil {
			continue
		}
		vulns, err := dbs.MatchVulnerabilities(ctx, pkg, inv.Packages)

		if err != nil {
			// Abort immediately if the context was cancelled
			// otherwise continue matching packages so one failed DB doesn't prevent us from matching other ecosystems.
			if ctx.Err() != nil {
				return err
			}
			failedDBs[eco] = err
			continue
		}

		for _, vuln := range vulns {
			inv.PackageVulns = append(inv.PackageVulns, &inventory.PackageVuln{
				Vulnerability:         vuln,
				Package:               pkg,
				ExploitabilitySignals: vex.FindingVEXFromPackageVEX(vuln.Id, pkg.ExploitabilitySignals),
				Plugins:               []string{Name},
			})
		}
	}

	// It's possible for other enrichers/detectors to have already added the same vulnerability
	// for the same package, so we deduplicate and merge the results.
	inv.PackageVulns = dedupPackageVulns(inv.PackageVulns)

	if len(failedDBs) > 0 {
		errs := make([]error, 0, len(failedDBs))
		for _, eco := range slices.Sorted(maps.Keys(failedDBs)) {
			errs = append(errs, failedDBs[eco])
		}
		return errors.Join(errs...)
	}

	return nil
}

// dedupPackageVulns deduplicate package vulnerabilities that have the same pkg and vulnID
func dedupPackageVulns(vulns []*inventory.PackageVuln) []*inventory.PackageVuln {
	if len(vulns) == 0 {
		return vulns
	}

	type key struct {
		pkg    *extractor.Package
		vulnID string
	}
	dedupVulns := map[key]*inventory.PackageVuln{}

	for _, vv := range vulns {
		k := key{vv.Package, vv.Vulnerability.Id}
		if v, ok := dedupVulns[k]; !ok {
			dedupVulns[k] = vv
		} else {
			// use the latest (from OSV.dev) as source of truth
			vv.Plugins = append(v.Plugins, vv.Plugins...)
			dedupVulns[k] = vv
		}
	}

	return slices.Collect(maps.Values(dedupVulns))
}
