package maven

import (
	"bytes"
	"context"
	"fmt"
	"github.com/winezer0/murphysec/v3/errors"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/scago/inventory"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

type fetcher struct {
	remotes  []M2Remote
	cache    fetcherCache
	projects map[Coordinate]*UnresolvedPom
	settings *UserConfig
	session  *repositorySession
}

func newFetcher(remotes ...M2Remote) *fetcher {
	return &fetcher{
		remotes:  append([]M2Remote(nil), remotes...),
		cache:    fetcherCache{},
		projects: map[Coordinate]*UnresolvedPom{},
	}
}

func (f *fetcher) FetchPom(ctx context.Context, coordinate Coordinate) (*UnresolvedPom, error) {
	// Coordinate validation and identity already use Normalize. Retrieval and
	// cache keys must use the same identity, including parent/BOM whitespace.
	coordinate = coordinate.Normalize()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = f.repositoryContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if pom := f.projects[coordinate]; pom != nil {
		return pom, nil
	}
	key := cacheKey(ctx, coordinate)
	if a, b := f.cache.Get(key); a != nil || b != nil {
		return a, b
	}
	a, b := f._fetchPom(ctx, coordinate)
	// A canceled request must not poison a later attempt using this fetcher.
	if !errors.Is(b, context.Canceled) && !errors.Is(b, context.DeadlineExceeded) && ctx.Err() == nil {
		f.cache.Put(key, a, b)
	}
	return a, b
}

func (f *fetcher) _fetchPom(ctx context.Context, coordinate Coordinate) (*UnresolvedPom, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	logger := logctx.Use(ctx).Sugar()
	basePath := path.Join(strings.Split(coordinate.GroupId, ".")...)
	basePath = path.Join(basePath, coordinate.ArtifactId, coordinate.Version)
	version := coordinate.Version
	var lastErr error
	for _, remote := range f.repositoryRemotes(ctx, coordinate) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		version = coordinate.Version
		if coordinate.IsSnapshotVersion() {
			meta, e := fetchMetadata(ctx, coordinate, remote)
			if e != nil && !errors.Is(e, ErrRemoteNoResource) {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				lastErr = e
				continue
			}
			if meta != nil && meta.getPomVersionSnapshotSuffix() != "" {
				v := meta.getPomVersionSnapshotSuffix()
				version = v
			}
		}
		target := path.Join(basePath, coordinate.ArtifactId+"-"+version+".pom")
		logger.Debugf("[%v]fetching pom %v", remote, coordinate)
		data, e := remote.GetPath(ctx, target)
		if e != nil {
			logger.Debugf("fetch %s %v", target, e)
		}
		if errors.Is(e, ErrRemoteNoResource) {
			continue
		}
		if e != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = fmt.Errorf("fetch %s: %w", target, e)
			continue
		}
		pom, e := parseUnresolvedPom(data)
		if e != nil {
			lastErr = fmt.Errorf("parse pom %s: %w: %w", coordinate, inventory.ErrInvalidMetadata, e)
			continue
		}
		if local, ok := remote.(*localRemote); ok {
			pom.evidencePath = filepath.Join(local.basePath, filepath.FromSlash(target))
		}
		evidencePath := pom.evidencePath
		if evidencePath == "" {
			evidencePath = coordinate.String()
		}
		recordJavaDeclarations(ctx, data, evidencePath)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return pom, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("resolve Maven POM %s: %w", coordinate, lastErr)
	}
	return nil, fmt.Errorf("%w: %v", ErrArtifactNotFound, coordinate)
}

func fetchMetadata(ctx context.Context, coordinate Coordinate, remote M2Remote) (*Metadata, error) {
	logger := logctx.Use(ctx).Sugar()
	basePath := path.Join(strings.Split(coordinate.GroupId, ".")...)
	basePath = path.Join(basePath, coordinate.ArtifactId, coordinate.Version)
	target := path.Join(basePath, "maven-metadata.xml")
	logger.Debugf("[%v]fetching metadata %v", remote, coordinate)
	data, e := remote.GetPath(ctx, target)
	if e != nil {
		logger.Debugf("fetch %s %v", coordinate, e)
		return nil, e
	}
	meta, e := parsePomVersionMeta(bytes.NewReader(data))
	if e != nil {
		return nil, fmt.Errorf("parse metadata failed, %v: %w: %w", coordinate, inventory.ErrInvalidMetadata, e)
	}
	return meta, nil
}

type M2Remote interface {
	// GetPath might return any error is: ErrRemoteNoResource
	GetPath(ctx context.Context, path string) ([]byte, error)
}

type fetcherCacheItem struct {
	up *UnresolvedPom
	e  error
}

type fetcherCache struct {
	m     map[pomCacheKey]fetcherCacheItem
	mutex sync.Mutex
}

func (f *fetcherCache) Get(coordinate pomCacheKey) (*UnresolvedPom, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.m == nil {
		return nil, nil
	}
	r := f.m[coordinate]
	return r.up, r.e
}

func (f *fetcherCache) Put(coordinate pomCacheKey, pom *UnresolvedPom, e error) {
	if pom == nil && e == nil {
		panic("pom == nil && e == nil")
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.m == nil {
		f.m = map[pomCacheKey]fetcherCacheItem{}
	}
	f.m[coordinate] = fetcherCacheItem{pom, e}
}
