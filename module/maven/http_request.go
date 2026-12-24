package maven

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/dependencycache"
	"github.com/winezer0/scago/inventory"
)

type repositoryClient interface {
	Do(*http.Request) (*http.Response, error)
}

// requestRepository owns the retry lifecycle, under GetPath's shared deadline.
// Parsing remains outside this boundary: invalid documents are never retried.
func requestRepository(ctx context.Context, client repositoryClient, request *http.Request) ([]byte, error) {
	var result repositoryAttempt
	for attempt := 1; attempt <= repositoryMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		trace := newRepositoryTrace()
		data, current := repositoryRequestAttempt(client, request.Clone(trace.context(ctx)))
		result = current
		trace.log(ctx, request.URL, &result)
		if result.err == nil || !result.retry || attempt == repositoryMaxAttempts {
			return data, result.err
		}
		delay := result.delay
		if delay < repositoryRetryDelay {
			delay = repositoryRetryDelay
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
			return nil, result.err
		}
		logctx.Use(ctx).Sugar().Debugf(repositoryRetryLog, repositoryEndpoint(request.URL.String()), attempt+1, delay, result.status, repositoryErrorKind(result.err))
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, result.err
}

func repositoryRequestAttempt(client repositoryClient, request *http.Request) ([]byte, repositoryAttempt) {
	result := repositoryAttempt{}
	response, err := client.Do(request)
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if err != nil {
		result.err, result.retry = err, retryableRepositoryError(err) && !errors.Is(err, dependencycache.ErrCooldown)
		switch {
		case errors.Is(err, errEncryptedMavenPassword):
			scanerr.Add(request.Context(), scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: unsupportedMavenPassword})
		case errors.Is(err, errInvalidMavenProxy):
			scanerr.Add(request.Context(), scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: invalidMavenProxy})
		}
		return nil, result
	}
	if outcome := response.Header.Get(dependencycache.OutcomeHeader); outcome != "" {
		logctx.Use(request.Context()).Sugar().Debugf(dependencycache.OutcomeLog, repositoryEndpoint(request.URL.String()), outcome)
	}
	result.status = response.StatusCode
	if response.StatusCode == http.StatusNotFound {
		result.err = ErrRemoteNoResource
		return nil, result
	}
	if response.StatusCode != http.StatusOK {
		result.err = inventory.MetadataHTTPError{Status: response.StatusCode}
		result.retry = retryableRepositoryStatus(response.StatusCode) && response.Header.Get(dependencycache.OutcomeHeader) != dependencycache.OutcomeCooldown
		result.delay = repositoryRetryAfter(response.Header.Get("Retry-After"), time.Now())
		return nil, result
	}
	if response.ContentLength > httpRemoteMaxBody {
		result.err = errors.New(remoteBodyTooLarge)
		return nil, result
	}
	start := time.Now()
	data, err := io.ReadAll(io.LimitReader(response.Body, httpRemoteMaxBody+1))
	result.read = time.Since(start)
	if err != nil {
		result.err, result.retry = err, retryableRepositoryError(err)
		return nil, result
	}
	if len(data) > httpRemoteMaxBody {
		result.err = errors.New(remoteBodyTooLarge)
		return nil, result
	}
	return data, result
}
