package maven

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/winezer0/scago/inventory"
)

func TestFetcherPreservesMetadataFailureCode(t *testing.T) {
	for _, test := range []struct {
		name       string
		status     int
		body, code string
	}{
		{"authentication", http.StatusUnauthorized, "", inventory.MetadataAuthentication},
		{"forbidden", http.StatusForbidden, "", inventory.MetadataAuthentication},
		{"invalid POM", http.StatusOK, "<project>", inventory.MetadataInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = fmt.Fprint(w, test.body)
			}))
			defer server.Close()
			u, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			_, err = newFetcher(newHttpRemote(*u)).FetchPom(context.Background(), Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"})
			if err == nil || inventory.MetadataFailureCode(err) != test.code {
				t.Fatalf("metadata failure = %v (%s)", err, inventory.MetadataFailureCode(err))
			}
		})
	}
}
