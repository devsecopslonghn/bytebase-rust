package sharepoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGraphDifferential(t *testing.T) {
	root := os.Getenv("GRAPH_FIXTURE")
	data, err := os.ReadFile(filepath.Join(root, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Steps []struct {
			URL     string
			Recent  bool
			Seconds int
		}
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	var outputs []any
	for i, c := range cases {
		waits := []int{}
		var now time.Time
		client := &graphClient{
			baseURL:     fmt.Sprintf("http://127.0.0.1:%s/%d", os.Getenv("GRAPH_PORT"), i),
			token:       func(context.Context) (string, error) { return "fixture-access", nil },
			httpClient:  &http.Client{Timeout: 10 * time.Second},
			maxAttempts: maxAttempts, now: func() time.Time { return now },
			wait: func(_ context.Context, d time.Duration) error { waits = append(waits, int(d/time.Second)); return nil },
		}
		var results []any
		for _, step := range c.Steps {
			now = time.Unix(int64(step.Seconds), 0)
			resolve := client.Resolve
			if step.Recent {
				resolve = client.ResolveRecent
			}
			loc, err := resolve(context.Background(), step.URL)
			if err == nil {
				results = append(results, map[string]any{"item_id": loc.ItemID, "drive_id": loc.DriveID, "web_url": loc.WebURL, "canonical": loc.url, "reused": loc.reused})
				continue
			}
			kind := "Unavailable"
			switch {
			case errors.Is(err, ErrCredential):
				kind = "Credential"
			case errors.Is(err, ErrNotFoundOrNoAccess):
				kind = "Inaccessible"
			case errors.Is(err, ErrNotFolder):
				kind = "NotFolder"
			case errors.Is(err, ErrStorageFull):
				kind = "StorageFull"
			default:
				if _, e := NormalizeURL(step.URL); e != nil {
					kind = "Invalid"
				}
			}
			results = append(results, map[string]string{"kind": kind, "message": err.Error()})
		}
		outputs = append(outputs, map[string]any{"results": results, "waits": waits})
	}
	b, err := json.Marshal(outputs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
}
