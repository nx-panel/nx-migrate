package marzneshin

import (
	"encoding/json"
	"testing"

	"github.com/nx-panel/nx-migrate/internal/bundle"
	"github.com/nx-panel/nx-migrate/internal/convert"
	"github.com/nx-panel/nx-migrate/internal/normalize"
)

// Marzneshin's created_at is a datetime the API may write without a zone; it
// must arrive as the account's createdAt and must not fail the decode.
func TestCreatedAtCarried(t *testing.T) {
	var u user
	if err := json.Unmarshal([]byte(`{"id": 7, "username": "ali", "enabled": true,
		"expire_strategy": "never", "created_at": "2025-02-19T21:20:00"}`), &u); err != nil {
		t.Fatal(err)
	}
	it, ok := userItem(&bundle.Bundle{}, u, normalize.NewNamer(), nil,
		convert.LinkCredentials{UUID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"})
	if !ok {
		t.Fatal("user not built")
	}
	var body struct {
		CreatedAt int64 `json:"createdAt"`
	}
	_ = json.Unmarshal(it.Payload, &body)
	if body.CreatedAt != 1740000000 {
		t.Errorf("createdAt = %d, want 1740000000; payload %s", body.CreatedAt, it.Payload)
	}
	if it.Detail["created"] != "2025-02-19" {
		t.Errorf("review column created = %q", it.Detail["created"])
	}
}
