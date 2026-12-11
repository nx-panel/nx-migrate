package convert

import (
	"encoding/json"
	"testing"
	"time"
)

func TestCreated(t *testing.T) {
	future := time.Now().Add(72 * time.Hour).Unix()
	for _, tc := range []struct {
		in, want int64
	}{
		{0, 0},
		{1, 0},                      // a placeholder, not a date
		{1740000000, 1740000000},    // seconds
		{1740000000123, 1740000000}, // milliseconds
		{future, 0},                 // a wrong clock or a wrong unit
		{future * 1000, 0},
	} {
		if got := Created(tc.in); got != tc.want {
			t.Errorf("Created(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestStampSpellings(t *testing.T) {
	for in, want := range map[string]int64{
		`null`:                         0,
		`""`:                           0,
		`"not a date"`:                 0,
		`1740000000`:                   1740000000,
		`1740000000.5`:                 1740000000,
		`"2025-02-19T21:20:00Z"`:       1740000000,
		`"2025-02-19T21:20:00.000Z"`:   1740000000,
		`"2025-02-20T00:50:00+03:30"`:  1740000000,
		`"2025-02-19T21:20:00"`:        1740000000, // naive UTC, as Python writes it
		`"2025-02-19T21:20:00.123456"`: 1740000000,
		`"2025-02-19 21:20:00"`:        1740000000,
	} {
		var s Stamp
		if err := json.Unmarshal([]byte(in), &s); err != nil {
			t.Errorf("%s: %v — a stamp must never fail the decode", in, err)
		}
		if int64(s) != want {
			t.Errorf("%s = %d, want %d", in, s, want)
		}
	}
	// Inside a struct, an unknown spelling must not take the rest down.
	var u struct {
		Name string `json:"name"`
		At   Stamp  `json:"at"`
	}
	if err := json.Unmarshal([]byte(`{"at":{"weird":true},"name":"ali"}`), &u); err != nil || u.Name != "ali" {
		t.Errorf("an odd stamp failed the decode: %v (name %q)", err, u.Name)
	}
}
