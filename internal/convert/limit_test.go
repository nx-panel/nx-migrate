package convert

import (
	"slices"
	"testing"
)

// "" in the list of every inbound is one that is not carried, put there by an
// account that was on nothing else. It is nothing another account can be
// missing: counted, it gave everybody on all the carried inbounds a filter
// naming every one of them.
func TestUncarriedInboundIsNotAMissingOne(t *testing.T) {
	for name, tc := range map[string]struct {
		mine, all []string
		want      []string
		only      bool
	}{
		"on every carried inbound":        {[]string{"a", "b"}, []string{"a", "b", ""}, nil, false},
		"on one of two":                   {[]string{"a"}, []string{"a", "b", ""}, []string{"a"}, false},
		"on all, nothing uncarried":       {[]string{"a"}, []string{"a"}, nil, false},
		"only on what is not carried":     {[]string{""}, []string{"a", ""}, nil, true},
		"on a carried and an uncarried":   {[]string{"a", ""}, []string{"a", ""}, nil, false},
		"on one, repeated, out of order":  {[]string{"b", "a", "b"}, []string{"a", "b", "c"}, []string{"a", "b"}, false},
		"nothing is carried by anybody":   {[]string{""}, []string{""}, nil, true},
		"on none (the caller's own case)": {nil, []string{"a", ""}, nil, false},
	} {
		got, only := limitTags(tc.mine, tc.all)
		if !slices.Equal(got, tc.want) || only != tc.only {
			t.Errorf("%s: tags %v only %v, want %v %v", name, got, only, tc.want, tc.only)
		}
	}

	var c Client
	LimitToInbounds(&c, []string{"a"}, []string{"a", ""})
	if c.InboundTags != nil || c.OnlyUncarried || c.InboundsOff != nil {
		t.Errorf("an account on every carried inbound was limited: %+v", c)
	}
	c = Client{}
	LimitToEndpoints(&c, []string{"e"}, []string{"e", ""})
	if c.EndpointTags != nil || c.EndpointsOff != nil {
		t.Errorf("an account on every carried endpoint was limited: %+v", c)
	}
}
