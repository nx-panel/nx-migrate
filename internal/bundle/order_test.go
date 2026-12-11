package bundle

import (
	"slices"
	"testing"
)

// Accounts are created in NX in the order of their ids in the old panel. One
// whose panel gives no id keeps the order the reader listed it in, after those
// with one. Other kinds keep their name order, and every kind stays in
// dependency order.
func TestClientsFollowTheOldPanelsIDs(t *testing.T) {
	b := &Bundle{}
	for _, it := range []Item{
		{ID: "client:id-9", Kind: KindClient, Name: "a", SourceSeq: 9},
		{ID: "template:t", Kind: KindTemplate, Name: "t"},
		{ID: "client:no-id-1", Kind: KindClient, Name: "b"},
		{ID: "client:id-2", Kind: KindClient, Name: "c", SourceSeq: 2},
		{ID: "client:no-id-2", Kind: KindClient, Name: "a"},
		{ID: "client:id-30", Kind: KindClient, Name: "d", SourceSeq: 30},
		{ID: "inbound:b", Kind: KindInbound, Name: "b"},
		{ID: "inbound:a", Kind: KindInbound, Name: "a"},
	} {
		b.Add(it)
	}
	b.Validate()

	var got []string
	for _, it := range b.Items {
		got = append(got, it.ID)
	}
	want := []string{
		"inbound:a", "inbound:b", "template:t",
		"client:id-2", "client:id-9", "client:id-30",
		// no id: as the reader listed them, not by name
		"client:no-id-1", "client:no-id-2",
	}
	if !slices.Equal(got, want) {
		t.Errorf("order =\n  %v\nwant\n  %v", got, want)
	}
}
