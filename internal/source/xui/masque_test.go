package xui

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/nx-panel/nx-migrate/internal/bundle"
	"github.com/nx-panel/nx-migrate/internal/source"
)

// readMasque adds to the v3.9 fixture what a MASQUE server can be besides the
// plain one already there (inbound 11): one nobody is on, one switched off
// and kept out of subscriptions, one that cannot come across with an account
// of its own, and an account on the plain one that is also on a blocked
// inbound.
func readMasque(t *testing.T) *bundle.Bundle {
	t.Helper()
	path := fixtureV39(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	const stream = `{"network":"masque","security":"tls","tlsSettings":{"certificates":[{"certificate":["CERT"],"key":["KEY"]}]}}`
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO inbounds (id, remark, enable, listen, port, protocol, settings, stream_settings, tag, sniffing)
			VALUES (12,'idle',1,'',9449,'masque','{"clients":[],"address":["10.15.0.1/24"]}',?,'inbound-idle','')`,
			[]any{stream},
		},
		{
			`INSERT INTO inbounds (id, remark, enable, listen, port, protocol, settings, stream_settings, tag, sniffing, exclude_from_sub)
			VALUES (13,'off',0,'',9450,'masque','{"clients":[],"address":["10.16.0.1/24"]}',?,'inbound-mq-off','{"enabled":true}',1)`,
			[]any{stream},
		},
		{
			`INSERT INTO inbounds (id, remark, enable, listen, port, protocol, settings, stream_settings, tag, sniffing)
			VALUES (14,'bare',1,'',9451,'masque','{"clients":[{"email":"lost","password":"lost-secret"}],"address":["10.17.0.1"]}',?,'inbound-bare','')`,
			[]any{stream},
		},
		{
			`UPDATE inbounds SET settings = ? WHERE id = 11`,
			[]any{`{"clients":[{"email":"mq","password":"mq-secret","enable":true},{"email":"monday","password":"mon"},{"email":"both","password":"both-secret"}],"address":["10.14.0.1/24"],"mtu":1400}`},
		},
		{
			`INSERT INTO inbounds (id, remark, enable, listen, port, protocol, settings, stream_settings, tag, sniffing)
			VALUES (15,'xdrive 2',1,'',9452,'vless',?,'{"network":"xdrive","xdriveSettings":{}}','inbound-xd2','')`,
			[]any{`{"clients":[{"id":"66666666-6666-6666-6666-666666666666","email":"both","enable":true}],"decryption":"none"}`},
		},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	db.Close()
	b, err := source.Read(context.Background(), "3x-ui", source.Options{Channel: source.ChannelFile, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// endpointRule is the one rule of the endpoints section of an account's
// filter, as "op tag,tag", or "" when it has none.
func endpointRule(t *testing.T, it bundle.Item) string {
	t.Helper()
	f, _ := payload(t, it)["configFilter"].(map[string]any)
	rules, _ := f["endpoints"].([]any)
	if len(rules) == 0 {
		return ""
	}
	if len(rules) != 1 {
		t.Fatalf("%s: endpoint rules = %v", it.ID, rules)
	}
	rule := rules[0].(map[string]any)
	var tags []string
	for _, v := range rule["values"].([]any) {
		tags = append(tags, v.(string))
	}
	return rule["op"].(string) + " " + strings.Join(tags, ",")
}

// NX gives every account of a template a login on its MASQUE servers. One
// that came with no account is on the template like the others, so an account
// has to be kept off it by name: measured against the servers somebody was
// on, every account gained it.
func TestAccountsAreKeptOffAMasqueServerNobodyWasOn(t *testing.T) {
	b := readMasque(t)
	ids := find(t, b, "template:3x-ui").IDRefs["endpointIds"]
	if !slices.Equal(ids, []string{"endpoint:11", "endpoint:12", "endpoint:13"}) {
		t.Fatalf("the template's endpoints = %v", ids)
	}
	for id, want := range map[string]string{
		"client:sunday": "notIn inbound-idle,inbound-masque,inbound-mq-off", // on no server
		"client:mq":     "in inbound-masque",                                // on one of the three
		"client:monday": "in inbound-masque",                                // the same, beside an inbound
	} {
		if got := endpointRule(t, find(t, b, id)); got != want {
			t.Errorf("%s: endpoints %q, want %q", id, got, want)
		}
	}
}

// An account on a MASQUE server and on an inbound that cannot come is not the
// kind that was on nothing NX carries: it keeps its server, is off the
// inbounds it never had, and is not told it reaches everything.
func TestOnABlockedInboundAndAMasqueServer(t *testing.T) {
	it := find(t, readMasque(t), "client:both")
	if got := endpointRule(t, it); got != "in inbound-masque" {
		t.Errorf("endpoints %q", got)
	}
	f, _ := json.Marshal(payload(t, it)["configFilter"])
	if !strings.Contains(string(f), `"inbounds":[{"field":"tag","op":"notIn","values":[`) {
		t.Errorf("filter = %s, want it off every inbound", f)
	}
	if strings.Contains(strings.Join(it.Notes, " "), "only on inbounds that cannot come to NX") {
		t.Errorf("notes = %v", it.Notes)
	}
	if payload(t, it)["config"].(map[string]any)["password"] != "both-secret" {
		t.Errorf("config = %v", payload(t, it)["config"])
	}
}

// A MASQUE server that cannot come across stays behind as a blocked endpoint,
// off the template, and its customer is still an account.
func TestBlockedMasqueServerKeepsItsCustomer(t *testing.T) {
	b := readMasque(t)
	ep := find(t, b, "endpoint:14")
	if ep.Severity != bundle.SevBlocked || ep.Kind != bundle.KindEndpoint || ep.Payload != nil ||
		!strings.Contains(strings.Join(ep.Notes, " "), "not a prefix") {
		t.Errorf("severity %s, kind %s, payload %s, notes %v", ep.Severity, ep.Kind, ep.Payload, ep.Notes)
	}
	it := find(t, b, "client:lost")
	p := payload(t, it)
	if it.Severity == bundle.SevBlocked || p["config"].(map[string]any)["password"] != "lost-secret" {
		t.Errorf("severity %s, config %v", it.Severity, p["config"])
	}
	if p["configFilter"] != nil || !strings.Contains(strings.Join(it.Notes, " "), "only on inbounds that cannot come to NX") {
		t.Errorf("filter %v, notes %v", p["configFilter"], it.Notes)
	}
}

// The row of a MASQUE server is an endpoint, and what is said about its
// switch and its subscriptions says so.
func TestMasqueServerRowSpeaksOfAnEndpoint(t *testing.T) {
	b := readMasque(t)
	it := find(t, b, "endpoint:13")
	notes := strings.Join(it.Notes, " ")
	for _, want := range []string{
		"this server was switched off in 3x-ui; NX has no off switch for an endpoint",
		"kept this server out of its subscriptions",
		"NX lists every endpoint of an account's templates",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("no note says %q: %v", want, it.Notes)
		}
	}
	if strings.Contains(notes, "inbound") {
		t.Errorf("a note speaks of an inbound: %v", it.Notes)
	}
	// An inbound's row keeps its own words.
	if notes := strings.Join(find(t, b, "inbound:9").Notes, " "); !strings.Contains(notes, "no off switch for an inbound") {
		t.Errorf("inbound 9: %v", find(t, b, "inbound:9").Notes)
	}
}
