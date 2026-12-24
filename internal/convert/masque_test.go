package convert

import (
	"encoding/json"
	"strings"
	"testing"
)

// The shape is Xray's (infra/conf/masque.go, transport_method.go): address and
// mtu under settings, the path under masqueSettings, and the ALPN deciding
// which HTTP versions listen.
func TestMasqueServer(t *testing.T) {
	const tls = `"security":"tls","tlsSettings":{"certificates":[{"certificate":["C"],"key":["K"]}]`
	for _, tc := range []struct {
		name, listen, settings, stream string
		want                           string // config, or "" when blocked
		note                           string
	}{
		{
			"HTTP/3 by default", "0.0.0.0", `{"address":["10.14.0.1/24"]}`, `{` + tls + `}}`,
			`{"address":["10.14.0.1/24"],"listen":"::","listen_port":443,"tls":{"certificate":["C"],"enabled":true,"key":["K"]},"type":"masque-server","version":[3]}`, "0.4.0",
		},
		{
			"both versions, a path and an address of its own", "192.0.2.1", `{"address":["10.14.0.1/24","fd14::1/64"],"mtu":1400}`,
			`{"masqueSettings":{"path":"/vpn"},` + tls + `,"alpn":["h2","h3"]}}`,
			`{"address":["10.14.0.1/24","fd14::1/64"],"listen":"192.0.2.1","listen_port":443,"mtu":1400,"path":"/vpn","tls":{"certificate":["C"],"enabled":true,"key":["K"]},"type":"masque-server"}`, "held to h2",
		},
		{
			"HTTP/2 only, Xray's own spelling of the default path", "", `{"address":["10.14.0.1/24"]}`,
			`{"masqueSettings":{"path":"/.well-known/masque/ip/*/*/"},` + tls + `,"alpn":["h2"]}}`,
			`{"address":["10.14.0.1/24"],"listen":"::","listen_port":443,"tls":{"certificate":["C"],"enabled":true,"key":["K"]},"type":"masque-server","version":[3]}`, "open the port for UDP",
		},
		{
			"no TLS", "", `{"address":["10.14.0.1/24"]}`, `{}`,
			`{"address":["10.14.0.1/24"],"listen":"::","listen_port":443,"tls":{"enabled":true},"type":"masque-server","version":[3]}`, "no TLS certificate settings",
		},
		{
			"a finalmask", "", `{"address":["10.14.0.1/24"]}`, `{"finalmask":{"udp":[{"type":"salamander","settings":{"password":"p"}}]},` + tls + `}}`,
			`{"address":["10.14.0.1/24"],"listen":"::","listen_port":443,"tls":{"certificate":["C"],"enabled":true,"key":["K"]},"type":"masque-server","version":[3]}`, "udp salamander",
		},
		{"no address", "", `{"clients":[{"email":"a","pass":"b"}]}`, `{` + tls + `}}`, "", ""},
	} {
		out := MasqueServer(tc.listen, 443, DecodeObjString(tc.settings), DecodeObjString(tc.stream))
		if tc.want == "" {
			if out.Blocked == "" || len(out.Clients) != 1 || out.Clients[0].Password != "b" {
				t.Errorf("%s: %+v, want it blocked with its account", tc.name, out)
			}
			continue
		}
		got, _ := json.Marshal(out.Config)
		if out.Blocked != "" || string(got) != tc.want {
			t.Errorf("%s: blocked %q\n got %s\nwant %s", tc.name, out.Blocked, got, tc.want)
		}
		if !strings.Contains(strings.Join(out.Notes, " "), tc.note) {
			t.Errorf("%s: no note says %q: %v", tc.name, tc.note, out.Notes)
		}
		// The row is an endpoint: a note that says "this inbound" names
		// something NX has not.
		if notes := strings.Join(out.Notes, " "); strings.Contains(notes, "inbound") {
			t.Errorf("%s: a note speaks of an inbound: %v", tc.name, out.Notes)
		}
	}
}

// Xray's MASQUE server reads its accounts from `clients` or `users`, and
// `clients` wins whenever it is there, empty included.
func TestMasqueServerUsers(t *testing.T) {
	const user = `[{"email":"a","pass":"b"}]`
	for name, tc := range map[string]struct {
		settings string
		want     int
	}{
		"users alone":            {`{"users":` + user + `}`, 1},
		"clients alone":          {`{"clients":` + user + `}`, 1},
		"null clients":           {`{"clients":null,"users":` + user + `}`, 1},
		"empty clients win":      {`{"clients":[],"users":` + user + `}`, 0},
		"clients win over users": {`{"clients":` + user + `,"users":[{"email":"x","pass":"y"},{"email":"z","pass":"w"}]}`, 1},
	} {
		out := MasqueServer("", 443, DecodeObjString(tc.settings), nil)
		if len(out.Clients) != tc.want || tc.want == 1 && (out.Clients[0].Email != "a" || out.Clients[0].Password != "b") {
			t.Errorf("%s: clients = %+v, want %d", name, out.Clients, tc.want)
		}
	}
	// `users` is MASQUE's second name alone: on any other inbound it is not
	// where the accounts are.
	if in := Inbound("vless", "", 443, DecodeObjString(`{"users":[{"email":"a","id":"u"}]}`), nil); len(in.Clients) != 0 {
		t.Errorf("a VLESS inbound's users were read as its clients: %+v", in.Clients)
	}
}

// Xray takes an ALPN written as one string and splits it on its commas
// (StringList). Read as one name, "h2,h3" was neither, and a server that also
// took HTTP/2 arrived without a word about it.
func TestALPNAsOneString(t *testing.T) {
	const certs = `"certificates":[{"certificate":["C"],"key":["K"]}]`
	out := MasqueServer("", 443, DecodeObjString(`{"address":["10.14.0.1/24"]}`),
		DecodeObjString(`{"security":"tls","tlsSettings":{"alpn":"h2,h3",`+certs+`}}`))
	if out.Config["version"] != nil || !strings.Contains(strings.Join(out.Notes, " "), "held to h2") {
		t.Errorf("version = %v, notes = %v, want both versions and the HTTP/2 note", out.Config["version"], out.Notes)
	}
	out = MasqueServer("", 443, DecodeObjString(`{"address":["10.14.0.1/24"]}`),
		DecodeObjString(`{"security":"tls","tlsSettings":{"alpn":"h2",`+certs+`}}`))
	if !strings.Contains(strings.Join(out.Notes, " "), "open the port for UDP") {
		t.Errorf("notes = %v, want the move to HTTP/3 said", out.Notes)
	}

	in := Inbound("vless", "", 443, nil, DecodeObjString(`{"security":"tls","tlsSettings":{"alpn":"h2,http/1.1",`+certs+`}}`))
	tls, _ := in.Config["tls"].(Obj)
	if got, _ := json.Marshal(tls["alpn"]); string(got) != `["h2","http/1.1"]` {
		t.Errorf("an inbound's alpn = %s, want the two names apart", got)
	}
	// A list is taken as it is written, which is Xray's reading too.
	in = Inbound("vless", "", 443, nil, DecodeObjString(`{"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"],`+certs+`}}`))
	tls, _ = in.Config["tls"].(Obj)
	if got, _ := json.Marshal(tls["alpn"]); string(got) != `["h2","http/1.1"]` {
		t.Errorf("an inbound's alpn list = %s", got)
	}
}

// What the panel and the node would refuse is not sent to them: an address
// that is no prefix and a path the node cannot parse block the row (Xray
// refuses the first as well), and an MTU out of Xray's range is dropped.
func TestMasqueServerValues(t *testing.T) {
	const tls = `"security":"tls","tlsSettings":{"certificates":[{"certificate":["C"],"key":["K"]}]}`
	for name, tc := range map[string]struct {
		settings, stream string
		blocked          string // a word of the reason, or "" when it comes across
		mtu              any
		note             string
	}{
		"a bare address":            {`{"address":["10.14.0.1"]}`, `{` + tls + `}`, "not a prefix", nil, ""},
		"one bad address of two":    {`{"address":["10.14.0.1/24","fd14::1/640"]}`, `{` + tls + `}`, `"fd14::1/640"`, nil, ""},
		"an address that is a name": {`{"address":["example.com/24"]}`, `{` + tls + `}`, "not a prefix", nil, ""},
		"a path without its slash":  {`{"address":["10.14.0.1/24"]}`, `{"masqueSettings":{"path":"vpn"},` + tls + `}`, "path", nil, ""},
		"a path with a space":       {`{"address":["10.14.0.1/24"]}`, `{"masqueSettings":{"path":"/my vpn"},` + tls + `}`, "path", nil, ""},
		"a path outside ASCII":      {`{"address":["10.14.0.1/24"]}`, `{"masqueSettings":{"path":"/vpn/é"},` + tls + `}`, "path", nil, ""},
		"an MTU too small":          {`{"address":["10.14.0.1/24"],"mtu":1000}`, `{` + tls + `}`, "", nil, "the MTU 1000 is outside 1280–65535"},
		"an MTU too large":          {`{"address":["10.14.0.1/24"],"mtu":70000}`, `{` + tls + `}`, "", nil, "the MTU 70000 is outside 1280–65535"},
		"a negative MTU":            {`{"address":["10.14.0.1/24"],"mtu":-1}`, `{` + tls + `}`, "", nil, "the MTU -1 is outside"},
		"the smallest MTU":          {`{"address":["10.14.0.1/24"],"mtu":1280}`, `{` + tls + `}`, "", 1280, ""},
		"the largest MTU":           {`{"address":["10.14.0.1/24"],"mtu":65535}`, `{` + tls + `}`, "", 65535, ""},
		"no MTU":                    {`{"address":["10.14.0.1/24"]}`, `{` + tls + `}`, "", nil, ""},
	} {
		out := MasqueServer("", 443, DecodeObjString(tc.settings), DecodeObjString(tc.stream))
		if tc.blocked != "" {
			if !strings.Contains(out.Blocked, tc.blocked) {
				t.Errorf("%s: blocked = %q, want it blocked over %s", name, out.Blocked, tc.blocked)
			}
			continue
		}
		if out.Blocked != "" || out.Config["mtu"] != tc.mtu {
			t.Errorf("%s: blocked %q, mtu %v, want %v", name, out.Blocked, out.Config["mtu"], tc.mtu)
		}
		notes := strings.Join(out.Notes, " ")
		if !strings.Contains(notes, tc.note) || tc.note == "" && strings.Contains(notes, "MTU") {
			t.Errorf("%s: notes = %v, want %q", name, out.Notes, tc.note)
		}
	}
}

// Xray runs MASQUE over TLS alone, so a server set to REALITY served nobody
// and its REALITY settings are nothing to an endpoint: one sentence says so,
// none of an inbound's REALITY notes, and not "no TLS settings" after them.
func TestMasqueServerOnReality(t *testing.T) {
	out := MasqueServer("", 443, DecodeObjString(`{"address":["10.14.0.1/24"]}`),
		DecodeObjString(`{"security":"reality","realitySettings":{"serverNames":["a.example.com","b.example.com"],"dest":"a.example.com:443"}}`))
	got, _ := json.Marshal(out.Config["tls"])
	if out.Blocked != "" || string(got) != `{"enabled":true}` {
		t.Fatalf("blocked %q, tls = %s", out.Blocked, got)
	}
	notes := strings.Join(out.Notes, " ")
	if !strings.Contains(notes, "set to REALITY") {
		t.Errorf("no note says it was on REALITY: %v", out.Notes)
	}
	for _, not := range []string{"inbound", "server names", "private key", "no TLS certificate settings"} {
		if strings.Contains(notes, not) {
			t.Errorf("a note says %q: %v", not, out.Notes)
		}
	}
}

// The notes a MASQUE server shares with an inbound name the row for what it
// is in NX.
func TestMasqueServerNotesNameAnEndpoint(t *testing.T) {
	out := MasqueServer("", 443, DecodeObjString(`{"address":["10.14.0.1/24"]}`),
		DecodeObjString(`{"security":"tls","tlsSettings":{},"finalmask":{"udp":[{"type":"salamander","settings":{"password":"p"}}]}}`))
	notes := strings.Join(out.Notes, " ")
	for _, want := range []string{"before enabling this endpoint", "clients of this endpoint need their new link"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no note says %q: %v", want, out.Notes)
		}
	}
	if strings.Contains(notes, "inbound") {
		t.Errorf("a note speaks of an inbound: %v", out.Notes)
	}
	// An inbound's own keep their word.
	in := Inbound("vless", "", 443, nil, DecodeObjString(`{"security":"tls","tlsSettings":{},"finalmask":{"udp":[{"type":"salamander"}]}}`))
	notes = strings.Join(in.Notes, " ")
	for _, want := range []string{"before enabling this inbound", "clients of this inbound need their new link"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no note says %q: %v", want, in.Notes)
		}
	}
	if !strings.Contains(DisabledServerNote("3x-ui"), "no off switch for an endpoint") || strings.Contains(DisabledServerNote("3x-ui"), "inbound") {
		t.Errorf("the off-switch note = %q", DisabledServerNote("3x-ui"))
	}
}

// Every reader turns a MASQUE inbound into an endpoint before Inbound sees it.
// One that did not must still get a row that says where it belongs, with the
// accounts found in it, rather than "no inbound of type masque".
func TestInboundRefusesMasqueByName(t *testing.T) {
	for _, protocol := range []string{"masque", "MASQUE"} {
		in := Inbound(protocol, "", 443, DecodeObjString(`{"users":[{"email":"a","pass":"b"}],"address":["10.14.0.1/24"]}`), nil)
		if !strings.Contains(in.Blocked, "MASQUE is an endpoint in NX") {
			t.Errorf("%s: blocked = %q", protocol, in.Blocked)
		}
		if len(in.Clients) != 1 || in.Clients[0].Password != "b" {
			t.Errorf("%s: its accounts = %+v", protocol, in.Clients)
		}
	}
}
