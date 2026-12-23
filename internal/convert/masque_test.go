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
	}
}
