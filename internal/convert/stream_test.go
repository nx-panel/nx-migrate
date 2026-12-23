package convert

import (
	"strings"
	"testing"
)

// Xray takes the transport's name from `method` too and, when it is there,
// ignores `network` (checked on v26.9.30 and v26.12.22). With `network` read
// alone, such an inbound came across as plain TCP that none of its clients
// speak.
func TestTransportNamedByMethod(t *testing.T) {
	ws := Obj{"path": "/a"}
	for name, tc := range map[string]struct {
		stream Obj
		want   string
	}{
		"method alone":         {Obj{"method": "ws", "wsSettings": ws}, "ws"},
		"method over network":  {Obj{"method": "WebSocket", "network": "grpc", "wsSettings": ws}, "ws"},
		"network alone":        {Obj{"network": "ws", "wsSettings": ws}, "ws"},
		"empty method":         {Obj{"method": "", "network": "ws", "wsSettings": ws}, "ws"},
		"raw over a transport": {Obj{"method": "raw", "network": "ws"}, ""},
	} {
		in := Inbound("vless", "", 443, nil, tc.stream)
		if in.Blocked != "" {
			t.Errorf("%s: blocked: %s", name, in.Blocked)
		}
		transport, _ := in.Config["transport"].(Obj)
		if got := str(transport["type"]); got != tc.want {
			t.Errorf("%s: transport %q, want %q", name, got, tc.want)
		}
		if tc.want != "" && str(transport["path"]) != "/a" {
			t.Errorf("%s: the path was lost: %v", name, transport)
		}
	}

	// A transport NX does not have must block under this name too.
	if in := Inbound("vless", "", 443, nil, Obj{"method": "xdrive"}); in.Blocked == "" {
		t.Error("an XDRIVE inbound named by method was not blocked")
	}
}

// The same name on an outbound, which dials the next server with it.
func TestOutboundTransportNamedByMethod(t *testing.T) {
	_, cfg, notes, ok := Outbound(decode(t, `{"protocol":"vless","tag":"out",
		"settings":{"vnext":[{"address":"x.example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]},
		"streamSettings":{"method":"grpc","grpcSettings":{"serviceName":"s"}}}`))
	transport, _ := cfg["transport"].(Obj)
	if !ok || str(transport["type"]) != "grpc" || str(transport["service_name"]) != "s" {
		t.Errorf("ok = %v, transport = %v, notes = %v", ok, transport, notes)
	}
}

// rawSettings is Xray's other name for tcpSettings and wins over it. The
// header NX cannot carry has to be reported under either name.
func TestDroppedTCPHeaderIsReported(t *testing.T) {
	header := func(typ string) Obj { return Obj{"header": Obj{"type": typ}} }
	for name, tc := range map[string]struct {
		stream Obj
		want   bool
	}{
		"tcpSettings":                    {Obj{"network": "tcp", "tcpSettings": header("http")}, true},
		"rawSettings":                    {Obj{"network": "raw", "rawSettings": header("http")}, true},
		"rawSettings over tcpSettings":   {Obj{"method": "raw", "rawSettings": header("none"), "tcpSettings": header("http")}, false},
		"rawSettings without any header": {Obj{"method": "raw", "rawSettings": Obj{}}, false},
	} {
		in := Inbound("vless", "", 443, nil, tc.stream)
		if got := strings.Contains(strings.Join(in.Notes, " "), `"http" header obfuscation`); got != tc.want {
			t.Errorf("%s: reported = %v, want %v; notes = %v", name, got, tc.want, in.Notes)
		}
	}
}
