package convert

import (
	"slices"
	"strings"
)

// xrayMasquePath is the path an Xray MASQUE server answers on when it sets
// none, and masqueVariables turns the template form of a path, NX's default
// among them, into the form Xray serves it as. The two defaults are one path.
const xrayMasquePath = "/.well-known/masque/ip/*/*/"

var masqueVariables = strings.NewReplacer("{target}", "*", "{ipproto}", "*")

// IsMasque reports whether an Xray inbound is a MASQUE server, which NX keeps
// as an endpoint (MasqueServer) rather than an inbound.
func IsMasque(protocol string) bool { return strings.EqualFold(protocol, "masque") }

// MasqueServer converts an Xray MASQUE inbound (Xray v26.9.30; 3x-ui v3.10,
// x-ui v1.13, PasarGuard v5.5) into NX's masque-server endpoint, which gives
// every account of its templates a tunnel the same way: a login by HTTP Basic
// authentication and an address out of the server's prefix. The accounts found
// inside come back in Clients, as Inbound returns them.
//
// Xray picks the HTTP versions from the TLS ALPN: HTTP/3 (UDP) unless it
// names h2 alone, HTTP/2 (TCP) when it names h2. NX's node serves HTTP/3 and
// HTTP/1.1 and carries no tunnel over HTTP/2, so a server on h2 alone moves to
// HTTP/3 and says so.
func MasqueServer(listen string, port int, settings, stream Obj) XrayInbound {
	out := XrayInbound{Type: "masque-server", Config: Obj{"type": "masque-server", "listen": "::"}}
	if listen != "" && listen != "0.0.0.0" && listen != "::" {
		out.Config["listen"] = listen
	}
	if port > 0 {
		out.Config["listen_port"] = port
	}
	out.Clients = clientsFrom("masque", settings)

	addrs := stringsOf(settings["address"])
	if len(addrs) == 0 {
		out.Blocked = "this MASQUE inbound has no address list, so there is no prefix to give its accounts addresses from — build it as a MASQUE server endpoint in NX"
		return out
	}
	out.Config["address"] = addrs
	if mtu := num(settings["mtu"]); mtu > 0 {
		out.Config["mtu"] = int(mtu)
	}
	if p := str(objOf(stream, "masqueSettings")["path"]); p != "" && masqueVariables.Replace(p) != xrayMasquePath {
		out.Config["path"] = p
	}

	applyFinalMask(&out, stream)
	applyTLS(&out, stream)
	tls, _ := out.Config["tls"].(Obj)
	if tls == nil || tls["reality"] != nil {
		// Xray refuses a MASQUE inbound in either shape, so nobody was served.
		out.Config["tls"] = Obj{"enabled": true}
		out.Notes = append(out.Notes, "this MASQUE inbound had no TLS certificate settings, which MASQUE cannot do without — assign an NX panel certificate or the node's own before using it")
		tls = out.Config["tls"].(Obj)
	}
	if tls["certificate_path"] != nil {
		out.Notes = append(out.Notes, "NX puts this endpoint in subscriptions only once it knows its certificate, and a path on the node is not enough for that: assign a panel certificate, or paste the certificate into the endpoint")
	}

	alpn := stringsOf(tls["alpn"])
	delete(tls, "alpn") // the versions say it
	h2, h3 := slices.Contains(alpn, "h2"), slices.Contains(alpn, "h3")
	switch {
	case h2 && h3:
		out.Notes = append(out.Notes, "the old server also took HTTP/2, over which NX carries no MASQUE tunnel; a client held to h2 needs its new link, the ones on HTTP/3 do not")
	case h2:
		out.Config["version"] = []int{3}
		out.Notes = append(out.Notes, "the old server took HTTP/2 (TCP) only, over which NX carries no MASQUE tunnel, so this endpoint serves HTTP/3: open the port for UDP, and give every customer of it the new link")
	default:
		out.Config["version"] = []int{3}
	}
	out.Notes = append(out.Notes, "it needs NX 0.4.0 or later on the panel and on the nodes of its template")
	return out
}
