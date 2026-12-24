package convert

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// xrayMasquePath is the path an Xray MASQUE server answers on when it sets
// none, and masqueVariables turns the template form of a path, NX's default
// among them, into the form Xray serves it as. The two defaults are one path.
const xrayMasquePath = "/.well-known/masque/ip/*/*/"

var masqueVariables = strings.NewReplacer("{target}", "*", "{ipproto}", "*")

// The MTU Xray takes for a MASQUE server; anything else it refuses to start
// with.
const masqueMinMTU, masqueMaxMTU = 1280, 65535

// masquePathServable reports whether the node can serve a path: its template
// parser takes visible ASCII alone, and a path is one from its first slash.
func masquePathServable(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x21 || p[i] > 0x7E {
			return false
		}
	}
	return true
}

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
//
// The address list and the MTU are held to what Xray takes
// (infra/conf/masque.go), and the path to what the node can parse.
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
		out.Blocked = "this MASQUE server has no address list, so there is no prefix to give its accounts addresses from — build it as a MASQUE server endpoint in NX"
		return out
	}
	for _, a := range addrs {
		// A bare address is no prefix to Xray either.
		if _, err := netip.ParsePrefix(a); err != nil {
			out.Blocked = fmt.Sprintf("this MASQUE server's address %q is not a prefix (an address and its length, as in 10.14.0.1/24), which Xray refuses as well, so there is nothing to give its accounts addresses from — build it as a MASQUE server endpoint in NX", a)
			return out
		}
	}
	out.Config["address"] = addrs
	p := str(objOf(stream, "masqueSettings")["path"])
	if p != "" && masqueVariables.Replace(p) != xrayMasquePath {
		if !masquePathServable(p) {
			out.Blocked = fmt.Sprintf("this MASQUE server's path %q is not one NX can serve: it has to start with / and hold nothing but visible ASCII characters — build it as a MASQUE server endpoint in NX, with a path of that kind", p)
			return out
		}
		out.Config["path"] = p
	}
	switch mtu := num(settings["mtu"]); {
	case mtu >= masqueMinMTU && mtu <= masqueMaxMTU:
		out.Config["mtu"] = int(mtu)
	case mtu != 0:
		out.Notes = append(out.Notes, fmt.Sprintf("the MTU %s is outside %d–%d, which Xray refuses as well, so it was dropped and this endpoint has NX's own", str(settings["mtu"]), masqueMinMTU, masqueMaxMTU))
	}

	applyFinalMask(&out, stream)
	if strings.EqualFold(str(stream["security"]), "reality") {
		// Xray refuses MASQUE over anything but TLS, so nobody was served and
		// nothing under realitySettings means anything to this endpoint.
		out.Notes = append(out.Notes, "this MASQUE server was set to REALITY, which MASQUE does not run over (Xray refuses it as well), so it arrives on plain TLS with no certificate — assign an NX panel certificate or the node's own before using it")
	} else {
		applyTLS(&out, stream)
		if out.Config["tls"] == nil {
			// Refused by Xray in the same way.
			out.Notes = append(out.Notes, "this MASQUE server had no TLS certificate settings, which MASQUE cannot do without — assign an NX panel certificate or the node's own before using it")
		}
	}
	tls, _ := out.Config["tls"].(Obj)
	if tls == nil {
		tls = Obj{"enabled": true}
		out.Config["tls"] = tls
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
