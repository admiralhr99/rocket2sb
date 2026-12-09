// Package rocketconv normalizes Shadowrocket share-links into the standard
// vless/vmess/trojan/ss/ssr/hysteria2 share-link format that v2rayN,
// v2rayNG, NekoBox, NekoRay and Throne all already accept identically.
// Shared between cmd/rocket2sb (CLI) and cmd/rocket2sb-bot (Telegram bot).
//
// Shadowrocket quirks this handles (confirmed against real exports):
//   - vless/trojan: userinfo+host sometimes base64-wrapped as a whole
//     ("encryption:uuid@host:port" before the "?", no literal "@" in
//     the raw link) instead of the standard plain "uuid@host:port".
//   - legacy query keys: obfs (network type), obfsParam (ws/h2 Host
//     header), peer (SNI), tls=1/0 (security on/off), remarks (tag,
//     carried in the query string instead of the #fragment).
//   - VLESS Reality: Shadowrocket has been observed to carry pbk/sid
//     in the query string WITHOUT ever setting security=reality (its
//     legacy tls=1/0 flag predates Reality support, so a Reality
//     config just rides on top of that flag instead of flipping
//     "security" to a reality-specific value). A config can't
//     actually be Reality without a public key, so pbk's mere
//     presence is treated as authoritative, not just security=reality.
//   - vless legacy keys: "xtls" is the old spelling of "flow" (1 =
//     xtls-rprx-direct, 2 = xtls-rprx-vision) and "fingerprint" the
//     old spelling of "fp". Dropping them made converted Reality links
//     lose the Vision flow, which servers that require it then refuse.
//   - vmess: Shadowrocket's own export is
//     vmess://BASE64(method:uuid@host:port)?remarks=..&obfs=..&peer=..
//     (not the v2rayN base64-JSON form); both forms are parsed.
//   - ss already uses the SIP002 format everywhere, no
//     Shadowrocket-specific handling needed.
//   - hysteria2/hy2: standard URI scheme per the official spec
//     (https://v2.hysteria.network/docs/developers/URI-Scheme/).
package rocketconv

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"rsc.io/qr"
)

// ---------------------------------------------------------------------------
// Common node model
// ---------------------------------------------------------------------------

type Node struct {
	Tag      string
	Proto    string // vmess, vless, trojan, ss, ssr, hysteria2
	Server   string
	Port     int
	UUID     string // vmess id / vless id
	Password string // trojan / ss / ssr / hysteria2 password
	Method   string // ss/ssr cipher, vmess "security" (auto/aes-128-gcm/...)
	AlterID  int    // vmess legacy alterId
	Flow     string // vless flow, e.g. xtls-rprx-vision

	Network string // tcp, ws, grpc, http, quic ("" == tcp)
	TLS     bool
	SNI     string
	ALPN    []string
	FP      string // utls fingerprint
	Reality bool
	PBK     string
	SID     string
	SPX     string // reality spiderX (uTLS anti-fingerprint path, optional)

	WSPath  string
	WSHost  string
	GRPCSvc string

	Plugin string // ss plugin string (SIP003)

	SSRProtocol      string
	SSRProtocolParam string
	SSRObfs          string
	SSRObfsParam     string

	// hysteria2
	OBFS         string // obfuscation type, e.g. "salamander"
	OBFSPassword string
	PinSHA256    string
	Insecure     bool
}

var reBase64Char = regexpMustCompile(`^[A-Za-z0-9+/=_-]+$`)

// thin wrapper kept local to avoid importing regexp just for one pattern check
func regexpMustCompile(pattern string) *simpleB64Matcher {
	return &simpleB64Matcher{}
}

type simpleB64Matcher struct{}

func (simpleB64Matcher) MatchString(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '+' || c == '/' || c == '=' || c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// base64 helpers (tolerate both std and url-safe, padded and unpadded)
// ---------------------------------------------------------------------------

func b64Decode(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.StdEncoding.DecodeString(s)
}

func b64Encode(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// vmess://BASE64(JSON) - same format Shadowrocket/v2rayN/v2rayNG all use
// ---------------------------------------------------------------------------

type vmessJSON struct {
	V    interface{} `json:"v"`
	PS   string      `json:"ps"`
	Add  string      `json:"add"`
	Port interface{} `json:"port"`
	ID   string      `json:"id"`
	AID  interface{} `json:"aid"`
	SCY  string      `json:"scy"`
	Net  string      `json:"net"`
	Type string      `json:"type"`
	Host string      `json:"host"`
	Path string      `json:"path"`
	TLS  string      `json:"tls"`
	SNI  string      `json:"sni"`
	ALPN string      `json:"alpn"`
	FP   string      `json:"fp"`
}

func toInt(v interface{}) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}

func parseVMess(link string) (*Node, error) {
	body := strings.TrimPrefix(link, "vmess://")
	// Shadowrocket native form carries a query string; base64-JSON links
	// (v2rayN/NekoBox) never contain '?', so this cannot shadow them.
	if strings.Contains(body, "?") {
		return parseVMessShadowrocket(body)
	}
	raw, err := b64Decode(body)
	if err != nil {
		return nil, fmt.Errorf("vmess base64 decode: %w", err)
	}
	var vj vmessJSON
	if err := json.Unmarshal(raw, &vj); err != nil {
		return nil, fmt.Errorf("vmess json decode: %w", err)
	}
	n := &Node{
		Proto:   "vmess",
		Tag:     firstNonEmpty(vj.PS, vj.Add),
		Server:  vj.Add,
		Port:    toInt(vj.Port),
		UUID:    vj.ID,
		AlterID: toInt(vj.AID),
		Method:  firstNonEmpty(vj.SCY, "auto"),
		Network: firstNonEmpty(vj.Net, "tcp"),
		WSHost:  vj.Host,
		WSPath:  vj.Path,
		GRPCSvc: vj.Path,
		SNI:     vj.SNI,
		FP:      vj.FP,
	}
	if vj.TLS == "tls" || vj.TLS == "reality" {
		n.TLS = true
	}
	if vj.ALPN != "" {
		n.ALPN = strings.Split(vj.ALPN, ",")
	}
	if n.SNI == "" {
		n.SNI = vj.Host
	}
	return n, nil
}

// parseVMessShadowrocket parses Shadowrocket's native vmess export:
//
//	vmess://BASE64(method:uuid@host:port)?remarks=..&obfs=websocket&obfsParam=<host>&path=..&tls=1&peer=<sni>&alterId=0
func parseVMessShadowrocket(body string) (*Node, error) {
	fragment := ""
	if idx := strings.Index(body, "#"); idx >= 0 {
		fragment = body[idx+1:]
		body = body[:idx]
	}
	idx := strings.Index(body, "?")
	authority := strings.TrimSuffix(body[:idx], "/")
	q, _ := url.ParseQuery(body[idx+1:])

	dec, err := b64Decode(authority)
	if err != nil {
		return nil, fmt.Errorf("vmess shadowrocket authority decode: %w", err)
	}
	decoded := string(dec)
	at := strings.LastIndex(decoded, "@")
	if at < 0 {
		return nil, fmt.Errorf("vmess shadowrocket authority malformed, no '@' after decode: %q", decoded)
	}
	cred, hostPort := decoded[:at], decoded[at+1:]
	method, uuid := "auto", cred
	if ci := strings.Index(cred, ":"); ci >= 0 {
		method, uuid = cred[:ci], cred[ci+1:]
	}
	host, portStr, err := splitHostPort(hostPort)
	if err != nil {
		return nil, fmt.Errorf("vmess shadowrocket hostport: %w", err)
	}
	port, _ := strconv.Atoi(portStr)

	n := &Node{
		Proto:   "vmess",
		Server:  host,
		Port:    port,
		UUID:    uuid,
		AlterID: toInt(firstNonEmpty(q.Get("alterId"), q.Get("aid"))),
		Method:  firstNonEmpty(method, "auto"),
		Network: firstNonEmpty(q.Get("net"), mapShadowrocketObfs(q.Get("obfs")), "tcp"),
		WSHost:  firstNonEmpty(q.Get("host"), vmessObfsParamHost(q.Get("obfsParam"))),
		WSPath:  q.Get("path"),
		GRPCSvc: q.Get("path"),
		SNI:     firstNonEmpty(q.Get("sni"), q.Get("peer")),
		FP:      firstNonEmpty(q.Get("fp"), q.Get("fingerprint")),
	}
	if tlsFlag := q.Get("tls"); tlsFlag == "1" || strings.EqualFold(tlsFlag, "true") || q.Get("security") == "tls" {
		n.TLS = true
	}
	if alpn := q.Get("alpn"); alpn != "" {
		n.ALPN = strings.Split(alpn, ",")
	}
	if n.SNI == "" {
		n.SNI = n.WSHost
	}

	tag := fragment
	if tag == "" {
		tag = firstNonEmpty(q.Get("remarks"), q.Get("remark"), q.Get("ps"))
	}
	if unesc, err := url.QueryUnescape(tag); err == nil {
		tag = unesc
	}
	if tag == "" {
		tag = n.Server
	}
	n.Tag = tag
	return n, nil
}

// vmessObfsParamHost returns the Host from Shadowrocket's obfsParam, which is
// either the bare host or a JSON header object like {"Host":"example.com"}.
func vmessObfsParamHost(p string) string {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "{") {
		return p
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(p), &m); err != nil {
		return p
	}
	for k, v := range m {
		if strings.EqualFold(k, "host") {
			if sv, ok := v.(string); ok {
				return sv
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// vless:// and trojan://
//
// Two shapes encountered in the wild:
//   modern (NekoBox/v2rayNG/standard):
//     vless://uuid@host:port?type=ws&security=tls&sni=..&host=..&path=..#tag
//   Shadowrocket legacy (no '@' before the first '?' or '/'):
//     vless://BASE64(encryption:uuid@host:port)?obfs=websocket&obfsParam=..&peer=..&tls=1&remarks=tag
//     trojan://BASE64(password@host:port)?obfs=..&obfsParam=..&peer=..&tls=1&remarks=tag
//
// Reality (either shape): pbk/sid land in the query string but
// Shadowrocket doesn't reliably also set security=reality - see the
// package-level doc comment. Detection is keyed off pbk's presence,
// not the security value.
// ---------------------------------------------------------------------------

func parseVLESSOrTrojan(link, proto string) (*Node, error) {
	rest := strings.TrimPrefix(link, proto+"://")

	// split off fragment manually - Shadowrocket's "remarks" lives in the
	// query string instead, but a literal #fragment (modern form) still wins.
	fragment := ""
	if idx := strings.Index(rest, "#"); idx >= 0 {
		fragment = rest[idx+1:]
		rest = rest[:idx]
	}

	authority := rest
	queryRaw := ""
	if idx := strings.IndexAny(rest, "?"); idx >= 0 {
		authority = rest[:idx]
		queryRaw = rest[idx+1:]
	}
	// modern form may put a bare "/" before "?" (host:port/?type=ws...) - strip it
	authority = strings.TrimSuffix(authority, "/")

	q, _ := url.ParseQuery(queryRaw)

	var uuidOrPass, hostPort string
	if strings.Contains(authority, "@") {
		// modern form: plain "uuid@host:port" (or "password@host:port")
		at := strings.LastIndex(authority, "@")
		uuidOrPass = authority[:at]
		hostPort = authority[at+1:]
		// userinfo is percent-encoded in share links; keep the real password
		// (otherwise re-serializing would encode it a second time)
		if u, err := url.PathUnescape(uuidOrPass); err == nil {
			uuidOrPass = u
		}
	} else {
		// Shadowrocket legacy form: whole authority is base64-wrapped
		dec, err := b64Decode(authority)
		if err != nil {
			return nil, fmt.Errorf("%s legacy authority decode: %w", proto, err)
		}
		decoded := string(dec)
		at := strings.LastIndex(decoded, "@")
		if at < 0 {
			return nil, fmt.Errorf("%s legacy authority malformed, no '@' after decode: %q", proto, decoded)
		}
		uuidOrPass = decoded[:at]
		hostPort = decoded[at+1:]
		if proto == "vless" {
			// decoded form is "encryption:uuid" - the encryption/cipher
			// field is a vestige of vmess-style encoding Shadowrocket
			// reused; VLESS itself has no cipher, drop it.
			if ci := strings.Index(uuidOrPass, ":"); ci >= 0 {
				uuidOrPass = uuidOrPass[ci+1:]
			}
		}
	}

	host, portStr, err := splitHostPort(hostPort)
	if err != nil {
		return nil, fmt.Errorf("%s hostport: %w", proto, err)
	}
	port, _ := strconv.Atoi(portStr)

	n := &Node{
		Proto:  proto,
		Server: host,
		Port:   port,
	}
	if proto == "vless" {
		n.UUID = uuidOrPass
	} else {
		n.Password = uuidOrPass
	}

	// network/type: modern "type" key, else Shadowrocket "obfs" key
	netType := firstNonEmpty(q.Get("type"), mapShadowrocketObfs(q.Get("obfs")))
	n.Network = firstNonEmpty(netType, "tcp")

	// host header: modern "host", else Shadowrocket "obfsParam"
	n.WSHost = firstNonEmpty(q.Get("host"), q.Get("obfsParam"))
	n.WSPath = q.Get("path")
	n.GRPCSvc = firstNonEmpty(q.Get("serviceName"), q.Get("path"))
	n.Flow = q.Get("flow")
	if n.Flow == "" && proto == "vless" {
		// Shadowrocket legacy: xtls=1 -> xtls-rprx-direct, xtls=2 -> xtls-rprx-vision
		switch q.Get("xtls") {
		case "1":
			n.Flow = "xtls-rprx-direct"
		case "2":
			n.Flow = "xtls-rprx-vision"
		}
	}

	// TLS / SNI: modern "security"/"sni", else Shadowrocket "tls"/"peer"
	n.SNI = firstNonEmpty(q.Get("sni"), q.Get("peer"))
	switch sec := q.Get("security"); sec {
	case "tls":
		n.TLS = true
	case "reality":
		n.TLS = true
		n.Reality = true
	case "none", "":
		if tlsFlag := q.Get("tls"); tlsFlag == "1" || strings.EqualFold(tlsFlag, "true") {
			n.TLS = true
		}
	default:
		n.TLS = true
	}
	// Reality detection is not solely keyed off security=reality:
	// Shadowrocket's legacy export (tls=1 instead of security=..) has
	// been observed to carry pbk/sid in the query string WITHOUT ever
	// setting security=reality. A config can't actually be Reality
	// without a public key, so treat pbk's presence as authoritative
	// regardless of what "security" said.
	if pbk := q.Get("pbk"); pbk != "" {
		n.TLS = true
		n.Reality = true
		n.PBK = pbk
	}
	if n.Reality {
		n.SID = q.Get("sid")
		n.SPX = q.Get("spx")
	}
	n.FP = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	if alpn := q.Get("alpn"); alpn != "" {
		n.ALPN = strings.Split(alpn, ",")
	}

	// tag: literal #fragment wins, else Shadowrocket "remarks"/"remark" query key
	tag := fragment
	if tag == "" {
		tag = firstNonEmpty(q.Get("remarks"), q.Get("remark"))
	}
	if unesc, err := url.QueryUnescape(tag); err == nil {
		tag = unesc
	}
	if tag == "" {
		tag = n.Server
	}
	n.Tag = tag

	return n, nil
}

// mapShadowrocketObfs translates Shadowrocket's legacy "obfs" values to
// the standard transport "type" values.
func mapShadowrocketObfs(obfs string) string {
	switch strings.ToLower(obfs) {
	case "websocket":
		return "ws"
	case "ws":
		return "ws"
	case "http2", "h2":
		return "http"
	case "grpc":
		return "grpc"
	case "", "none", "plain":
		return "tcp"
	default:
		return ""
	}
}

// ---------------------------------------------------------------------------
// ss:// - SIP002 (ss://base64(method:password)@host:port#tag)
//      or legacy (ss://base64(method:password@host:port)#tag)
//      (Shadowrocket follows the same SIP002 standard as everyone else)
// ---------------------------------------------------------------------------

func parseSS(link string) (*Node, error) {
	body := strings.TrimPrefix(link, "ss://")

	tag := ""
	if idx := strings.Index(body, "#"); idx >= 0 {
		if t, err := url.QueryUnescape(body[idx+1:]); err == nil {
			tag = t
		} else {
			tag = body[idx+1:]
		}
		body = body[:idx]
	}

	var query string
	if idx := strings.Index(body, "?"); idx >= 0 {
		query = body[idx+1:]
		body = body[:idx]
	}

	n := &Node{Proto: "ss", Tag: tag}

	if at := strings.LastIndex(body, "@"); at >= 0 && reBase64Char.MatchString(body[:at]) {
		userPart := body[:at]
		hostPort := body[at+1:]
		dec, err := b64Decode(userPart)
		if err != nil {
			return nil, fmt.Errorf("ss SIP002 userinfo decode: %w", err)
		}
		mp := strings.SplitN(string(dec), ":", 2)
		if len(mp) != 2 {
			return nil, fmt.Errorf("ss SIP002 userinfo malformed: %q", string(dec))
		}
		n.Method, n.Password = mp[0], mp[1]
		host, portStr, err := splitHostPort(hostPort)
		if err != nil {
			return nil, fmt.Errorf("ss SIP002 hostport: %w", err)
		}
		n.Server = host
		n.Port, _ = strconv.Atoi(portStr)
	} else {
		dec, err := b64Decode(body)
		if err != nil {
			return nil, fmt.Errorf("ss legacy decode: %w", err)
		}
		full := string(dec)
		at := strings.LastIndex(full, "@")
		if at < 0 {
			return nil, fmt.Errorf("ss legacy malformed, no '@': %q", full)
		}
		mp := strings.SplitN(full[:at], ":", 2)
		if len(mp) != 2 {
			return nil, fmt.Errorf("ss legacy userinfo malformed: %q", full[:at])
		}
		n.Method, n.Password = mp[0], mp[1]
		host, portStr, err := splitHostPort(full[at+1:])
		if err != nil {
			return nil, fmt.Errorf("ss legacy hostport: %w", err)
		}
		n.Server = host
		n.Port, _ = strconv.Atoi(portStr)
	}

	if query != "" {
		if qs, err := url.ParseQuery(query); err == nil {
			n.Plugin = qs.Get("plugin")
		}
	}
	if n.Tag == "" {
		n.Tag = n.Server
	}
	return n, nil
}

func splitHostPort(hp string) (string, string, error) {
	idx := strings.LastIndex(hp, ":")
	if idx < 0 {
		return "", "", fmt.Errorf("missing port in %q", hp)
	}
	return hp[:idx], hp[idx+1:], nil
}

// ---------------------------------------------------------------------------
// ssr://BASE64(host:port:protocol:method:obfs:base64pass/?obfsparam=..&protoparam=..&remarks=..)
// ---------------------------------------------------------------------------

func parseSSR(link string) (*Node, error) {
	body := strings.TrimPrefix(link, "ssr://")
	dec, err := b64Decode(body)
	if err != nil {
		return nil, fmt.Errorf("ssr base64 decode: %w", err)
	}
	main := string(dec)
	var paramsRaw string
	if idx := strings.Index(main, "/?"); idx >= 0 {
		paramsRaw = main[idx+2:]
		main = main[:idx]
	}
	parts := strings.SplitN(main, ":", 6)
	if len(parts) != 6 {
		return nil, fmt.Errorf("ssr malformed main part: %q", main)
	}
	port, _ := strconv.Atoi(parts[1])
	passDec, err := b64Decode(parts[5])
	if err != nil {
		return nil, fmt.Errorf("ssr password decode: %w", err)
	}
	n := &Node{
		Proto:       "ssr",
		Server:      parts[0],
		Port:        port,
		SSRProtocol: parts[2],
		Method:      parts[3],
		SSRObfs:     parts[4],
		Password:    string(passDec),
	}
	if paramsRaw != "" {
		vals, _ := url.ParseQuery(paramsRaw)
		if v := vals.Get("obfsparam"); v != "" {
			if d, err := b64Decode(v); err == nil {
				n.SSRObfsParam = string(d)
			}
		}
		if v := vals.Get("protoparam"); v != "" {
			if d, err := b64Decode(v); err == nil {
				n.SSRProtocolParam = string(d)
			}
		}
		if v := vals.Get("remarks"); v != "" {
			if d, err := b64Decode(v); err == nil {
				n.Tag = string(d)
			}
		}
	}
	if n.Tag == "" {
		n.Tag = n.Server
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// hysteria2:// and hy2:// - official URI scheme:
// https://v2.hysteria.network/docs/developers/URI-Scheme/
//   hysteria2://[auth]@host:port/?insecure=1&obfs=salamander&obfs-password=..&pinSHA256=..&sni=..#tag
//   hy2://...   (accepted alias, same shape)
// ---------------------------------------------------------------------------

func parseHysteria2(link string) (*Node, error) {
	var rest string
	switch {
	case strings.HasPrefix(link, "hysteria2://"):
		rest = strings.TrimPrefix(link, "hysteria2://")
	case strings.HasPrefix(link, "hy2://"):
		rest = strings.TrimPrefix(link, "hy2://")
	default:
		return nil, fmt.Errorf("not a hysteria2 link")
	}

	fragment := ""
	if idx := strings.Index(rest, "#"); idx >= 0 {
		fragment = rest[idx+1:]
		rest = rest[:idx]
	}

	authority := rest
	queryRaw := ""
	if idx := strings.Index(rest, "?"); idx >= 0 {
		authority = rest[:idx]
		queryRaw = rest[idx+1:]
	}
	authority = strings.TrimSuffix(authority, "/")

	var auth, hostPort string
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		auth = authority[:at]
		hostPort = authority[at+1:]
	} else {
		hostPort = authority
	}
	if unesc, err := url.QueryUnescape(auth); err == nil {
		auth = unesc
	}

	host, portStr, err := splitHostPort(hostPort)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 hostport: %w", err)
	}
	port, _ := strconv.Atoi(portStr)

	q, _ := url.ParseQuery(queryRaw)

	n := &Node{
		Proto:        "hysteria2",
		Server:       host,
		Port:         port,
		Password:     auth,
		SNI:          firstNonEmpty(q.Get("sni"), q.Get("peer")), // Shadowrocket exports the SNI as "peer"
		OBFS:         q.Get("obfs"),
		OBFSPassword: q.Get("obfs-password"),
		PinSHA256:    q.Get("pinSHA256"),
	}
	if ins := firstNonEmpty(q.Get("insecure"), q.Get("allowInsecure")); ins == "1" || strings.EqualFold(ins, "true") {
		n.Insecure = true
	}

	tag := fragment
	if unesc, err := url.QueryUnescape(tag); err == nil {
		tag = unesc
	}
	if tag == "" {
		tag = n.Server
	}
	n.Tag = tag

	return n, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// dispatch
// ---------------------------------------------------------------------------

// ParseLink parses any supported share-link into a Node.
func ParseLink(link string) (*Node, error) {
	switch {
	case strings.HasPrefix(link, "vmess://"):
		return parseVMess(link)
	case strings.HasPrefix(link, "vless://"):
		return parseVLESSOrTrojan(link, "vless")
	case strings.HasPrefix(link, "trojan://"):
		return parseVLESSOrTrojan(link, "trojan")
	case strings.HasPrefix(link, "ss://"):
		return parseSS(link)
	case strings.HasPrefix(link, "ssr://"):
		return parseSSR(link)
	case strings.HasPrefix(link, "hysteria2://"), strings.HasPrefix(link, "hy2://"):
		return parseHysteria2(link)
	default:
		return nil, fmt.Errorf("unrecognized scheme: %q", truncate(link, 40))
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ---------------------------------------------------------------------------
// normalized standard share-link output - the ONE format v2rayN, v2rayNG,
// NekoBox, NekoRay and Throne all accept identically.
// ---------------------------------------------------------------------------

// ToShareLink re-serializes a Node into its normalized standard share-link.
func ToShareLink(n *Node) (string, error) {
	switch n.Proto {
	case "vmess":
		vj := vmessJSON{
			V:    "2",
			PS:   n.Tag,
			Add:  n.Server,
			Port: strconv.Itoa(n.Port),
			ID:   n.UUID,
			AID:  strconv.Itoa(n.AlterID),
			SCY:  n.Method,
			Net:  n.Network,
			Host: n.WSHost,
			Path: n.WSPath,
			SNI:  n.SNI,
			FP:   n.FP,
		}
		if n.TLS {
			vj.TLS = "tls"
		}
		if len(n.ALPN) > 0 {
			vj.ALPN = strings.Join(n.ALPN, ",")
		}
		raw, err := json.Marshal(vj)
		if err != nil {
			return "", err
		}
		return "vmess://" + b64Encode(raw), nil

	case "vless", "trojan":
		var userinfo string
		if n.Proto == "vless" {
			userinfo = n.UUID
		} else {
			userinfo = n.Password
		}
		// Parameter order mirrors what NekoBox/v2rayN export themselves:
		// type, encryption, flow, sni, fp, security, pbk, sid, spx, alpn,
		// host, path, serviceName (order is cosmetic; every client parses all).
		var kv []string
		add := func(k, v string) { kv = append(kv, k+"="+url.QueryEscape(v)) }
		network := n.Network
		if network == "" {
			network = "tcp"
		}
		add("type", network)
		if n.Proto == "vless" {
			add("encryption", "none")
		}
		if n.Flow != "" {
			add("flow", n.Flow)
		}
		if n.SNI != "" {
			add("sni", n.SNI)
		}
		fp := n.FP
		if fp == "" && n.TLS && n.Reality {
			fp = "chrome" // Reality needs a uTLS fingerprint; chrome is the spec default
		}
		if fp != "" {
			add("fp", fp)
		}
		if n.TLS {
			if n.Reality {
				add("security", "reality")
				add("pbk", n.PBK)
				if n.SID != "" {
					add("sid", n.SID)
				}
				if n.SPX != "" {
					add("spx", n.SPX)
				}
			} else {
				add("security", "tls")
			}
		} else {
			add("security", "none")
		}
		if len(n.ALPN) > 0 {
			add("alpn", strings.Join(n.ALPN, ","))
		}
		if n.WSHost != "" {
			add("host", n.WSHost)
		}
		if n.WSPath != "" {
			add("path", n.WSPath)
		}
		if n.Network == "grpc" && n.GRPCSvc != "" {
			add("serviceName", n.GRPCSvc)
		}
		u := url.URL{
			Scheme:   n.Proto,
			User:     url.User(userinfo),
			Host:     fmt.Sprintf("%s:%d", n.Server, n.Port),
			Path:     "/",
			RawQuery: strings.Join(kv, "&"),
			Fragment: n.Tag,
		}
		return u.String(), nil

	case "ss":
		userinfo := b64Encode([]byte(n.Method + ":" + n.Password))
		link := fmt.Sprintf("ss://%s@%s:%d", userinfo, n.Server, n.Port)
		if n.Plugin != "" {
			link += "?plugin=" + url.QueryEscape(n.Plugin)
		}
		if n.Tag != "" {
			link += "#" + url.QueryEscape(n.Tag)
		}
		return link, nil

	case "ssr":
		mainPart := fmt.Sprintf("%s:%d:%s:%s:%s:%s",
			n.Server, n.Port, n.SSRProtocol, n.Method, n.SSRObfs, b64Encode([]byte(n.Password)))
		params := url.Values{}
		if n.SSRObfsParam != "" {
			params.Set("obfsparam", b64Encode([]byte(n.SSRObfsParam)))
		}
		if n.SSRProtocolParam != "" {
			params.Set("protoparam", b64Encode([]byte(n.SSRProtocolParam)))
		}
		if n.Tag != "" {
			params.Set("remarks", b64Encode([]byte(n.Tag)))
		}
		full := mainPart
		if enc := params.Encode(); enc != "" {
			full += "/?" + enc
		}
		return "ssr://" + b64Encode([]byte(full)), nil

	case "hysteria2":
		q := url.Values{}
		if n.Insecure {
			q.Set("insecure", "1")
		}
		if n.SNI != "" {
			q.Set("sni", n.SNI)
		}
		if n.OBFS != "" {
			q.Set("obfs", n.OBFS)
		}
		if n.OBFSPassword != "" {
			q.Set("obfs-password", n.OBFSPassword)
		}
		if n.PinSHA256 != "" {
			q.Set("pinSHA256", n.PinSHA256)
		}
		u := url.URL{
			Scheme:   "hysteria2",
			User:     url.User(n.Password),
			Host:     fmt.Sprintf("%s:%d", n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: n.Tag,
		}
		return u.String(), nil

	default:
		return "", fmt.Errorf("unknown protocol %q", n.Proto)
	}
}

// ---------------------------------------------------------------------------
// input parsing helper - whole-blob base64 auto-detect + line splitting
// ---------------------------------------------------------------------------

// ExtractLines splits raw input (one or more share-links, optionally
// wrapped as a whole-blob base64 subscription) into individual link lines.
func ExtractLines(input string) []string {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil
	}

	hasScheme := strings.Contains(trimmed, "vmess://") ||
		strings.Contains(trimmed, "vless://") ||
		strings.Contains(trimmed, "trojan://") ||
		strings.Contains(trimmed, "ss://") ||
		strings.Contains(trimmed, "ssr://") ||
		strings.Contains(trimmed, "hysteria2://") ||
		strings.Contains(trimmed, "hy2://")

	if !hasScheme {
		if dec, err := b64Decode(trimmed); err == nil {
			decStr := string(dec)
			if strings.Contains(decStr, "://") {
				trimmed = decStr
			}
		}
	}

	var lines []string
	for _, l := range strings.Split(trimmed, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		lines = append(lines, l)
	}
	return lines
}

// Normalize is the one-call convenience form: parse then re-serialize.
// Returns the normalized link, or an error describing why that one line
// couldn't be handled (caller decides whether to skip-and-continue or fail).
func Normalize(link string) (string, error) {
	n, err := ParseLink(link)
	if err != nil {
		return "", err
	}
	return ToShareLink(n)
}

// ---------------------------------------------------------------------------
// QR rendering - terminal (unicode half-blocks, for CLI -qr) and PNG (for
// the Telegram bot's sendPhoto).
// ---------------------------------------------------------------------------

// RenderQRTerminal renders text as a scannable QR code using Unicode
// half-blocks to pack 2 QR modules per character row, ~ISO-spec quiet
// zone (4 modules) so phone cameras lock on.
func RenderQRTerminal(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", fmt.Errorf("qr encode: %w", err)
	}
	const quiet = 4
	size := code.Size
	black := func(x, y int) bool {
		if x < 0 || y < 0 || x >= size || y >= size {
			return false
		}
		return code.Black(x, y)
	}
	var sb strings.Builder
	for y := -quiet; y < size+quiet; y += 2 {
		for x := -quiet; x < size+quiet; x++ {
			top, bot := black(x, y), black(x, y+1)
			switch {
			case top && bot:
				sb.WriteRune('█')
			case top && !bot:
				sb.WriteRune('▀')
			case !top && bot:
				sb.WriteRune('▄')
			default:
				sb.WriteRune(' ')
			}
		}
		sb.WriteRune('\n')
	}
	return sb.String(), nil
}

// RenderQRPNG renders text as a QR code PNG image, suitable for sending
// as a photo (e.g. Telegram's sendPhoto).
func RenderQRPNG(text string) ([]byte, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, fmt.Errorf("qr encode: %w", err)
	}
	return code.PNG(), nil
}
