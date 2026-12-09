package rocketconv

import (
	"encoding/json"
	"strings"
	"testing"
)

const testUUID = "11111111-2222-3333-4444-555555555555"

func norm(t *testing.T, link string) string {
	t.Helper()
	out, err := Normalize(link)
	if err != nil {
		t.Fatalf("Normalize(%q): %v", truncate(link, 60), err)
	}
	return out
}

// The exact Shadowrocket export that used to lose flow/fp/type must come out
// in the shape NekoBox itself exports.
func TestShadowrocketRealityToNekoBox(t *testing.T) {
	in := "vless://bm9uZToxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTVAMjAzLjAuMTEzLjEwOjIwODM?remarks=Test-Reality-Vision&tls=1&peer=dl.google.com&udp=1&xtls=2&pbk=TESTpbkTESTpbkTESTpbkTESTpbkTESTpbkTESTpbk0&sid=0123456789abcdef&fingerprint=chrome"
	want := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:2083/?type=tcp&encryption=none&flow=xtls-rprx-vision&sni=dl.google.com&fp=chrome&security=reality&pbk=TESTpbkTESTpbkTESTpbkTESTpbkTESTpbkTESTpbk0&sid=0123456789abcdef#Test-Reality-Vision"
	if got := norm(t, in); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// idempotent: the NekoBox form re-normalizes to itself
	if got := norm(t, want); got != want {
		t.Fatalf("not idempotent:\ngot  %s\nwant %s", got, want)
	}
}

func TestVLESSModernRealityCanonical(t *testing.T) {
	in := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:2083?encryption=none&flow=xtls-rprx-vision&security=reality&sni=dl.google.com&fp=chrome&pbk=TESTpbkTESTpbkTESTpbkTESTpbkTESTpbkTESTpbk0&sid=0123456789abcdef&type=tcp#Test-Reality-Vision"
	want := "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:2083/?type=tcp&encryption=none&flow=xtls-rprx-vision&sni=dl.google.com&fp=chrome&security=reality&pbk=TESTpbkTESTpbkTESTpbkTESTpbkTESTpbkTESTpbk0&sid=0123456789abcdef#Test-Reality-Vision"
	if got := norm(t, in); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestVLESSFlowFromLegacyXTLS(t *testing.T) {
	mk := func(extra string) string {
		auth := b64Encode([]byte("none:" + testUUID + "@example.com:443"))
		return "vless://" + auth + "?remarks=x&tls=1&peer=www.microsoft.com&pbk=PUB&sid=ab12" + extra
	}
	cases := []struct{ extra, flow string }{
		{"&xtls=2", "flow=xtls-rprx-vision"},
		{"&xtls=1", "flow=xtls-rprx-direct"},
		{"&xtls=0", ""},
		{"", ""},
		{"&xtls=2&flow=xtls-rprx-vision-udp443", "flow=xtls-rprx-vision-udp443"}, // explicit flow wins
	}
	for _, c := range cases {
		got := norm(t, mk(c.extra))
		has := strings.Contains(got, "flow=")
		if c.flow == "" && has {
			t.Errorf("%q: unexpected flow in %s", c.extra, got)
		}
		if c.flow != "" && !strings.Contains(got, c.flow) {
			t.Errorf("%q: want %s in %s", c.extra, c.flow, got)
		}
		if !strings.Contains(got, "fp=chrome") || !strings.Contains(got, "type=tcp") {
			t.Errorf("%q: Reality link must carry type=tcp and fp=chrome: %s", c.extra, got)
		}
	}
}

func TestVLESSOtherTransports(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"modern ws tls": {
			"vless://" + testUUID + "@example.com:443?encryption=none&security=tls&sni=example.com&fp=chrome&type=ws&host=example.com&path=%2Fws%3Fed%3D2048&alpn=h2%2Chttp%2F1.1#ws-tls",
			"vless://" + testUUID + "@example.com:443/?type=ws&encryption=none&sni=example.com&fp=chrome&security=tls&alpn=h2%2Chttp%2F1.1&host=example.com&path=%2Fws%3Fed%3D2048#ws-tls",
		},
		"modern grpc": {
			"vless://" + testUUID + "@example.com:443?encryption=none&security=tls&sni=example.com&type=grpc&serviceName=gsvc&mode=gun#grpc",
			"vless://" + testUUID + "@example.com:443/?type=grpc&encryption=none&sni=example.com&security=tls&serviceName=gsvc#grpc",
		},
		"shadowrocket ws": {
			"vless://" + b64Encode([]byte("none:"+testUUID+"@example.com:443")) + "?remarks=sr-ws&obfs=websocket&obfsParam=example.com&path=/ws&tls=1&peer=example.com&alpn=h2,http/1.1",
			"vless://" + testUUID + "@example.com:443/?type=ws&encryption=none&sni=example.com&security=tls&alpn=h2%2Chttp%2F1.1&host=example.com&path=%2Fws#sr-ws",
		},
		"plain tcp": {
			"vless://" + testUUID + "@example.com:80?encryption=none&security=none&type=tcp#plain",
			"vless://" + testUUID + "@example.com:80/?type=tcp&encryption=none&security=none#plain",
		},
		"ipv6": {
			"vless://" + testUUID + "@[2001:db8::1]:443?encryption=none&security=tls&sni=example.com&type=tcp#v6",
			"vless://" + testUUID + "@[2001:db8::1]:443/?type=tcp&encryption=none&sni=example.com&security=tls#v6",
		},
	}
	for name, c := range cases {
		if got := norm(t, c.in); got != c.want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, c.want)
		}
	}
}

func TestTrojan(t *testing.T) {
	// userinfo is percent-decoded once (used to be encoded twice: %24 -> %2524)
	got := norm(t, "trojan://pa%24%24w0rd@example.com:443?security=tls&sni=example.com&type=tcp#trojan1")
	want := "trojan://pa$$w0rd@example.com:443/?type=tcp&sni=example.com&security=tls#trojan1"
	if got != want {
		t.Errorf("modern:\ngot  %s\nwant %s", got, want)
	}
	if again := norm(t, got); again != got {
		t.Errorf("trojan not idempotent:\ngot  %s\nwant %s", again, got)
	}
	got = norm(t, "trojan://"+b64Encode([]byte("pass@example.com:443"))+"?peer=example.com&tls=1&remarks=tr2&allowInsecure=0")
	want = "trojan://pass@example.com:443/?type=tcp&sni=example.com&security=tls#tr2"
	if got != want {
		t.Errorf("shadowrocket legacy:\ngot  %s\nwant %s", got, want)
	}
}

// Protocols the vless fix must not touch: byte-identical to the pre-fix output.
func TestUnchangedProtocols(t *testing.T) {
	ssr := "example.com:8388:origin:aes-256-cfb:plain:" + b64Encode([]byte("pw")) + "/?remarks=" + b64Encode([]byte("ssr1"))
	cases := map[string]struct{ in, want string }{
		"ss sip002": {"ss://" + b64Encode([]byte("aes-256-gcm:pass")) + "@example.com:8388#ss1", "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388#ss1"},
		"ss legacy": {"ss://" + b64Encode([]byte("aes-256-gcm:pass@example.com:8388")) + "#ss2", "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388#ss2"},
		"ss plugin": {"ss://" + b64Encode([]byte("aes-256-gcm:pass")) + "@example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#ss3",
			"ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#ss3"},
		"ssr": {"ssr://" + b64Encode([]byte(ssr)), "ssr://ZXhhbXBsZS5jb206ODM4ODpvcmlnaW46YWVzLTI1Ni1jZmI6cGxhaW46Y0hjPS8/cmVtYXJrcz1jM055TVElM0QlM0Q="},
		"hy2": {"hysteria2://auth%40x@example.com:443/?insecure=1&obfs=salamander&obfs-password=pw&sni=example.com#hy2",
			"hysteria2://auth%40x@example.com:443?insecure=1&obfs=salamander&obfs-password=pw&sni=example.com#hy2"},
		"hy2 alias + peer": {"hy2://auth@example.com:8443?peer=example.com&obfs=salamander&obfs-password=pw#hy2b",
			"hysteria2://auth@example.com:8443?obfs=salamander&obfs-password=pw&sni=example.com#hy2b"},
	}
	for name, c := range cases {
		if got := norm(t, c.in); got != c.want {
			t.Errorf("%s changed:\ngot  %s\nwant %s", name, got, c.want)
		}
	}
}

func decodeVMess(t *testing.T, link string) map[string]string {
	t.Helper()
	if !strings.HasPrefix(link, "vmess://") {
		t.Fatalf("not vmess: %s", link)
	}
	raw, err := b64Decode(strings.TrimPrefix(link, "vmess://"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func TestVMessJSONUnchanged(t *testing.T) {
	in := `{"v":"2","ps":"vm1","add":"example.com","port":"443","id":"` + testUUID + `","aid":"0","scy":"auto","net":"ws","type":"none","host":"example.com","path":"/ws","tls":"tls","sni":"example.com","alpn":"h2","fp":"chrome"}`
	m := decodeVMess(t, norm(t, "vmess://"+b64Encode([]byte(in))))
	want := map[string]string{"v": "2", "ps": "vm1", "add": "example.com", "port": "443", "id": testUUID, "aid": "0", "scy": "auto", "net": "ws", "host": "example.com", "path": "/ws", "tls": "tls", "sni": "example.com", "alpn": "h2", "fp": "chrome"}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("vmess json field %s = %q, want %q", k, m[k], v)
		}
	}
}

func TestVMessShadowrocketNative(t *testing.T) {
	in := "vmess://" + b64Encode([]byte("auto:"+testUUID+"@example.com:443")) + "?remarks=vm2&obfs=websocket&obfsParam=example.com&path=/ws&tls=1&peer=example.com&alterId=0"
	m := decodeVMess(t, norm(t, in))
	want := map[string]string{"ps": "vm2", "add": "example.com", "port": "443", "id": testUUID, "aid": "0", "scy": "auto", "net": "ws", "host": "example.com", "path": "/ws", "tls": "tls", "sni": "example.com"}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("vmess shadowrocket field %s = %q, want %q", k, m[k], v)
		}
	}
	// JSON header form of obfsParam
	in = "vmess://" + b64Encode([]byte("aes-128-gcm:"+testUUID+"@example.com:80")) + "?remarks=h&obfs=websocket&obfsParam=%7B%22Host%22%3A%22cdn.example.com%22%7D&path=/p&alterId=2"
	m = decodeVMess(t, norm(t, in))
	if m["host"] != "cdn.example.com" || m["aid"] != "2" || m["scy"] != "aes-128-gcm" || m["tls"] != "" {
		t.Errorf("vmess shadowrocket json obfsParam: %v", m)
	}
}
