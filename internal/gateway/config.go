package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const schema = 1
const maxJSON = 128 << 10
const localSocksPort = 10808

var (
	namePattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
	hostPattern  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	uuidPattern  = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

type LAN struct {
	Interface   string `json:"interface"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Port        int    `json:"port"`
}

type Settings struct {
	Schema     int  `json:"schema"`
	LAN        LAN  `json:"lan"`
	LowLatency bool `json:"low_latency"`
	Autostart  bool `json:"autostart"`
}

func defaults() Settings {
	return Settings{Schema: schema, LAN: LAN{Port: 15080}, LowLatency: true}
}

func prefix(value string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(value)
	return p, err == nil && p.Addr().Is4() && p == p.Masked()
}

func (s Settings) validate() error {
	if s.Schema != schema {
		return errors.New("unsupported settings schema")
	}
	if s.LAN.Interface != "" && (!ifacePattern.MatchString(s.LAN.Interface) || s.LAN.Interface == "lo") {
		return errors.New("invalid LAN interface")
	}
	for _, value := range []string{s.LAN.Source, s.LAN.Destination} {
		if _, ok := prefix(value); value != "" && !ok {
			return errors.New("source and destination must be canonical IPv4 CIDRs")
		}
	}
	if s.LAN.Port < 1024 || s.LAN.Port > 65535 {
		return errors.New("listener port must be in 1024..65535")
	}
	return nil
}

type Profile struct {
	OriginalLink string `json:"original_link,omitempty"`
	Server      string   `json:"server"`
	Port        int      `json:"port"`
	SNI         string   `json:"sni"`
	ID          string   `json:"id"`
	Security    string   `json:"security"`
	Flow        string   `json:"flow,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortID     string   `json:"short_id,omitempty"`
	SpiderX string `json:"spider_x,omitempty"`
	PQVerify string `json:"pq_verify,omitempty"`
}

type Profiles struct {
	Schema      int                 `json:"schema"`
	Active      string              `json:"active"`
	Entries     map[string]Profile  `json:"profiles"`
	ActiveChain string              `json:"active_chain,omitempty"`
	Chains      map[string][]string `json:"chains,omitempty"`
}

func (p Profile) validate() error {
	if !hostPattern.MatchString(p.Server) || !hostPattern.MatchString(p.SNI) || p.Port < 1 || p.Port > 65535 {
		return errors.New("invalid VLESS server, SNI or port")
	}
	if !uuidPattern.MatchString(p.ID) {
		return errors.New("invalid VLESS UUID")
	}
	if p.Flow != "" && p.Flow != "xtls-rprx-vision" {
		return errors.New("unsupported VLESS flow")
	}
	if p.Fingerprint != "" && p.Fingerprint != "chrome" {
		return errors.New("unsupported VLESS fingerprint")
	}
	switch p.Security {
	case "tls":
		if p.PublicKey != "" || p.ShortID != "" || p.SpiderX != "" || p.PQVerify != "" {
			return errors.New("unexpected REALITY settings in TLS profile")
		}
		if len(p.ALPN) > 2 || (len(p.ALPN) == 2 && p.ALPN[0] == p.ALPN[1]) {
			return errors.New("unsupported ALPN list")
		}
		for _, protocol := range p.ALPN {
			if protocol != "h2" && protocol != "http/1.1" {
				return errors.New("unsupported ALPN protocol")
			}
		}
	case "reality":
		key, err := base64.RawURLEncoding.Strict().DecodeString(p.PublicKey)
		if err != nil || len(key) != 32 {
			return errors.New("invalid REALITY public key")
		}
		if _, err := hex.DecodeString(p.ShortID); err != nil || len(p.ShortID) > 16 {
			return errors.New("invalid REALITY short ID")
		}
		if len(p.ALPN) != 0 || p.Fingerprint != "chrome" {
			return errors.New("REALITY requires chrome fingerprint and omits ALPN")
		}
	default:
		return errors.New("VLESS security must be TLS or REALITY")
	}
	return nil
}

func importVLESS(link string) (Profile, error) {
	var p Profile
	if len(link) > 8192 {
		return p, errors.New("VLESS URL is too long")
	}
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != "vless" || u.User == nil || (u.Path != "" && u.Path != "/") {
		return p, errors.New("expected a VLESS URL")
	}
	if _, hasPassword := u.User.Password(); hasPassword {
		return p, errors.New("invalid VLESS credentials")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return p, errors.New("invalid VLESS URL parameters")
	}
	for k, v := range q {
		if len(v) != 1 {
			return p, errors.New("duplicate VLESS URL parameter")
		}
		switch k {
		case "security", "type", "flow", "encryption", "headerType", "sni", "fp", "pbk", "sid", "spx", "allowInsecure", "alpn", "support-x25519mlkem768", "pqv":
		default:
			return p, errors.New("unsupported VLESS URL parameter")
		}
	}
	if v := q.Get("support-x25519mlkem768"); v != "" && (q.Get("security") != "reality" || v != "true") {
		return p, errors.New("unsupported REALITY ML-KEM hint")
	}
	if v := q.Get("type"); v != "" && v != "tcp" && v != "raw" {
		return p, errors.New("unsupported VLESS transport")
	}
	for _, k := range []string{"headerType", "encryption"} {
		if v := q.Get(k); v != "" && v != "none" {
			return p, errors.New("unsupported VLESS header or encryption")
		}
	}
	if v := q.Get("allowInsecure"); v != "" && v != "0" && v != "false" {
		return p, errors.New("insecure TLS is disabled")
	}
	p = Profile{Server: u.Hostname(), Port: 443, SNI: q.Get("sni"), ID: strings.ToLower(u.User.Username()),
		Security: q.Get("security"), Flow: q.Get("flow"), Fingerprint: q.Get("fp"),
		PublicKey: q.Get("pbk"), ShortID: q.Get("sid"), SpiderX: q.Get("spx"), PQVerify: q.Get("pqv")}
	if strings.HasSuffix(u.Host, ":") {
		return p, errors.New("invalid VLESS port")
	}
	if port := u.Port(); port != "" {
		p.Port, err = strconv.Atoi(port)
		if err != nil {
			return p, errors.New("invalid VLESS port")
		}
	}
	if p.SNI == "" {
		p.SNI = p.Server
	}
	if v := q.Get("alpn"); v != "" {
		p.ALPN = strings.Split(v, ",")
	}
	if p.Security == "reality" && p.Fingerprint == "" {
		p.Fingerprint = "chrome"
	}
	return p, p.validate()
}

type xrayObject = map[string]any

func vlessOutbound(p Profile, tag string) xrayObject {
	stream := xrayObject{"network": "tcp", "security": p.Security}
	if p.Security == "reality" {
		stream["realitySettings"] = xrayObject{"serverName": p.SNI, "fingerprint": p.Fingerprint,
			"password": p.PublicKey, "shortId": p.ShortID}
		reality := stream["realitySettings"].(xrayObject)
		if p.SpiderX != "" { reality["spiderX"] = p.SpiderX }
		if p.PQVerify != "" { reality["mldsa65Verify"] = p.PQVerify }
	} else {
		tls := xrayObject{"serverName": p.SNI}
		if p.Fingerprint != "" {
			tls["fingerprint"] = p.Fingerprint
		}
		if len(p.ALPN) != 0 {
			tls["alpn"] = p.ALPN
		}
		stream["tlsSettings"] = tls
	}
	return xrayObject{"tag": tag, "protocol": "vless", "streamSettings": stream,
		"settings": xrayObject{"vnext": []xrayObject{{"address": p.Server, "port": p.Port,
			"users": []xrayObject{{"id": p.ID, "encryption": "none", "flow": p.Flow}}}}}}
}

func lanInbound(port int) xrayObject {
	return xrayObject{"tag": "lan", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
		"settings":       xrayObject{"network": "tcp,udp", "followRedirect": true},
		"streamSettings": xrayObject{"sockopt": xrayObject{"tproxy": "tproxy"}}}
}

func xrayConfig(inbounds, outbounds []xrayObject) xrayObject {
	return xrayObject{
		"log":       xrayObject{"access": "none", "error": "none", "loglevel": "none"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}
}

func renderXray(p Profile, port int) []byte {
	config := xrayConfig([]xrayObject{lanInbound(port), localSocksInbound()}, []xrayObject{vlessOutbound(p, "vpn")})
	config["routing"] = xrayObject{"rules": []xrayRule{localSocksRule("vpn")}}
	data, _ := json.Marshal(config)
	return data
}

func decode(data []byte, target any) error {
	if len(data) > maxJSON {
		return errors.New("JSON input is too large")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid JSON or unknown field")
	}
	return nil
}

func private(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || (os.Geteuid() == 0 && stat.Gid != 0) || info.Mode() != mode {
		return errors.New("incorrect owner, file type or permissions")
	}
	return nil
}

func readPrivate(path string, target any) error {
	if err := private(path, 0600); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxJSON+1))
	if err != nil {
		return err
	}
	return decode(data, target)
}

func writePrivate(path string, value any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(value)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(f.Name(), path)
}

func (p Profile) shareLink(name string) string {
	if p.OriginalLink != "" { return p.OriginalLink }
	q := url.Values{"security": {p.Security}, "type": {"tcp"}, "encryption": {"none"}, "sni": {p.SNI}}
	for key, value := range map[string]string{"flow": p.Flow, "fp": p.Fingerprint, "pbk": p.PublicKey, "sid": p.ShortID, "spx": p.SpiderX, "pqv": p.PQVerify, "alpn": strings.Join(p.ALPN, ",")} {
		if value != "" { q.Set(key, value) }
	}
	return (&url.URL{Scheme: "vless", User: url.User(p.ID), Host: p.Server + ":" + strconv.Itoa(p.Port), RawQuery: q.Encode(), Fragment: name}).String()
}
