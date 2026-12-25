package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	mark     = "0x20000000"
	tableID  = "27222"
	priority = "8020"
)

var runAndroidCommand = androidOutput
var readForwarding = os.ReadFile

func system(input, tool string, args ...string) (string, error) {
	out, err := runAndroidCommand(input, tool, args...)
	if err != nil {
		// Command output can include arbitrary values from other applications.
		return "", fmt.Errorf("Android command failed: %s", tool)
	}
	return out, nil
}

func androidOutput(input, tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/system/bin/"+tool, args...)
	cmd.Env = []string{"PATH=/system/bin:/system/xbin", "LC_ALL=C"}
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.Output()
	return string(out), err
}

type plan struct {
	LAN
	Address  netip.Addr   `json:"address"`
	Subnet   netip.Prefix `json:"subnet"`
	Upstream netip.Addr   `json:"upstream"`
	Local    []netip.Addr `json:"local_addresses"`
}

func observe(lan LAN) (plan, error) {
	p, _, err := observeDetailed(lan)
	return p, err
}

// observeDetailed returns the same validated plan as observe plus a bounded
// snapshot of the Android network state used to make the decision.
func observeDetailed(lan LAN) (plan, networkSnapshot, error) {
	p := plan{LAN: lan}
	var snapshot networkSnapshot
	snapshot.Interface = lan.Interface
	runIP := func(args ...string) (string, error) {
		out, err := runAndroidCommand("", "ip", args...)
		if err != nil {
			detail := err.Error()
			if exit, ok := err.(*exec.ExitError); ok && len(exit.Stderr) > 0 {
				detail += ": " + clipDiagnostic(string(exit.Stderr), 256)
			}
			return out, fmt.Errorf("Android command failed: ip %s: %s", strings.Join(args, " "), detail)
		}
		return out, nil
	}
	captureForwarding := func(iface string) {
		global, globalErr := readForwarding("/proc/sys/net/ipv4/ip_forward")
		if globalErr == nil {
			snapshot.ForwardingGlobal = clipDiagnostic(string(global), 32)
		} else {
			snapshot.ForwardingGlobal = "read error: " + clipDiagnostic(globalErr.Error(), 128)
		}
		if iface != "" {
			value, err := readForwarding("/proc/sys/net/ipv4/conf/" + iface + "/forwarding")
			if err == nil {
				snapshot.ForwardingInterface = clipDiagnostic(string(value), 32)
			} else {
				snapshot.ForwardingInterface = "read error: " + clipDiagnostic(err.Error(), 128)
			}
		}
	}
	captureUnselectedInterfaces := func(iface string) {
		args := []string{"-o", "link", "show"}
		if iface != "" {
			args = []string{"-o", "link", "show", "dev", iface}
		}
		links, linkErr := runIP(args...)
		snapshot.Link = clipDiagnostic(linkSummary(links), 256)
		diagnosticInterface := iface
		if diagnosticInterface == "" {
			for line := range strings.Lines(links) {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				name := strings.Split(strings.TrimSuffix(fields[1], ":"), "@")[0]
				if strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "wifi") ||
					strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "swlan") {
					diagnosticInterface = name
					break
				}
			}
		}
		captureForwarding(diagnosticInterface)
		addresses, addressErr := runIP("-4", "-o", "addr", "show")
		snapshot.Addresses = clipDiagnostic(interfaceAddressSummary(addresses, iface), 512)
		if linkErr != nil {
			snapshot.Link += " (error: " + clipDiagnostic(linkErr.Error(), 128) + ")"
		}
		if addressErr != nil {
			snapshot.Addresses += " (error: " + clipDiagnostic(addressErr.Error(), 128) + ")"
		}
	}
	routes, err := runIP("-4", "route", "show", "table", "all")
	snapshot.Routes = clipDiagnostic(defaultRouteSummary(routes), 512)
	if err != nil {
		captureUnselectedInterfaces(lan.Interface)
		captureForwarding(lan.Interface)
		return p, snapshot, err
	}
	p.Interface, p.Upstream, err = findUpstream(routes, p.Interface)
	if p.Interface != "" {
		snapshot.Interface = p.Interface
	} else {
		snapshot.Interface = lan.Interface
	}
	if p.Upstream.IsValid() {
		snapshot.Upstream = p.Upstream.String()
	}
	if err != nil {
		captureUnselectedInterfaces(lan.Interface)
		captureForwarding(lan.Interface)
		return p, snapshot, err
	}
	link, linkErr := runIP("-o", "link", "show", "dev", p.Interface)
	snapshot.Link = clipDiagnostic(link, 256)
	addresses, addressErr := runIP("-4", "-o", "addr", "show")
	snapshot.Addresses = clipDiagnostic(interfaceAddressSummary(addresses, p.Interface), 512)
	captureForwarding(p.Interface)
	if linkErr != nil {
		return p, snapshot, linkErr
	}
	if !regexp.MustCompile(`[<,]UP[,>]`).MatchString(link) {
		return p, snapshot, fmt.Errorf("LAN interface %s is unavailable or down", p.Interface)
	}
	if addressErr != nil {
		return p, snapshot, addressErr
	}
	for line := range strings.Lines(addresses) {
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		address, err := netip.ParsePrefix(f[3])
		if err != nil || !address.Addr().Is4() {
			return p, snapshot, fmt.Errorf("cannot read local IPv4 address")
		}
		p.Local = append(p.Local, address.Addr())
		if broadcast, err := netip.ParseAddr(after(f, "brd")); err == nil && broadcast.Is4() {
			p.Local = append(p.Local, broadcast)
		}
		if f[1] == p.Interface && address.Contains(p.Upstream) {
			if p.Address.IsValid() && p.Address != address.Addr() {
				return p, snapshot, fmt.Errorf("multiple LAN addresses match the upstream gateway")
			}
			p.Address, p.Subnet = address.Addr(), address.Masked()
		}
	}
	slices.SortFunc(p.Local, netip.Addr.Compare)
	p.Local = slices.Compact(p.Local)
	if p.Address.IsValid() {
		snapshot.Address = p.Address.String()
	}
	if p.Subnet.IsValid() {
		snapshot.Subnet = p.Subnet.String()
	}
	if !p.Subnet.IsValid() || p.Subnet.Bits() < 1 || !usableLANAddr(p.Upstream) || slices.Contains(p.Local, p.Upstream) {
		return p, snapshot, fmt.Errorf("no LAN IPv4 subnet with an on-link upstream")
	}
	if p.Source != "" {
		src, _ := prefix(p.Source)
		if src.Bits() < p.Subnet.Bits() || !p.Subnet.Contains(src.Addr()) ||
			(src.Bits() == 32 && (!usableLANAddr(src.Addr()) || slices.Contains(p.Local, src.Addr()))) {
			return p, snapshot, fmt.Errorf("source must belong to the observed LAN subnet")
		}
	}
	if p.Source == "" {
		p.Source = p.Subnet.String()
	}
	probe, err := p.sourceProbe()
	if err != nil {
		return p, snapshot, err
	}
	back, err := runIP("-4", "route", "get", probe.String())
	snapshot.ReturnRoute = clipDiagnostic(back, 256)
	f := strings.Fields(back)
	if err != nil {
		return p, snapshot, err
	}
	if after(f, "via") != "" || after(f, "dev") != p.Interface {
		return p, snapshot, fmt.Errorf("LAN source needs an on-link return route via %s", p.Interface)
	}
	return p, snapshot, p.checkForwarding()
}

func usableLANAddr(a netip.Addr) bool {
	return a.IsGlobalUnicast() && a.Is4() && a.As4()[0] < 224 && a.As4()[0] != 0
}

func (p plan) sourceProbe() (netip.Addr, error) {
	src, _ := prefix(p.Source)
	if src.Contains(p.Upstream) {
		return p.Upstream, nil
	}
	a := src.Addr()
	if src.Bits() < 32 && a == p.Subnet.Addr() {
		a = a.Next()
	}
	for src.Contains(a) && slices.Contains(p.Local, a) {
		a = a.Next()
	}
	if !src.Contains(a) || !usableLANAddr(a) {
		return netip.Addr{}, fmt.Errorf("source has no usable LAN address")
	}
	return a, nil
}

func findUpstream(routes, iface string) (string, netip.Addr, error) {
	chosen := iface
	var gateway netip.Addr
	for line := range strings.Lines(routes) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		dev := after(f, "dev")
		if !ifacePattern.MatchString(dev) || (iface == "" && !strings.HasPrefix(dev, "wlan")) || (iface != "" && dev != iface) {
			continue
		}
		via, err := netip.ParseAddr(after(f, "via"))
		if err != nil || !via.Is4() {
			continue
		}
		if gateway.IsValid() && (chosen != dev || gateway != via) {
			return "", netip.Addr{}, fmt.Errorf("ambiguous IPv4 LAN default route")
		}
		chosen, gateway = dev, via
	}
	if !gateway.IsValid() {
		return "", netip.Addr{}, fmt.Errorf("no LAN IPv4 default route; check Wi-Fi or specify the LAN interface")
	}
	return chosen, gateway, nil
}

func after(words []string, key string) string {
	i := slices.Index(words, key)
	if i >= 0 && i+1 < len(words) {
		return words[i+1]
	}
	return ""
}

func (p plan) checkForwarding() error {
	for _, name := range []string{"ip_forward", "conf/" + p.Interface + "/forwarding"} {
		value, err := readForwarding("/proc/sys/net/ipv4/" + name)
		if err != nil || strings.TrimSpace(string(value)) != "0" {
			return fmt.Errorf("LAN mode requires IPv4 forwarding off globally and on %s", p.Interface)
		}
	}
	return nil
}

type firewall struct {
	tool, table, parent, chain, hook string
	body                             []string
}

func (p plan) firewall() [4]firewall {
	port := strconv.Itoa(p.Port)
	guard := "-i " + p.Interface + " -j XLG2_FORWARD"
	hook := "-s " + p.Source
	if p.Destination != "" && p.Destination != "0.0.0.0/0" {
		hook += " -d " + p.Destination
	}
	hook += " -i " + p.Interface + " -j XLG2_CAPTURE"
	excluded := []string{p.Subnet.String(), "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"}
	for _, a := range p.Local {
		cidr := a.String() + "/32"
		if !slices.Contains(excluded, cidr) {
			excluded = append(excluded, cidr)
		}
	}
	capture := make([]string, 0, len(excluded)+3)
	for _, subnet := range excluded {
		capture = append(capture, "-d "+subnet+" -j RETURN")
	}
	capture = append(capture, "-p udp -m udp --sport 68 --dport 67 -j RETURN")
	for _, proto := range []string{"tcp", "udp"} {
		capture = append(capture, "-p "+proto+" -j TPROXY --on-port "+port+" --on-ip 127.0.0.1 --tproxy-mark "+mark+"/"+mark)
	}
	return [4]firewall{
		{"iptables", "filter", "FORWARD", "XLG2_FORWARD", guard, []string{"-j DROP"}},
		{"ip6tables", "filter", "FORWARD", "XLG2_FORWARD", guard, []string{"-j DROP"}},
		{"iptables", "mangle", "INPUT", "XLG2_INPUT", "-j XLG2_INPUT",
			[]string{"-m mark --mark " + mark + "/" + mark + " -j RETURN",
				"! -i lo -p tcp -m tcp --dport " + port + " -j DROP",
				"! -i lo -p udp -m udp --dport " + port + " -j DROP"}},
		{"iptables", "mangle", "PREROUTING", "XLG2_CAPTURE", hook, capture},
	}
}

func (f firewall) edits(list string, owned, remove bool) ([]string, error) {
	hook := "-A " + f.parent + " " + f.hook
	var want, found, edits []string
	for _, rule := range f.body {
		want = append(want, "-A "+f.chain+" "+rule)
	}
	exists := false
	hooks, pos, hookPos := 0, 0, 0
	for line := range strings.Lines(list) {
		line = strings.TrimSpace(line)
		words := strings.Fields(line)
		if len(words) < 2 {
			continue
		}
		if words[0] == "-N" && words[1] == f.chain {
			exists = true
		}
		if words[0] != "-A" {
			continue
		}
		if words[1] == f.chain {
			if !slices.Contains(want, line) {
				return nil, fmt.Errorf("unexpected rule in %s %s", f.tool, f.chain)
			}
			found = append(found, line)
		}
		if words[1] == f.parent {
			pos++
		}
		if after(words, "-j") != f.chain && after(words, "-g") != f.chain {
			continue
		}
		if line != hook {
			return nil, fmt.Errorf("unexpected reference to %s %s", f.tool, f.chain)
		}
		hooks++
		hookPos = pos
	}
	if !owned && (exists || hooks != 0 || len(found) != 0) {
		return nil, fmt.Errorf("existing %s %s has no ownership record", f.tool, f.chain)
	}
	resetHooks := remove || hooks != 1 || hookPos != 1
	if resetHooks {
		for range hooks {
			edits = append(edits, "-D"+hook[2:])
		}
	}
	if !exists && !remove {
		edits = append(edits, "-N "+f.chain)
	}
	if remove || !slices.Equal(found, want) {
		for _, rule := range found {
			edits = append(edits, "-D"+rule[2:])
		}
		if !remove {
			edits = append(edits, want...)
		}
	}
	if remove && exists {
		edits = append(edits, "-X "+f.chain)
	}
	if !remove && resetHooks {
		edits = append(edits, "-I "+f.parent+" 1 "+f.hook)
	}
	return edits, nil
}

func (f firewall) inspect(owned, remove bool) ([]string, error) {
	out, err := system("", f.tool, "-w", "5", "-t", f.table, "-S")
	if err != nil {
		return nil, err
	}
	return f.edits(out, owned, remove)
}

func (f firewall) apply(remove, test bool) error {
	edits, err := f.inspect(true, remove)
	if err != nil || len(edits) == 0 {
		return err
	}
	args := []string{"--noflush", "--wait=5"}
	if test {
		args = append(args, "--test")
	}
	input := "*" + f.table + "\n" + strings.Join(edits, "\n") + "\nCOMMIT\n"
	if _, err := system(input, f.tool+"-restore", args...); err != nil {
		return fmt.Errorf("cannot apply %s %s: %w", f.tool, f.chain, err)
	}
	if test {
		return nil
	}
	edits, err = f.inspect(true, remove)
	if err != nil || len(edits) != 0 {
		return fmt.Errorf("unexpected readback for %s %s", f.tool, f.chain)
	}
	return nil
}

func (p plan) routes(owned bool) (rule, route bool, err error) {
	rules, err := system("", "ip", "-4", "rule", "show")
	if err != nil {
		return false, false, err
	}
	routes, err := system("", "ip", "-4", "route", "show", "table", "all")
	if err != nil {
		return false, false, err
	}
	return p.routeState(rules, routes, owned)
}

func (p plan) routeState(rules, routes string, owned bool) (rule, route bool, err error) {
	want := priority + ": from all fwmark " + mark + "/" + mark + " iif " + p.Interface + " lookup " + tableID
	for line := range strings.Lines(rules) {
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		if owned && !rule && strings.Join(words, " ") == want {
			rule = true
			continue
		}
		if words[0] == priority+":" || after(words, "lookup") == tableID {
			return false, false, fmt.Errorf("conflicting IPv4 policy rule or table %s", tableID)
		}
		if value := after(words, "fwmark"); value != "" {
			_, mask, hasMask := strings.Cut(value, "/")
			bits, err := strconv.ParseUint(mask, 0, 32)
			if !hasMask || err != nil || bits&0x20000000 != 0 {
				return false, false, fmt.Errorf("IPv4 mark conflict: %s", mark)
			}
		}
	}
	for line := range strings.Lines(routes) {
		words := strings.Fields(line)
		if after(words, "table") != tableID {
			continue
		}
		if !owned || route || strings.Join(words, " ") != "local default dev lo table "+tableID+" scope host" {
			return false, false, fmt.Errorf("conflicting contents of IPv4 routing table %s", tableID)
		}
		route = true
	}
	return rule, route, nil
}

func (p plan) setRoutes(install bool) error {
	rule, route, err := p.routes(true)
	if err != nil {
		return err
	}
	routeArgs := []string{"local", "0.0.0.0/0", "dev", "lo", "table", tableID}
	ruleArgs := []string{"pref", priority, "iif", p.Interface, "fwmark", mark + "/" + mark, "lookup", tableID}
	if install && !route {
		if _, err := system("", "ip", append([]string{"-4", "route", "add"}, routeArgs...)...); err != nil {
			return err
		}
	}
	if install != rule {
		action := "del"
		if install {
			action = "add"
		}
		if _, err := system("", "ip", append([]string{"-4", "rule", action}, ruleArgs...)...); err != nil {
			return err
		}
	}
	if !install && route {
		if _, err := system("", "ip", append([]string{"-4", "route", "del"}, routeArgs...)...); err != nil {
			return err
		}
	}
	if rule, route, err = p.routes(true); err != nil || rule != install || route != install {
		return fmt.Errorf("policy routing readback failed")
	}
	return nil
}

func (p plan) verifyRoute() error {
	src, err := p.sourceProbe()
	if err != nil {
		return err
	}
	probe := "198.51.100.20"
	if dst, ok := prefix(p.Destination); ok && dst.Bits() == 32 {
		probe = dst.Addr().String()
	}
	out, err := system("", "ip", "-4", "route", "get", probe, "from", src.String(), "iif", p.Interface, "mark", mark)
	fields := strings.Fields(out)
	if err != nil || len(fields) < 2 || fields[0] != "local" || fields[1] != probe ||
		after(fields, "dev") != "lo" || after(fields, "table") != tableID {
		return fmt.Errorf("marked LAN traffic does not resolve to routing table %s", tableID)
	}
	return nil
}

var legacyProcess = regexp.MustCompile(`(/pixel6a-gateway/|/p6a-mc-test/)[^ ]*(watchdog|boot-gateway|gatewayd-supervise|gatewayd)`)
var legacyChain = regexp.MustCompile(`(^|\s)(P6A_[A-Z0-9_]+|XLG_(FORWARD|INPUT|CAPTURE))(\s|$)`)

func checkConflicts(xray string, ownedXray int) error {
	out, err := system("", "ps", "-A", "-o", "PID,NAME,ARGS")
	if err != nil {
		return err
	}
	installed, _ := os.Stat(xray)
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		if f[1] == "gatewayd" || legacyProcess.MatchString(f[2]) ||
			(f[1] == "sh" && len(f) > 3 && legacyProcess.MatchString(f[3])) {
			return fmt.Errorf("Pixel Gateway is active")
		}
		// The installed binary also acts as a client of the private Xray API.
		// These short-lived commands never run an Xray instance or a listener.
		if len(f) > 3 && f[2] == xray && f[3] == "api" {
			continue
		}
		if pid != ownedXray && (f[1] == "xray" || strings.HasSuffix(f[2], "/xray")) {
			path := "/proc/" + f[0] + "/exe"
			executable, err := os.Readlink(path)
			image, _ := os.Stat(path)
			if executable == xray || executable == xray+" (deleted)" || (err != nil && f[2] == xray) ||
				(installed != nil && image != nil && os.SameFile(installed, image)) {
				return fmt.Errorf("an unmanaged copy of the installed Xray is still present")
			}
		}
	}
	for _, pair := range [][2]string{{"iptables", "filter"}, {"iptables", "mangle"}, {"iptables", "nat"}, {"ip6tables", "filter"}} {
		out, err := system("", pair[0], "-w", "5", "-t", pair[1], "-S")
		if err != nil {
			return err
		}
		if legacyChain.MatchString(out) {
			return fmt.Errorf("shell PoC or Pixel Gateway firewall rules are present")
		}
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		version, err := system("", tool, "-V")
		if err != nil || strings.Contains(version, "nf_tables") {
			return fmt.Errorf("%s legacy backend unavailable", tool)
		}
	}
	return nil
}

func listenerState(port int) (occupied, ready bool, err error) {
	out, err := system("", "ss", "-lntu")
	if err != nil {
		return false, false, err
	}
	suffix := ":" + strconv.Itoa(port)
	tcp, udp := false, false
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 5 || !strings.HasSuffix(f[4], suffix) {
			continue
		}
		if f[4] == "127.0.0.1"+suffix {
			tcp = tcp || f[0] == "tcp"
			udp = udp || f[0] == "udp"
		}
		occupied = occupied || f[0] == "tcp" || f[0] == "udp"
	}
	return occupied, tcp && udp, nil
}
