package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	blockOutbound = "block"
	routeSocket   = "route.sock"
	unknownRoute  = -2
)

const maxProfiles = 32

// Two sets of tags bound the number of Xray stats counters, which survive
// handler removal. Only one set is ever routed to LAN.
type vpnHandlers struct {
	bank, count int
}

func (h vpnHandlers) probeTag(index int) string {
	return fmt.Sprintf("health-%d-%d", h.bank, index)
}

func (h vpnHandlers) socket(run string, index int) string {
	return filepath.Join(run, h.probeTag(index)+".sock")
}

func (h vpnHandlers) prefix() string { return "vpn-" + strconv.Itoa(h.bank) + "-" }

func (h vpnHandlers) outbound(index int) string {
	if index < 0 {
		return blockOutbound
	}
	return h.prefix() + strconv.Itoa(index)
}

type xrayRule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag"`
	RuleTag     string   `json:"ruleTag"`
	OutboundTag string   `json:"outboundTag"`
}

func (h vpnHandlers) probeRules() []xrayRule {
	rules := make([]xrayRule, 0, h.count)
	for i := range h.count {
		tag := h.probeTag(i)
		rules = append(rules, xrayRule{"field", []string{tag}, tag, h.outbound(i)})
	}
	return rules
}

func (h vpnHandlers) rules(active int) []xrayRule {
	return append(h.probeRules(), xrayRule{"field", []string{"lan"}, "lan", h.outbound(active)})
}

func (h vpnHandlers) configs(run string, profiles []Profile) (inbounds, outbounds []xrayObject) {
	for i, profile := range profiles {
		outbounds = append(outbounds, vlessOutbound(profile, h.outbound(i)))
		inbounds = append(inbounds, xrayObject{"tag": h.probeTag(i), "listen": h.socket(run, i) + ",0600",
			"protocol": "http", "settings": xrayObject{}})
	}
	return
}

func renderVPN(profiles []Profile, port int, run string, active int) []byte {
	h := vpnHandlers{count: len(profiles)}
	probes, vpns := h.configs(run, profiles)
	// Unmatched traffic (including traffic to a removed handler) fails closed.
	inbounds := append([]xrayObject{lanInbound(port)}, probes...)
	outbounds := append([]xrayObject{{"tag": blockOutbound, "protocol": "blackhole"}}, vpns...)
	config := xrayConfig(inbounds, outbounds)
	config["api"] = xrayObject{"tag": "control", "listen": filepath.Join(run, routeSocket) + ",0600",
		"services": []string{"HandlerService", "RoutingService", "StatsService"}}
	enableTrafficStats(config)
	config["routing"] = xrayObject{"rules": h.rules(active)}
	data, _ := json.Marshal(config)
	return data
}

func xrayAPIOutput(ctx context.Context, binary string, data []byte, args ...string) ([]byte, error) {
	return xrayCommand(ctx, binary, data, append([]string{"api"}, args...)...).Output()
}

var runXrayAPI = xrayAPIOutput

func xrayAPIError(message string, err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// CLI errors may embed serialized handlers or credentials. Publish
		// fixed categories instead of forwarding the message from stderr.
		stderr := string(exit.Stderr)
		switch {
		case strings.Contains(stderr, "failed to dial"):
			message += " (control socket unavailable)"
		case strings.Contains(stderr, "DeadlineExceeded"):
			message += " (API deadline exceeded)"
		case strings.Contains(stderr, "address already in use"), strings.Contains(stderr, "existing tag found"):
			message += " (handler already in use)"
		case strings.Contains(stderr, "failed to build conf"):
			message += " (config rejected)"
		}
	}
	return errors.New(message)
}

type xrayControl struct{ binary, run string }

func (x xrayControl) call(ctx context.Context, data []byte, command string, args ...string) ([]byte, error) {
	server := "unix://" + filepath.Join(x.run, routeSocket)
	return runXrayAPI(ctx, x.binary, data, append([]string{command, "-s", server, "-t", "2"}, args...)...)
}

func (x xrayControl) addRules(ctx context.Context, rules []xrayRule, appendRules bool) error {
	config, _ := json.Marshal(xrayObject{"routing": xrayObject{"rules": rules}})
	if _, err := x.call(ctx, config, "adrules", "-append="+strconv.FormatBool(appendRules), "stdin:"); err != nil {
		return xrayAPIError("cannot apply Xray routing rules", err)
	}
	return nil
}

func (x xrayControl) applyRoute(rules []xrayRule) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := x.addRules(ctx, rules, false); err != nil {
		return err
	}
	output, err := x.call(ctx, nil, "lsrules", "-json")
	var result struct {
		Rules []struct {
			RuleTag string `json:"ruleTag"`
			Tag     string `json:"tag"`
		} `json:"rules"`
	}
	if err != nil {
		return xrayAPIError("cannot verify Xray LAN route", err)
	}
	if json.Unmarshal(output, &result) != nil || len(result.Rules) != len(rules) {
		return errors.New("cannot verify Xray LAN route")
	}
	for i, rule := range result.Rules {
		if rule.RuleTag != rules[i].RuleTag || rule.Tag != rules[i].OutboundTag {
			return errors.New("unexpected Xray routing rules after update")
		}
	}
	return nil
}

func (c *controller) applyChainRoute() error {
	return (xrayControl{c.xray, c.run}).applyRoute(c.handlers.rules(c.chain.active))
}

func (x xrayControl) removeVPN(h vpnHandlers) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	probes, outbounds := make(map[string]bool), make(map[string]bool)
	var ruleTags []string
	for i := range h.count {
		tag := h.probeTag(i)
		ruleTags = append(ruleTags, tag)
		probes[tag], outbounds[h.outbound(i)] = true, true
	}
	if _, err := x.call(ctx, nil, "rmrules", ruleTags...); err != nil {
		return xrayAPIError("cannot remove unused Xray probe rules", err)
	}
	if err := x.removeHandlers(ctx, "lsi", "rmi", "inbounds", "lan", probes, "-isOnlyTags=true"); err != nil {
		return err
	}
	if err := x.removeHandlers(ctx, "lso", "rmo", "outbounds", blockOutbound, outbounds); err != nil {
		return err
	}
	for i := range h.count {
		if err := clearXraySocket(h.socket(x.run, i)); err != nil {
			return err
		}
	}
	return nil
}

// A failed Add RPC may have installed only part of the set. List the tags
// before deleting so cleanup is safe to retry after a partial failure.
func (x xrayControl) removeHandlers(ctx context.Context, list, remove, key, base string, owned map[string]bool, flags ...string) error {
	output, err := x.call(ctx, nil, list, flags...)
	type handler struct {
		Tag string `json:"tag"`
	}
	var response map[string][]handler
	if err != nil {
		return xrayAPIError("cannot list Xray "+key, err)
	}
	if json.Unmarshal(output, &response) != nil {
		return errors.New("cannot list Xray " + key)
	}
	// The LAN inbound and block outbound always remain. An absent or empty
	// inventory cannot prove that a retired bank is gone.
	found := false
	var tags []string
	for _, h := range response[key] {
		found = found || h.Tag == base
		if owned[h.Tag] {
			tags = append(tags, h.Tag)
		}
	}
	if !found {
		return errors.New("unrecognized Xray " + key + " inventory")
	}
	if len(tags) > 0 {
		if _, err := x.call(ctx, nil, remove, tags...); err != nil {
			return xrayAPIError("cannot remove unused Xray "+key, err)
		}
	}
	return nil
}
