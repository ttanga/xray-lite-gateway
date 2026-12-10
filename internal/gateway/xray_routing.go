package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"
)

const (
	blockOutbound = "block"
	routeSocket   = "route.sock"
	unknownRoute  = -2
)

func probeTag(index int) string {
	return fmt.Sprintf("health-%d", index)
}

func probeSocket(run string, index int) string {
	return filepath.Join(run, probeTag(index)+".sock")
}

func outboundTag(index int) string {
	if index < 0 {
		return blockOutbound
	}
	return fmt.Sprintf("vpn-%d", index)
}

type xrayRule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag"`
	RuleTag     string   `json:"ruleTag"`
	OutboundTag string   `json:"outboundTag"`
}

func chainRules(count, active int) []xrayRule {
	rules := make([]xrayRule, 0, count+1)
	for i := range count {
		tag := probeTag(i)
		rules = append(rules, xrayRule{"field", []string{tag}, tag, outboundTag(i)})
	}
	return append(rules, xrayRule{"field", []string{"lan"}, "lan", outboundTag(active)})
}

func renderChainXray(profiles []Profile, port int, run string) []byte {
	// The default handler also blocks any traffic that misses an explicit rule.
	outbounds := []xrayObject{{"tag": blockOutbound, "protocol": "blackhole"}}
	inbounds := []xrayObject{lanInbound(port)}
	for i, profile := range profiles {
		outbounds = append(outbounds, vlessOutbound(profile, outboundTag(i)))
		inbounds = append(inbounds, xrayObject{"tag": probeTag(i), "listen": probeSocket(run, i) + ",0600",
			"protocol": "http", "settings": xrayObject{}})
	}
	config := xrayConfig(inbounds, outbounds)
	config["api"] = xrayObject{"tag": "control", "listen": filepath.Join(run, routeSocket) + ",0600",
		"services": []string{"RoutingService", "StatsService"}}
	enableTrafficStats(config)
	config["routing"] = xrayObject{"rules": chainRules(len(profiles), -1)}
	data, _ := json.Marshal(config)
	return data
}

func xrayAPIOutput(ctx context.Context, binary string, data []byte, args ...string) ([]byte, error) {
	return xrayCommand(ctx, binary, data, append([]string{"api"}, args...)...).Output()
}

var runXrayAPI = xrayAPIOutput

func (c *controller) applyChainRoute() error {
	chain := c.chain
	rules := chainRules(len(chain.profiles), chain.active)
	config, _ := json.Marshal(xrayObject{"routing": xrayObject{"rules": rules}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	server := "unix://" + filepath.Join(c.run, routeSocket)
	// adrules replaces the complete routing table atomically by default.
	if _, err := runXrayAPI(ctx, c.xray, config, "adrules", "-s", server, "-t", "2", "stdin:"); err != nil {
		return errors.New("cannot apply Xray LAN route")
	}
	output, err := runXrayAPI(ctx, c.xray, nil, "lsrules", "-s", server, "-t", "2", "-json")
	var result struct {
		Rules []struct {
			RuleTag string `json:"ruleTag"`
			Tag     string `json:"tag"`
		} `json:"rules"`
	}
	if err != nil || json.Unmarshal(output, &result) != nil || len(result.Rules) != len(rules) {
		return errors.New("cannot verify Xray LAN route")
	}
	for i, rule := range result.Rules {
		if rule.RuleTag != rules[i].RuleTag || rule.Tag != rules[i].OutboundTag {
			return errors.New("unexpected Xray routing rules after update")
		}
	}
	return nil
}
