package gateway

import (
	"errors"
	"net/netip"
)

func (c *controller) cloneProfile(data []byte) error {
	var req struct {
		Name   string `json:"name"`
		Source string `json:"source"`
		Server string `json:"server"`
		Port   int    `json:"port"`
	}
	if err := decode(data, &req); err != nil {
		return err
	}
	if !namePattern.MatchString(req.Name) || !namePattern.MatchString(req.Source) {
		return errors.New("invalid VPN profile name")
	}
	addr, err := netip.ParseAddr(req.Server)
	if err != nil || !addr.Is4() || req.Port < 1 || req.Port > 65535 {
		return errors.New("clone requires a literal IPv4 endpoint and a valid port")
	}
	profiles, err := c.profiles()
	if err != nil {
		return err
	}
	profile, ok := profiles.Entries[req.Source]
	if !ok {
		return errors.New("source VPN profile does not exist")
	}
	if _, exists := profiles.Entries[req.Name]; exists {
		return errors.New("VPN profile already exists")
	}
	if len(profiles.Entries) >= maxProfiles {
		return errors.New("profile store is full")
	}
	profile.Server, profile.Port = addr.String(), req.Port
	if err := c.checkProfile(profile); err != nil {
		return err
	}
	profiles.Entries[req.Name] = profile
	return c.saveProfiles(profiles)
}

func (c *controller) deleteChain(data []byte) error {
	var req struct {
		Name string `json:"name"`
	}
	if err := decode(data, &req); err != nil {
		return err
	}
	if !namePattern.MatchString(req.Name) {
		return errors.New("invalid VPN chain name")
	}
	profiles, err := c.profiles()
	if err != nil {
		return err
	}
	if profiles.Chains[req.Name] == nil {
		return errors.New("VPN chain does not exist")
	}
	if profiles.ActiveChain == req.Name || (c.chain != nil && c.chain.name == req.Name) {
		return errors.New("select another chain or profile and stop or restart Gateway before deleting this chain")
	}
	delete(profiles.Chains, req.Name)
	return c.saveProfiles(profiles)
}
