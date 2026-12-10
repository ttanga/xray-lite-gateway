package gateway

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHILProfileCloneAndChainCleanup(t *testing.T) {
	c := controller{home: t.TempDir()}
	c.xray = filepath.Join(c.home, "xray")
	if err := os.WriteFile(c.xray, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	source, err := importVLESS(dummyLink + ":8443?security=reality&sni=sni.example.test&flow=xtls-rprx-vision&fp=chrome&pbk=" + strings.Repeat("A", 43) + "&sid=ab12&spx=%2F")
	if err != nil {
		t.Fatal(err)
	}
	original := Profiles{Schema: schema, Active: "source", ActiveChain: "original",
		Entries: map[string]Profile{"source": source}, Chains: map[string][]string{"original": {"source"}}}
	if err := c.saveProfiles(original); err != nil {
		t.Fatal(err)
	}
	clone := []byte(`{"name":"test","source":"source","server":"192.0.2.2","port":443}`)
	if err := c.cloneProfile(clone); err != nil {
		t.Fatal(err)
	}
	if err := c.cloneProfile(clone); err == nil {
		t.Fatal("clone replaced an existing profile")
	}
	if err := c.cloneProfile([]byte(`{"name":"invalid","source":"source","server":"test.example","port":443}`)); err == nil {
		t.Fatal("clone accepted an ambiguous endpoint")
	}
	profiles, err := c.profiles()
	if err != nil {
		t.Fatal(err)
	}
	expected := source
	expected.Server, expected.Port = "192.0.2.2", 443
	if !reflect.DeepEqual(profiles.Entries["test"], expected) || !reflect.DeepEqual(profiles.Entries["source"], source) ||
		profiles.Active != original.Active || profiles.ActiveChain != original.ActiveChain {
		t.Fatal("clone changed fields other than the server and port, or changed the original selection")
	}
	chain := []byte(`{"name":"temporary","profiles":["test"],"create_only":true}`)
	if err := c.saveChain(chain); err != nil {
		t.Fatal(err)
	}
	if err := c.saveChain(chain); err == nil {
		t.Fatal("exclusive chain creation replaced an existing chain")
	}
	if err := c.updateProfiles("select", []byte(`{"name":"temporary","chain":true}`)); err != nil {
		t.Fatal(err)
	}
	deleteChain := []byte(`{"name":"temporary"}`)
	if err := c.deleteChain(deleteChain); err == nil {
		t.Fatal("deleted the selected chain")
	}
	if err := c.updateProfiles("select", []byte(`{"name":"original","chain":true}`)); err != nil {
		t.Fatal(err)
	}
	c.chain = &chainRun{name: "temporary"}
	if err := c.deleteChain(deleteChain); err == nil {
		t.Fatal("deleted the running chain")
	}
	c.chain = nil
	if err := c.deleteChain(deleteChain); err != nil {
		t.Fatal(err)
	}
	if err := c.updateProfiles("delete", []byte(`{"name":"test"}`)); err != nil {
		t.Fatal(err)
	}
	profiles, err = c.profiles()
	if err != nil || !reflect.DeepEqual(profiles, original) {
		t.Fatal("temporary profile cleanup did not restore the original store", err)
	}
}
