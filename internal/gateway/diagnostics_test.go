package gateway

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticLogRetainsRecentEvents(t *testing.T) {
	run := t.TempDir()
	log, err := openDiagnosticLog(run)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < diagnosticVisibleEvents+12; i++ {
		if err := log.append(diagnosticEvent{
			Time: time.Now().UTC(), Level: "info", Event: "test",
			Message: strconv.Itoa(i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	events := readDiagnosticEvents(run)
	if len(events) != diagnosticVisibleEvents {
		t.Fatalf("expected %d visible events, got %d", diagnosticVisibleEvents, len(events))
	}
	if events[0].Message != "12" || events[len(events)-1].Message != strconv.Itoa(diagnosticVisibleEvents+11) {
		t.Fatalf("diagnostic history is not the newest ordered window: first=%q last=%q",
			events[0].Message, events[len(events)-1].Message)
	}
}

func TestDiagnosticLogRotatesWithoutLosingNewEvents(t *testing.T) {
	run := t.TempDir()
	log, err := openDiagnosticLog(run)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(run, diagnosticLogFile)
	if err := os.WriteFile(path, []byte(strings.Repeat("x", diagnosticMaxBytes)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := log.append(diagnosticEvent{Time: time.Now().UTC(), Level: "error", Event: "after_rotation"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatal("previous diagnostic log was not rotated:", err)
	}
	events := readDiagnosticEvents(run)
	if len(events) != 1 || events[0].Event != "after_rotation" {
		t.Fatalf("new diagnostic event was not retained after rotation: %+v", events)
	}
}
