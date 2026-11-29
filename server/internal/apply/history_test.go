package apply

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/feerichnii/vps_manager/server/internal/rules"
)

func ruleSet(host string) *rules.File {
	return &rules.File{Role: rules.RoleEgress, Default: "direct", Rules: []rules.Rule{
		{Match: rules.MatchDomain, Value: host, Outbound: "direct"},
	}}
}

func TestHistoryWriteListRead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	e1, err := WriteHistory(dir, ruleSet("a.example"), t0)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := WriteHistory(dir, ruleSet("b.example"), t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	list, err := ListHistory(dir)
	if err != nil || len(list) != 2 || list[0].ID != e2.ID || list[1].ID != e1.ID {
		t.Fatalf("%+v %v", list, err)
	}
	f, e, err := ReadHistory(dir, e1.ID)
	if err != nil || f.Rules[0].Value != "a.example" || e.Revision != e1.Revision {
		t.Fatalf("%+v %+v %v", f, e, err)
	}
	if got, ok := FindByRevision(dir, e2.Revision); !ok || got.Rules[0].Value != "b.example" {
		t.Fatalf("FindByRevision: %+v %v", got, ok)
	}
	if _, ok := FindByRevision(dir, "sha256:"+"0"+e2.Revision[8:]); ok {
		t.Fatal("несуществующая ревизия найдена")
	}
}

func TestHistoryKeepsLast20(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < KeepHistory+5; i++ {
		if _, err := WriteHistory(dir, ruleSet("h"+string(rune('a'+i))+".example"), t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := ListHistory(dir)
	if len(list) != KeepHistory {
		t.Fatalf("записей %d, want %d", len(list), KeepHistory)
	}
	if list[0].At.Before(list[len(list)-1].At) {
		t.Fatal("порядок: новые первыми")
	}
}

func TestReadHistoryRejectsBadID(t *testing.T) {
	dir := t.TempDir()
	for _, id := range []string{"../etc/passwd", "20260101T000000.000Z-xyz", "", "20260101T000000.000Z-aaaaaaaaaaaa/../x"} {
		if _, _, err := ReadHistory(dir, id); err == nil {
			t.Errorf("%q принят", id)
		}
	}
	_ = os.Remove(dir)
}
