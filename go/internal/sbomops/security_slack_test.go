package sbomops

import (
	"strconv"
	"strings"
	"testing"
)

func TestLongLine(t *testing.T) {
	if runeLen(chunks([]string{strings.Repeat("界", 4000)})[0]) > 2900 {
		t.Fatal("oversized")
	}
}

func TestVisible(t *testing.T) {
	n := SlackNotifier{Policy: Policy{MaxItems: 1, GroupByPackage: true}}
	rp := &Report{}
	for _, k := range []string{"a", "b", "c", "d", "e", "f"} {
		pkg := "same"
		if k == "f" {
			pkg = "other"
		}
		rp.Items = append(rp.Items, Item{&Finding{Key: k, VulnID: k, Pkg: pkg}, "new"})
	}
	n.Render(rp)
	if strings.Join(rp.Displayed, "") != "abcd" {
		t.Fatal(rp.Displayed)
	}
}

func TestBlocks(t *testing.T) {
	n := SlackNotifier{Policy: Policy{MaxItems: 60}}
	rp := &Report{}
	for i := range 60 {
		k := strconv.Itoa(i)
		rp.Items = append(rp.Items, Item{&Finding{Key: k, VulnID: "CVE-" + k, Location: strings.Repeat("&", 900)}, "new"})
	}
	payload := n.Render(rp)
	if len(payload.Blocks) != 48 || len(rp.Displayed) != 45 || rp.Displayed[44] != "44" {
		t.Fatal(rp.Displayed)
	}
}
