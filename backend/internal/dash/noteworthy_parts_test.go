package dash

import (
	"reflect"
	"testing"

	"github.com/trick77/trakk/backend/internal/insight"
)

func TestSharedLabelPrefix(t *testing.T) {
	for _, c := range []struct {
		name  string
		texts []string
		want  string
	}{
		{"probes", []string{"New probed path: GET /tmp/pwn.php", "New probed path: GET /cmd.php"}, "New probed path: "},
		{"no common label", []string{"New referrer: a.example.com", "Visitors up 40%"}, ""},
		{"one without label", []string{"New probed path: GET /a", "New probed path"}, ""},
		{"shared within value", []string{"New probed path: GET /a: x", "New probed path: GET /a: y"}, "New probed path: "},
	} {
		if got := sharedLabelPrefix(c.texts); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMergedItemParts(t *testing.T) {
	probes := []insight.Fact{
		{ID: "probe:1", Kind: "problem", Figure: "16", Unit: "probes of", Text: "New probed path: GET /tmp/pwn.php"},
		{ID: "probe:2", Kind: "problem", Figure: "12", Unit: "probes of", Text: "New probed path: GET /cmd.php"},
	}
	it := mergedItem(probes, "gen")
	want := []insight.Part{{Label: "GET /tmp/pwn.php", Figure: "16"}, {Label: "GET /cmd.php", Figure: "12"}}
	if !reflect.DeepEqual(it.Parts, want) {
		t.Errorf("parts %+v, want %+v", it.Parts, want)
	}
	if it.Figure != "28" || len(it.Detail) != 2 || it.Detail[0] != "16 probes of New probed path: GET /tmp/pwn.php" {
		t.Errorf("figure %q detail %q changed", it.Figure, it.Detail)
	}

	colons := []insight.Fact{
		{ID: "probe:3", Kind: "problem", Figure: "5", Unit: "probes of", Text: "New probed path: GET /a: x"},
		{ID: "probe:4", Kind: "problem", Figure: "3", Unit: "probes of", Text: "New probed path: GET /a: y"},
	}
	want = []insight.Part{{Label: "GET /a: x", Figure: "5"}, {Label: "GET /a: y", Figure: "3"}}
	if it := mergedItem(colons, "gen"); !reflect.DeepEqual(it.Parts, want) {
		t.Errorf("colon parts %+v, want %+v", it.Parts, want)
	}

	// Block candidates of one network share their whole text: their own parts pool, in group order.
	blocks := []insight.Fact{
		{ID: "block:addr:192.0.2.1", Kind: "automation", Figure: "400", Unit: "requests from",
			Text: "Block candidate in AS64501 Example", Parts: []insight.Part{{Label: "192.0.2.1", Figure: "400"}}},
		{ID: "block:net:198.51.100.0/24+198.51.102.0/24", Kind: "automation", Figure: "700", Unit: "requests from",
			Text: "Block candidate in AS64501 Example", Parts: []insight.Part{{Label: "198.51.100.0/24", Figure: "300"},
				{Label: "198.51.102.0/24", Figure: "400"}}},
	}
	want = []insight.Part{{Label: "192.0.2.1", Figure: "400"}, {Label: "198.51.100.0/24", Figure: "300"},
		{Label: "198.51.102.0/24", Figure: "400"}}
	if it := mergedItem(blocks, "gen"); !reflect.DeepEqual(it.Parts, want) {
		t.Errorf("block parts %+v, want %+v", it.Parts, want)
	}

	mixed := []insight.Fact{
		{ID: "ref:1", Kind: "people", Figure: "9", Unit: "visitors from", Text: "New referrer: a.example.com"},
		{ID: "trend:visitors", Kind: "people", Figure: "+40%", Text: "Visitors up"},
	}
	if it := mergedItem(mixed, "gen"); it.Parts != nil {
		t.Errorf("mixed group parts %+v, want nil", it.Parts)
	}
}

func TestChangePct(t *testing.T) {
	for _, c := range []struct {
		p    float64
		want string
	}{
		{2230.8, "23×"}, {1000, "11×"}, {999.6, "11×"}, {412.3, "+412 %"}, {100, "+100 %"}, {99.96, "+100 %"},
		{99.4, "+99.4 %"}, {24, "+24 %"}, {-35.2, "-35.2 %"}, {0, "0 %"},
	} {
		if got := changePct(c.p); got != c.want {
			t.Errorf("changePct(%v) = %q, want %q", c.p, got, c.want)
		}
	}
}
