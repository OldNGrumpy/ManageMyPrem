// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import "testing"

// A cell that starts like a formula is made text; everything else is left as it is.
func TestCSVCell(t *testing.T) {
	for in, want := range map[string]string{
		"":                   "",
		"plain":              "plain",
		"=1+1":               "'=1+1",
		"+SUM(A1)":           "'+SUM(A1)",
		"-2+3":               "'-2+3",
		"@SUM(A1)":           "'@SUM(A1)",
		"\t=1":               "'\t=1",
		"\r=1":               "'\r=1",
		`=cmd|' /C calc'!A0`: `'=cmd|' /C calc'!A0`,
		"a=b":                "a=b",
		"1.2-3":              "1.2-3",
		"é=":                 "é=",
		" =1":                " =1",
	} {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCSVName(t *testing.T) {
	for in, want := range map[string]string{"WIN11-HOST": "WIN11-HOST", "a b/c": "a-b-c", `"; rm`: "rm", "": "", "../../x": "x", "häst": "h-st"} {
		if got := csvName(in); got != want {
			t.Errorf("csvName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := csvName("0123456789012345678901234567890123456789012345"); len(got) != 40 {
		t.Errorf("long name: %d", len(got))
	}
}

func TestBuildTrend(t *testing.T) {
	days := []trendDay{{Day: "2026-12-01", Has: true, Parts: []int{2, 1}, Tip: "a"}, {Day: "2026-12-02"}, {Day: "2026-12-03", Has: true, Parts: []int{0, 0}, Tip: "c"}}
	c := buildTrend("x", "T", "none", []reportLegend{{"seg-sec", "s"}, {"seg-crit", "c"}}, []string{"n"}, days)
	if !c.HasBars || len(c.Bars) != 3 || len(c.Rows) != 3 || c.Bars[0].Value != "3" || len(c.Bars[0].Segs) != 2 || c.Bars[1].HasBar || len(c.Bars[2].Segs) != 0 {
		t.Errorf("chart %+v", c)
	}
	if c.Desc == "" || c.Peak != "Highest: 3" {
		t.Errorf("text alternative %q %q", c.Desc, c.Peak)
	}
	if e := buildTrend("x", "T", "none", nil, nil, []trendDay{{Day: "2026-12-01"}}); e.HasBars || e.Desc != "" {
		t.Errorf("empty chart %+v", e)
	}
	// 91 days: narrow slots, no numbers on the bars, labels thinned out, width bounded.
	var many []trendDay
	for i := 0; i < 91; i++ {
		many = append(many, trendDay{Day: "2026-12-01", Has: true, Parts: []int{i}})
	}
	w := buildTrend("x", "T", "none", []reportLegend{{"seg-sec", "s"}}, nil, many)
	labels := 0
	for _, b := range w.Bars {
		if b.Value != "" {
			t.Fatal("a number on a narrow bar")
		}
		if b.Lbl {
			labels++
		}
	}
	if w.W > 1000 || labels > 20 || labels < 5 {
		t.Errorf("91 days: width %d, %d labels", w.W, labels)
	}
}

func TestReportDays(t *testing.T) {
	for _, c := range []struct {
		ask       string
		ret       int64
		days, off int
		note      bool
	}{{"", 180 * 86400, 7, 3, false}, {"30", 180 * 86400, 30, 3, false}, {"90", 180 * 86400, 90, 3, false}, {"x", 180 * 86400, 7, 3, false},
		{"14", 180 * 86400, 7, 3, false}, {"90", 60 * 86400, 30, 2, true}, {"90", 30 * 86400, 30, 2, true}, {"7", 30 * 86400, 7, 2, false}, {"90", 90 * 86400, 90, 3, false}} {
		d, off, note := reportDays(c.ask, c.ret)
		if d != c.days || len(off) != c.off || (note != "") != c.note {
			t.Errorf("reportDays(%q, %d) = %d %v %q", c.ask, c.ret/86400, d, off, note)
		}
	}
}
