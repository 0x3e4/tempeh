package edgepush

import (
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// When a person is told, and when not.
func TestTell(t *testing.T) {
	ago := func(d time.Duration) time.Time { return t0.Add(-d) }
	late := Check{List: "tempeh_blocks", Overdue: 2, Oldest: ago(20 * time.Minute)}
	wrong := Check{List: "tempeh_blocks", Error: "x", Since: ago(61 * time.Minute)}
	for name, c := range map[string]struct {
		look  Check
		set   func(k *keeper, kn *known)
		begun time.Duration // so long ago; 0: a day
		want  string
	}{
		"all is well":                        {},
		"overdue":                            {look: late, want: notify.Failure},
		"overdue, not for long":              {look: Check{Overdue: 2, Oldest: ago(14 * time.Minute)}},
		"overdue, and they are going":        {look: late, set: func(k *keeper, _ *known) { k.removals.Last = ago(5 * time.Minute) }},
		"overdue, just started":              {look: late, begun: 5 * time.Minute},
		"overdue, a removal is on its way":   {look: late, set: func(_ *keeper, kn *known) { kn.removed, kn.waits = []string{"a"}, ago(14*time.Minute) }},
		"overdue, a removal never shows":     {look: late, set: func(_ *keeper, kn *known) { kn.removed, kn.waits = []string{"a"}, ago(16*time.Minute) }, want: notify.Failure},
		"overdue, told":                      {look: late, set: func(k *keeper, _ *known) { k.toldOver = ago(23 * time.Hour) }},
		"overdue, told yesterday":            {look: late, set: func(k *keeper, _ *known) { k.toldOver = ago(25 * time.Hour) }, want: notify.Failure},
		"of no use":                          {look: wrong, want: notify.Warning},
		"of no use, not for long":            {look: Check{Error: "x", Since: ago(59 * time.Minute)}},
		"of no use, told":                    {look: wrong, set: func(k *keeper, _ *known) { k.told = ago(23 * time.Hour) }},
		"of no use, told yesterday":          {look: wrong, set: func(k *keeper, _ *known) { k.told = ago(25 * time.Hour) }, want: notify.Warning},
		"no additions":                       {set: func(k *keeper, _ *known) { k.adds.Since = ago(61 * time.Minute) }, want: notify.Warning},
		"right again":                        {set: func(k *keeper, _ *known) { k.told = ago(time.Hour) }, want: notify.Success},
		"right again after overdue":          {set: func(k *keeper, _ *known) { k.toldOver = ago(time.Hour) }, want: notify.Success},
		"not yet right: overdue again":       {look: Check{Overdue: 1, Oldest: ago(11 * time.Minute)}, set: func(k *keeper, _ *known) { k.toldOver = ago(time.Hour) }},
		"not yet right: of no use again":     {look: Check{Error: "x", Since: ago(time.Minute)}, set: func(k *keeper, _ *known) { k.toldOver = ago(time.Hour) }},
		"not yet right: additions refused":   {set: func(k *keeper, _ *known) { k.told, k.adds.Since = ago(time.Hour), ago(time.Minute) }},
		"not yet right: removals refused":    {set: func(k *keeper, _ *known) { k.told, k.removals.Since = ago(time.Hour), ago(time.Minute) }},
		"overdue counts more than of no use": {look: Check{List: "x", Overdue: 1, Oldest: late.Oldest, Error: "x", Since: wrong.Since}, want: notify.Failure},
	} {
		t.Run(name, func(t *testing.T) {
			_, client, l := newFake(t)
			w := keeping(t, client, l, nil)
			if w.begun = ago(24 * time.Hour); c.begun > 0 {
				w.begun = ago(c.begun)
			}
			k, kn := &w.keeper, &known{read: t0}
			k.checks, k.lists = map[string]Check{testList: c.look}, map[string]*known{testList: kn}
			if c.set != nil {
				c.set(k, kn)
			}
			w.tell([]target{{List: l, keep: true}})
			got := ""
			for _, ev := range w.told {
				got += ev.Severity
			}
			if got != c.want {
				t.Fatalf("told %+v, want %q", w.told, c.want)
			}
			w.tell([]target{{List: l, keep: true}})
			if n := len(w.told); n > 1 {
				t.Fatalf("told %d times", n)
			}
		})
	}
}

// That nobody looks at the list is not said while a change is under way: the
// one that leads waits for it.
func TestMissedWaits(t *testing.T) {
	_, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	w.missed(w.options())
	w.now = t0.Add(3 * time.Hour)
	w.rec = record{Check: Check{Of: w.options().of(), Checked: t0, Next: t0.Add(time.Hour)}, Open: &Operation{Since: t0.Add(2 * time.Hour)}}
	if w.missed(w.options()); len(w.told) > 0 {
		t.Fatalf("%+v", w.told)
	}
	w.now = w.now.Add(tellMissed)
	w.Node = ""
	if w.missed(w.options()); len(w.told) != 1 || !strings.Contains(w.told[0].Lines[0], "as far as this one knows") {
		t.Fatalf("%+v", w.told)
	}
	// Nor in a dry run, which hands nothing on.
	w.told, w.missing, w.opt.Mode = nil, time.Time{}, ModeDryRun
	if w.missed(w.options()); len(w.told) > 0 {
		t.Fatalf("%+v", w.told)
	}
}

// A list of another account is given up only once that is written down, and
// then said.
func TestLeftNotDropped(t *testing.T) {
	_, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	if err := w.Lists.Keep(state.EdgeList{CDN: Cloudflare, Account: strings.Repeat("9", 32), List: strings.Repeat("8", 32)}); err != nil {
		t.Fatal(err)
	}
	w.Lists.Pend() // nothing can be written down until the workers share it
	run(3*time.Minute, w)
	if len(w.told) > 0 || len(w.Lists.Lists()) == 0 {
		t.Fatalf("%+v, %v", w.told, w.Lists.Lists())
	}
}
