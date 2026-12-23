package profiles

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRenameSubscription(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lab.db")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Profile-Update-Interval", "12")
		fmt.Fprint(w, a+"\n"+b)
	}))
	defer ts.Close()
	must(EditGroup(path, "", "group"))
	_, groups, err := ListGroups(path)
	must(err)
	group := groups[0].ID
	must(replace(path, "old", ts.URL, []byte(a+"\n"+b), &subscriptionUpdate{group: &group, schedule: Schedule{Follow: true, ServerHours: 12}}))
	items, err := List(path)
	must(err)
	must(Move(path, items[1].ID, ""))
	pending := prepareRefresh(t.Context(), path, "old", ts.Client(), time.Time{})
	const name = "Мой сервер 1"
	must(EditSubscription(path, "old", name, "", true, 6, group))
	if pending() == nil {
		t.Fatal("stale refresh overwrote renamed subscription")
	}
	verify := func(path, source string) {
		t.Helper()
		rows, groups, err := ListGroups(path)
		must(err)
		if len(rows) != 2 || rows[0].Source != source || !rows[0].Selected || rows[0].ID != items[0].ID || rows[0].Group != group ||
			!rows[1].Moved || rows[1].Group != "" || rows[1].ID != items[1].ID || len(groups) != 1 || groups[0].Last != rows[0].ID {
			t.Fatal("lost selection or membership")
		}
		if rows[0].Schedule.Updated != items[0].Schedule.Updated || !rows[0].Schedule.Follow || rows[0].Schedule.ServerHours != 12 {
			t.Fatal("timestamp or scheduling changed")
		}
	}
	verify(path, name)
	for _, invalid := range []string{"", "@groups", "a\nb", strings.Repeat("x", 65)} {
		if EditSubscription(path, name, invalid, "", false, 1, group) == nil {
			t.Fatal("accepted invalid name")
		}
	}
	if EditSubscription(path, name, "renamed", "https://example.org/new", false, 1, "invalid-group") == nil {
		t.Fatal("invalid group")
	}
	verify(path, name)
	must(Import(path, "Demo", []byte(a)))
	if !errors.Is(EditSubscription(path, name, "DEMO", "", true, 1, group), ErrSourceTaken) {
		t.Fatal("name collision")
	}
	must(Remove(path, "Demo"))
	verify(path, name)
	must(refresh(t.Context(), path, name, ts.Client()))
	list, err := List(path)
	must(err)
	if len(list) != 2 || list[0].Schedule.Hours != 6 || !list[0].Selected || !list[1].Moved {
		t.Fatal("refresh after rename")
	}
}

func TestEditSubscriptionURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.db")
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, a)
		if r.URL.RequestURI() == "/new?key=demo" {
			fmt.Fprintln(w, b)
		}
	}))
	defer ts.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	old, next := ts.URL+"/old", ts.URL+"/new?key=demo"
	plan := Schedule{ServerHours: 12, Usage: Usage{HasUsed: true, Used: 123}}
	must(replace(path, "sub", old, []byte(a), &subscriptionUpdate{schedule: plan}))
	before, err := List(path)
	must(err)
	pending := prepareRefresh(t.Context(), path, "sub", ts.Client(), time.Time{})
	if err := EditSubscription(path, "sub", "other", "http://example.org/private", true, 2, ""); !errors.Is(err, ErrSubscriptionURL) {
		t.Fatal("invalid address accepted")
	}
	must(EditSubscription(path, "sub", "sub", old, false, 0, ""))
	rows, err := List(path)
	must(err)
	if address, err := SubscriptionURL(path, "sub"); err != nil || address != old || rows[0].Schedule != before[0].Schedule {
		t.Fatal("unchanged URL lost its metadata")
	}
	must(EditSubscription(path, "sub", "sub", " "+next+" ", true, 6, ""))
	if pending() == nil {
		t.Fatal("stale refresh overwrote the new URL")
	}
	rows, err = List(path)
	must(err)
	if len(rows) != 1 || !rows[0].Selected || rows[0].ID != before[0].ID || rows[0].Schedule != (Schedule{Follow: true, Hours: 6}) {
		t.Fatal("changed selection or retained data from the old URL")
	}
	must(EditSubscription(path, "sub", "renamed", "", false, 6, ""))
	if address, err := SubscriptionURL(path, "renamed"); err != nil || address != next {
		t.Fatal("missing replacement URL after rename")
	}
	must(refresh(t.Context(), path, "renamed", ts.Client()))
	rows, err = List(path)
	must(err)
	if len(rows) != 2 || !rows[0].Selected || rows[0].ID != before[0].ID {
		t.Fatal("refresh did not use the replacement URL")
	}
}

func TestSubscriptionHeader(t *testing.T) {
	for _, tc := range []struct {
		values []string
		want   int
	}{
		{[]string{"12"}, 12}, {[]string{" 6 "}, 6}, {nil, 0}, {[]string{"0"}, 0}, {[]string{"-1"}, 0},
		{[]string{"1.5"}, 0}, {[]string{"3h"}, 0}, {[]string{"2", "4"}, 0}, {[]string{"9999999999999999999999999"}, 0},
	} {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, v := range tc.values {
				w.Header().Add("profile-update-interval", v)
			}
			fmt.Fprint(w, a)
		}))
		h := -1
		_, err := download(t.Context(), ts.Client(), ts.URL, &h, nil)
		ts.Close()
		if err != nil || h != tc.want {
			t.Fatalf("%v: %d %v", tc.values, h, err)
		}
	}
}

func TestScheduledUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	var calls atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.Header().Set("Profile-Update-Interval", "12")
			fmt.Fprint(w, a+"\n"+b)
		case 2:
			w.Header().Set("Profile-Update-Interval", "3")
			w.Header().Set("Subscription-Userinfo", "upload=13; download=22; total=50; expire=0")
			fmt.Fprint(w, a)
		case 3:
			fmt.Fprint(w, b)
		case 4:
			w.WriteHeader(429)
		default:
			fmt.Fprint(w, a)
		}
	}))
	defer ts.Close()
	// Legacy subscription without scheduling metadata.
	if err := replace(path, "sub", ts.URL, []byte(a), nil); err != nil {
		t.Fatal(err)
	}
	get := func() Entry {
		items, err := List(path)
		if err != nil || len(items) < 1 || !items[0].Selected {
			t.Fatal("selection lost", err)
		}
		return items[0]
	}
	id := get().ID
	prep := func(now time.Time) func() error { return prepareRefresh(t.Context(), path, "sub", ts.Client(), now) }
	now := time.Now()
	if err := prep(now)(); err != nil || calls.Load() != 0 {
		t.Fatal("default should be manual")
	}
	if err := SetSchedule(path, "sub", true, 0); err != nil {
		t.Fatal(err)
	}
	if err := prep(now)(); err != nil {
		t.Fatal(err)
	}
	s := get().Schedule
	if s.ServerHours != 12 || s.Updated == 0 || s.RetryAfter != 0 {
		t.Fatal(s)
	}
	due := time.Unix(s.Updated, 0).Add(12 * time.Hour)
	if err := prep(due.Add(-time.Second))(); err != nil || calls.Load() != 1 {
		t.Fatal("early update")
	}
	if err := prep(due)(); err != nil || get().Schedule.ServerHours != 3 || get().ID != id {
		t.Fatal("new schedule", err)
	}
	if err := prep(due)(); !errors.Is(err, errSelected) || get().ID != id || get().Schedule.ServerHours != 3 {
		t.Fatal("unsafe replace", err)
	}
	if usage := get().Schedule.Usage; usage != (Usage{Used: 35, Total: 50, HasUsed: true, HasTotal: true, HasExpiry: true}) {
		t.Fatal("failed refresh lost usage", usage)
	}
	if get().Schedule.Failure != "selection" || get().Schedule.RetryAfter <= now.Unix() {
		t.Fatal("missing backoff")
	}
	if err := prep(due)(); !errors.Is(err, ErrSubscriptionRateLimit) || get().Schedule.Failure != "rate" {
		t.Fatal(err)
	}
	if err := prep(now)(); err != nil || calls.Load() != 4 {
		t.Fatal("rate limit")
	}
	stale := prep(due)
	if err := SetSchedule(path, "sub", false, 2); err != nil {
		t.Fatal(err)
	}
	if err := stale(); err == nil || get().Schedule.Follow {
		t.Fatal("stale result overwrote settings")
	}
	ctx, cancel := context.WithCancel(t.Context())
	pending := prepareRefresh(ctx, path, "sub", ts.Client(), due)
	cancel()
	if err := pending(); !errors.Is(err, context.Canceled) || get().Schedule.ServerHours != 3 {
		t.Fatal("cancelled update")
	}
	if err := refresh(t.Context(), path, "sub", ts.Client()); err != nil {
		t.Fatal(err)
	}
	s = get().Schedule
	if s.Usage != (Usage{}) || s.ServerHours != 0 || s.RetryAfter != 0 || s.Follow || s.Hours != 2 || !s.Due(time.Unix(s.Updated+7200, 0)) {
		t.Fatal(s)
	}
	if err := SetSchedule(path, "sub", true, 2); err != nil || get().Schedule.Due(due) {
		t.Fatal("missing header should not cause polling")
	}
	for _, hours := range []int{-1, 8761} {
		if SetSchedule(path, "sub", false, hours) == nil {
			t.Fatal("invalid interval")
		}
	}
}
func TestSubscriptionRealityRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rotation.db")
	changed := strings.NewReplacer("host.test", "new.test", "sid=1234", "sid=abcd").Replace(hybridVL)
	if err := replace(path, "sub", "https://example.test", []byte(hybridVL), nil); err != nil {
		t.Fatal(err)
	}
	before, _ := Active(path)
	for _, bad := range []string{
		changed + "\n" + strings.Replace(changed, "abcd", "9876", 1),
		strings.Replace(changed, "203.0.113.2", "203.0.113.3", 1),
		strings.Replace(changed, "384e2db8", "00000000", 1),
		strings.Replace(changed, "pbk=2", "pbk=3", 1),
	} {
		if err := replace(path, "sub", "https://example.test", []byte(bad), nil); !errors.Is(err, errSelected) {
			t.Fatal("different or ambiguous server accepted", err)
		}
	}
	if err := replace(path, "sub", "https://example.test", []byte(hybridHY+"\n"+changed), nil); err != nil {
		t.Fatal(err)
	}
	after, err := Active(path)
	if err != nil || after.ID != before.ID || after.SNI != "new.test" || after.ShortID != "abcd" {
		t.Fatal("rotation lost")
	}
}
