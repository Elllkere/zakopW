package routes

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"zakopw/internal/policy"
)

type mock struct {
	table      map[netip.Prefix]bool
	failDelete bool
	ops        []string
}

var conflict = errors.New("occupied")

func (m *mock) Check(policy.Prefixes, map[netip.Prefix]bool) error { return nil }
func (m *mock) Add(p netip.Prefix) error {
	m.ops = append(m.ops, "+"+p.String())
	if m.table[p] {
		return conflict
	}
	m.table[p] = true
	return nil
}
func (m *mock) Delete(p netip.Prefix) error {
	m.ops = append(m.ops, "-"+p.String())
	if m.failDelete {
		return conflict
	}
	delete(m.table, p)
	return nil
}
func (m *mock) Renew(p netip.Prefix) error {
	if !m.table[p] {
		return conflict
	}
	return nil
}
func TestOwnership(t *testing.T) {
	a, b, foreign := netip.MustParsePrefix("203.0.113.1/32"), netip.MustParsePrefix("203.0.113.2/32"), netip.MustParsePrefix("2001:db8::/32")
	m := &mock{table: map[netip.Prefix]bool{foreign: true}}
	c := Controller{Backend: m}
	if e := c.Sync(policy.Prefixes{a}); e != nil {
		t.Fatal(e)
	}
	if e := c.Sync(policy.Prefixes{a, b, foreign}); !errors.Is(e, conflict) {
		t.Fatal(e)
	}
	if len(m.table) != 2 || !m.table[a] || !m.table[foreign] {
		t.Fatal(m.table)
	}
	m.ops = nil
	if e := c.Sync(policy.Prefixes{b}); e != nil {
		t.Fatal(e)
	}
	if e := c.Sync(policy.Prefixes{b}); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(m.ops, []string{"+" + b.String(), "-" + a.String()}) {
		t.Fatal(m.ops)
	}
	m.failDelete = true
	if c.Close() == nil {
		t.Fatal("lost cleanup error")
	}
	m.failDelete = false
	if e := c.Close(); e != nil || len(m.table) != 1 || !m.table[foreign] {
		t.Fatal(m.table, e)
	}
}
func TestReadOnlyTable(t *testing.T) {
	// No TUN, no mutations. Check the real Windows IP Helper enumeration.
	if e := (Table{}).Check(nil, nil); e != nil {
		t.Fatal(e)
	}
}
