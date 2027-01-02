package relay

import (
	"testing"
	"time"
)

func TestTicketScope(t *testing.T) {
	a, b := NewTicket(1), NewTicket(1)
	p := a.seal(1, false, nil)
	var w window
	if w.open(b, false, p) || w.open(a, true, p) || !w.open(a, false, p) || w.open(a, false, p) {
		t.Fatal("ticket scope or replay window")
	}
	p = a.seal(2, false, []byte{12})
	p[header]++
	if w.open(a, false, p) {
		t.Fatal("modified payload")
	}
}
func TestQuota(t *testing.T) {
	h := NewHub(nil)
	rules := map[int64]Rule{1: {NewTicket(1), NewTicket(1), 1, 8, 8}, 2: {NewTicket(1), NewTicket(1), 1, 8, 8}}
	var stats map[int64]Stats
	h.Sync(rules, &stats)
	a, b := h.legs[rules[1].Client.ID()], h.legs[rules[2].Client.ID()]
	now := time.Now()
	if !a.bucket.allow(now, a.limit, 1600) || b.bucket.allow(now, b.limit, 1600) || !b.peer.bucket.allow(now, b.peer.limit, 1600) || !b.bucket.allow(now.Add(2*time.Second), b.limit, 1600) {
		t.Fatal("shared bandwidth quota")
	}
}
