package netpolicy

import (
	_ "embed"
	"encoding/json"
	"net/netip"
)

//go:embed reserved.json
var data []byte

var denied struct {
	Admin   []netip.Prefix `json:"admin"`
	Overlay []netip.Prefix `json:"overlay"`
}

func init() {
	if err := json.Unmarshal(data, &denied); err != nil {
		panic(err)
	}
	if len(denied.Admin) == 0 || len(denied.Overlay) == 0 {
		panic("reserved network policy must include admin and overlay ranges")
	}
}

func DeniedAdmin(p netip.Prefix) bool   { return overlaps(p, denied.Admin) }
func DeniedOverlay(p netip.Prefix) bool { return overlaps(p, denied.Overlay) }

func overlaps(p netip.Prefix, ranges []netip.Prefix) bool {
	for _, blocked := range ranges {
		if p.Overlaps(blocked) {
			return true
		}
	}
	return false
}
