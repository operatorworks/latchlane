package netpolicy

import (
	_ "embed"
	"encoding/json"
	"net/netip"
)

//go:embed reserved.json
var data []byte

var denied map[string][]netip.Prefix

func init() {
	if err := json.Unmarshal(data, &denied); err != nil {
		panic(err)
	}
}

func Denied(group string, p netip.Prefix) bool {
	for _, blocked := range denied[group] {
		if p.Overlaps(blocked) {
			return true
		}
	}
	return false
}
