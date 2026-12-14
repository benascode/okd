package pve

import (
	"strconv"
	"strings"
)

func containsAny(s string, subs ...string) bool {
	l := strings.ToLower(s)
	for _, sub := range subs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// itoa is strconv.Itoa, short for building parameters.
func itoa(i int) string { return strconv.Itoa(i) }
