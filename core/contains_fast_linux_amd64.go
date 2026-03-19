//go:build linux && amd64

package core

import _ "unsafe"

func fastContainsString(haystack, needle string) bool {
	return bytealgIndexString(haystack, needle) >= 0
}

//go:linkname bytealgIndexString internal/bytealg.IndexString
func bytealgIndexString(haystack, needle string) int
