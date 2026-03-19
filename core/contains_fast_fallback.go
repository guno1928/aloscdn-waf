//go:build !(linux && amd64)

package core

import "strings"

func fastContainsString(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}

func bytealgIndexString(haystack, needle string) int {
	return strings.Index(haystack, needle)
}
