# aloscdn-waf

This package is not intended for general use. It is the core filter engine behind ALOS CDN/WAF, and is designed to be imported by the main ALOS CDN/WAF codebase.

you may find it useful as a reference for building your own filter engine, but it is not designed as a general-purpose library. The API is subject to change without warning, and field registration is explicit by design.

`aloscdn-waf` is the core filter engine behind ALOS CDN/WAF.

Official repository: https://github.com/guno1928/aloscdn-waf

The public Go package lives in `/core`:

```go
import waf "github.com/guno1928/aloscdn-waf/core"
```

## Features

- Parse string filter expressions into executable matchers.
- Match IPv4 ranges, integer fields, string equality, and substring checks.
- Support field-to-field comparisons.
- Compile multi-rule rulesets into a single matcher.
- Linux/amd64 fast substring path using Go's optimized byte search backend.

## Install

```bash
go get github.com/guno1928/aloscdn-waf
```

## Package Layout

- `core/`: reusable WAF engine package
- `cmd/showcase/`: small runnable demo
- `README.md`: package overview and usage notes

## Core Concepts

### Message

`Message` is the input record that gets matched. Its exact fields are defined in `core/runtime_types.go`, and parser field names must be registered explicitly.

### Field Registration

Before parsing expressions, register every field name you want the parser to understand.

### Match Results

Rule and filter execution returns an integer:

- `0`: no match
- `1`: matched
- `2`: matched with `quickcache`
- `3`: matched with `ignorequery`
- `4`: matched with both `quickcache` and `ignorequery`

## Example: Parse and Run a Single Filter

```go
package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	waf "github.com/guno1928/aloscdn-waf/core"
)

func main() {
	waf.RegisterField("ip.src", waf.FT_IP)
	waf.RegisterField("host", waf.FT_STRING)
	waf.RegisterField("query", waf.FT_STRING)
	waf.RegisterField("countryCode", waf.FT_STRING)
	waf.RegisterField("rps", waf.FT_INT32)
	waf.RegisterField("mbps", waf.FT_INT32)

	filter, err := waf.ParseFilter(`ip.src == 1.1.1.0/24 and host == "edge.example" and query contains "hello" and countryCode == "US" and rps == 120 and mbps == 35`)
	if err != nil {
		panic(err)
	}

	message := waf.Message{
		IpSrc:       ipToUint32("1.1.1.77"),
		Host:        "edge.example",
		Query:       "prefix-hello-suffix",
		CountryCode: "US",
		Rps:         120,
		Mbps:        35,
	}

	fmt.Println(filter(&message))
}

func ipToUint32(raw string) uint32 {
	addr := netip.MustParseAddr(raw)
	bytes := addr.As4()
	return binary.BigEndian.Uint32(bytes[:])
}
```

## Example: Numeric and Field-to-Field Comparisons

```go
waf.RegisterField("rps", waf.FT_INT32)
waf.RegisterField("mbps", waf.FT_INT32)

filter, err := waf.ParseFilter(`rps >= 100 and mbps != 0 and rps == mbps`)
if err != nil {
	panic(err)
}
```

## Example: Compile a Ruleset

Use `CompileRules` when you want one matcher that represents many rules.

Use `ParseFilter` for one expression string. Use `CompileRules` when your CDN stores many separate rules and recompiles them into one matcher.

```go
rules, err := waf.CompileRules([]string{
	`ip.src == 1.1.1.0/24 and host == "edge.example"`,
	`countryCode == "US" and query contains "hello" and quickcache`,
	`host == "blocked.example" and ignorequery`,
})
if err != nil {
	panic(err)
}

result := rules(&message)
```

## Example: Run the Showcase

```bash
go run ./cmd/showcase
```

Expected output:

```text
filter result: 1
ruleset result: 2
```

## Current Status

- Library code lives under `/core` for clean importing.
- The module path is set for GitHub publishing.
- A runnable example is available under `/cmd/showcase`.
- `CompileRules` is the main API for compiling a full ruleset into one matcher.

## Notes

- Current IP parsing and matching is IPv4-focused.
- Field registration is explicit by design.
- Linux/amd64 gets the fastest substring implementation.
- If your CDN replaces the full ruleset on updates, recompiling with `CompileRules` is the intended path.