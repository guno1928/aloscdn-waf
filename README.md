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

## Benchmark Comparison

Compared ALOS against these GitHub libraries:

- `expr-lang/expr`
- `PaesslerAG/gval`
- `Knetic/govaluate`
- `kor44/gofilter`

The benchmark uses the same workload fixtures across engines:

- `10Ints2IPs`
- `normalWorkload`
- `heavyWorkload`
- `moreHeavyWorkload`

### Workload Definitions

- `10Ints2IPs`
	- 2 IPv4 CIDR checks: `ip.src`, `ip.dst`
	- 10 integer equality checks: `srcPort`, `dstPort`, `statusCode`, `contentLength`, `tlsVersion`, `cipherSuite`, `rps`, `mbps`, `requestBytes`, `responseBytes`
	- No string checks

- `normalWorkload`
	- 4 IPv4 CIDR checks: `ip.src`, `ip.dst`, `ip.src2`, `ip.dst2`
	- 18 integer equality checks: `srcPort`, `dstPort`, `statusCode`, `contentLength`, `tlsVersion`, `cipherSuite`, `rps`, `mbps`, `requestBytes`, `responseBytes`, `bodyBytes`, `headerBytes`, `queryBytes`, `pathBytes`, `uriLength`, `hostLength`, `hopCount`, `asn`
	- 3 string equality checks: `method == "GET"`, `host == "shop.example.com"`, `path == "/checkout"`
	- 3 substring checks: `query contains "hello"`, `userAgent contains "world"`, `referer contains "token"`

- `heavyWorkload`
	- 6 IPv4 CIDR checks: `ip.src`, `ip.dst`, `ip.src2`, `ip.dst2`, `ip.src3`, `ip.dst3`
	- 30 integer equality checks: `srcPort`, `dstPort`, `statusCode`, `contentLength`, `tlsVersion`, `cipherSuite`, `rps`, `mbps`, `requestBytes`, `responseBytes`, `bodyBytes`, `headerBytes`, `queryBytes`, `pathBytes`, `uriLength`, `hostLength`, `userAgentLength`, `cookieLength`, `refererLength`, `headerCount`, `cookieCount`, `queryArgCount`, `durationMs`, `upstreamMs`, `ttfbMs`, `retryCount`, `connectionCount`, `requestCount1m`, `hopCount`, `asn`
	- 6 string equality checks: `method`, `host`, `path`, `cookie`, `contentType`, `accept`
	- 6 substring checks: `query`, `userAgent`, `referer`, `acceptEncoding`, `acceptLanguage`, `cacheControl`

- `moreHeavyWorkload`
	- 12 IPv4 CIDR checks: `ip.src`, `ip.dst`, `ip.src2`, `ip.dst2`, `ip.src3`, `ip.dst3`, `ip.src4`, `ip.dst4`, `ip.src5`, `ip.dst5`, `ip.src6`, `ip.dst6`
	- 60 integer equality checks: `srcPort`, `dstPort`, `statusCode`, `contentLength`, `tlsVersion`, `cipherSuite`, `rps`, `mbps`, `requestBytes`, `responseBytes`, `bodyBytes`, `headerBytes`, `queryBytes`, `pathBytes`, `uriLength`, `hostLength`, `userAgentLength`, `cookieLength`, `refererLength`, `headerCount`, `cookieCount`, `queryArgCount`, `durationMs`, `upstreamMs`, `ttfbMs`, `retryCount`, `connectionCount`, `requestCount1m`, `requestCount5m`, `requestCount1h`, `errorCount1m`, `errorCount5m`, `cacheHits1m`, `cacheMisses1m`, `botScore`, `threatScore`, `wafScore`, `rateLimitBurst`, `originStatus`, `ruleHits`, `anomalyScore`, `sessionAgeSec`, `ja3Hash`, `requestDepth`, `uploadBytes`, `downloadBytes`, `originBytes`, `edgeBytes`, `redirectCount`, `cacheTtlSec`, `geoCode`, `coloID`, `zoneID`, `serviceID`, `routeID`, `methodID`, `schemeID`, `protocolID`, `hopCount`, `asn`
	- 10 string equality checks: `method`, `host`, `path`, `query`, `userAgent`, `referer`, `cookie`, `contentType`, `accept`, `acceptEncoding`
	- 10 substring checks: `acceptLanguage`, `cacheControl`, `xForwardedFor`, `trueClientIP`, `xRequestedWith`, `forwardedProto`, `tlsSNI`, `ja3`, `ja4`, `country`

Some of these placeholders no longer exist and only did exist to test speeds of larger field counts. The actual fields in `core/runtime_types.go` are more focused on the intended use case.

In practical terms, the workloads scale from a small numeric-and-IP filter to progressively larger mixed filters that combine CIDR checks, integer equality, exact string matches, and substring searches.

Linux Docker results on `linux/amd64` with `golang:1.26`:

| Workload | ALOS | expr | gval | govaluate | kor44/gofilter |
| --- | ---: | ---: | ---: | ---: | ---: |
| `10Ints2IPs` | `5.401 ns/op` | `881.6 ns/op` | `4195 ns/op` | `2334 ns/op` | `369.2 ns/op` |
| `normalWorkload` | `64.50 ns/op` | `1480 ns/op` | `13806 ns/op` | `5572 ns/op` | `1088 ns/op` |
| `heavyWorkload` | `117.4 ns/op` | `2244 ns/op` | `25350 ns/op` | `9536 ns/op` | `1626 ns/op` |
| `moreHeavyWorkload` | `196.4 ns/op` | `5135 ns/op` | `43754 ns/op` | `16802 ns/op` | `3327 ns/op` |

Allocation profile from the same Linux Docker run:

| Workload | ALOS | expr | gval | govaluate | kor44/gofilter |
| --- | ---: | ---: | ---: | ---: | ---: |
| `10Ints2IPs` | `0 allocs` | `3 allocs` | `34 allocs` | `23 allocs` | `0 allocs` |
| `normalWorkload` | `0 allocs` | `3 allocs` | `115 allocs` | `47 allocs` | `0 allocs` |
| `heavyWorkload` | `0 allocs` | `3 allocs` | `204 allocs` | `75 allocs` | `0 allocs` |
| `moreHeavyWorkload` | `0 allocs` | `3 allocs` | `374 allocs` | `143 allocs` | `0 allocs` |

These comparisons are compile-once, evaluate-many benchmarks. `expr`, `gval`, and `govaluate` use equivalent flat-field expressions with helper functions for CIDR and substring checks. `kor44/gofilter` uses its native Wireshark-style syntax.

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