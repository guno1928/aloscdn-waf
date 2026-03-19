package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	waf "github.com/guno1928/aloscdn-waf/core"
)

func main() {
	registerFields()

	message := waf.Message{
		IpSrc:       ipToUint32("1.1.1.7"),
		Host:        "edge.example",
		Query:       "hello-from-edge",
		CountryCode: "US",
		Rps:         120,
		Mbps:        35,
		StatusCode:  200,
		Asn:         13335,
	}

	filter, err := waf.ParseFilter("ip.src == 1.1.1.0/24 and host == \"edge.example\" and query contains \"hello\" and countryCode == \"US\" and rps == 120 and mbps == 35")
	if err != nil {
		panic(err)
	}

	rules, err := waf.CompileRules([]string{
		"ip.src == 1.1.1.0/24 and host == \"edge.example\"",
		"countryCode == \"US\" and mbps == 35 and query contains \"hello\" and quickcache",
	})
	if err != nil {
		panic(err)
	}

	fmt.Printf("filter result: %d\n", filter(&message))
	fmt.Printf("ruleset result: %d\n", rules(&message))
}

func registerFields() {
	waf.RegisterField("ip.src", waf.FT_IP)
	waf.RegisterField("host", waf.FT_STRING)
	waf.RegisterField("query", waf.FT_STRING)
	waf.RegisterField("countryCode", waf.FT_STRING)
	waf.RegisterField("rps", waf.FT_INT32)
	waf.RegisterField("mbps", waf.FT_INT32)
	waf.RegisterField("statusCode", waf.FT_INT32)
	waf.RegisterField("asn", waf.FT_INT32)
}

func ipToUint32(raw string) uint32 {
	addr := netip.MustParseAddr(raw)
	bytes := addr.As4()
	return binary.BigEndian.Uint32(bytes[:])
}
