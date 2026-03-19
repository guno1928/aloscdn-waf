package core

import (
	"net/netip"
	"testing"
)

func registerCurrentMessageFields() {
	RegisterField("ip.src", FT_IP)
	RegisterField("host", FT_STRING)
	RegisterField("query", FT_STRING)
	RegisterField("countryCode", FT_STRING)
	RegisterField("rps", FT_INT32)
	RegisterField("mbps", FT_INT32)
	RegisterField("statusCode", FT_INT32)
	RegisterField("asn", FT_INT32)
}

func TestCompiledRuleSetFlagsAndFallback(t *testing.T) {
	registerCurrentMessageFields()

	ruleSet, err := CompileRuleset([]string{
		"host == \"alpha.example\" and quickcache",
		"(host == \"alpha.example\" or host == \"beta.example\") and ignorequery",
	})
	if err != nil {
		t.Fatalf("CompileRuleSet failed: %v", err)
	}

	alpha := Message{Host: "alpha.example"}
	beta := Message{Host: "beta.example"}
	gamma := Message{Host: "gamma.example"}

	if got := ruleSet.Match(&alpha); got != 4 {
		t.Fatalf("ruleset returned %d for alpha, want 4", got)
	}
	if got := ruleSet.Match(&beta); got != 3 {
		t.Fatalf("ruleset returned %d for beta, want 3", got)
	}
	if got := ruleSet.Match(&gamma); got != 0 {
		t.Fatalf("ruleset returned %d for gamma, want 0", got)
	}
}

func TestCompileRulesMatchesCurrentMessage(t *testing.T) {
	registerCurrentMessageFields()

	filter, err := CompileRules([]string{
		"ip.src == 1.1.1.0/24 and host == \"edge.example\" and query contains \"token\" and countryCode == \"US\" and rps == 120 and mbps == 35 and statusCode == 200 and asn == 13335",
	})
	if err != nil {
		t.Fatalf("CompileRules failed: %v", err)
	}

	match := Message{
		IpSrc:       addrToUint32(netip.MustParseAddr("1.1.1.42")),
		Host:        "edge.example",
		Query:       "session=abc&token=ok",
		CountryCode: "US",
		Rps:         120,
		Mbps:        35,
		StatusCode:  200,
		Asn:         13335,
	}

	miss := match
	miss.Query = "session=abc"

	if got := filter(&match); got != 1 {
		t.Fatalf("compiled rules returned %d for matching input, want 1", got)
	}
	if got := filter(&miss); got != 0 {
		t.Fatalf("compiled rules returned %d for non-matching input, want 0", got)
	}
}
