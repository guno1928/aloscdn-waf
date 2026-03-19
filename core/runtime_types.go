package core

import "reflect"

const (
	FT_IP                  = 1
	FT_INT32               = 2
	FT_STRING              = 8
	maxRuleSetFeatureWords = 4
)

var fieldTypes map[string]int
var fieldOffsets map[string]uintptr

// RegisterField registers a parser-visible field name and binds it to the
// corresponding field inside Message.
func RegisterField(name string, ft int) {
	if fieldTypes == nil {
		fieldTypes = make(map[string]int)
	}
	if fieldOffsets == nil {
		fieldOffsets = make(map[string]uintptr)
	}
	fieldTypes[name] = ft

	rt := reflect.TypeOf(Message{})
	structName := structFieldName(name)
	if sf, ok := rt.FieldByName(structName); ok {
		fieldOffsets[name] = sf.Offset
	}
}

// FilterFunc evaluates a message and returns a match result code.
type FilterFunc func(*Message) int

// Message is the input record evaluated by parsed filters and compiled rulesets.
type Message struct {
	IpSrc             uint32
	IPTotalCount      int32
	Isproxy           int32
	IpGetCount        int32
	IpPostCount       int32
	IpHeadCount       int32
	IpTraceCount      int32
	IpOptionsCount    int32
	IpPutCount        int32
	IpDeleteCount     int32
	IpPatchCount      int32
	IpConnectCount    int32
	WebsocketCount    int32
	Host              string
	Path              string
	PathCount         int32
	Query             string
	UserAgent         string
	Referer           string
	Cookie            string
	TrueClientIP      string
	ForwardedProto    string
	Ja3               string
	Ja4               string
	CountryCode       string
	Ipchallengepassed int32
	StatusCode        int32
	ContentLength     int32
	TlsVersion        int32
	Rps               int32
	Mbps              int32
	CacheHitMiss      int32
	ThreatScore       int32
	Asn               int32
}
