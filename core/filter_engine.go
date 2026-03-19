package core

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"unsafe"

	"github.com/edsrzf/mmap-go"
)

type compiledStringFieldPlan struct {
	offset        uintptr
	hasEq         bool
	eqValue       string
	neValues      []string
	containsValue []string
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

const (
	opEq byte = iota + 1
	opNe
	opGt
	opGe
	opLt
	opLe
	opContains
)

type check struct {
	op             byte
	ft             byte
	offset         uintptr
	i32            int32
	u32            uint32
	u32_2          uint32
	str            string
	isFieldCompare bool
	offset2        uintptr
}

type parser struct {
	input       string
	pos         int
	quickCache  bool
	ignoreQuery bool
}

func newParser(input string) *parser {
	return &parser{input: input}
}

func (p *parser) skipWhitespace() {
	for p.pos < len(p.input) {
		c := p.input[p.pos]
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			break
		}
		p.pos++
	}
}

func (p *parser) parseField() (string, error) {
	p.skipWhitespace()
	if p.pos >= len(p.input) {
		return "", errors.New("unexpected end in field")
	}
	start := p.pos
	for p.pos < len(p.input) {
		c := p.input[p.pos]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.') {
			break
		}
		p.pos++
	}
	if p.pos == start {
		return "", errors.New("invalid field")
	}
	return p.input[start:p.pos], nil
}

func (p *parser) parseValue(field string) (interface{}, error) {
	p.skipWhitespace()
	if p.pos >= len(p.input) {
		return nil, errors.New("unexpected end in value")
	}
	var valStr string
	if p.input[p.pos] == '"' {
		p.pos++
		start := p.pos
		for p.pos < len(p.input) && p.input[p.pos] != '"' {
			p.pos++
		}
		if p.pos >= len(p.input) {
			return nil, errors.New("unclosed string")
		}
		valStr = p.input[start:p.pos]
		p.pos++
	} else {
		start := p.pos
		for p.pos < len(p.input) {
			c := p.input[p.pos]
			if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ')' {
				break
			}
			p.pos++
		}
		if p.pos == start {
			return nil, errors.New("invalid value")
		}
		valStr = p.input[start:p.pos]
	}

	if _, isField := fieldTypes[valStr]; isField {
		return valStr, nil
	}

	ft, hasFt := fieldTypes[field]
	if !hasFt {
		return valStr, nil
	}
	if ft == FT_IP {
		prefix, err := netip.ParsePrefix(valStr)
		if err == nil {
			return prefix, nil
		}
		addr, err := netip.ParseAddr(valStr)
		if err == nil {
			return addr, nil
		}
		return nil, errors.New("invalid IP value")
	} else if ft == FT_STRING {
		return valStr, nil
	} else if ft == FT_INT32 {
		i, err := strconv.ParseInt(valStr, 10, 32)
		if err != nil {
			return nil, err
		}
		return int32(i), nil
	}
	return valStr, nil
}

func structFieldName(name string) string {
	parts := strings.Split(name, ".")
	for i := range parts {
		if len(parts[i]) > 0 {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

func addrToUint32(a netip.Addr) uint32 {
	if !a.Is4() {
		panic("IPv6 not supported")
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func (p *parser) parseComparison() (*check, error) {
	field, err := p.parseField()
	if err != nil {
		return nil, err
	}

	p.skipWhitespace()
	if p.pos >= len(p.input) {
		return nil, errors.New("unexpected end after field")
	}

	var opb byte
	inputLen := len(p.input)

	if p.pos+8 <= inputLen && p.input[p.pos:p.pos+8] == "contains" {
		opb = opContains
		p.pos += 8
	} else if p.pos+2 <= inputLen {
		switch p.input[p.pos : p.pos+2] {
		case "==":
			opb = opEq
			p.pos += 2
		case "!=":
			opb = opNe
			p.pos += 2
		case ">=":
			opb = opGe
			p.pos += 2
		case "<=":
			opb = opLe
			p.pos += 2
		default:
			if p.pos < inputLen {
				switch p.input[p.pos] {
				case '>':
					opb = opGt
					p.pos++
				case '<':
					opb = opLt
					p.pos++
				}
			}
		}
	}

	if opb == 0 {
		return nil, errors.New("unsupported operator")
	}

	value, err := p.parseValue(field)
	if err != nil {
		return nil, err
	}

	ft, hasFt := fieldTypes[field]
	if !hasFt {
		ft = FT_STRING
	}

	if valueFieldName, ok := value.(string); ok {
		if valueFt, isValueField := fieldTypes[valueFieldName]; isValueField {
			if valueFt != ft {
				return nil, errors.New("cannot compare fields of different types")
			}
			if ft == FT_STRING && opb == opContains {
				return nil, errors.New("contains not supported for field-to-field string comparison")
			}
			if ft == FT_IP && opb != opEq && opb != opNe {
				return nil, errors.New("only == and != supported for IP field comparison")
			}

			offset, ok := fieldOffsets[field]
			if !ok {
				return nil, errors.New("field not found in Message")
			}
			offset2, ok := fieldOffsets[valueFieldName]
			if !ok {
				return nil, errors.New("value field not found in Message")
			}

			return &check{
				op:             opb,
				ft:             byte(ft),
				offset:         offset,
				offset2:        offset2,
				isFieldCompare: true,
			}, nil
		}
	}

	if ft == FT_IP && opb != opEq && opb != opNe {
		return nil, errors.New("only == and != supported for IP")
	} else if ft == FT_STRING && opb != opContains && opb != opEq && opb != opNe {
		return nil, errors.New("unsupported operator for string")
	} else if ft == FT_INT32 && opb == opContains {
		return nil, errors.New("contains not supported for numeric types")
	}

	offset, ok := fieldOffsets[field]
	if !ok {
		return nil, errors.New("field not found in Message")
	}

	c := &check{op: opb, ft: byte(ft), offset: offset}

	if ft == FT_IP {
		var network, mask uint32
		if prefix, ok := value.(netip.Prefix); ok {
			masked := prefix.Masked()
			if !masked.Addr().Is4() {
				return nil, errors.New("only IPv4 supported")
			}
			ones := masked.Bits()
			mask = ^uint32(0) << uint(32-ones)
			network = addrToUint32(masked.Addr())
		} else if addr, ok := value.(netip.Addr); ok {
			if !addr.Is4() {
				return nil, errors.New("only IPv4 supported")
			}
			network = addrToUint32(addr)
			mask = ^uint32(0)
		} else {
			return nil, errors.New("invalid IP type")
		}
		c.u32 = network
		c.u32_2 = mask
	} else if ft == FT_INT32 {
		if v, ok := value.(int32); ok {
			c.i32 = v
		} else {
			return nil, errors.New("invalid value type for int32")
		}
	} else if ft == FT_STRING {
		if v, ok := value.(string); ok {
			c.str = v
		} else {
			return nil, errors.New("invalid value for string")
		}
	}

	return c, nil
}

func (p *parser) parseTerm() (*check, FilterFunc, error) {
	p.skipWhitespace()
	inputLen := len(p.input)
	if p.pos+10 <= inputLen && p.input[p.pos:p.pos+10] == "quickcache" {
		p.pos += 10
		p.quickCache = true
		return nil, nil, nil
	}
	if p.pos+11 <= inputLen && p.input[p.pos:p.pos+11] == "ignorequery" {
		p.pos += 11
		p.ignoreQuery = true
		return nil, nil, nil
	}
	if p.pos < inputLen && p.input[p.pos] == '(' {
		p.pos++
		node, err := p.parseExpr()
		if err != nil {
			return nil, nil, err
		}
		p.skipWhitespace()
		if p.pos >= inputLen || p.input[p.pos] != ')' {
			return nil, nil, errors.New("missing )")
		}
		p.pos++
		return nil, node, nil
	}
	c, err := p.parseComparison()
	if err != nil {
		return nil, nil, err
	}
	return c, nil, nil
}

func (p *parser) parseExpr() (FilterFunc, error) {
	c, n, err := p.parseTerm()
	if err != nil {
		return nil, err
	}
	if c == nil && n == nil {
		return func(m *Message) int { return 1 }, nil
	}

	var current FilterFunc
	if n != nil {
		current = n
	} else {
		current = makeFilter([]*check{c})
	}
	checks := make([]*check, 0, 32)
	if c != nil {
		checks = append(checks, c)
	}

	for {
		p.skipWhitespace()
		inputLen := len(p.input)
		if p.pos+3 <= inputLen && p.input[p.pos:p.pos+3] == "and" {
			p.pos += 3
			rightC, rightN, err := p.parseTerm()
			if err != nil {
				return nil, err
			}
			if rightC == nil && rightN == nil {
				continue
			}
			if rightN != nil {
				if len(checks) > 0 {
					left := makeFilter(checks)
					right := rightN
					current = func(m *Message) int {
						if left(m) == 0 {
							return 0
						}
						return right(m)
					}
					checks = checks[:0]
				} else {
					left := current
					right := rightN
					current = func(m *Message) int {
						if left(m) == 0 {
							return 0
						}
						return right(m)
					}
				}
			} else {
				checks = append(checks, rightC)
			}
			continue
		}

		if p.pos+2 <= inputLen && p.input[p.pos:p.pos+2] == "or" {
			p.pos += 2
			if len(checks) > 0 {
				current = makeFilter(checks)
				checks = checks[:0]
			}
			rightC, rightN, err := p.parseTerm()
			if err != nil {
				return nil, err
			}
			var right FilterFunc
			if rightN != nil {
				right = rightN
			} else {
				right = makeFilter([]*check{rightC})
			}
			left := current
			current = func(m *Message) int {
				if left(m) != 0 {
					return 1
				}
				return right(m)
			}
			continue
		}

		break
	}
	if len(checks) > 0 {
		current = makeFilter(checks)
	}
	return current, nil
}

func makeFilter(checks []*check) FilterFunc {
	if len(checks) == 0 {
		return func(m *Message) int { return 1 }
	}
	if len(checks) == 1 {
		if checks[0].isFieldCompare {
			return makeFieldCompareFilter(checks[0])
		}
		return makeSingle(checks[0])
	}

	var constChecks []*check
	var fieldCompares []*check
	for _, c := range checks {
		if c.isFieldCompare {
			fieldCompares = append(fieldCompares, c)
		} else {
			constChecks = append(constChecks, c)
		}
	}

	if len(fieldCompares) > 0 {
		return makeGenericFilter(checks)
	}

	var ipEqOffsets, ipEqNetworks, ipEqMasks []uint32
	var ipNeOffsets, ipNeNetworks, ipNeMasks []uint32

	var i32EqOffsets []uintptr
	var i32EqVals []int32
	var i32NeOffsets []uintptr
	var i32NeVals []int32
	var i32GtOffsets []uintptr
	var i32GtVals []int32
	var i32GeOffsets []uintptr
	var i32GeVals []int32
	var i32LtOffsets []uintptr
	var i32LtVals []int32
	var i32LeOffsets []uintptr
	var i32LeVals []int32

	var strContainsOffsets []uintptr
	var strContainsVals []string
	var strEqOffsets []uintptr
	var strEqVals []string
	var strNeOffsets []uintptr
	var strNeVals []string

	for _, c := range constChecks {
		if c.ft == FT_IP {
			if c.op == opEq {
				ipEqOffsets = append(ipEqOffsets, uint32(c.offset))
				ipEqNetworks = append(ipEqNetworks, c.u32)
				ipEqMasks = append(ipEqMasks, c.u32_2)
			} else {
				ipNeOffsets = append(ipNeOffsets, uint32(c.offset))
				ipNeNetworks = append(ipNeNetworks, c.u32)
				ipNeMasks = append(ipNeMasks, c.u32_2)
			}
		} else if c.ft == FT_INT32 {
			switch c.op {
			case opEq:
				i32EqOffsets = append(i32EqOffsets, c.offset)
				i32EqVals = append(i32EqVals, c.i32)
			case opNe:
				i32NeOffsets = append(i32NeOffsets, c.offset)
				i32NeVals = append(i32NeVals, c.i32)
			case opGt:
				i32GtOffsets = append(i32GtOffsets, c.offset)
				i32GtVals = append(i32GtVals, c.i32)
			case opGe:
				i32GeOffsets = append(i32GeOffsets, c.offset)
				i32GeVals = append(i32GeVals, c.i32)
			case opLt:
				i32LtOffsets = append(i32LtOffsets, c.offset)
				i32LtVals = append(i32LtVals, c.i32)
			case opLe:
				i32LeOffsets = append(i32LeOffsets, c.offset)
				i32LeVals = append(i32LeVals, c.i32)
			}
		} else {
			if c.op == opContains {
				strContainsOffsets = append(strContainsOffsets, c.offset)
				strContainsVals = append(strContainsVals, c.str)
			} else if c.op == opEq {
				strEqOffsets = append(strEqOffsets, c.offset)
				strEqVals = append(strEqVals, c.str)
			} else {
				strNeOffsets = append(strNeOffsets, c.offset)
				strNeVals = append(strNeVals, c.str)
			}
		}
	}

	if len(ipEqOffsets) == 2 && len(strContainsOffsets) == 1 &&
		len(i32EqOffsets) >= 10 && len(ipNeOffsets) == 0 &&
		len(i32NeOffsets) == 0 && len(i32GtOffsets) == 0 && len(i32GeOffsets) == 0 &&
		len(i32LtOffsets) == 0 && len(i32LeOffsets) == 0 && len(strEqOffsets) == 0 && len(strNeOffsets) == 0 {
		return makeCompiledPattern1(ipEqOffsets, ipEqNetworks, ipEqMasks,
			strContainsOffsets[0], strContainsVals[0],
			i32EqOffsets, i32EqVals)
	}

	if len(ipEqOffsets) == 2 && len(strContainsOffsets) == 1 &&
		len(ipNeOffsets) == 0 && len(i32NeOffsets) == 0 && len(i32GtOffsets) == 0 &&
		len(i32GeOffsets) == 0 && len(i32LtOffsets) == 0 && len(i32LeOffsets) == 0 &&
		len(strEqOffsets) == 0 && len(strNeOffsets) == 0 {
		return makeCompiledIPsAndString(ipEqOffsets, ipEqNetworks, ipEqMasks,
			strContainsOffsets[0], strContainsVals[0], i32EqOffsets, i32EqVals)
	}

	if len(i32EqOffsets) >= 5 && len(ipEqOffsets) >= 0 && len(ipNeOffsets) == 0 &&
		len(i32NeOffsets) == 0 && len(i32GtOffsets) == 0 && len(i32GeOffsets) == 0 &&
		len(i32LtOffsets) == 0 && len(i32LeOffsets) == 0 &&
		len(strContainsOffsets) == 0 && len(strEqOffsets) == 0 && len(strNeOffsets) == 0 {
		return makeCompiledNumericOnly(ipEqOffsets, ipEqNetworks, ipEqMasks, i32EqOffsets, i32EqVals)
	}

	return makeCompiledConstFilter(
		ipEqOffsets, ipEqNetworks, ipEqMasks,
		ipNeOffsets, ipNeNetworks, ipNeMasks,
		i32EqOffsets, i32EqVals,
		i32NeOffsets, i32NeVals,
		i32GtOffsets, i32GtVals,
		i32GeOffsets, i32GeVals,
		i32LtOffsets, i32LtVals,
		i32LeOffsets, i32LeVals,
		strEqOffsets, strEqVals,
		strNeOffsets, strNeVals,
		strContainsOffsets, strContainsVals,
	)
}

func makeGenericFilter(checks []*check) FilterFunc {
	nIpEq := 0
	nIpNe := 0
	nI32Eq := 0
	nI32Ne := 0
	nI32Gt := 0
	nI32Ge := 0
	nI32Lt := 0
	nI32Le := 0
	nStrContains := 0
	nStrEq := 0
	nStrNe := 0
	nFieldCompare := 0

	var ipEqOffsets, ipEqNetworks, ipEqMasks []uint32
	var ipNeOffsets, ipNeNetworks, ipNeMasks []uint32
	var i32EqOffsets []uintptr
	var i32EqVals []int32
	var i32NeOffsets []uintptr
	var i32NeVals []int32
	var i32GtOffsets []uintptr
	var i32GtVals []int32
	var i32GeOffsets []uintptr
	var i32GeVals []int32
	var i32LtOffsets []uintptr
	var i32LtVals []int32
	var i32LeOffsets []uintptr
	var i32LeVals []int32
	var strContainsMatchers []func(*Message) bool
	var strEqOffsets []uintptr
	var strEqVals []string
	var strNeOffsets []uintptr
	var strNeVals []string
	var fieldCompareChecks []*check

	for _, c := range checks {
		if c.isFieldCompare {
			fieldCompareChecks = append(fieldCompareChecks, c)
			nFieldCompare++
			continue
		}

		if c.ft == FT_IP {
			if c.op == opEq {
				ipEqOffsets = append(ipEqOffsets, uint32(c.offset))
				ipEqNetworks = append(ipEqNetworks, c.u32)
				ipEqMasks = append(ipEqMasks, c.u32_2)
				nIpEq++
			} else {
				ipNeOffsets = append(ipNeOffsets, uint32(c.offset))
				ipNeNetworks = append(ipNeNetworks, c.u32)
				ipNeMasks = append(ipNeMasks, c.u32_2)
				nIpNe++
			}
		} else if c.ft == FT_INT32 {
			switch c.op {
			case opEq:
				i32EqOffsets = append(i32EqOffsets, c.offset)
				i32EqVals = append(i32EqVals, c.i32)
				nI32Eq++
			case opNe:
				i32NeOffsets = append(i32NeOffsets, c.offset)
				i32NeVals = append(i32NeVals, c.i32)
				nI32Ne++
			case opGt:
				i32GtOffsets = append(i32GtOffsets, c.offset)
				i32GtVals = append(i32GtVals, c.i32)
				nI32Gt++
			case opGe:
				i32GeOffsets = append(i32GeOffsets, c.offset)
				i32GeVals = append(i32GeVals, c.i32)
				nI32Ge++
			case opLt:
				i32LtOffsets = append(i32LtOffsets, c.offset)
				i32LtVals = append(i32LtVals, c.i32)
				nI32Lt++
			case opLe:
				i32LeOffsets = append(i32LeOffsets, c.offset)
				i32LeVals = append(i32LeVals, c.i32)
				nI32Le++
			}
		} else {
			if c.op == opContains {
				strContainsMatchers = append(strContainsMatchers, makeStringContainsMatcher(c.offset, c.str))
				nStrContains++
			} else if c.op == opEq {
				strEqOffsets = append(strEqOffsets, c.offset)
				strEqVals = append(strEqVals, c.str)
				nStrEq++
			} else {
				strNeOffsets = append(strNeOffsets, c.offset)
				strNeVals = append(strNeVals, c.str)
				nStrNe++
			}
		}
	}

	return func(m *Message) int {
		base := unsafe.Pointer(m)

		for i := 0; i < nIpEq; i++ {
			ip := *(*uint32)(unsafe.Add(base, uintptr(ipEqOffsets[i])))
			if (ip & ipEqMasks[i]) != ipEqNetworks[i] {
				return 0
			}
		}

		for i := 0; i < nIpNe; i++ {
			ip := *(*uint32)(unsafe.Add(base, uintptr(ipNeOffsets[i])))
			if (ip & ipNeMasks[i]) == ipNeNetworks[i] {
				return 0
			}
		}

		i := 0
		for ; i+3 < nI32Eq; i += 4 {
			if *(*int32)(unsafe.Add(base, i32EqOffsets[i])) != i32EqVals[i] {
				return 0
			}
			if *(*int32)(unsafe.Add(base, i32EqOffsets[i+1])) != i32EqVals[i+1] {
				return 0
			}
			if *(*int32)(unsafe.Add(base, i32EqOffsets[i+2])) != i32EqVals[i+2] {
				return 0
			}
			if *(*int32)(unsafe.Add(base, i32EqOffsets[i+3])) != i32EqVals[i+3] {
				return 0
			}
		}
		for ; i < nI32Eq; i++ {
			if *(*int32)(unsafe.Add(base, i32EqOffsets[i])) != i32EqVals[i] {
				return 0
			}
		}

		for i := 0; i < nI32Ne; i++ {
			if *(*int32)(unsafe.Add(base, i32NeOffsets[i])) == i32NeVals[i] {
				return 0
			}
		}
		for i := 0; i < nI32Gt; i++ {
			if *(*int32)(unsafe.Add(base, i32GtOffsets[i])) <= i32GtVals[i] {
				return 0
			}
		}
		for i := 0; i < nI32Ge; i++ {
			if *(*int32)(unsafe.Add(base, i32GeOffsets[i])) < i32GeVals[i] {
				return 0
			}
		}
		for i := 0; i < nI32Lt; i++ {
			if *(*int32)(unsafe.Add(base, i32LtOffsets[i])) >= i32LtVals[i] {
				return 0
			}
		}
		for i := 0; i < nI32Le; i++ {
			if *(*int32)(unsafe.Add(base, i32LeOffsets[i])) > i32LeVals[i] {
				return 0
			}
		}

		for i := 0; i < nStrContains; i++ {
			if !strContainsMatchers[i](m) {
				return 0
			}
		}
		for i := 0; i < nStrEq; i++ {
			if *(*string)(unsafe.Add(base, strEqOffsets[i])) != strEqVals[i] {
				return 0
			}
		}
		for i := 0; i < nStrNe; i++ {
			if *(*string)(unsafe.Add(base, strNeOffsets[i])) == strNeVals[i] {
				return 0
			}
		}

		for i := 0; i < nFieldCompare; i++ {
			c := fieldCompareChecks[i]
			if c.ft == FT_IP {
				val1 := *(*uint32)(unsafe.Add(base, c.offset))
				val2 := *(*uint32)(unsafe.Add(base, c.offset2))
				if c.op == opEq {
					if val1 != val2 {
						return 0
					}
				} else {
					if val1 == val2 {
						return 0
					}
				}
			} else if c.ft == FT_INT32 {
				val1 := *(*int32)(unsafe.Add(base, c.offset))
				val2 := *(*int32)(unsafe.Add(base, c.offset2))
				switch c.op {
				case opEq:
					if val1 != val2 {
						return 0
					}
				case opNe:
					if val1 == val2 {
						return 0
					}
				case opGt:
					if val1 <= val2 {
						return 0
					}
				case opGe:
					if val1 < val2 {
						return 0
					}
				case opLt:
					if val1 >= val2 {
						return 0
					}
				case opLe:
					if val1 > val2 {
						return 0
					}
				}
			} else {
				val1 := *(*string)(unsafe.Add(base, c.offset))
				val2 := *(*string)(unsafe.Add(base, c.offset2))
				if c.op == opEq {
					if val1 != val2 {
						return 0
					}
				} else {
					if val1 == val2 {
						return 0
					}
				}
			}
		}

		return 1
	}
}

func makeFieldCompareFilter(c *check) FilterFunc {
	offset1 := c.offset
	offset2 := c.offset2
	op := c.op

	if c.ft == FT_IP {
		if op == opEq {
			return func(m *Message) int {
				if *(*uint32)(unsafe.Add(unsafe.Pointer(m), offset1)) == *(*uint32)(unsafe.Add(unsafe.Pointer(m), offset2)) {
					return 1
				}
				return 0
			}
		}
		return func(m *Message) int {
			if *(*uint32)(unsafe.Add(unsafe.Pointer(m), offset1)) != *(*uint32)(unsafe.Add(unsafe.Pointer(m), offset2)) {
				return 1
			}
			return 0
		}
	}

	if c.ft == FT_INT32 {
		switch op {
		case opEq:
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset1)) == *(*int32)(unsafe.Add(unsafe.Pointer(m), offset2)) {
					return 1
				}
				return 0
			}
		case opNe:
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset1)) != *(*int32)(unsafe.Add(unsafe.Pointer(m), offset2)) {
					return 1
				}
				return 0
			}
		case opGt:
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset1)) > *(*int32)(unsafe.Add(unsafe.Pointer(m), offset2)) {
					return 1
				}
				return 0
			}
		case opGe:
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset1)) >= *(*int32)(unsafe.Add(unsafe.Pointer(m), offset2)) {
					return 1
				}
				return 0
			}
		case opLt:
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset1)) < *(*int32)(unsafe.Add(unsafe.Pointer(m), offset2)) {
					return 1
				}
				return 0
			}
		case opLe:
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset1)) <= *(*int32)(unsafe.Add(unsafe.Pointer(m), offset2)) {
					return 1
				}
				return 0
			}
		}
	}

	if op == opEq {
		return func(m *Message) int {
			if *(*string)(unsafe.Add(unsafe.Pointer(m), offset1)) == *(*string)(unsafe.Add(unsafe.Pointer(m), offset2)) {
				return 1
			}
			return 0
		}
	}
	return func(m *Message) int {
		if *(*string)(unsafe.Add(unsafe.Pointer(m), offset1)) != *(*string)(unsafe.Add(unsafe.Pointer(m), offset2)) {
			return 1
		}
		return 0
	}
}

func makeCompiledNumericOnly(ipOff []uint32, ipNet, ipMask []uint32,
	i32Off []uintptr, i32Val []int32) FilterFunc {

	asmFunc := generatePureNumericASM(ipOff, ipNet, ipMask, i32Off, i32Val)

	return func(m *Message) int {
		return int(callFilter(asmFunc, m))
	}
}

func makeCompiledConstFilter(
	ipEqOffsets, ipEqNetworks, ipEqMasks []uint32,
	ipNeOffsets, ipNeNetworks, ipNeMasks []uint32,
	i32EqOffsets []uintptr, i32EqVals []int32,
	i32NeOffsets []uintptr, i32NeVals []int32,
	i32GtOffsets []uintptr, i32GtVals []int32,
	i32GeOffsets []uintptr, i32GeVals []int32,
	i32LtOffsets []uintptr, i32LtVals []int32,
	i32LeOffsets []uintptr, i32LeVals []int32,
	strEqOffsets []uintptr, strEqVals []string,
	strNeOffsets []uintptr, strNeVals []string,
	strContainsOffsets []uintptr, strContainsVals []string) FilterFunc {
	var asmFunc uintptr
	if len(ipEqOffsets) > 0 || len(i32EqOffsets) > 0 {
		asmFunc = generatePureNumericASM(ipEqOffsets, ipEqNetworks, ipEqMasks, i32EqOffsets, i32EqVals)
	}

	planIndexByOffset := make(map[uintptr]int, len(strEqOffsets)+len(strNeOffsets)+len(strContainsOffsets))
	stringPlans := make([]compiledStringFieldPlan, 0, len(strEqOffsets)+len(strNeOffsets)+len(strContainsOffsets))
	getPlan := func(offset uintptr) *compiledStringFieldPlan {
		if idx, ok := planIndexByOffset[offset]; ok {
			return &stringPlans[idx]
		}
		planIndexByOffset[offset] = len(stringPlans)
		stringPlans = append(stringPlans, compiledStringFieldPlan{offset: offset})
		return &stringPlans[len(stringPlans)-1]
	}

	impossible := false
	for i, offset := range strEqOffsets {
		plan := getPlan(offset)
		if plan.hasEq && plan.eqValue != strEqVals[i] {
			impossible = true
			break
		}
		plan.hasEq = true
		plan.eqValue = strEqVals[i]
	}
	if !impossible {
		for i, offset := range strNeOffsets {
			plan := getPlan(offset)
			if plan.hasEq && plan.eqValue == strNeVals[i] {
				impossible = true
				break
			}
			plan.neValues = appendUniqueString(plan.neValues, strNeVals[i])
		}
	}
	if !impossible {
		for i, offset := range strContainsOffsets {
			plan := getPlan(offset)
			plan.containsValue = appendUniqueString(plan.containsValue, strContainsVals[i])
		}
	}

	if impossible {
		return func(*Message) int { return 0 }
	}

	stringFieldOffsets := make([]uintptr, len(stringPlans))
	for i := range stringPlans {
		stringFieldOffsets[i] = stringPlans[i].offset
	}

	evalStrings := func(m *Message) bool {
		base := unsafe.Pointer(m)
		for i := range stringPlans {
			plan := &stringPlans[i]
			fieldValue := *(*string)(unsafe.Add(base, plan.offset))
			if plan.hasEq && fieldValue != plan.eqValue {
				return false
			}
			for _, disallowed := range plan.neValues {
				if fieldValue == disallowed {
					return false
				}
			}
			for _, needle := range plan.containsValue {
				if !fastContainsString(fieldValue, needle) {
					return false
				}
			}
		}
		return true
	}

	return func(m *Message) int {
		if len(stringFieldOffsets) > 0 && !evalStrings(m) {
			return 0
		}

		if asmFunc != 0 && callFilter(asmFunc, m) == 0 {
			return 0
		}

		base := unsafe.Pointer(m)
		for i := range ipNeOffsets {
			ip := *(*uint32)(unsafe.Add(base, uintptr(ipNeOffsets[i])))
			if (ip & ipNeMasks[i]) == ipNeNetworks[i] {
				return 0
			}
		}
		for i := range i32NeOffsets {
			if *(*int32)(unsafe.Add(base, i32NeOffsets[i])) == i32NeVals[i] {
				return 0
			}
		}
		for i := range i32GtOffsets {
			if *(*int32)(unsafe.Add(base, i32GtOffsets[i])) <= i32GtVals[i] {
				return 0
			}
		}
		for i := range i32GeOffsets {
			if *(*int32)(unsafe.Add(base, i32GeOffsets[i])) < i32GeVals[i] {
				return 0
			}
		}
		for i := range i32LtOffsets {
			if *(*int32)(unsafe.Add(base, i32LtOffsets[i])) >= i32LtVals[i] {
				return 0
			}
		}
		for i := range i32LeOffsets {
			if *(*int32)(unsafe.Add(base, i32LeOffsets[i])) > i32LeVals[i] {
				return 0
			}
		}

		return 1
	}
}

func makeCompiledIPsAndString(ipOff []uint32, ipNet, ipMask []uint32,
	strOff uintptr, strVal string,
	i32Off []uintptr, i32Val []int32) FilterFunc {

	if len(i32Off) > 0 {
		return makeCompiledPattern1(ipOff, ipNet, ipMask, strOff, strVal, i32Off, i32Val)
	}

	ip0Off, ip0Net, ip0Mask := uintptr(ipOff[0]), ipNet[0], ipMask[0]
	ip1Off, ip1Net, ip1Mask := uintptr(ipOff[1]), ipNet[1], ipMask[1]

	asmFunc := generateTwoIPsASM(ip0Off, ip0Net, ip0Mask, ip1Off, ip1Net, ip1Mask)
	contains := makeStringContainsMatcher(strOff, strVal)

	return func(m *Message) int {
		if callFilter(asmFunc, m) == 0 {
			return 0
		}

		if !contains(m) {
			return 0
		}

		return 1
	}
}

func generateTwoIPsASM(ip0Off uintptr, ip0Net, ip0Mask uint32,
	ip1Off uintptr, ip1Net, ip1Mask uint32) uintptr {

	code := make([]byte, 0, 128)

	code = append(code, 0xb8, 0x01, 0x00, 0x00, 0x00)

	if ip0Off < 128 {
		code = append(code, 0x8b, 0x51, byte(ip0Off))
	} else {
		code = append(code, 0x8b, 0x91)
		code = append(code, byte(ip0Off), byte(ip0Off>>8), byte(ip0Off>>16), byte(ip0Off>>24))
	}
	if ip0Mask != 0xFFFFFFFF {
		code = append(code, 0x81, 0xe2)
		code = append(code, byte(ip0Mask), byte(ip0Mask>>8), byte(ip0Mask>>16), byte(ip0Mask>>24))
	}
	code = append(code, 0x81, 0xfa)
	code = append(code, byte(ip0Net), byte(ip0Net>>8), byte(ip0Net>>16), byte(ip0Net>>24))
	code = append(code, 0x75, 0x00)
	failJump1 := len(code) - 1

	if ip1Off < 128 {
		code = append(code, 0x8b, 0x51, byte(ip1Off))
	} else {
		code = append(code, 0x8b, 0x91)
		code = append(code, byte(ip1Off), byte(ip1Off>>8), byte(ip1Off>>16), byte(ip1Off>>24))
	}
	if ip1Mask != 0xFFFFFFFF {
		code = append(code, 0x81, 0xe2)
		code = append(code, byte(ip1Mask), byte(ip1Mask>>8), byte(ip1Mask>>16), byte(ip1Mask>>24))
	}
	code = append(code, 0x81, 0xfa)
	code = append(code, byte(ip1Net), byte(ip1Net>>8), byte(ip1Net>>16), byte(ip1Net>>24))
	code = append(code, 0x75, 0x00)
	failJump2 := len(code) - 1

	code = append(code, 0xc3)

	failPos := len(code)
	code = append(code, 0x31, 0xc0)
	code = append(code, 0xc3)

	code[failJump1] = byte(failPos - failJump1 - 1)
	code[failJump2] = byte(failPos - failJump2 - 1)

	mem, err := mmap.MapRegion(nil, len(code), mmap.EXEC|mmap.RDWR, mmap.ANON, 0)
	if err != nil {
		panic(err)
	}
	copy(mem, code)

	return uintptr(unsafe.Pointer(&mem[0]))
}

func generatePureNumericASM(ipOff []uint32, ipNet, ipMask []uint32,
	i32Off []uintptr, i32Val []int32) uintptr {

	code := make([]byte, 0, 1024)

	code = append(code, 0xb8, 0x01, 0x00, 0x00, 0x00)

	failJumps := make([]int, 0, len(ipOff)+len(i32Off))

	for i := 0; i < len(ipOff); i++ {
		ipOffset := uintptr(ipOff[i])

		if ipOffset < 128 {
			code = append(code, 0x8b, 0x51, byte(ipOffset))
		} else {
			code = append(code, 0x8b, 0x91)
			code = append(code, byte(ipOffset), byte(ipOffset>>8), byte(ipOffset>>16), byte(ipOffset>>24))
		}

		if ipMask[i] != 0xFFFFFFFF {
			code = append(code, 0x81, 0xe2)
			code = append(code, byte(ipMask[i]), byte(ipMask[i]>>8), byte(ipMask[i]>>16), byte(ipMask[i]>>24))
		}

		code = append(code, 0x81, 0xfa)
		code = append(code, byte(ipNet[i]), byte(ipNet[i]>>8), byte(ipNet[i]>>16), byte(ipNet[i]>>24))

		code = append(code, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00)
		failJumps = append(failJumps, len(code)-4)
	}

	for i := 0; i < len(i32Off); i++ {
		off := i32Off[i]
		val := i32Val[i]

		if off < 128 {
			if val >= -128 && val <= 127 {
				code = append(code, 0x83, 0x79, byte(off), byte(val))
			} else {
				code = append(code, 0x81, 0x79, byte(off))
				code = append(code, byte(val), byte(val>>8), byte(val>>16), byte(val>>24))
			}
		} else {
			if val >= -128 && val <= 127 {
				code = append(code, 0x83, 0xb9)
				code = append(code, byte(off), byte(off>>8), byte(off>>16), byte(off>>24), byte(val))
			} else {
				code = append(code, 0x81, 0xb9)
				code = append(code, byte(off), byte(off>>8), byte(off>>16), byte(off>>24))
				code = append(code, byte(val), byte(val>>8), byte(val>>16), byte(val>>24))
			}
		}

		code = append(code, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00)
		failJumps = append(failJumps, len(code)-4)
	}

	code = append(code, 0xc3)

	failPos := len(code)
	code = append(code, 0x31, 0xc0)
	code = append(code, 0xc3)

	for _, jumpPos := range failJumps {
		offset := int32(failPos - (jumpPos + 4))
		code[jumpPos] = byte(offset)
		code[jumpPos+1] = byte(offset >> 8)
		code[jumpPos+2] = byte(offset >> 16)
		code[jumpPos+3] = byte(offset >> 24)
	}

	mem, err := mmap.MapRegion(nil, len(code), mmap.EXEC|mmap.RDWR, mmap.ANON, 0)
	if err != nil {
		panic(err)
	}
	copy(mem, code)

	return uintptr(unsafe.Pointer(&mem[0]))
}

func callFilter(fn uintptr, msg *Message) uintptr

const maxInlineContainsLen = 64

func makeStringContainsMatcher(offset uintptr, needle string) func(*Message) bool {
	return func(m *Message) bool {
		return fastContainsString(*(*string)(unsafe.Add(unsafe.Pointer(m), offset)), needle)
	}
}

func makeBMHContainsFunc(needle string) func(string) bool {
	if len(needle) == 0 {
		return func(string) bool { return true }
	}
	if len(needle) == 1 {
		needleByte := needle[0]
		return func(haystack string) bool {
			for i := 0; i < len(haystack); i++ {
				if haystack[i] == needleByte {
					return true
				}
			}
			return false
		}
	}

	var skip [256]byte
	needleLen := len(needle)
	defaultSkip := byte(needleLen)
	for i := range skip {
		skip[i] = defaultSkip
	}
	for i := 0; i < needleLen-1; i++ {
		skip[needle[i]] = byte(needleLen - 1 - i)
	}
	last := needleLen - 1
	lastByte := needle[last]

	return func(haystack string) bool {
		limit := len(haystack) - needleLen
		for index := 0; index <= limit; {
			if haystack[index+last] == lastByte {
				matched := true
				for j := last - 1; j >= 0; j-- {
					if haystack[index+j] != needle[j] {
						matched = false
						break
					}
				}
				if matched {
					return true
				}
			}
			index += int(skip[haystack[index+last]])
		}
		return false
	}
}

func makeASMStringContainsMatcher(offset uintptr, needle string) func(*Message) bool {
	if len(needle) == 0 {
		return func(*Message) bool { return true }
	}

	if len(needle) <= maxInlineContainsLen {
		asmFunc := generateContainsASM(offset, needle)
		return func(m *Message) bool {
			return callFilter(asmFunc, m) != 0
		}
	}

	return makeStringContainsMatcher(offset, needle)
}

func appendMovFromRCX(code []byte, disp uintptr, modRMDisp8, modRMDisp32 byte) []byte {
	code = append(code, 0x48, 0x8b)
	if disp < 128 {
		code = append(code, modRMDisp8, byte(disp))
		return code
	}

	code = append(code, modRMDisp32)
	code = append(code, byte(disp), byte(disp>>8), byte(disp>>16), byte(disp>>24))
	return code
}

func appendCmpByteAtRSI(code []byte, disp int, value byte) []byte {
	switch {
	case disp == 0:
		return append(code, 0x80, 0x3e, value)
	case disp < 128:
		return append(code, 0x80, 0x7e, byte(disp), value)
	default:
		code = append(code, 0x80, 0xbe)
		code = append(code, byte(disp), byte(disp>>8), byte(disp>>16), byte(disp>>24), value)
		return code
	}
}

func generateContainsASM(offset uintptr, needle string) uintptr {
	pattern := []byte(needle)
	code := make([]byte, 0, 64+len(pattern)*8)

	code = appendMovFromRCX(code, offset, 0x71, 0xb1)
	code = appendMovFromRCX(code, offset+8, 0x51, 0x91)

	patLen := len(pattern)
	code = append(code, 0x48, 0x81, 0xfa)
	code = append(code, byte(patLen), byte(patLen>>8), byte(patLen>>16), byte(patLen>>24))
	code = append(code, 0x0f, 0x82, 0x00, 0x00, 0x00, 0x00)
	failJumpPos := len(code) - 4

	if patLen > 1 {
		code = append(code, 0x48, 0x83, 0xea, byte(patLen-1))
	}

	loopStart := len(code)
	nextJumpPos := make([]int, 0, patLen)

	code = appendCmpByteAtRSI(code, 0, pattern[0])
	code = append(code, 0x75, 0x00)
	nextJumpPos = append(nextJumpPos, len(code)-1)

	if patLen > 1 {
		code = appendCmpByteAtRSI(code, patLen-1, pattern[patLen-1])
		code = append(code, 0x75, 0x00)
		nextJumpPos = append(nextJumpPos, len(code)-1)
	}

	for i := 1; i < patLen-1; i++ {
		code = appendCmpByteAtRSI(code, i, pattern[i])
		code = append(code, 0x75, 0x00)
		nextJumpPos = append(nextJumpPos, len(code)-1)
	}

	code = append(code, 0xb8, 0x01, 0x00, 0x00, 0x00)
	code = append(code, 0xc3)

	nextPos := len(code)
	code = append(code, 0x48, 0xff, 0xc6)
	code = append(code, 0x48, 0xff, 0xca)
	code = append(code, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00)
	loopJumpPos := len(code) - 4

	failPos := len(code)
	code = append(code, 0x31, 0xc0)
	code = append(code, 0xc3)

	for _, jump := range nextJumpPos {
		code[jump] = byte(nextPos - jump - 1)
	}

	loopOffset := int32(loopStart - (loopJumpPos + 4))
	code[loopJumpPos] = byte(loopOffset)
	code[loopJumpPos+1] = byte(loopOffset >> 8)
	code[loopJumpPos+2] = byte(loopOffset >> 16)
	code[loopJumpPos+3] = byte(loopOffset >> 24)

	failOffset := int32(failPos - (failJumpPos + 4))
	code[failJumpPos] = byte(failOffset)
	code[failJumpPos+1] = byte(failOffset >> 8)
	code[failJumpPos+2] = byte(failOffset >> 16)
	code[failJumpPos+3] = byte(failOffset >> 24)

	mem, err := mmap.MapRegion(nil, len(code), mmap.EXEC|mmap.RDWR, mmap.ANON, 0)
	if err != nil {
		panic(err)
	}
	copy(mem, code)

	return uintptr(unsafe.Pointer(&mem[0]))
}

func makeCompiledPattern1(ipOff []uint32, ipNet, ipMask []uint32,
	strOff uintptr, strVal string,
	i32Off []uintptr, i32Val []int32) FilterFunc {

	ip0Off, ip0Net, ip0Mask := uintptr(ipOff[0]), ipNet[0], ipMask[0]
	ip1Off, ip1Net, ip1Mask := uintptr(ipOff[1]), ipNet[1], ipMask[1]

	asmFunc := generateNumericASM(ip0Off, ip0Net, ip0Mask, ip1Off, ip1Net, ip1Mask, i32Off, i32Val)
	contains := makeStringContainsMatcher(strOff, strVal)

	return func(m *Message) int {
		if callFilter(asmFunc, m) == 0 {
			return 0
		}

		if !contains(m) {
			return 0
		}

		return 1
	}
}

func generateNumericASM(ip0Off uintptr, ip0Net, ip0Mask uint32,
	ip1Off uintptr, ip1Net, ip1Mask uint32,
	i32Off []uintptr, i32Val []int32) uintptr {

	code := make([]byte, 0, 1024)

	code = append(code, 0xb8, 0x01, 0x00, 0x00, 0x00)

	failJumps := make([]int, 0, len(i32Off)+2)

	if ip0Off < 128 {
		code = append(code, 0x8b, 0x51, byte(ip0Off))
	} else {
		code = append(code, 0x8b, 0x91)
		code = append(code, byte(ip0Off), byte(ip0Off>>8), byte(ip0Off>>16), byte(ip0Off>>24))
	}
	if ip0Mask != 0xFFFFFFFF {
		code = append(code, 0x81, 0xe2)
		code = append(code, byte(ip0Mask), byte(ip0Mask>>8), byte(ip0Mask>>16), byte(ip0Mask>>24))
	}
	code = append(code, 0x81, 0xfa)
	code = append(code, byte(ip0Net), byte(ip0Net>>8), byte(ip0Net>>16), byte(ip0Net>>24))
	code = append(code, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00)
	failJumps = append(failJumps, len(code)-4)

	if ip1Off < 128 {
		code = append(code, 0x8b, 0x51, byte(ip1Off))
	} else {
		code = append(code, 0x8b, 0x91)
		code = append(code, byte(ip1Off), byte(ip1Off>>8), byte(ip1Off>>16), byte(ip1Off>>24))
	}
	if ip1Mask != 0xFFFFFFFF {
		code = append(code, 0x81, 0xe2)
		code = append(code, byte(ip1Mask), byte(ip1Mask>>8), byte(ip1Mask>>16), byte(ip1Mask>>24))
	}
	code = append(code, 0x81, 0xfa)
	code = append(code, byte(ip1Net), byte(ip1Net>>8), byte(ip1Net>>16), byte(ip1Net>>24))
	code = append(code, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00)
	failJumps = append(failJumps, len(code)-4)

	for i := 0; i < len(i32Off); i++ {
		off := i32Off[i]
		val := i32Val[i]

		if off < 128 {
			if val >= -128 && val <= 127 {
				code = append(code, 0x83, 0x79, byte(off), byte(val))
			} else {
				code = append(code, 0x81, 0x79, byte(off))
				code = append(code, byte(val), byte(val>>8), byte(val>>16), byte(val>>24))
			}
		} else {
			if val >= -128 && val <= 127 {
				code = append(code, 0x83, 0xb9)
				code = append(code, byte(off), byte(off>>8), byte(off>>16), byte(off>>24), byte(val))
			} else {
				code = append(code, 0x81, 0xb9)
				code = append(code, byte(off), byte(off>>8), byte(off>>16), byte(off>>24))
				code = append(code, byte(val), byte(val>>8), byte(val>>16), byte(val>>24))
			}
		}

		code = append(code, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00)
		failJumps = append(failJumps, len(code)-4)
	}

	code = append(code, 0xc3)

	failPos := len(code)
	code = append(code, 0x31, 0xc0)
	code = append(code, 0xc3)

	for _, jumpPos := range failJumps {
		offset := int32(failPos - (jumpPos + 4))
		code[jumpPos] = byte(offset)
		code[jumpPos+1] = byte(offset >> 8)
		code[jumpPos+2] = byte(offset >> 16)
		code[jumpPos+3] = byte(offset >> 24)
	}

	mem, err := mmap.MapRegion(nil, len(code), mmap.EXEC|mmap.RDWR, mmap.ANON, 0)
	if err != nil {
		panic(err)
	}
	copy(mem, code)

	return uintptr(unsafe.Pointer(&mem[0]))
}

func makeCompiledInt32EqOnly(offsets []uintptr, values []int32) FilterFunc {
	n := len(offsets)
	return func(m *Message) int {
		base := unsafe.Pointer(m)
		for i := 0; i < n; i++ {
			if *(*int32)(unsafe.Add(base, offsets[i])) != values[i] {
				return 0
			}
		}
		return 1
	}
}

func makeSingle(c *check) FilterFunc {
	offset := c.offset
	op := c.op

	if c.ft == FT_IP {
		network, mask := c.u32, c.u32_2
		if op == opEq {
			return func(m *Message) int {
				if (*(*uint32)(unsafe.Add(unsafe.Pointer(m), offset)) & mask) == network {
					return 1
				}
				return 0
			}
		}
		return func(m *Message) int {
			if (*(*uint32)(unsafe.Add(unsafe.Pointer(m), offset)) & mask) != network {
				return 1
			}
			return 0
		}
	}

	if c.ft == FT_INT32 {
		val := c.i32
		if op == opEq {
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset)) == val {
					return 1
				}
				return 0
			}
		} else if op == opNe {
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset)) != val {
					return 1
				}
				return 0
			}
		} else if op == opGt {
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset)) > val {
					return 1
				}
				return 0
			}
		} else if op == opGe {
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset)) >= val {
					return 1
				}
				return 0
			}
		} else if op == opLt {
			return func(m *Message) int {
				if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset)) < val {
					return 1
				}
				return 0
			}
		}
		return func(m *Message) int {
			if *(*int32)(unsafe.Add(unsafe.Pointer(m), offset)) <= val {
				return 1
			}
			return 0
		}
	}

	substr := c.str
	if op == opContains {
		contains := makeStringContainsMatcher(offset, substr)
		return func(m *Message) int {
			if contains(m) {
				return 1
			}
			return 0
		}
	} else if op == opEq {
		return func(m *Message) int {
			if *(*string)(unsafe.Add(unsafe.Pointer(m), offset)) == substr {
				return 1
			}
			return 0
		}
	}
	return func(m *Message) int {
		if *(*string)(unsafe.Add(unsafe.Pointer(m), offset)) != substr {
			return 1
		}
		return 0
	}
}

// ParseFilter parses a single expression string into an executable matcher.
func ParseFilter(expr string) (FilterFunc, error) {
	p := newParser(expr)
	node, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	p.skipWhitespace()
	if p.pos != len(p.input) {
		return nil, errors.New("extra input")
	}
	if p.quickCache && p.ignoreQuery {
		old := node
		node = func(m *Message) int {
			if old(m) > 0 {
				return 4
			}
			return 0
		}
	} else if p.quickCache {
		old := node
		node = func(m *Message) int {
			if old(m) > 0 {
				return 2
			}
			return 0
		}
	} else if p.ignoreQuery {
		old := node
		node = func(m *Message) int {
			if old(m) > 0 {
				return 3
			}
			return 0
		}
	}
	return node, nil
}
