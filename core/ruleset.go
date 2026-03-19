package core

import "unsafe"

type ruleSetAtomKey struct {
	op     byte
	ft     byte
	offset uintptr
	i32    int32
	u32    uint32
	u32_2  uint32
	str    string
}

type compiledRuleSetRule struct {
	required       [maxRuleSetFeatureWords]uint64
	requiredIPInt  [maxRuleSetFeatureWords]uint64
	requiredString [maxRuleSetFeatureWords]uint64
	quickCache     bool
	ignoreQuery    bool
}

type ruleSetIPAtom struct {
	network uint32
	mask    uint32
	word    int
	bit     uint64
}

type ruleSetInt32Atom struct {
	op    byte
	value int32
	word  int
	bit   uint64
}

type ruleSetStringAtom struct {
	op    byte
	value string
	word  int
	bit   uint64
}

type ruleSetIPField struct {
	offset uintptr
	eq     []ruleSetIPAtom
	ne     []ruleSetIPAtom
}

type ruleSetInt32Field struct {
	offset uintptr
	atoms  []ruleSetInt32Atom
}

type ruleSetStringField struct {
	offset uintptr
	atoms  []ruleSetStringAtom
}

type compiledRuleSetDirect struct {
	filter FilterFunc
	result int
}

type compiledRuleSetDispatchEntry struct {
	value  int32
	filter FilterFunc
	result int
}

// CompiledRuleSet stores the compiled form of a multi-rule matcher.
type CompiledRuleSet struct {
	atoms          []check
	compiled       []compiledRuleSetRule
	direct         []compiledRuleSetDirect
	fallback       []FilterFunc
	featureCount   int
	hasQuickCache  bool
	hasIgnoreQuery bool
	ipFields       []ruleSetIPField
	int32Fields    []ruleSetInt32Field
	stringFields   []ruleSetStringField
}

func parseSimpleRuleSetChecks(expr string) ([]*check, bool, bool, bool, error) {
	p := newParser(expr)
	checks := make([]*check, 0, 16)

	for {
		checkNode, nestedNode, err := p.parseTerm()
		if err != nil {
			return nil, false, false, false, err
		}
		if nestedNode != nil {
			return nil, false, false, false, nil
		}
		if checkNode != nil {
			if checkNode.isFieldCompare {
				return nil, false, false, false, nil
			}
			checks = append(checks, checkNode)
		}

		p.skipWhitespace()
		if p.pos == len(p.input) {
			break
		}

		if p.pos+3 <= len(p.input) && p.input[p.pos:p.pos+3] == "and" {
			p.pos += 3
			continue
		}
		if p.pos+2 <= len(p.input) && p.input[p.pos:p.pos+2] == "or" {
			return nil, false, false, false, nil
		}

		return nil, false, false, false, nil
	}

	return checks, p.quickCache, p.ignoreQuery, true, nil
}

func compileRuleSetResult(quickCache, ignoreQuery bool) int {
	switch {
	case quickCache && ignoreQuery:
		return 4
	case ignoreQuery:
		return 3
	case quickCache:
		return 2
	default:
		return 1
	}
}

func foldRuleSetResult(current int, next int) int {
	if next == 0 {
		return current
	}
	if current == 0 {
		return next
	}

	hasQuickCache := current == 2 || current == 4 || next == 2 || next == 4
	hasIgnoreQuery := current == 3 || current == 4 || next == 3 || next == 4
	return compileRuleSetResult(hasQuickCache, hasIgnoreQuery)
}

// CompileRuleset compiles a slice of rule expressions into a reusable ruleset.
func CompileRuleset(exprs []string) (*CompiledRuleSet, error) {
	ruleSet := &CompiledRuleSet{}
	atomIndex := make(map[ruleSetAtomKey]int)
	compiledSeen := make(map[compiledRuleSetRule]struct{})

	for _, expr := range exprs {
		checks, quickCache, ignoreQuery, simple, err := parseSimpleRuleSetChecks(expr)
		if err != nil {
			return nil, err
		}
		if !simple {
			fallback, err := ParseFilter(expr)
			if err != nil {
				return nil, err
			}
			ruleSet.fallback = append(ruleSet.fallback, fallback)
			ruleSet.hasQuickCache = true
			ruleSet.hasIgnoreQuery = true
			continue
		}

		compiledRule := compiledRuleSetRule{quickCache: quickCache, ignoreQuery: ignoreQuery}
		for _, c := range checks {
			key := ruleSetAtomKey{
				op:     c.op,
				ft:     c.ft,
				offset: c.offset,
				i32:    c.i32,
				u32:    c.u32,
				u32_2:  c.u32_2,
				str:    c.str,
			}
			idx, ok := atomIndex[key]
			if !ok {
				idx = len(ruleSet.atoms)
				if idx >= maxRuleSetFeatureWords*64 {
					fallback, err := ParseFilter(expr)
					if err != nil {
						return nil, err
					}
					ruleSet.fallback = append(ruleSet.fallback, fallback)
					ruleSet.hasQuickCache = true
					ruleSet.hasIgnoreQuery = true
					compiledRule.required = [maxRuleSetFeatureWords]uint64{}
					break
				}
				atomIndex[key] = idx
				ruleSet.atoms = append(ruleSet.atoms, *c)
			}

			compiledRule.required[idx/64] |= uint64(1) << (idx % 64)
			if c.ft == FT_STRING {
				compiledRule.requiredString[idx/64] |= uint64(1) << (idx % 64)
			} else {
				compiledRule.requiredIPInt[idx/64] |= uint64(1) << (idx % 64)
			}
		}

		if compiledRule.required != [maxRuleSetFeatureWords]uint64{} || len(checks) == 0 {
			if _, exists := compiledSeen[compiledRule]; !exists {
				compiledSeen[compiledRule] = struct{}{}
				ruleSet.compiled = append(ruleSet.compiled, compiledRule)
				ruleSet.direct = append(ruleSet.direct, compiledRuleSetDirect{
					filter: makeFilter(checks),
					result: compileRuleSetResult(quickCache, ignoreQuery),
				})
			}
			if quickCache {
				ruleSet.hasQuickCache = true
			}
			if ignoreQuery {
				ruleSet.hasIgnoreQuery = true
			}
		}
	}

	ruleSet.featureCount = len(ruleSet.atoms)

	ipFieldIndex := make(map[uintptr]int)
	intFieldIndex := make(map[uintptr]int)
	stringFieldIndex := make(map[uintptr]int)
	for atomIndex := range ruleSet.atoms {
		atom := &ruleSet.atoms[atomIndex]
		word := atomIndex / 64
		bit := uint64(1) << (atomIndex % 64)

		switch atom.ft {
		case FT_IP:
			idx, ok := ipFieldIndex[atom.offset]
			if !ok {
				idx = len(ruleSet.ipFields)
				ipFieldIndex[atom.offset] = idx
				ruleSet.ipFields = append(ruleSet.ipFields, ruleSetIPField{offset: atom.offset})
			}
			compiledAtom := ruleSetIPAtom{network: atom.u32, mask: atom.u32_2, word: word, bit: bit}
			if atom.op == opEq {
				ruleSet.ipFields[idx].eq = append(ruleSet.ipFields[idx].eq, compiledAtom)
			} else {
				ruleSet.ipFields[idx].ne = append(ruleSet.ipFields[idx].ne, compiledAtom)
			}
		case FT_INT32:
			idx, ok := intFieldIndex[atom.offset]
			if !ok {
				idx = len(ruleSet.int32Fields)
				intFieldIndex[atom.offset] = idx
				ruleSet.int32Fields = append(ruleSet.int32Fields, ruleSetInt32Field{offset: atom.offset})
			}
			ruleSet.int32Fields[idx].atoms = append(ruleSet.int32Fields[idx].atoms, ruleSetInt32Atom{op: atom.op, value: atom.i32, word: word, bit: bit})
		default:
			idx, ok := stringFieldIndex[atom.offset]
			if !ok {
				idx = len(ruleSet.stringFields)
				stringFieldIndex[atom.offset] = idx
				ruleSet.stringFields = append(ruleSet.stringFields, ruleSetStringField{offset: atom.offset})
			}
			ruleSet.stringFields[idx].atoms = append(ruleSet.stringFields[idx].atoms, ruleSetStringAtom{op: atom.op, value: atom.str, word: word, bit: bit})
		}
	}

	return ruleSet, nil
}

// CompileRules compiles a slice of rule expressions into a single matcher.
func CompileRules(exprs []string) (FilterFunc, error) {
	if filter, ok, err := tryCompileRuleSetInt32Dispatcher(exprs); err != nil {
		return nil, err
	} else if ok {
		return filter, nil
	}

	ruleSet, err := CompileRuleset(exprs)
	if err != nil {
		return nil, err
	}
	if len(ruleSet.direct) == 1 && len(ruleSet.fallback) == 0 {
		direct := ruleSet.direct[0]
		return func(message *Message) int {
			if direct.filter(message) == 0 {
				return 0
			}
			return direct.result
		}, nil
	}
	return ruleSet.Match, nil
}

func tryCompileRuleSetInt32Dispatcher(exprs []string) (FilterFunc, bool, error) {
	if len(exprs) < 2 {
		return nil, false, nil
	}

	type directRule struct {
		direct   compiledRuleSetDirect
		int32Eqs map[uintptr]int32
	}

	rules := make([]directRule, 0, len(exprs))
	commonOffsets := make(map[uintptr]struct{})

	for exprIndex, expr := range exprs {
		checks, quickCache, ignoreQuery, simple, err := parseSimpleRuleSetChecks(expr)
		if err != nil {
			return nil, false, err
		}
		if !simple {
			return nil, false, nil
		}

		int32Eqs := make(map[uintptr]int32)
		for _, c := range checks {
			if c.isFieldCompare || c.ft != FT_INT32 || c.op != opEq {
				continue
			}
			int32Eqs[c.offset] = c.i32
		}
		if len(int32Eqs) == 0 {
			return nil, false, nil
		}

		if exprIndex == 0 {
			for offset := range int32Eqs {
				commonOffsets[offset] = struct{}{}
			}
		} else {
			for offset := range commonOffsets {
				if _, ok := int32Eqs[offset]; !ok {
					delete(commonOffsets, offset)
				}
			}
			if len(commonOffsets) == 0 {
				return nil, false, nil
			}
		}

		rules = append(rules, directRule{
			direct: compiledRuleSetDirect{
				filter: makeFilter(checks),
				result: compileRuleSetResult(quickCache, ignoreQuery),
			},
			int32Eqs: int32Eqs,
		})
	}

	var bestOffset uintptr
	bestDistinct := -1
	for offset := range commonOffsets {
		seenValues := make(map[int32]struct{}, len(rules))
		unique := true
		for _, rule := range rules {
			value := rule.int32Eqs[offset]
			if _, exists := seenValues[value]; exists {
				unique = false
				break
			}
			seenValues[value] = struct{}{}
		}
		if unique && len(seenValues) > bestDistinct {
			bestOffset = offset
			bestDistinct = len(seenValues)
		}
	}
	if bestDistinct < 2 {
		return nil, false, nil
	}

	dispatch := make(map[int32]compiledRuleSetDirect, len(rules))
	for _, rule := range rules {
		value := rule.int32Eqs[bestOffset]
		dispatch[value] = rule.direct
	}

	return func(message *Message) int {
		value := *(*int32)(unsafe.Add(unsafe.Pointer(message), bestOffset))
		direct, ok := dispatch[value]
		if !ok {
			return 0
		}
		if direct.filter(message) == 0 {
			return 0
		}
		return direct.result
	}, true, nil
}

// Match evaluates a message against the compiled ruleset.
func (ruleSet *CompiledRuleSet) Match(message *Message) int {
	var featureBits [maxRuleSetFeatureWords]uint64
	var neededStringBits [maxRuleSetFeatureWords]uint64
	base := unsafe.Pointer(message)

	for i := range ruleSet.ipFields {
		field := &ruleSet.ipFields[i]
		value := *(*uint32)(unsafe.Add(base, field.offset))
		for j := range field.eq {
			atom := &field.eq[j]
			if (value & atom.mask) == atom.network {
				featureBits[atom.word] |= atom.bit
			}
		}
		for j := range field.ne {
			atom := &field.ne[j]
			if (value & atom.mask) != atom.network {
				featureBits[atom.word] |= atom.bit
			}
		}
	}

	for i := range ruleSet.int32Fields {
		field := &ruleSet.int32Fields[i]
		value := *(*int32)(unsafe.Add(base, field.offset))
		for j := range field.atoms {
			atom := &field.atoms[j]
			matched := false
			switch atom.op {
			case opEq:
				matched = value == atom.value
			case opNe:
				matched = value != atom.value
			case opGt:
				matched = value > atom.value
			case opGe:
				matched = value >= atom.value
			case opLt:
				matched = value < atom.value
			default:
				matched = value <= atom.value
			}
			if matched {
				featureBits[atom.word] |= atom.bit
			}
		}
	}

	hasCompiledCandidate := false
	for i := range ruleSet.compiled {
		rule := &ruleSet.compiled[i]
		matched := true
		for word := 0; word < maxRuleSetFeatureWords; word++ {
			if featureBits[word]&rule.requiredIPInt[word] != rule.requiredIPInt[word] {
				matched = false
				break
			}
		}
		if matched {
			hasCompiledCandidate = true
			for word := 0; word < maxRuleSetFeatureWords; word++ {
				neededStringBits[word] |= rule.requiredString[word]
			}
		}
	}

	for i := range ruleSet.stringFields {
		field := &ruleSet.stringFields[i]
		value := *(*string)(unsafe.Add(base, field.offset))
		for j := range field.atoms {
			atom := &field.atoms[j]
			if neededStringBits[atom.word]&atom.bit == 0 {
				continue
			}
			matched := false
			switch atom.op {
			case opEq:
				matched = value == atom.value
			case opNe:
				matched = value != atom.value
			default:
				matched = fastContainsString(value, atom.value)
			}
			if matched {
				featureBits[atom.word] |= atom.bit
			}
		}
	}
	result := 0
	if !hasCompiledCandidate && len(ruleSet.fallback) == 0 {
		return 0
	}

	for i := range ruleSet.compiled {
		rule := &ruleSet.compiled[i]
		matched := true
		for word := 0; word < maxRuleSetFeatureWords; word++ {
			if featureBits[word]&rule.required[word] != rule.required[word] {
				matched = false
				break
			}
		}
		if matched {
			result = foldRuleSetResult(result, compileRuleSetResult(rule.quickCache, rule.ignoreQuery))
			if result == 4 || (result == 1 && !ruleSet.hasQuickCache && !ruleSet.hasIgnoreQuery) || (result == 2 && !ruleSet.hasIgnoreQuery) || (result == 3 && !ruleSet.hasQuickCache) {
				return result
			}
		}
	}

	for i := range ruleSet.fallback {
		result = foldRuleSetResult(result, ruleSet.fallback[i](message))
	}

	return result
}
