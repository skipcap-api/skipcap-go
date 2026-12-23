package skipcap

import (
	"fmt"
	"strconv"
	"strings"
)

// yamlNode is a node of the small YAML subset the OpenAPI file uses: block
// and flow mappings and sequences, plain and quoted scalars, block scalars.
// It keeps the contract test free of dependencies.
type yamlNode struct {
	scalar string
	fields map[string]*yamlNode
	items  []*yamlNode
}

// get follows keys of mappings; a missing key gives nil.
func (n *yamlNode) get(keys ...string) *yamlNode {
	for _, key := range keys {
		if n == nil {
			return nil
		}
		n = n.fields[key]
	}
	return n
}

func (n *yamlNode) has(key string) bool { return n.get(key) != nil }

type yamlLine struct {
	indent int
	text   string
}

func parseYAML(source string) (*yamlNode, error) {
	var lines []yamlLine
	for _, raw := range strings.Split(source, "\n") {
		text := strings.TrimRight(raw, " \r")
		trimmed := strings.TrimLeft(text, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, yamlLine{indent: len(text) - len(trimmed), text: trimmed})
	}
	p := &yamlParser{lines: lines}
	node, err := p.block(0)
	if err == nil && p.i < len(lines) {
		err = fmt.Errorf("line %q: unexpected indent", lines[p.i].text)
	}
	return node, err
}

type yamlParser struct {
	lines []yamlLine
	i     int
}

func (p *yamlParser) block(indent int) (*yamlNode, error) {
	if p.i < len(p.lines) && strings.HasPrefix(p.lines[p.i].text, "-") {
		return p.sequence(indent)
	}
	return p.mapping(indent)
}

func (p *yamlParser) sequence(indent int) (*yamlNode, error) {
	node := &yamlNode{}
	for p.i < len(p.lines) && p.lines[p.i].indent == indent && strings.HasPrefix(p.lines[p.i].text, "-") {
		content := strings.TrimLeft(strings.TrimPrefix(p.lines[p.i].text, "-"), " ")
		var item *yamlNode
		var err error
		switch {
		case content == "":
			p.i++
			item, err = p.block(p.lines[p.i].indent)
		case strings.HasPrefix(content, "{") || strings.HasPrefix(content, "[") || splitKey(content) < 0:
			p.i++
			item, err = parseFlow(content)
		default:
			// "- key: value" starts a mapping indented past the dash.
			p.lines[p.i] = yamlLine{indent: indent + 2, text: content}
			item, err = p.mapping(indent + 2)
		}
		if err != nil {
			return nil, err
		}
		node.items = append(node.items, item)
	}
	return node, nil
}

func (p *yamlParser) mapping(indent int) (*yamlNode, error) {
	node := &yamlNode{fields: map[string]*yamlNode{}}
	for p.i < len(p.lines) && p.lines[p.i].indent == indent {
		text := p.lines[p.i].text
		at := splitKey(text)
		if at < 0 {
			return nil, fmt.Errorf("line %q: no key", text)
		}
		key := unquote(text[:at])
		value := strings.TrimSpace(text[at+1:])
		p.i++
		var child *yamlNode
		var err error
		switch {
		case value == "":
			if p.i < len(p.lines) && p.lines[p.i].indent > indent {
				child, err = p.block(p.lines[p.i].indent)
			} else {
				child = &yamlNode{}
			}
		case strings.HasPrefix(value, "|") || strings.HasPrefix(value, ">"):
			p.skipDeeper(indent)
			child = &yamlNode{scalar: "(block)"}
		default:
			child, err = parseFlow(value)
			p.skipDeeper(indent) // continuation lines of a plain scalar
		}
		if err != nil {
			return nil, err
		}
		node.fields[key] = child
	}
	return node, nil
}

func (p *yamlParser) skipDeeper(indent int) {
	for p.i < len(p.lines) && p.lines[p.i].indent > indent {
		p.i++
	}
}

// splitKey returns the index of the colon after the key, or -1.
func splitKey(text string) int {
	start := 0
	if text != "" && (text[0] == '"' || text[0] == '\'') {
		end := strings.IndexByte(text[1:], text[0])
		if end < 0 {
			return -1
		}
		start = end + 2
	}
	for i := start; i < len(text); i++ {
		if text[i] == ':' && (i+1 == len(text) || text[i+1] == ' ') {
			return i
		}
		if i == start && (text[i] == '{' || text[i] == '[') {
			return -1
		}
	}
	return -1
}

func unquote(text string) string {
	text = strings.TrimSpace(text)
	if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' {
		if value, err := strconv.Unquote(text); err == nil {
			return value
		}
		return text[1 : len(text)-1]
	}
	if len(text) >= 2 && text[0] == '\'' && text[len(text)-1] == '\'' {
		return strings.ReplaceAll(text[1:len(text)-1], "''", "'")
	}
	return text
}

func parseFlow(text string) (*yamlNode, error) {
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		return &yamlNode{scalar: unquote(text)}, nil
	}
	f := &flowParser{s: text}
	node, err := f.value()
	if err == nil && strings.TrimSpace(f.s[f.i:]) != "" {
		err = fmt.Errorf("flow %q: trailing text", text)
	}
	return node, err
}

type flowParser struct {
	s string
	i int
}

func (f *flowParser) skipSpace() {
	for f.i < len(f.s) && f.s[f.i] == ' ' {
		f.i++
	}
}

func (f *flowParser) value() (*yamlNode, error) {
	f.skipSpace()
	if f.i >= len(f.s) {
		return &yamlNode{}, nil
	}
	switch f.s[f.i] {
	case '{':
		return f.collection('}', true)
	case '[':
		return f.collection(']', false)
	}
	return &yamlNode{scalar: unquote(f.scalar(",]}"))}, nil
}

func (f *flowParser) collection(closer byte, mapping bool) (*yamlNode, error) {
	node := &yamlNode{}
	if mapping {
		node.fields = map[string]*yamlNode{}
	}
	f.i++
	for {
		f.skipSpace()
		if f.i >= len(f.s) {
			return nil, fmt.Errorf("flow %q: not closed", f.s)
		}
		if f.s[f.i] == closer {
			f.i++
			return node, nil
		}
		if mapping {
			key := unquote(f.scalar(":"))
			if f.i >= len(f.s) {
				return nil, fmt.Errorf("flow %q: no value", f.s)
			}
			f.i++
			value, err := f.value()
			if err != nil {
				return nil, err
			}
			node.fields[key] = value
		} else {
			value, err := f.value()
			if err != nil {
				return nil, err
			}
			node.items = append(node.items, value)
		}
		f.skipSpace()
		if f.i < len(f.s) && f.s[f.i] == ',' {
			f.i++
		}
	}
}

// scalar reads a quoted scalar, or a plain one up to one of stops.
func (f *flowParser) scalar(stops string) string {
	start := f.i
	if quote := f.s[f.i]; quote == '"' || quote == '\'' {
		for f.i++; f.i < len(f.s); f.i++ {
			if f.s[f.i] == '\\' && quote == '"' {
				f.i++
				continue
			}
			if f.s[f.i] == quote {
				if quote == '\'' && f.i+1 < len(f.s) && f.s[f.i+1] == '\'' {
					f.i++
					continue
				}
				f.i++
				break
			}
		}
		return f.s[start:f.i]
	}
	for f.i < len(f.s) && !strings.ContainsRune(stops, rune(f.s[f.i])) {
		f.i++
	}
	return f.s[start:f.i]
}
