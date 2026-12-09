package iac

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file reads Terraform's native syntax (HCL) far enough to check it:
// blocks, attributes and literal values. Anything only known when Terraform
// runs, such as a function call or a calculation, is kept as unknown, and
// rules never report an unknown value. References (var.name,
// aws_s3_bucket.logs.id) are kept by name so variables and locals can be
// filled in and resources matched up.

// hclRef is a reference, such as var.name or aws_s3_bucket.logs.id.
type hclRef struct{ Path string }

// hclUnknown is a value only known when Terraform runs. Text is its source,
// such as a template string's text, kept so policies written as heredocs with
// ${...} in them can still be read.
type hclUnknown struct{ Text string }

// hclBlock is a block, such as resource "aws_s3_bucket" "logs" { ... }.
type hclBlock struct {
	Type          string
	Labels        []string
	Attributes    map[string]any
	Blocks        []*hclBlock
	Line, EndLine int
}

// hclComment is a comment and the line it starts on.
type hclComment struct {
	Line int
	Text string
}

// lineKey holds a block's line in the maps rules read.
const lineKey = "\x00line"

type hclParser struct {
	src      string
	pos      int
	line     int
	comments []hclComment
	depth    int
}

type hclError struct {
	line int
	msg  string
}

func (e hclError) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

// parseHCL reads a file's top-level body.
func parseHCL(src string) (body *hclBlock, comments []hclComment, err error) {
	p := &hclParser{src: src, line: 1}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(hclError)
			if !ok {
				panic(r)
			}
			err = e
		}
	}()
	body = &hclBlock{Line: 1}
	p.parseBody(body, false)
	body.EndLine = p.line
	return body, p.comments, nil
}

func (p *hclParser) fail(format string, args ...any) {
	panic(hclError{line: p.line, msg: fmt.Sprintf(format, args...)})
}

func (p *hclParser) eof() bool { return p.pos >= len(p.src) }

func (p *hclParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.src[p.pos]
}

func (p *hclParser) peekAt(offset int) byte {
	if p.pos+offset >= len(p.src) {
		return 0
	}
	return p.src[p.pos+offset]
}

func (p *hclParser) advance() byte {
	c := p.src[p.pos]
	p.pos++
	if c == '\n' {
		p.line++
	}
	return c
}

// skip passes spaces and comments, and newlines too when newlines is set.
func (p *hclParser) skip(newlines bool) {
	for !p.eof() {
		c := p.peek()
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			p.pos++
		case c == '\n':
			if !newlines {
				return
			}
			p.advance()
		case c == '#' || (c == '/' && p.peekAt(1) == '/'):
			start, line := p.pos, p.line
			for !p.eof() && p.peek() != '\n' {
				p.pos++
			}
			p.comments = append(p.comments, hclComment{Line: line, Text: p.src[start:p.pos]})
		case c == '/' && p.peekAt(1) == '*':
			start, line := p.pos, p.line
			end := strings.Index(p.src[p.pos+2:], "*/")
			if end < 0 {
				p.fail("a /* comment isn't closed")
			}
			for p.pos < start+2+end+2 {
				p.advance()
			}
			p.comments = append(p.comments, hclComment{Line: line, Text: p.src[start:p.pos]})
		default:
			return
		}
	}
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || c == '-' || (c >= '0' && c <= '9')
}

func (p *hclParser) ident() string {
	start := p.pos
	if p.eof() || !isIdentStart(p.peek()) {
		p.fail("expected a name, found %q", string(p.peek()))
	}
	for !p.eof() && isIdentPart(p.peek()) {
		p.pos++
	}
	return p.src[start:p.pos]
}

// parseBody reads attributes and blocks up to the end of the input or, in a
// block, its closing brace.
func (p *hclParser) parseBody(block *hclBlock, inBlock bool) {
	block.Attributes = map[string]any{}
	p.depth++
	if p.depth > 64 {
		p.fail("blocks nested too deeply")
	}
	defer func() { p.depth-- }()
	for {
		p.skip(true)
		if p.eof() {
			if inBlock {
				p.fail("a block isn't closed")
			}
			return
		}
		if p.peek() == '}' {
			if !inBlock {
				p.fail("unexpected }")
			}
			return
		}
		line := p.line
		name := p.ident()
		p.skip(false)
		if p.peek() == '=' && p.peekAt(1) != '=' {
			p.pos++
			block.Attributes[name] = p.parseExpression(false)
			p.skip(false)
			if !p.eof() && p.peek() != '\n' && p.peek() != '}' {
				p.fail("unexpected %q after %s", string(p.peek()), name)
			}
			continue
		}
		child := &hclBlock{Type: name, Line: line}
		for {
			p.skip(false)
			if p.peek() == '"' {
				label := p.parseQuoted()
				text, _ := label.(string)
				child.Labels = append(child.Labels, text)
			} else if isIdentStart(p.peek()) {
				child.Labels = append(child.Labels, p.ident())
			} else {
				break
			}
		}
		if p.peek() != '{' {
			p.fail("expected { after %s", name)
		}
		p.pos++
		p.parseBody(child, true)
		child.EndLine = p.line
		p.pos++ // }
		block.Blocks = append(block.Blocks, child)
	}
}

var binaryOperators = []string{"==", "!=", "<=", ">=", "&&", "||", "<", ">", "+", "-", "*", "/", "%"}

// parseExpression reads one expression. newlines says whether newlines may
// sit between its parts, as inside brackets and parentheses.
func (p *hclParser) parseExpression(newlines bool) any {
	start := p.pos
	p.skip(newlines)
	value := p.parseOperand(newlines)
	combined := false
	for {
		p.skip(newlines)
		if p.peek() == '?' {
			p.pos++
			p.parseExpression(newlines)
			p.skip(newlines)
			if p.peek() != ':' {
				p.fail("expected : in a conditional")
			}
			p.pos++
			p.parseExpression(newlines)
			combined = true
			continue
		}
		operator := ""
		for _, candidate := range binaryOperators {
			if strings.HasPrefix(p.src[p.pos:], candidate) {
				operator = candidate
				break
			}
		}
		if operator == "" {
			break
		}
		p.pos += len(operator)
		p.skip(newlines)
		p.parseOperand(newlines)
		combined = true
	}
	if combined {
		return hclUnknown{Text: strings.TrimSpace(p.src[start:p.pos])}
	}
	return value
}

func (p *hclParser) parseOperand(newlines bool) any {
	p.depth++
	if p.depth > 200 {
		p.fail("values nested too deeply")
	}
	defer func() { p.depth-- }()
	p.skip(newlines)
	if p.eof() {
		p.fail("expected a value")
	}
	start := p.pos
	var value any
	c := p.peek()
	switch {
	case c == '-' || c == '!':
		p.pos++
		operand := p.parseOperand(newlines)
		if n, ok := operand.(float64); ok && c == '-' {
			return -n
		}
		return hclUnknown{Text: p.src[start:p.pos]}
	case c == '"':
		value = p.parseQuoted()
	case c == '<' && p.peekAt(1) == '<':
		value = p.parseHeredoc()
	case c >= '0' && c <= '9':
		value = p.parseNumber()
	case c == '[':
		value = p.parseTuple()
	case c == '{':
		value = p.parseObject()
	case c == '(':
		p.pos++
		inner := p.parseExpression(true)
		p.skip(true)
		if p.peek() != ')' {
			p.fail("expected )")
		}
		p.pos++
		value = inner
	case isIdentStart(c):
		name := p.ident()
		switch name {
		case "true":
			value = true
		case "false":
			value = false
		case "null":
			value = nil
		default:
			for p.peek() == ':' && p.peekAt(1) == ':' { // provider::aws::name()
				p.pos += 2
				name += "::" + p.ident()
			}
			if p.peek() == '(' {
				value = p.parseCall(name, start)
			} else {
				value = hclRef{Path: name}
			}
		}
	default:
		p.fail("unexpected %q", string(c))
	}
	// Attribute access, indexes and splats.
	traversed := false
	for {
		if p.peek() == '.' && p.peekAt(1) == '*' {
			p.pos += 2
			traversed = true
		} else if p.peek() == '.' && (isIdentStart(p.peekAt(1)) || (p.peekAt(1) >= '0' && p.peekAt(1) <= '9')) {
			p.pos++
			for !p.eof() && (isIdentPart(p.peek()) || (p.peek() >= '0' && p.peek() <= '9')) {
				p.pos++
			}
			traversed = true
		} else if p.peek() == '[' {
			p.pos++
			p.skip(true)
			if p.peek() == '*' {
				p.pos++
			} else {
				p.parseExpression(true)
			}
			p.skip(true)
			if p.peek() != ']' {
				p.fail("expected ]")
			}
			p.pos++
			traversed = true
		} else {
			break
		}
	}
	if traversed {
		if _, ok := value.(hclRef); ok {
			return hclRef{Path: p.src[start:p.pos]}
		}
		return hclUnknown{Text: p.src[start:p.pos]}
	}
	return value
}

func (p *hclParser) parseNumber() any {
	start := p.pos
	for !p.eof() {
		c := p.peek()
		if (c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' ||
			((c == '+' || c == '-') && (p.src[p.pos-1] == 'e' || p.src[p.pos-1] == 'E')) {
			p.pos++
			continue
		}
		break
	}
	n, err := strconv.ParseFloat(p.src[start:p.pos], 64)
	if err != nil {
		p.fail("bad number %q", p.src[start:p.pos])
	}
	return n
}

// parseCall reads a function call. jsonencode and a few others that only
// pass their argument on keep it known; the rest are unknown.
func (p *hclParser) parseCall(name string, start int) any {
	p.pos++ // (
	var arguments []any
	for {
		p.skip(true)
		if p.peek() == ')' {
			p.pos++
			break
		}
		arguments = append(arguments, p.parseExpression(true))
		p.skip(true)
		if strings.HasPrefix(p.src[p.pos:], "...") {
			p.pos += 3
			p.skip(true)
		}
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() != ')' {
			p.fail("expected , or ) in a call to %s", name)
		}
	}
	if len(arguments) == 1 {
		switch name {
		case "jsonencode", "tostring", "tonumber", "tobool", "tolist", "toset", "tomap", "sensitive", "nonsensitive":
			return arguments[0]
		}
	}
	if name == "concat" {
		var all []any
		for _, argument := range arguments {
			list, ok := argument.([]any)
			if !ok {
				return hclUnknown{Text: p.src[start:p.pos]}
			}
			all = append(all, list...)
		}
		return all
	}
	return hclUnknown{Text: p.src[start:p.pos]}
}

// keywordAhead reports whether the next word is keyword.
func (p *hclParser) keywordAhead(keyword string) bool {
	rest := p.src[p.pos:]
	return strings.HasPrefix(rest, keyword) && len(rest) > len(keyword) && !isIdentPart(rest[len(keyword)])
}

func (p *hclParser) parseTuple() any {
	start := p.pos
	p.pos++ // [
	p.skip(true)
	if p.keywordAhead("for") {
		p.skipBalanced('[', ']', start)
		return hclUnknown{Text: p.src[start:p.pos]}
	}
	list := []any{}
	for {
		p.skip(true)
		if p.eof() {
			p.fail("a [ isn't closed")
		}
		if p.peek() == ']' {
			p.pos++
			return list
		}
		list = append(list, p.parseExpression(true))
		p.skip(true)
		if p.peek() == ',' {
			p.pos++
		} else if p.peek() != ']' {
			p.fail("expected , or ] in a list")
		}
	}
}

func (p *hclParser) parseObject() any {
	start := p.pos
	p.pos++ // {
	p.skip(true)
	if p.keywordAhead("for") {
		p.skipBalanced('{', '}', start)
		return hclUnknown{Text: p.src[start:p.pos]}
	}
	object := map[string]any{lineKey: p.line}
	for {
		p.skip(true)
		if p.eof() {
			p.fail("a { isn't closed")
		}
		if p.peek() == '}' {
			p.pos++
			return object
		}
		var key string
		switch {
		case p.peek() == '"':
			k := p.parseQuoted()
			if text, ok := k.(string); ok {
				key = text
			} else {
				key = fmt.Sprint(k)
			}
		case isIdentStart(p.peek()):
			key = p.ident()
			for p.peek() == '.' { // a reference used as a key
				p.pos++
				key += "." + p.ident()
			}
		default:
			keyStart := p.pos
			p.parseOperand(false)
			key = p.src[keyStart:p.pos]
		}
		p.skip(false)
		if p.peek() != '=' && p.peek() != ':' {
			p.fail("expected = or : after %q in an object", key)
		}
		p.pos++
		object[key] = p.parseExpression(false)
		p.skip(false)
		if p.peek() == ',' {
			p.pos++
		} else if p.peek() != '\n' && p.peek() != '}' && p.peek() != '#' && p.peek() != '/' {
			p.fail("expected , or a new line after %q in an object", key)
		}
	}
}

// skipBalanced moves past the bracket that opened at start, minding strings.
func (p *hclParser) skipBalanced(open, close byte, start int) {
	p.pos = start
	depth := 0
	for !p.eof() {
		switch c := p.peek(); {
		case c == '"':
			p.parseQuoted()
			continue
		case c == '#' || (c == '/' && (p.peekAt(1) == '/' || p.peekAt(1) == '*')):
			p.skip(false)
			continue
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
			if depth == 0 {
				if c != close {
					p.fail("expected %q", string(close))
				}
				p.advance()
				return
			}
		}
		p.advance()
	}
	p.fail("a %q isn't closed", string(open))
}

// parseQuoted reads a quoted string. One with ${...} in it is unknown,
// unless it is only "${reference}", which is the reference.
func (p *hclParser) parseQuoted() any {
	p.pos++ // "
	var literal strings.Builder
	var parts []any
	textStart := p.pos
	hasLiteral := false
	for {
		if p.eof() || p.peek() == '\n' {
			p.fail("a string isn't closed")
		}
		c := p.peek()
		switch {
		case c == '"':
			text := p.src[textStart:p.pos]
			p.pos++
			if len(parts) == 0 {
				return literal.String()
			}
			if len(parts) == 1 && !hasLiteral {
				return parts[0]
			}
			return hclUnknown{Text: text}
		case c == '\\':
			p.pos++
			hasLiteral = true
			switch e := p.peek(); e {
			case 'n':
				literal.WriteByte('\n')
			case 't':
				literal.WriteByte('\t')
			case 'r':
				literal.WriteByte('\r')
			case '"', '\\':
				literal.WriteByte(e)
			case 'u', 'U':
				size := 4
				if e == 'U' {
					size = 8
				}
				if p.pos+1+size > len(p.src) {
					p.fail("bad \\%c escape", e)
				}
				code, err := strconv.ParseUint(p.src[p.pos+1:p.pos+1+size], 16, 32)
				if err != nil {
					p.fail("bad \\%c escape", e)
				}
				literal.WriteRune(rune(code))
				p.pos += size
			default:
				p.fail("bad escape \\%c", e)
			}
			p.pos++
		case (c == '$' || c == '%') && p.peekAt(1) == c && p.peekAt(2) == '{':
			literal.WriteString(string(c) + "{")
			hasLiteral = true
			p.pos += 3
		case c == '$' && p.peekAt(1) == '{':
			p.pos += 2
			if p.peek() == '~' {
				p.pos++
			}
			parts = append(parts, p.parseExpression(true))
			p.skip(true)
			if p.peek() == '~' {
				p.pos++
			}
			if p.peek() != '}' {
				p.fail("expected } to close ${")
			}
			p.pos++
		case c == '%' && p.peekAt(1) == '{':
			p.skipBalanced('{', '}', p.pos+1)
			parts = append(parts, hclUnknown{})
			hasLiteral = true
		default:
			r, size := utf8.DecodeRuneInString(p.src[p.pos:])
			literal.WriteRune(r)
			hasLiteral = true
			p.pos += size
		}
	}
}

// parseHeredoc reads <<EOT ... EOT or <<-EOT ... EOT.
func (p *hclParser) parseHeredoc() any {
	p.pos += 2
	indented := false
	if p.peek() == '-' {
		indented = true
		p.pos++
	}
	marker := p.ident()
	for !p.eof() && p.peek() != '\n' {
		if c := p.peek(); c != ' ' && c != '\t' && c != '\r' {
			p.fail("expected a new line after <<%s", marker)
		}
		p.pos++
	}
	if p.eof() {
		p.fail("heredoc %s isn't closed", marker)
	}
	p.advance()
	var lines []string
	for {
		if p.eof() {
			p.fail("heredoc %s isn't closed", marker)
		}
		end := strings.IndexByte(p.src[p.pos:], '\n')
		var line string
		if end < 0 {
			line = p.src[p.pos:]
		} else {
			line = p.src[p.pos : p.pos+end]
		}
		if strings.TrimSpace(line) == marker {
			p.pos += len(line)
			break
		}
		lines = append(lines, strings.TrimRight(line, "\r"))
		p.pos += len(line)
		if end >= 0 {
			p.advance()
		}
	}
	if indented {
		lines = trimCommonIndent(lines)
	}
	text := strings.Join(lines, "\n")
	if len(lines) > 0 {
		text += "\n"
	}
	if hasInterpolation(text) {
		return hclUnknown{Text: text}
	}
	return strings.NewReplacer("$${", "${", "%%{", "%{").Replace(text)
}

func trimCommonIndent(lines []string) []string {
	common := -1
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeftFunc(line, unicode.IsSpace))
		if common < 0 || indent < common {
			common = indent
		}
	}
	if common <= 0 {
		return lines
	}
	out := make([]string, len(lines))
	for i, line := range lines {
		if len(line) >= common {
			out[i] = line[common:]
		} else {
			out[i] = strings.TrimLeftFunc(line, unicode.IsSpace)
		}
	}
	return out
}

var interpolation = regexp.MustCompile(`(^|[^$%])[$%]\{`)

func hasInterpolation(text string) bool { return interpolation.MatchString(text) }

// withPlaceholders swaps each ${...} in a template for a word, so a JSON
// policy written as a heredoc can still be read.
func withPlaceholders(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '$' && i+1 < len(text) && text[i+1] == '{' && (i == 0 || text[i-1] != '$') {
			depth := 0
			j := i + 1
			for ; j < len(text); j++ {
				if text[j] == '{' {
					depth++
				} else if text[j] == '}' {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			out.WriteString("deaconguard-expression")
			i = j
			continue
		}
		out.WriteByte(text[i])
	}
	return out.String()
}
