package sigma

import (
	"errors"
	"fmt"
	"strings"
)

// parseCondition parses a Sigma condition's search expression (the part before
// any aggregation pipe) into an [Expr]. It is a small recursive-descent parser
// over whitespace- and parenthesis-delimited tokens, depth-limited so a crafted
// input cannot exhaust the stack.
func parseCondition(s string) (Expr, error) {
	toks := tokenizeCondition(s)
	if len(toks) == 0 {
		return nil, errors.New("empty condition")
	}
	p := &condParser{toks: toks}
	expr, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q", p.toks[p.pos])
	}
	return expr, nil
}

func tokenizeCondition(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch r {
		case '(', ')':
			flush()
			toks = append(toks, string(r))
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type condParser struct {
	toks []string
	pos  int
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) eat() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *condParser) parseOr(depth int) (Expr, error) {
	if depth > maxCondDepth {
		return nil, errors.New("condition nested too deeply")
	}
	left, err := p.parseAnd(depth + 1)
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.eat()
		right, err := p.parseAnd(depth + 1)
		if err != nil {
			return nil, err
		}
		left = Or{L: left, R: right}
	}
	return left, nil
}

func (p *condParser) parseAnd(depth int) (Expr, error) {
	if depth > maxCondDepth {
		return nil, errors.New("condition nested too deeply")
	}
	left, err := p.parseNot(depth + 1)
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.eat()
		right, err := p.parseNot(depth + 1)
		if err != nil {
			return nil, err
		}
		left = And{L: left, R: right}
	}
	return left, nil
}

func (p *condParser) parseNot(depth int) (Expr, error) {
	if depth > maxCondDepth {
		return nil, errors.New("condition nested too deeply")
	}
	if strings.EqualFold(p.peek(), "not") {
		p.eat()
		x, err := p.parseNot(depth + 1)
		if err != nil {
			return nil, err
		}
		return Not{X: x}, nil
	}
	return p.parsePrimary(depth + 1)
}

func (p *condParser) parsePrimary(depth int) (Expr, error) {
	if depth > maxCondDepth {
		return nil, errors.New("condition nested too deeply")
	}
	switch t := p.peek(); {
	case t == "":
		return nil, errors.New("expected a term")
	case t == "(":
		p.eat()
		inner, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, errors.New("missing )")
		}
		p.eat()
		return inner, nil
	case t == ")":
		return nil, errors.New("unexpected )")
	case strings.EqualFold(t, "1") || strings.EqualFold(t, "all"):
		return p.parseQuantifier()
	case isKeyword(t):
		return nil, fmt.Errorf("unexpected %q", t)
	default:
		p.eat()
		return Ident{Name: t}, nil
	}
}

func (p *condParser) parseQuantifier() (Expr, error) {
	all := strings.EqualFold(p.eat(), "all")
	if !strings.EqualFold(p.peek(), "of") {
		return nil, errors.New("expected 'of' after a quantifier")
	}
	p.eat()
	pattern := p.peek()
	if strings.EqualFold(pattern, "them") {
		p.eat()
		return Quantifier{All: all, Pattern: "them"}, nil
	}
	if pattern == "" || pattern == "(" || pattern == ")" || isKeyword(pattern) {
		return nil, errors.New("expected a selection pattern or 'them'")
	}
	p.eat()
	return Quantifier{All: all, Pattern: pattern}, nil
}

func isKeyword(t string) bool {
	switch strings.ToLower(t) {
	case "and", "or", "not", "of", "them", "1", "all":
		return true
	default:
		return false
	}
}
