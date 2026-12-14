package feeds

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/net/html"
)

// DefaultMaxDocText caps the text extracted from one documentation page. A
// page that reduces to more is refused rather than stored.
const DefaultMaxDocText = 4 << 20

// maxDocTitleRunes caps a stored page title; a pathological <title> is
// truncated rather than rejected with the page.
const maxDocTitleRunes = 200

// docSkipTags are elements whose subtrees are discarded entirely: their content
// is script, styling or embedded objects, not document text.
var docSkipTags = map[string]bool{
	"script":   true,
	"style":    true,
	"noscript": true,
	"template": true,
	"iframe":   true,
	"object":   true,
	"embed":    true,
	"svg":      true,
	"canvas":   true,
	"math":     true,
}

// docBlockTags end a text run: a newline is inserted at their boundary so
// block text does not run together.
var docBlockTags = map[string]bool{
	"p": true, "div": true, "li": true, "br": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
	"tr": true, "td": true, "th": true, "section": true, "article": true,
	"header": true, "footer": true, "nav": true, "table": true, "ul": true,
	"ol": true, "pre": true, "blockquote": true, "dd": true, "dt": true,
}

// docVoidTags never have a closing tag, so they are not pushed on the element
// stack (which only tracks nesting to find skipped subtrees).
var docVoidTags = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true,
	"param": true, "source": true, "track": true, "wbr": true,
}

// DocumentText reduces one HTML page to its title and its visible text. Only
// text nodes are kept; tags, attributes, comments and doctypes are discarded,
// and the subtrees of scripting, styling and embedded-object elements are
// skipped. Block boundaries become newlines and the result is whitespace
// normalised. Nothing parsed here is executed: only extracted text leaves this
// function.
func DocumentText(body []byte) (title, text string, err error) {
	z := html.NewTokenizer(bytes.NewReader(body))
	var titleB, textB strings.Builder
	var stack []string
	pendingNewline := false
	textNodes := 0

	writeText := func(raw string) error {
		if pendingNewline {
			if textB.Len() > 0 {
				textB.WriteByte('\n')
			}
			pendingNewline = false
		}
		textB.WriteString(raw)
		if textB.Len() > DefaultMaxDocText {
			return fmt.Errorf("document text exceeds the %d-byte cap", DefaultMaxDocText)
		}
		return nil
	}

	for {
		switch z.Next() {
		case html.ErrorToken:
			if !errors.Is(z.Err(), io.EOF) {
				return "", "", z.Err()
			}
			if textNodes == 0 {
				return "", "", errors.New("document: no text content")
			}
			return truncateDocTitle(normaliseDocText(titleB.String())), normaliseDocText(textB.String()), nil
		case html.TextToken:
			raw := string(z.Text())
			if strings.TrimSpace(raw) == "" {
				continue
			}
			if insideTag(stack, docSkipTags) {
				continue
			}
			// Title text is metadata, not body content: it is capped and does
			// not satisfy the no-text-content check.
			if onStack(stack, "title") {
				titleB.WriteString(raw)
				continue
			}
			textNodes++
			if err := writeText(raw); err != nil {
				return "", "", err
			}
		case html.StartTagToken:
			name, _ := z.TagName()
			tag := string(name)
			if docBlockTags[tag] {
				pendingNewline = true
			}
			if !docVoidTags[tag] {
				stack = append(stack, tag)
			}
		case html.SelfClosingTagToken:
			name, _ := z.TagName()
			if docBlockTags[string(name)] {
				pendingNewline = true
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			tag := string(name)
			if docBlockTags[tag] {
				pendingNewline = true
			}
			popStack(&stack, tag)
		}
	}
}

// truncateDocTitle caps a title at maxDocTitleRunes without splitting a rune.
func truncateDocTitle(title string) string {
	runes := []rune(title)
	if len(runes) <= maxDocTitleRunes {
		return title
	}
	return string(runes[:maxDocTitleRunes])
}

// insideTag reports whether any element currently open is in skip.
func insideTag(stack []string, skip map[string]bool) bool {
	for _, tag := range stack {
		if skip[tag] {
			return true
		}
	}
	return false
}

// onStack reports whether tag is currently open.
func onStack(stack []string, tag string) bool {
	for _, open := range stack {
		if open == tag {
			return true
		}
	}
	return false
}

// popStack closes the nearest matching open tag. A stray end tag is ignored.
func popStack(stack *[]string, tag string) {
	s := *stack
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == tag {
			*stack = s[:i]
			return
		}
	}
}

// normaliseDocText trims each line, collapses runs of whitespace inside it, and
// keeps at most one blank line between blocks.
func normaliseDocText(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	blank := false
	for _, line := range lines {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			if len(out) == 0 || blank {
				continue
			}
			blank = true
			out = append(out, "")
			continue
		}
		blank = false
		out = append(out, line)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n")
}
