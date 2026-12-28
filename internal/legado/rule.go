package legado

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/PuerkitoBio/goquery"
	"github.com/antchfx/htmlquery"
	"github.com/ohler55/ojg/jp"
	xnethtml "golang.org/x/net/html"
)

type RuleContext struct {
	Session        *JSSession
	Content        any
	BaseURL        string
	Book           *BookContext
	Chapter        *SourceChapter
	NextChapterURL string
	LastErr        error
}

func NewRuleContext(session *JSSession, content any, baseURL string, book *BookContext, chapter *SourceChapter) *RuleContext {
	if baseURL == "" {
		baseURL = session.Source.BookSourceURL
	}
	return &RuleContext{
		Session: session,
		Content: content,
		BaseURL: baseURL,
		Book:    book,
		Chapter: chapter,
	}
}

func (r *RuleContext) CloneWithContent(content any) *RuleContext {
	return &RuleContext{
		Session:        r.Session,
		Content:        content,
		BaseURL:        r.BaseURL,
		Book:           r.Book,
		Chapter:        r.Chapter,
		NextChapterURL: r.NextChapterURL,
	}
}

func (r *RuleContext) GetString(rule string, isURL bool) string {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return ""
	}
	val := r.evalRuleChain(rule, false)
	var out string
	switch v := val.(type) {
	case nil:
		out = ""
	case string:
		out = v
	case []string:
		out = strings.Join(v, "\n")
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if s := strings.TrimSpace(toString(item)); s != "" {
				parts = append(parts, s)
			}
		}
		out = strings.Join(parts, "\n")
	default:
		out = toString(v)
	}
	out = strings.TrimSpace(out)
	if isURL && out != "" {
		return resolveAbsoluteURL(out, r.BaseURL)
	}
	return out
}

func (r *RuleContext) GetStringList(rule string, isURL bool) []string {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return nil
	}
	val := r.evalRuleChain(rule, true)
	var out []string
	switch v := val.(type) {
	case nil:
		return nil
	case []string:
		out = v
	case []any:
		for _, item := range v {
			if s := strings.TrimSpace(toString(item)); s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, ln := range strings.Split(v, "\n") {
			if s := strings.TrimSpace(ln); s != "" {
				out = append(out, s)
			}
		}
	default:
		if s := strings.TrimSpace(toString(v)); s != "" {
			out = []string{s}
		}
	}
	if isURL {
		for i, u := range out {
			out[i] = resolveAbsoluteURL(u, r.BaseURL)
		}
	}
	return out
}

func (r *RuleContext) GetElements(rule string) []any {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return nil
	}
	val := r.evalRuleChain(rule, true)
	switch v := val.(type) {
	case nil:
		return nil
	case []any:
		return v
	case []*goquery.Selection:
		out := make([]any, 0, len(v))
		for _, s := range v {
			out = append(out, s)
		}
		return out
	case []*xnethtml.Node:
		out := make([]any, 0, len(v))
		for _, n := range v {
			out = append(out, n)
		}
		return out
	case []string:
		out := make([]any, 0, len(v))
		for _, s := range v {
			out = append(out, s)
		}
		return out
	default:
		return []any{v}
	}
}

type ruleStep struct {
	isJS bool
	code string
}

var (
	jsTagRe = regexp.MustCompile(`(?is)<js>([\s\S]*?)</js>`)

	exprCacheMu  sync.RWMutex
	jpExprCache  = make(map[string]jp.Expr)
	reExprCache  = make(map[string]*regexp.Regexp)
	maxExprCache = 256
)

func getCachedJSONPath(expr string) (jp.Expr, error) {
	exprCacheMu.RLock()
	if p, ok := jpExprCache[expr]; ok {
		exprCacheMu.RUnlock()
		return p, nil
	}
	exprCacheMu.RUnlock()

	p, err := jp.ParseString(expr)
	if err != nil {
		return nil, err
	}
	exprCacheMu.Lock()
	if len(jpExprCache) >= maxExprCache {
		jpExprCache = make(map[string]jp.Expr, maxExprCache/2)
	}
	jpExprCache[expr] = p
	exprCacheMu.Unlock()
	return p, nil
}

func getCachedRegexp(pat string) (*regexp.Regexp, error) {
	exprCacheMu.RLock()
	if re, ok := reExprCache[pat]; ok {
		exprCacheMu.RUnlock()
		return re, nil
	}
	exprCacheMu.RUnlock()

	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, err
	}
	exprCacheMu.Lock()
	if len(reExprCache) >= maxExprCache {
		reExprCache = make(map[string]*regexp.Regexp, maxExprCache/2)
	}
	reExprCache[pat] = re
	exprCacheMu.Unlock()
	return re, nil
}

func splitRuleSteps(rule string) []ruleStep {
	if !strings.Contains(rule, "@js:") && (!strings.Contains(rule, "<") || !strings.Contains(strings.ToLower(rule), "<js>")) {
		return []ruleStep{{isJS: false, code: rule}}
	}
	var steps []ruleStep
	cur := rule
	for {
		loc := jsTagRe.FindStringSubmatchIndex(cur)
		if loc == nil {
			break
		}
		if before := strings.TrimSpace(cur[:loc[0]]); before != "" {
			steps = append(steps, splitAtJS(before)...)
		}
		if jsCode := strings.TrimSpace(cur[loc[2]:loc[3]]); jsCode != "" {
			steps = append(steps, ruleStep{isJS: true, code: jsCode})
		}
		cur = cur[loc[1]:]
	}
	if tail := strings.TrimSpace(cur); tail != "" {
		steps = append(steps, splitAtJS(tail)...)
	}
	return steps
}

func splitAtJS(s string) []ruleStep {
	idx := strings.Index(s, "@js:")
	if idx < 0 {
		return []ruleStep{{isJS: false, code: s}}
	}
	var out []ruleStep
	if before := strings.TrimSpace(s[:idx]); before != "" {
		out = append(out, ruleStep{isJS: false, code: before})
	}
	if after := strings.TrimSpace(s[idx+4:]); after != "" {
		out = append(out, ruleStep{isJS: true, code: after})
	}
	return out
}

func (r *RuleContext) evalRuleChain(rule string, asList bool) any {
	steps := splitRuleSteps(rule)
	cur := r.Content
	for i, step := range steps {
		isLast := i == len(steps)-1
		if step.isJS {
			bindings := map[string]any{
				"result":         cur,
				"src":            r.Content,
				"baseUrl":        r.BaseURL,
				"book":           r.Book,
				"chapter":        r.Chapter,
				"nextChapterUrl": r.NextChapterURL,
			}
			if r.Chapter != nil {
				bindings["title"] = r.Chapter.Title
			}
			val, err := r.Session.EvalWithRule(step.code, bindings, r)
			if err != nil {
				r.LastErr = err
				r.Session.LastJSErr = err
				r.Session.Log("JS 规则执行出错: " + err.Error())
				return nil
			}
			cur = val
			continue
		}
		cur = r.evalNonJS(cur, step.code, asList && isLast)
	}
	return cur
}

func (r *RuleContext) evalNonJS(content any, rule string, asList bool) any {
	if strings.Contains(rule, "{{") && strings.Contains(rule, "}}") {
		expanded := tmplExprRe.ReplaceAllStringFunc(rule, func(m string) string {
			inner := strings.TrimSpace(m[2 : len(m)-2])
			if inner == "" {
				return ""
			}
			if strings.HasPrefix(inner, "$.") || strings.HasPrefix(inner, "$[") || strings.HasPrefix(inner, "@json:") {
				return strings.TrimSpace(toString(evalSingleRule(content, inner, false)))
			}
			if val, err := r.Session.EvalWithRule(inner, map[string]any{
				"result": content, "baseUrl": r.BaseURL, "book": r.Book, "chapter": r.Chapter,
			}, r); err == nil && val != nil {
				return strings.TrimSpace(toString(val))
			}
			return strings.TrimSpace(toString(evalSingleRule(content, inner, false)))
		})
		if !strings.HasPrefix(expanded, "$.") && !strings.HasPrefix(expanded, "//") && !strings.HasPrefix(expanded, "@") {
			return expanded
		}
		rule = expanded
	}

	mainRule, regexPat, regexRep, replaceFirst := splitRegexSuffix(rule)

	var res any
	switch {
	case strings.Contains(mainRule, "||"):
		for _, p := range strings.Split(mainRule, "||") {
			v := evalSingleRule(content, strings.TrimSpace(p), asList)
			if !isEmptyValue(v) {
				res = v
				break
			}
		}
	case strings.Contains(mainRule, "&&"):
		parts := strings.Split(mainRule, "&&")
		if asList {
			var acc []any
			for _, p := range parts {
				acc = append(acc, toAnySlice(evalSingleRule(content, strings.TrimSpace(p), true))...)
			}
			res = acc
		} else {
			var acc []string
			for _, p := range parts {
				if v := strings.TrimSpace(toString(evalSingleRule(content, strings.TrimSpace(p), false))); v != "" {
					acc = append(acc, v)
				}
			}
			res = strings.Join(acc, "\n")
		}
	case strings.Contains(mainRule, "%%"):
		parts := strings.Split(mainRule, "%%")
		lists := make([][]any, 0, len(parts))
		maxLen := 0
		for _, p := range parts {
			l := toAnySlice(evalSingleRule(content, strings.TrimSpace(p), true))
			lists = append(lists, l)
			if len(l) > maxLen {
				maxLen = len(l)
			}
		}
		var acc []any
		for i := 0; i < maxLen; i++ {
			for _, l := range lists {
				if i < len(l) {
					acc = append(acc, l[i])
				}
			}
		}
		res = acc
	default:
		res = evalSingleRule(content, mainRule, asList)
	}

	if regexPat != "" {
		res = applyRegexReplace(res, regexPat, regexRep, replaceFirst)
	}
	return res
}

func splitRegexSuffix(rule string) (mainRule, pat, rep string, firstOnly bool) {
	idx := strings.Index(rule, "##")
	if idx < 0 {
		return rule, "", "", false
	}
	mainRule = strings.TrimSpace(rule[:idx])
	rest := rule[idx+2:]
	if strings.HasSuffix(rest, "###") {
		firstOnly = true
		rest = rest[:len(rest)-3]
	}
	if sep := strings.Index(rest, "##"); sep >= 0 {
		pat = rest[:sep]
		rep = rest[sep+2:]
	} else {
		pat = rest
	}
	return mainRule, pat, rep, firstOnly
}

func applyRegexReplace(val any, pat, rep string, firstOnly bool) any {
	re, err := getCachedRegexp(pat)
	if err != nil {
		return val
	}
	replaceOne := func(s string) string {
		if firstOnly {
			loc := re.FindStringSubmatchIndex(s)
			if loc == nil {
				return s
			}
			var dst []byte
			dst = re.ExpandString(dst, rep, s, loc)
			return s[:loc[0]] + string(dst) + s[loc[1]:]
		}
		return re.ReplaceAllString(s, rep)
	}
	switch v := val.(type) {
	case string:
		return replaceOne(v)
	case []string:
		out := make([]string, len(v))
		for i, s := range v {
			out[i] = replaceOne(s)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = replaceOne(toString(item))
		}
		return out
	default:
		return replaceOne(toString(v))
	}
}

func evalSingleRule(content any, rule string, asList bool) any {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return content
	}

	if strings.HasPrefix(rule, ":") {
		re, err := getCachedRegexp(rule[1:])
		if err != nil {
			return nil
		}
		src := toString(content)
		if asList {
			matches := re.FindAllStringSubmatch(src, -1)
			out := make([]any, 0, len(matches))
			for _, m := range matches {
				out = append(out, m)
			}
			return out
		}
		if m := re.FindStringSubmatch(src); len(m) > 1 {
			return m[1]
		} else if len(m) == 1 {
			return m[0]
		}
		return ""
	}

	if strings.HasPrefix(rule, "$") && len(rule) >= 2 && rule[1] >= '0' && rule[1] <= '9' {
		if idx, err := strconv.Atoi(rule[1:]); err == nil {
			if groups, ok := content.([]string); ok && idx < len(groups) {
				return groups[idx]
			}
		}
	}

	if strings.HasPrefix(rule, "@json:") || strings.HasPrefix(rule, "$.") || strings.HasPrefix(rule, "$[") || rule == "$" {
		return evalJSONPath(content, strings.TrimSpace(strings.TrimPrefix(rule, "@json:")), asList)
	}

	if strings.HasPrefix(rule, "@xpath:") || strings.HasPrefix(rule, "//") || strings.HasPrefix(rule, "./") {
		return evalXPath(content, strings.TrimSpace(strings.TrimPrefix(rule, "@xpath:")), asList)
	}

	if strings.HasPrefix(rule, "@css:") {
		return evalCSSRule(content, strings.TrimSpace(strings.TrimPrefix(rule, "@css:")), asList)
	}

	if m, ok := content.(map[string]any); ok {
		if val, exists := m[rule]; exists {
			return val
		}
	}

	return evalJsoupRule(content, rule, asList)
}

func parseJSONContent(content any) (any, bool) {
	switch v := content.(type) {
	case map[string]any, []any:
		return v, true
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
			return nil, false
		}
		var out any
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, false
		}
		return out, true
	default:
		return nil, false
	}
}

func evalJSONPath(content any, expr string, asList bool) any {
	data, ok := parseJSONContent(content)
	if !ok {
		return nil
	}
	if strings.HasPrefix(expr, "$.") && len(expr) > 2 && !strings.ContainsAny(expr[2:], ".[]*@?,()") {
		if m, isMap := data.(map[string]any); isMap {
			val, exists := m[expr[2:]]
			if !exists {
				return nil
			}
			if asList {
				if arr, ok := val.([]any); ok {
					return arr
				}
				return []any{val}
			}
			return val
		}
	}
	parsed, err := getCachedJSONPath(expr)
	if err != nil {
		return nil
	}
	hits := parsed.Get(data)
	if len(hits) == 0 {
		return nil
	}
	if asList {
		if len(hits) == 1 {
			if arr, ok := hits[0].([]any); ok {
				return arr
			}
		}
		return hits
	}
	if len(hits) == 1 {
		return hits[0]
	}
	parts := make([]string, 0, len(hits))
	for _, h := range hits {
		if s := strings.TrimSpace(toString(h)); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n")
}

func parseHTMLNode(content any) *xnethtml.Node {
	switch v := content.(type) {
	case *xnethtml.Node:
		return v
	case *goquery.Selection:
		if v != nil && v.Length() > 0 {
			return v.Get(0)
		}
		return nil
	default:
		doc, err := htmlquery.Parse(strings.NewReader(wrapHTMLFragment(toString(v))))
		if err != nil {
			return nil
		}
		return doc
	}
}

func evalXPath(content any, expr string, asList bool) any {
	node := parseHTMLNode(content)
	if node == nil {
		return nil
	}
	nodes, err := htmlquery.QueryAll(node, expr)
	if err != nil || len(nodes) == 0 {
		return nil
	}
	if asList {
		out := make([]any, 0, len(nodes))
		for _, n := range nodes {
			out = append(out, n)
		}
		return out
	}
	var parts []string
	for _, n := range nodes {
		if t := strings.TrimSpace(htmlquery.InnerText(n)); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n")
}

func wrapHTMLFragment(s string) string {
	trimmed := strings.TrimSpace(s)
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "<html") {
		return s
	}
	if strings.HasSuffix(low, "</td>") && !strings.Contains(low, "<tr") {
		s = "<tr>" + s + "</tr>"
	}
	if (strings.HasSuffix(low, "</tr>") || strings.HasSuffix(low, "</tbody>")) && !strings.Contains(low, "<table") {
		s = "<table>" + s + "</table>"
	}
	return "<html><body>" + s + "</body></html>"
}

func parseGoquerySelection(content any) *goquery.Selection {
	switch v := content.(type) {
	case *goquery.Selection:
		return v
	case *xnethtml.Node:
		var buf bytes.Buffer
		_ = xnethtml.Render(&buf, v)
		doc, err := goquery.NewDocumentFromReader(&buf)
		if err != nil {
			return nil
		}
		return doc.Selection
	default:
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(wrapHTMLFragment(toString(v))))
		if err != nil {
			return nil
		}
		if body := doc.Find("body"); body.Length() > 0 {
			return body
		}
		return doc.Selection
	}
}

func evalCSSRule(content any, expr string, asList bool) any {
	sel := parseGoquerySelection(content)
	if sel == nil {
		return nil
	}
	attr := ""
	selector := expr
	if idx := strings.LastIndex(expr, "@"); idx > 0 {
		selector = strings.TrimSpace(expr[:idx])
		attr = strings.TrimSpace(expr[idx+1:])
	}
	found := sel
	if selector != "" {
		found = sel.Find(selector)
	}
	return extractFromSelection(found, attr, asList)
}

func evalJsoupRule(content any, rule string, asList bool) any {
	sel := parseGoquerySelection(content)
	if sel == nil {
		return nil
	}
	segments := strings.Split(rule, "@")
	cur := sel
	for i, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		isLast := i == len(segments)-1
		if isLast && isExtractionToken(seg) {
			return extractFromSelection(cur, seg, asList)
		}
		cur = stepJsoupSegment(cur, seg)
		if cur == nil || cur.Length() == 0 {
			return nil
		}
	}
	return extractFromSelection(cur, "", asList)
}

func isExtractionToken(tok string) bool {
	switch tok {
	case "text", "ownText", "textNodes", "html", "all", "outerHtml", "href", "src", "title", "alt", "value", "data-src", "data-original":
		return true
	}
	return !strings.ContainsAny(tok, ".# []>:,!()/") &&
		!strings.HasPrefix(tok, "class.") &&
		!strings.HasPrefix(tok, "id.") &&
		!strings.HasPrefix(tok, "tag.") &&
		!strings.HasPrefix(tok, "text.") &&
		tok != "children"
}

func stepJsoupSegment(cur *goquery.Selection, seg string) *goquery.Selection {
	excludePart := ""
	if idx := strings.IndexByte(seg, '!'); idx > 0 {
		excludePart = seg[idx+1:]
		seg = seg[:idx]
	}

	var matched *goquery.Selection
	switch {
	case seg == "children":
		matched = cur.Children()
	case strings.HasPrefix(seg, "class."):
		parts := strings.Split(seg, ".")
		css := "." + strings.Join(strings.Fields(strings.TrimSpace(parts[1])), ".")
		matched = cur.Find(css)
		if len(parts) >= 3 {
			matched = pickIndexSlice(matched, parts[2])
		}
	case strings.HasPrefix(seg, "id."):
		parts := strings.Split(seg, ".")
		matched = cur.Find("#" + strings.TrimSpace(parts[1]))
		if len(parts) >= 3 {
			matched = pickIndexSlice(matched, parts[2])
		}
	case strings.HasPrefix(seg, "tag."):
		parts := strings.Split(seg, ".")
		matched = cur.Find(strings.TrimSpace(parts[1]))
		if len(parts) >= 3 {
			matched = pickIndexSlice(matched, parts[2])
		}
	case strings.HasPrefix(seg, "text."):
		needle := strings.TrimPrefix(seg, "text.")
		matched = cur.Find("*").FilterFunction(func(_ int, s *goquery.Selection) bool {
			return strings.Contains(s.Text(), needle)
		})
	default:
		selPart := seg
		idxPart := ""
		if lastDot := strings.LastIndexByte(seg, '.'); lastDot > 0 {
			tail := seg[lastDot+1:]
			if _, err := strconv.Atoi(tail); err == nil {
				selPart = seg[:lastDot]
				idxPart = tail
			}
		}
		matched = cur.Find(selPart)
		if idxPart != "" {
			matched = pickIndexSlice(matched, idxPart)
		}
	}

	if excludePart != "" && matched != nil {
		matched = excludeIndexList(matched, excludePart)
	}
	return matched
}

func pickIndexSlice(sel *goquery.Selection, idxSpec string) *goquery.Selection {
	if sel == nil || sel.Length() == 0 {
		return sel
	}
	n, err := strconv.Atoi(strings.TrimSpace(idxSpec))
	if err != nil {
		return sel
	}
	if n < 0 {
		n = sel.Length() + n
	}
	if n < 0 || n >= sel.Length() {
		return sel.Slice(0, 0)
	}
	return sel.Eq(n)
}

func excludeIndexList(sel *goquery.Selection, spec string) *goquery.Selection {
	excluded := make(map[int]bool)
	total := sel.Length()
	for _, p := range strings.Split(spec, ":") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
			if n < 0 {
				n = total + n
			}
			excluded[n] = true
		}
	}
	return sel.FilterFunction(func(i int, _ *goquery.Selection) bool {
		return !excluded[i]
	})
}

func extractFromSelection(sel *goquery.Selection, attr string, asList bool) any {
	if sel == nil || sel.Length() == 0 {
		return nil
	}
	if asList && attr == "" {
		out := make([]any, 0, sel.Length())
		sel.Each(func(_ int, s *goquery.Selection) {
			out = append(out, s)
		})
		return out
	}

	extractOne := func(s *goquery.Selection) string {
		switch attr {
		case "", "text":
			return normalizeWhitespace(s.Text())
		case "ownText":
			var parts []string
			for _, n := range s.Nodes {
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					if c.Type == xnethtml.TextNode {
						if t := normalizeWhitespace(c.Data); t != "" {
							parts = append(parts, t)
						}
					}
				}
			}
			return strings.Join(parts, " ")
		case "textNodes":
			var parts []string
			for _, n := range s.Nodes {
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					if c.Type == xnethtml.TextNode {
						if t := strings.TrimSpace(c.Data); t != "" {
							parts = append(parts, t)
						}
					}
				}
			}
			return strings.Join(parts, "\n")
		case "html":
			h, _ := s.Html()
			return h
		case "all", "outerHtml":
			h, _ := goquery.OuterHtml(s)
			return h
		default:
			if v, ok := s.Attr(attr); ok {
				return strings.TrimSpace(v)
			}
			return ""
		}
	}

	var parts []string
	sel.Each(func(_ int, s *goquery.Selection) {
		if t := extractOne(s); t != "" {
			parts = append(parts, t)
		}
	})
	if asList {
		return parts
	}
	return strings.Join(parts, "\n")
}

var (
	scriptStyleRe = regexp.MustCompile(`(?is)<(?:script|style|noscript)[^>]*>[\s\S]*?</(?:script|style|noscript)>`)
	htmlCommentRe = regexp.MustCompile(`<!--[\s\S]*?-->`)
	blockBreakRe  = regexp.MustCompile(`(?i)</?(?:p|div|br|li|h[1-6]|tr|blockquote|section|article|hr)[^>]*>`)
	anyTagRe      = regexp.MustCompile(`<[^>]+>`)
	multiSpaceRe  = regexp.MustCompile(`[ \t\f\r]+`)
	imgTokenRe    = regexp.MustCompile(`__LEGADO_IMG_(\d+)__`)
)

func normalizeWhitespace(s string) string {
	return strings.TrimSpace(multiSpaceRe.ReplaceAllString(strings.ReplaceAll(s, "\n", " "), " "))
}

// scanImgTagEnd 从 `<img` 起始下标开始扫描对应的结束 `>`，允许属性值内部包含 Legado JSON 选项（如 `,{"headers":{"Referer":"..."}}`）。
func scanImgTagEnd(s string, start int) int {
	n := len(s)
	i := start + 4
	for i < n {
		ch := s[i]
		if ch == '>' {
			return i
		}
		if ch == '"' || ch == '\'' {
			quote := ch
			i++
			for i < n {
				c := s[i]
				if c == ',' && i+1 < n && s[i+1] == '{' {
					// 扫描平衡的 JSON 对象，允许内部出现引号与嵌套花括号
					j := i + 1
					depth := 0
					inJStr := false
					esc := false
					for j < n {
						jc := s[j]
						if esc {
							esc = false
							j++
							continue
						}
						if jc == '\\' && inJStr {
							esc = true
							j++
							continue
						}
						if jc == '"' {
							inJStr = !inJStr
						} else if !inJStr {
							if jc == '{' {
								depth++
							} else if jc == '}' {
								depth--
								if depth == 0 {
									j++
									break
								}
							}
						}
						j++
					}
					if depth == 0 {
						i = j
						continue
					}
				}
				if c == quote {
					i++
					break
				}
				i++
			}
			continue
		}
		i++
	}
	return -1
}

// extractImgSrcFromAttrs 从 `<img ...>` 属性段中提取图片地址，优先懒加载属性并兼容 Legado `,{"headers":{...}}` 嵌套引号写法。
func extractImgSrcFromAttrs(attrs string) string {
	found := make(map[string]string, 4)
	n := len(attrs)
	i := 0
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n' || attrs[i] == '/') {
			i++
		}
		if i >= n {
			break
		}
		nameStart := i
		for i < n && attrs[i] != '=' && attrs[i] != ' ' && attrs[i] != '\t' && attrs[i] != '\r' && attrs[i] != '\n' && attrs[i] != '/' {
			i++
		}
		attrName := strings.ToLower(attrs[nameStart:i])
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || attrs[i] != '=' {
			continue
		}
		i++ // skip '='
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		var val string
		if attrs[i] == '"' || attrs[i] == '\'' {
			quote := attrs[i]
			i++
			valStart := i
			for i < n {
				c := attrs[i]
				if c == ',' && i+1 < n && attrs[i+1] == '{' {
					j := i + 1
					depth := 0
					inJStr := false
					esc := false
					for j < n {
						jc := attrs[j]
						if esc {
							esc = false
							j++
							continue
						}
						if jc == '\\' && inJStr {
							esc = true
							j++
							continue
						}
						if jc == '"' {
							inJStr = !inJStr
						} else if !inJStr {
							if jc == '{' {
								depth++
							} else if jc == '}' {
								depth--
								if depth == 0 {
									j++
									break
								}
							}
						}
						j++
					}
					if depth == 0 {
						i = j
						continue
					}
				}
				if c == quote {
					val = attrs[valStart:i]
					i++
					break
				}
				i++
			}
			if val == "" && i == n && valStart < n {
				val = attrs[valStart:n]
			}
		} else {
			valStart := i
			for i < n && attrs[i] != ' ' && attrs[i] != '\t' && attrs[i] != '\r' && attrs[i] != '\n' && attrs[i] != '>' {
				i++
			}
			val = attrs[valStart:i]
		}
		val = strings.TrimSpace(html.UnescapeString(val))
		if attrName != "" && val != "" {
			if _, exists := found[attrName]; !exists {
				found[attrName] = val
			}
		}
	}

	for _, key := range []string{"data-original", "data-src", "data-lazy-src", "src"} {
		if v := found[key]; v != "" {
			low := strings.ToLower(v)
			if strings.HasPrefix(low, "javascript:") {
				continue
			}
			// 懒加载属性优先；若 src 指向占位图则继续跳过
			if key != "src" && strings.HasPrefix(low, "data:image/gif") {
				continue
			}
			return v
		}
	}
	return ""
}

func replaceImgTags(s string, replacer func(attrs string) string) string {
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	pos := 0
	for pos < n {
		idx := strings.IndexByte(s[pos:], '<')
		if idx < 0 {
			b.WriteString(s[pos:])
			break
		}
		tagStart := pos + idx
		if tagStart+4 <= n && strings.EqualFold(s[tagStart:tagStart+4], "<img") &&
			(tagStart+4 == n || s[tagStart+4] == ' ' || s[tagStart+4] == '\t' || s[tagStart+4] == '\r' || s[tagStart+4] == '\n' || s[tagStart+4] == '/' || s[tagStart+4] == '>') {
			end := scanImgTagEnd(s, tagStart)
			if end > tagStart {
				b.WriteString(s[pos:tagStart])
				attrs := s[tagStart+4 : end]
				if strings.HasSuffix(attrs, "/") {
					attrs = attrs[:len(attrs)-1]
				}
				b.WriteString(replacer(attrs))
				pos = end + 1
				continue
			}
		}
		b.WriteString(s[pos : tagStart+1])
		pos = tagStart + 1
	}
	return b.String()
}

// FormatHTMLKeepImg 对齐 Legado HtmlFormatter.formatKeepImg：保留并补全 `<img src="...">`（含 `,{"headers":{...}}`），清除其余 HTML 标签。
func FormatHTMLKeepImg(raw, baseURL string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	if !strings.Contains(raw, "<") {
		return cleanParagraphLines(html.UnescapeString(raw))
	}
	s := htmlCommentRe.ReplaceAllString(raw, "")
	s = scriptStyleRe.ReplaceAllString(s, "")

	var imgs []string
	s = replaceImgTags(s, func(attrs string) string {
		rawSrc := extractImgSrcFromAttrs(attrs)
		if rawSrc == "" {
			return ""
		}
		urlPart, optJSON := splitURLAndOption(rawSrc)
		absURL := resolveAbsoluteURL(urlPart, baseURL)
		if absURL == "" {
			return ""
		}
		fullSrc := absURL
		if optJSON != "" {
			fullSrc = absURL + "," + optJSON
		}
		token := fmt.Sprintf("\n__LEGADO_IMG_%d__\n", len(imgs))
		imgs = append(imgs, `<img src="`+fullSrc+`">`)
		return token
	})

	s = blockBreakRe.ReplaceAllString(s, "\n")
	s = anyTagRe.ReplaceAllString(s, "")
	s = html.UnescapeString(s)

	if len(imgs) > 0 {
		s = imgTokenRe.ReplaceAllStringFunc(s, func(tok string) string {
			m := imgTokenRe.FindStringSubmatch(tok)
			if len(m) < 2 {
				return ""
			}
			idx, err := strconv.Atoi(m[1])
			if err != nil || idx < 0 || idx >= len(imgs) {
				return ""
			}
			return imgs[idx]
		})
	}
	return cleanParagraphLines(s)
}

// RewriteContentImgSrc 重写正文中每个 `<img src="...">` 的地址（跳过 data: URL）。
func RewriteContentImgSrc(content string, rewrite func(rawSrc string) string) string {
	if content == "" || !strings.Contains(strings.ToLower(content), "<img") {
		return content
	}
	return replaceImgTags(content, func(attrs string) string {
		rawSrc := extractImgSrcFromAttrs(attrs)
		if rawSrc == "" {
			return ""
		}
		if strings.HasPrefix(strings.ToLower(rawSrc), "data:") {
			return `<img src="` + rawSrc + `">`
		}
		next := strings.TrimSpace(rewrite(rawSrc))
		if next == "" {
			return `<img src="` + rawSrc + `">`
		}
		return `<img src="` + next + `">`
	})
}

func formatHTMLToText(raw string) string {
	if !strings.Contains(raw, "<") {
		return cleanParagraphLines(html.UnescapeString(raw))
	}
	s := htmlCommentRe.ReplaceAllString(raw, "")
	s = scriptStyleRe.ReplaceAllString(s, "")
	s = blockBreakRe.ReplaceAllString(s, "\n")
	s = anyTagRe.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	return cleanParagraphLines(s)
}

func cleanParagraphLines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "\u00a0", " ")
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(ln); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n")
}

func toString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case *goquery.Selection:
		if x == nil {
			return ""
		}
		return strings.TrimSpace(x.Text())
	case *xnethtml.Node:
		if x == nil {
			return ""
		}
		return strings.TrimSpace(htmlquery.InnerText(x))
	case map[string]any, []any:
		raw, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(raw)
	default:
		return fmt.Sprint(x)
	}
}

func isEmptyValue(v any) bool {
	if v == nil {
		return true
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) == ""
	case []string:
		return len(x) == 0
	case []any:
		return len(x) == 0
	case *goquery.Selection:
		return x == nil || x.Length() == 0
	default:
		return strings.TrimSpace(toString(x)) == ""
	}
}

func toAnySlice(v any) []any {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	case []*goquery.Selection:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	default:
		return []any{x}
	}
}
