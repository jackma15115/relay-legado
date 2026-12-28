package legado

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

func fetchWithLoginCheck(session *JSSession, au *AnalyzeURL) (*StrResponse, error) {
	checkJS := strings.TrimSpace(session.Source.LoginCheckJS)
	runCheck := func(res *StrResponse) *StrResponse {
		if checkJS == "" || session.Ctx.Err() != nil {
			return res
		}
		val, err := session.Eval(checkJS, map[string]any{
			"result": res, "url": au.URL, "baseUrl": au.URL,
		}, true)
		if err != nil {
			return res
		}
		if m, ok := val.(map[string]any); ok {
			if inner, ok := m["__strResponse"].(*StrResponse); ok && inner != nil {
				return inner
			}
		}
		return res
	}

	res, err := au.Fetch()
	if err != nil {
		if checkJS == "" || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || session.Ctx.Err() != nil {
			return nil, err
		}
		recovered := runCheck(&StrResponse{URL: au.URL, Code: 500, Body: err.Error(), Headers: map[string]string{}})
		if recovered.Code == 500 {
			return nil, err
		}
		return recovered, nil
	}
	return runCheck(res), nil
}

func ExecExploreKinds(session *JSSession) (*ExecutionResult[[]ExploreKind], error) {
	raw := strings.TrimSpace(session.Source.ExploreURL)
	if raw == "" {
		return &ExecutionResult[[]ExploreKind]{
			Logs:      session.Logs,
			Mutations: session.KV.BuildMutations(session.CookieJar),
		}, nil
	}
	if strings.HasPrefix(raw, "@js:") {
		val, err := session.Eval(strings.TrimPrefix(raw, "@js:"), nil, true)
		if err != nil {
			return nil, err
		}
		raw = strings.TrimSpace(toString(val))
	} else if strings.HasPrefix(strings.ToLower(raw), "<js>") {
		if end := strings.Index(strings.ToLower(raw), "</js>"); end > 0 {
			val, err := session.Eval(raw[4:end], nil, true)
			if err != nil {
				return nil, err
			}
			raw = strings.TrimSpace(toString(val))
		}
	}

	var kinds []ExploreKind
	if strings.HasPrefix(raw, "[") {
		_ = json.Unmarshal([]byte(raw), &kinds)
	} else {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '&' }) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			segs := strings.SplitN(part, "::", 2)
			title := strings.TrimSpace(segs[0])
			if title == "" {
				continue
			}
			u := ""
			if len(segs) == 2 {
				u = strings.TrimSpace(segs[1])
			}
			kinds = append(kinds, ExploreKind{Title: title, URL: u})
		}
	}
	if ctxErr := session.Ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if len(kinds) == 0 {
		if ferr := session.LastFetchError(); ferr != nil {
			return nil, fmt.Errorf("发现分类上游请求失败: %w", ferr)
		}
	}
	return &ExecutionResult[[]ExploreKind]{
		Data:          kinds,
		Logs:          session.Logs,
		Toasts:        session.Toasts,
		HasFetchError: session.LastFetchError() != nil,
		Mutations:     session.KV.BuildMutations(session.CookieJar),
	}, nil
}

func parseBookListItems(session *JSSession, rule *BookListRule, body, baseURL string) []SearchBook {
	if rule == nil {
		return nil
	}
	elems := NewRuleContext(session, body, baseURL, nil, nil).GetElements(rule.BookList)
	if len(elems) == 0 {
		return nil
	}
	out := make([]SearchBook, 0, len(elems))
	for _, item := range elems {
		tmpBook := &BookContext{
			Origin:     session.Source.BookSourceURL,
			OriginName: session.Source.BookSourceName,
			Type:       session.Source.BookType(),
			Variable:   make(map[string]string),
		}
		rc := NewRuleContext(session, item, baseURL, tmpBook, nil)
		name := strings.TrimSpace(rc.GetString(rule.Name, false))
		bookURL := strings.TrimSpace(rc.GetString(rule.BookURL, true))
		if name == "" || bookURL == "" {
			continue
		}
		tmpBook.Name = name
		tmpBook.BookURL = bookURL
		out = append(out, SearchBook{
			BookURL:            bookURL,
			Origin:             session.Source.BookSourceURL,
			OriginName:         session.Source.BookSourceName,
			Type:               session.Source.BookType(),
			Name:               name,
			Author:             strings.TrimSpace(rc.GetString(rule.Author, false)),
			Kind:               strings.TrimSpace(rc.GetString(rule.Kind, false)),
			CoverURL:           strings.TrimSpace(rc.GetString(rule.CoverURL, true)),
			Intro:              strings.TrimSpace(rc.GetString(rule.Intro, false)),
			WordCount:          strings.TrimSpace(rc.GetString(rule.WordCount, false)),
			LatestChapterTitle: strings.TrimSpace(rc.GetString(rule.LastChapter, false)),
			Variable:           CloneStringMap(tmpBook.Variable),
		})
	}
	return out
}

func mapRawJSBooks(session *JSSession, val any) []SearchBook {
	items := toAnySlice(val)
	out := make([]SearchBook, 0, len(items))
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		name := strings.TrimSpace(toString(m["name"]))
		bookURL := strings.TrimSpace(toString(m["bookUrl"]))
		if name == "" || bookURL == "" {
			continue
		}
		vars := make(map[string]string)
		if vm, ok := m["variable"].(map[string]any); ok {
			for k, v := range vm {
				vars[k] = toString(v)
			}
		}
		out = append(out, SearchBook{
			BookURL:            resolveAbsoluteURL(bookURL, session.Source.BookSourceURL),
			Origin:             session.Source.BookSourceURL,
			OriginName:         session.Source.BookSourceName,
			Type:               session.Source.BookType(),
			Name:               name,
			Author:             strings.TrimSpace(toString(m["author"])),
			Kind:               strings.TrimSpace(toString(m["kind"])),
			CoverURL:           resolveAbsoluteURL(toString(m["coverUrl"]), session.Source.BookSourceURL),
			Intro:              strings.TrimSpace(toString(m["intro"])),
			WordCount:          strings.TrimSpace(toString(m["wordCount"])),
			LatestChapterTitle: strings.TrimSpace(toString(m["latestChapterTitle"])),
			TocURL:             resolveAbsoluteURL(toString(m["tocUrl"]), session.Source.BookSourceURL),
			Variable:           vars,
		})
	}
	return out
}

func ExecSearch(session *JSSession, key string, page int) (*ExecutionResult[[]SearchBook], error) {
	if page <= 0 {
		page = 1
	}
	if session.Source.IsJSBookSource() {
		val, err := session.Eval(session.Source.MainJS+"\n;\nsearch(__key, __page)", map[string]any{"__key": key, "__page": page}, true)
		if err != nil {
			return nil, err
		}
		return &ExecutionResult[[]SearchBook]{
			Data:      mapRawJSBooks(session, val),
			Logs:      session.Logs,
			Mutations: session.KV.BuildMutations(session.CookieJar),
		}, nil
	}
	if strings.TrimSpace(session.Source.SearchURL) == "" {
		return nil, errors.New("书源未配置 searchUrl")
	}
	au, err := NewAnalyzeURL(session, session.Source.SearchURL, session.Source.BookSourceURL, key, page)
	if err != nil {
		return nil, err
	}
	resp, err := fetchWithLoginCheck(session, au)
	if err != nil {
		return nil, err
	}
	items := parseBookListItems(session, session.Source.RuleSearch, resp.Body, resp.URL)
	if ctxErr := session.Ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if len(items) == 0 {
		if ferr := session.LastFetchError(); ferr != nil {
			return nil, fmt.Errorf("搜索上游请求失败: %w", ferr)
		}
		if session.LastJSErr != nil {
			return nil, fmt.Errorf("搜索规则脚本执行失败: %w", session.LastJSErr)
		}
		if resp.Code >= 400 && resp.Code != http.StatusNotFound {
			if len(session.Toasts) > 0 {
				return nil, fmt.Errorf("上游返回 HTTP %d: %s", resp.Code, strings.Join(session.Toasts, "；"))
			}
			return nil, fmt.Errorf("上游返回 HTTP %d", resp.Code)
		}
	}
	return &ExecutionResult[[]SearchBook]{
		Data:          items,
		Logs:          session.Logs,
		Toasts:        session.Toasts,
		HTTPStatus:    resp.Code,
		HasFetchError: session.LastFetchError() != nil,
		Mutations:     session.KV.BuildMutations(session.CookieJar),
	}, nil
}

func ExecExplore(session *JSSession, exploreURL string, page int) (*ExecutionResult[[]SearchBook], error) {
	if page <= 0 {
		page = 1
	}
	if session.Source.IsJSBookSource() {
		val, err := session.Eval(session.Source.MainJS+"\n;\nexplore(__url, __page)", map[string]any{"__url": exploreURL, "__page": page}, true)
		if err != nil {
			return nil, err
		}
		return &ExecutionResult[[]SearchBook]{
			Data:      mapRawJSBooks(session, val),
			Logs:      session.Logs,
			Mutations: session.KV.BuildMutations(session.CookieJar),
		}, nil
	}
	au, err := NewAnalyzeURL(session, exploreURL, session.Source.BookSourceURL, "", page)
	if err != nil {
		return nil, err
	}
	resp, err := fetchWithLoginCheck(session, au)
	if err != nil {
		return nil, err
	}
	rule := session.Source.RuleExplore
	if rule == nil || strings.TrimSpace(rule.BookList) == "" {
		rule = session.Source.RuleSearch
	}
	items := parseBookListItems(session, rule, resp.Body, resp.URL)
	if ctxErr := session.Ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if len(items) == 0 {
		if ferr := session.LastFetchError(); ferr != nil {
			return nil, fmt.Errorf("发现上游请求失败: %w", ferr)
		}
		if session.LastJSErr != nil {
			return nil, fmt.Errorf("发现规则脚本执行失败: %w", session.LastJSErr)
		}
		if resp.Code >= 400 && resp.Code != http.StatusNotFound {
			if len(session.Toasts) > 0 {
				return nil, fmt.Errorf("上游返回 HTTP %d: %s", resp.Code, strings.Join(session.Toasts, "；"))
			}
			return nil, fmt.Errorf("上游返回 HTTP %d", resp.Code)
		}
	}
	return &ExecutionResult[[]SearchBook]{
		Data:          items,
		Logs:          session.Logs,
		Toasts:        session.Toasts,
		HTTPStatus:    resp.Code,
		HasFetchError: session.LastFetchError() != nil,
		Mutations:     session.KV.BuildMutations(session.CookieJar),
	}, nil
}

func ExecBookInfo(session *JSSession, book BookContext) (*ExecutionResult[BookContext], error) {
	b := CloneBookContext(book)
	if session.Source.IsJSBookSource() {
		val, err := session.Eval(session.Source.MainJS+"\n;\ngetBookInfo(book)", map[string]any{"book": &b}, true)
		if err != nil {
			return nil, err
		}
		if m, ok := val.(map[string]any); ok {
			if s := strings.TrimSpace(toString(m["name"])); s != "" {
				b.Name = s
			}
			if s := strings.TrimSpace(toString(m["author"])); s != "" {
				b.Author = s
			}
			if s := strings.TrimSpace(toString(m["intro"])); s != "" {
				b.Intro = s
			}
			if s := strings.TrimSpace(toString(m["tocUrl"])); s != "" {
				b.TocURL = resolveAbsoluteURL(s, session.Source.BookSourceURL)
			}
			if s := strings.TrimSpace(toString(m["coverUrl"])); s != "" {
				b.CoverURL = resolveAbsoluteURL(s, session.Source.BookSourceURL)
			}
		}
		if b.TocURL == "" {
			b.TocURL = b.BookURL
		}
		return &ExecutionResult[BookContext]{
			Data:      b,
			Logs:      session.Logs,
			Mutations: session.KV.BuildMutations(session.CookieJar),
		}, nil
	}

	au, err := NewAnalyzeURL(session, b.BookURL, session.Source.BookSourceURL, "", 1)
	if err != nil {
		return nil, err
	}
	resp, err := fetchWithLoginCheck(session, au)
	if err != nil {
		return nil, err
	}
	b.InfoHTML = resp.Body
	if rule := session.Source.RuleBookInfo; rule != nil {
		rc := NewRuleContext(session, resp.Body, resp.URL, &b, nil)
		if strings.TrimSpace(rule.Init) != "" {
			initVal := rc.evalRuleChain(rule.Init, false)
			if ctxErr := session.Ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			if rc.LastErr != nil {
				return nil, fmt.Errorf("书籍详情初始化失败: %w", rc.LastErr)
			}
			if initVal == nil {
				if ferr := session.LastFetchError(); ferr != nil {
					return nil, fmt.Errorf("书籍详情上游请求失败: %w", ferr)
				}
				return nil, errors.New("书籍详情初始化无有效数据（可能受上游限流或书籍已下架）")
			}
			rc = rc.CloneWithContent(initVal)
		}
		if s := rc.GetString(rule.Name, false); s != "" {
			b.Name = s
		}
		if s := rc.GetString(rule.Author, false); s != "" {
			b.Author = s
		}
		if s := rc.GetString(rule.Intro, false); s != "" {
			b.Intro = s
		}
		if s := rc.GetString(rule.Kind, false); s != "" {
			b.Kind = s
		}
		if s := rc.GetString(rule.CoverURL, true); s != "" {
			b.CoverURL = s
		}
		if s := rc.GetString(rule.LastChapter, false); s != "" {
			b.LatestChapterTitle = s
		}
		if s := rc.GetString(rule.WordCount, false); s != "" {
			b.WordCount = s
		}
		if s := rc.GetString(rule.TocURL, true); s != "" {
			b.TocURL = s
		}
		if ctxErr := session.Ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if b.TocURL == "" && strings.TrimSpace(rule.TocURL) != "" {
			if ferr := session.LastFetchError(); ferr != nil {
				return nil, fmt.Errorf("获取目录地址失败: %w", ferr)
			}
		}
	}
	if b.TocURL == "" {
		if strings.HasPrefix(b.BookURL, "data:") {
			b.TocURL = b.BookURL
		} else {
			b.TocURL = resp.URL
		}
	}
	return &ExecutionResult[BookContext]{
		Data:          b,
		Logs:          session.Logs,
		Toasts:        session.Toasts,
		HasFetchError: session.LastFetchError() != nil,
		Mutations:     session.KV.BuildMutations(session.CookieJar),
	}, nil
}

func ExecChapterList(session *JSSession, book BookContext) (*ExecutionResult[[]SourceChapter], error) {
	b := CloneBookContext(book)
	if b.TocURL == "" {
		b.TocURL = b.BookURL
	}
	if session.Source.IsJSBookSource() {
		val, err := session.Eval(session.Source.MainJS+"\n;\ngetChapterList(book)", map[string]any{"book": &b}, true)
		if err != nil {
			return nil, err
		}
		rawItems := toAnySlice(val)
		out := make([]SourceChapter, 0, len(rawItems))
		for i, it := range rawItems {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			title := strings.TrimSpace(toString(m["title"]))
			if title == "" {
				title = strings.TrimSpace(toString(m["name"]))
			}
			if title == "" {
				continue
			}
			out = append(out, SourceChapter{
				Index:   i,
				Title:   title,
				URL:     resolveAbsoluteURL(toString(m["url"]), b.TocURL),
				BaseURL: b.TocURL,
				BookURL: b.BookURL,
			})
		}
		return &ExecutionResult[[]SourceChapter]{
			Data:      out,
			Logs:      session.Logs,
			Mutations: session.KV.BuildMutations(session.CookieJar),
		}, nil
	}

	body := b.InfoHTML
	baseURL := b.TocURL
	if body == "" || b.TocURL != b.BookURL {
		au, err := NewAnalyzeURL(session, b.TocURL, b.BookURL, "", 1)
		if err != nil {
			return nil, err
		}
		resp, err := fetchWithLoginCheck(session, au)
		if err != nil {
			return nil, err
		}
		body = resp.Body
		baseURL = resp.URL
	}

	rule := session.Source.RuleToc
	if rule == nil || strings.TrimSpace(rule.ChapterList) == "" {
		return nil, errors.New("书源未配置 ruleToc.chapterList")
	}

	listRule := strings.TrimSpace(rule.ChapterList)
	reverse := false
	if strings.HasPrefix(listRule, "-") {
		reverse = true
		listRule = strings.TrimSpace(listRule[1:])
	}

	listRC := NewRuleContext(session, body, baseURL, &b, nil)
	elems := listRC.GetElements(listRule)
	if ctxErr := session.Ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if len(elems) == 0 {
		if listRC.LastErr != nil {
			return nil, fmt.Errorf("解析章节目录失败: %w", listRC.LastErr)
		}
		if ferr := session.LastFetchError(); ferr != nil {
			return nil, fmt.Errorf("拉取章节目录失败: %w", ferr)
		}
	}
	chapters := make([]SourceChapter, 0, len(elems))
	for _, item := range elems {
		ch := &SourceChapter{
			BaseURL:  baseURL,
			BookURL:  b.BookURL,
			Variable: make(map[string]string),
		}
		rc := NewRuleContext(session, item, baseURL, &b, ch)
		ch.Title = strings.TrimSpace(rc.GetString(rule.ChapterName, false))
		ch.URL = strings.TrimSpace(rc.GetString(rule.ChapterURL, true))
		if rule.IsVolume != "" {
			ch.IsVolume = isLegadoTruthy(rc.GetString(rule.IsVolume, false))
		}
		if rule.IsVip != "" {
			ch.IsVip = isLegadoTruthy(rc.GetString(rule.IsVip, false))
		}
		if ch.Title == "" && ch.URL == "" {
			continue
		}
		if ch.URL == "" && !ch.IsVolume {
			ch.URL = baseURL
		}
		chapters = append(chapters, *ch)
	}

	if reverse {
		for i, j := 0, len(chapters)-1; i < j; i, j = i+1, j-1 {
			chapters[i], chapters[j] = chapters[j], chapters[i]
		}
	}
	for i := range chapters {
		chapters[i].Index = i
	}
	if ctxErr := session.Ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if len(chapters) == 0 {
		if ferr := session.LastFetchError(); ferr != nil {
			return nil, fmt.Errorf("章节目录获取失败: %w", ferr)
		}
	}
	return &ExecutionResult[[]SourceChapter]{
		Data:          chapters,
		Logs:          session.Logs,
		Toasts:        session.Toasts,
		HasFetchError: session.LastFetchError() != nil,
		Mutations:     session.KV.BuildMutations(session.CookieJar),
	}, nil
}

func ExecContent(session *JSSession, book BookContext, chapter SourceChapter, nextChapterURL string) (*ExecutionResult[string], error) {
	b := CloneBookContext(book)
	ch := CloneChapter(chapter)

	if session.Source.IsJSBookSource() {
		val, err := session.Eval(session.Source.MainJS+"\n;\ngetContent(book, chapter)", map[string]any{"book": &b, "chapter": &ch}, true)
		if err != nil {
			return nil, err
		}
		imgBase := ch.URL
		if imgBase == "" {
			imgBase = ch.BaseURL
		}
		if imgBase == "" {
			imgBase = session.Source.BookSourceURL
		}
		rawOut := toString(val)
		var out string
		if (b.Type & (BookTypeAudio | BookTypeVideo)) != 0 {
			out = strings.TrimSpace(rawOut)
		} else {
			out = FormatHTMLKeepImg(rawOut, imgBase)
		}
		return &ExecutionResult[string]{
			Data:      out,
			Logs:      session.Logs,
			Mutations: session.KV.BuildMutations(session.CookieJar),
		}, nil
	}

	rule := session.Source.RuleContent
	if rule == nil || strings.TrimSpace(rule.Content) == "" {
		return nil, errors.New("书源未配置 ruleContent.content")
	}
	au, err := NewAnalyzeURL(session, ch.URL, ch.BaseURL, "", 1)
	if err != nil {
		return nil, err
	}
	resp, err := fetchWithLoginCheck(session, au)
	if err != nil {
		return nil, err
	}
	rc := NewRuleContext(session, resp.Body, resp.URL, &b, &ch)
	rc.NextChapterURL = nextChapterURL
	rawContent := rc.GetString(rule.Content, false)
	var cleaned string
	if (b.Type & (BookTypeAudio | BookTypeVideo)) != 0 {
		cleaned = strings.TrimSpace(rawContent)
	} else {
		cleaned = FormatHTMLKeepImg(rawContent, resp.URL)
	}
	if ctxErr := session.Ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if strings.TrimSpace(cleaned) == "" {
		if rc.LastErr != nil {
			return nil, fmt.Errorf("解析章节正文失败: %w", rc.LastErr)
		}
		if ferr := session.LastFetchError(); ferr != nil {
			return nil, fmt.Errorf("拉取章节正文失败: %w", ferr)
		}
	}
	if strings.TrimSpace(rule.ReplaceRegex) != "" {
		rawRep := strings.TrimSpace(rule.ReplaceRegex)
		if strings.HasPrefix(rawRep, "##") {
			_, pat, rep, firstOnly := splitRegexSuffix(rawRep)
			if pat != "" {
				cleaned = toString(applyRegexReplace(cleaned, pat, rep, firstOnly))
			}
		} else {
			cleaned = toString(applyRegexReplace(cleaned, rawRep, "", false))
		}
	}
	return &ExecutionResult[string]{
		Data:           cleaned,
		Logs:           session.Logs,
		Toasts:         session.Toasts,
		RefreshExplore: session.RefreshExplore,
		HasFetchError:  session.LastFetchError() != nil,
		Mutations:      session.KV.BuildMutations(session.CookieJar),
	}, nil
}

// ExecImageDecode 执行书源的 ruleContent.imageDecode 或 coverDecodeJs 图片字节解密。
func ExecImageDecode(session *JSSession, book *BookContext, src string, rawBytes []byte, isCover bool) (*ExecutionResult[[]byte], error) {
	var ruleJS string
	if isCover {
		ruleJS = strings.TrimSpace(session.Source.CoverDecodeJS)
	} else if session.Source.RuleContent != nil {
		ruleJS = strings.TrimSpace(session.Source.RuleContent.ImageDecode)
	}
	if ruleJS == "" {
		return &ExecutionResult[[]byte]{
			Data:      rawBytes,
			Logs:      session.Logs,
			Mutations: session.KV.BuildMutations(session.CookieJar),
		}, nil
	}

	decoded, err := session.EvalBytes(ruleJS, map[string]any{
		"result": rawBytes,
		"src":    src,
		"book":   book,
	}, true)
	if err != nil {
		return nil, fmt.Errorf("图片解密脚本执行失败: %w", err)
	}
	if len(decoded) == 0 {
		return nil, errors.New("图片解密脚本返回空数据")
	}
	return &ExecutionResult[[]byte]{
		Data:      decoded,
		Logs:      session.Logs,
		Toasts:    session.Toasts,
		Mutations: session.KV.BuildMutations(session.CookieJar),
	}, nil
}

type DebugOutcome struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func ExecDebugSource(session *JSSession, key string) *ExecutionResult[DebugOutcome] {
	trimmed := strings.TrimSpace(key)
	fail := func(err error) *ExecutionResult[DebugOutcome] {
		session.LogState(0, "错误: "+err.Error())
		return &ExecutionResult[DebugOutcome]{
			Data:      DebugOutcome{OK: false, Error: err.Error()},
			Logs:      session.Logs,
			Mutations: session.KV.BuildMutations(session.CookieJar),
		}
	}

	session.Log("1/4 开始搜索: " + trimmed)
	sRes, err := ExecSearch(session, trimmed, 1)
	if err != nil {
		return fail(err)
	}
	if len(sRes.Data) == 0 {
		return fail(errors.New("搜索结果为空"))
	}
	first := sRes.Data[0]
	session.Log(fmt.Sprintf("搜索命中 %d 本，取首本《%s》(%s)", len(sRes.Data), first.Name, first.BookURL))

	book := BookContext{
		BookURL:            first.BookURL,
		TocURL:             first.TocURL,
		Origin:             first.Origin,
		OriginName:         first.OriginName,
		Type:               first.Type,
		Name:               first.Name,
		Author:             first.Author,
		Kind:               first.Kind,
		CoverURL:           first.CoverURL,
		Intro:              first.Intro,
		WordCount:          first.WordCount,
		LatestChapterTitle: first.LatestChapterTitle,
		Variable:           first.Variable,
	}

	session.Log("2/4 开始获取书籍详情")
	bRes, err := ExecBookInfo(session, book)
	if err != nil {
		return fail(err)
	}
	book = bRes.Data
	session.Log(fmt.Sprintf("详情获取成功：《%s》 tocUrl=%s", book.Name, book.TocURL))

	session.Log("3/4 开始获取章节目录")
	tRes, err := ExecChapterList(session, book)
	if err != nil {
		return fail(err)
	}
	if len(tRes.Data) == 0 {
		return fail(errors.New("目录章节列表为空"))
	}
	var targetCh *SourceChapter
	for i := range tRes.Data {
		if !tRes.Data[i].IsVolume {
			targetCh = &tRes.Data[i]
			break
		}
	}
	if targetCh == nil {
		return fail(errors.New("目录中没有正文章节"))
	}
	session.Log(fmt.Sprintf("目录共 %d 章，取首章《%s》", len(tRes.Data), targetCh.Title))

	session.Log("4/4 开始获取章节正文")
	cRes, err := ExecContent(session, book, *targetCh, "")
	if err != nil {
		return fail(err)
	}
	preview := cRes.Data
	if len([]rune(preview)) > 200 {
		preview = string([]rune(preview)[:200]) + "…"
	}
	session.LogState(1000, "正文预览: "+preview)

	return &ExecutionResult[DebugOutcome]{
		Data:      DebugOutcome{OK: true},
		Logs:      session.Logs,
		Mutations: session.KV.BuildMutations(session.CookieJar),
	}
}

type LoginActionPayload struct {
	Mode       string            `json:"mode"`
	Form       map[string]string `json:"form"`
	ActionCode string            `json:"actionCode"`
	Action     string            `json:"action"`
	State      map[string]any    `json:"state"`
}

func ExecSourceLoginAction(session *JSSession, payload LoginActionPayload) (*ExecutionResult[any], error) {
	loginJS := strings.TrimSpace(session.Source.MainJS)
	if loginJS == "" {
		rawLogin := strings.TrimSpace(session.Source.LoginURL)
		low := strings.ToLower(rawLogin)
		if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
			loginJS = rawLogin
		}
	}
	loginJS = strings.TrimPrefix(loginJS, "@js:")
	if strings.HasPrefix(strings.ToLower(loginJS), "<js>") {
		loginJS = loginJS[4:]
	}
	if strings.HasSuffix(strings.ToLower(loginJS), "</js>") {
		loginJS = loginJS[:len(loginJS)-5]
	}

	mode := payload.Mode
	if mode == "" {
		mode = "v1-login"
	}

	// 读取已保存的 userInfo 并与本次非空表单输入合并（对齐 Legado LoginUI 行为）
	userInfoKey := "userInfo_" + session.Source.BookSourceURL
	mergedForm := make(map[string]string)
	if existingRaw, ok := session.KV.Get(userInfoKey); ok && strings.TrimSpace(existingRaw) != "" {
		var prev map[string]any
		if json.Unmarshal([]byte(existingRaw), &prev) == nil {
			for k, v := range prev {
				if v != nil {
					mergedForm[k] = fmt.Sprint(v)
				}
			}
		}
	}
	hasNewInput := false
	for k, v := range payload.Form {
		if strings.TrimSpace(v) != "" {
			mergedForm[k] = v
			hasNewInput = true
		}
	}
	if mode == "v1-login" || hasNewInput {
		if len(mergedForm) > 0 {
			raw, _ := json.Marshal(mergedForm)
			session.KV.Put(userInfoKey, string(raw), 0)
		}
	}

	resultMap := make(map[string]any, len(mergedForm)+1)
	for k, v := range mergedForm {
		resultMap[k] = v
	}
	resultMap["get"] = func(k string) string { return mergedForm[k] }

	var data any
	var err error
	switch mode {
	case "v1-login":
		if loginJS != "" {
			data, err = session.Eval(loginJS+"\n;\nif (typeof login === 'function') { login.apply(this); }", map[string]any{"result": resultMap}, true)
		}
	case "v1-action":
		code := payload.ActionCode
		if loginJS != "" {
			code = loginJS + "\n;\n" + payload.ActionCode
		}
		data, err = session.Eval(code, map[string]any{"result": resultMap}, true)
	case "v2-ui":
		data, err = session.Eval(loginJS+"\n;\nloginUi(__loginState)", map[string]any{"__loginState": payload.State}, true)
	case "v2-action":
		data, err = session.Eval(loginJS+"\n;\nloginAction(__loginAction, __loginState, __loginForm)", map[string]any{
			"__loginAction": payload.Action, "__loginState": payload.State, "__loginForm": mergedForm,
		}, true)
	default:
		return nil, fmt.Errorf("未知登录模式: %s", mode)
	}
	if err != nil {
		return nil, err
	}
	return &ExecutionResult[any]{
		Data:           data,
		Logs:           session.Logs,
		Toasts:         session.Toasts,
		RefreshExplore: session.RefreshExplore,
		Mutations:      session.KV.BuildMutations(session.CookieJar),
	}, nil
}
