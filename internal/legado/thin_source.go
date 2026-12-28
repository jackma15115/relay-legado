package legado

import (
	"encoding/json"
	"net/url"
	"strings"
)

type ThinSourceInput struct {
	ID           string
	Source       BookSource
	Enabled      bool
	DisplayName  string
	DisplayGroup string
	DisplayType  *int
}

type ThinSourceOptions struct {
	BaseURL              string
	ClientAPIKey         string
	ProxyCover           bool
	ExploreKindsBySource map[string][]ExploreKind
	IncludeAggregate     bool
	AggregateOnly        bool
}

func buildThinAuthHeader(apiKey string) string {
	key := strings.TrimSpace(apiKey)
	if key == "" {
		return ""
	}
	raw, _ := json.Marshal(map[string]string{"Authorization": "Bearer " + key})
	return string(raw)
}

func buildThinExploreURL(sourceID string, kinds []ExploreKind) string {
	if len(kinds) == 0 {
		return ""
	}
	type thinKind struct {
		Title string          `json:"title"`
		URL   string          `json:"url"`
		Style *FlexChildStyle `json:"style,omitempty"`
	}
	var items []thinKind
	for _, k := range kinds {
		title := strings.TrimSpace(k.Title)
		if title == "" {
			continue
		}
		if strings.EqualFold(k.Type, "button") || strings.EqualFold(k.Type, "text") || strings.TrimSpace(k.Action) != "" {
			continue
		}
		rawURL := strings.TrimSpace(k.URL)
		mapped := ""
		if rawURL != "" {
			mapped = "/api/v1/explore?source=" + url.QueryEscape(sourceID) +
				"&url=" + url.QueryEscape(rawURL) + "&page={{page}}"
		}
		items = append(items, thinKind{Title: title, URL: mapped, Style: k.Style})
	}
	if len(items) == 0 {
		return ""
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return string(raw)
}

func buildThinBookSource(in ThinSourceInput, opts ThinSourceOptions) BookSource {
	base := strings.TrimRight(opts.BaseURL, "/")
	id := in.ID
	src := in.Source
	header := buildThinAuthHeader(opts.ClientAPIKey)
	coverField := "$.coverUrl"
	bookCoverField := "$.data.coverUrl"
	if opts.ProxyCover {
		coverField = "$.coverProxyUrl"
		bookCoverField = "$.data.coverProxyUrl"
	}

	hasSearch := strings.TrimSpace(src.SearchURL) != "" || src.IsJSBookSource()
	exploreURL := buildThinExploreURL(id, opts.ExploreKindsBySource[id])
	enabledTrue := true
	exploreEnabled := exploreURL != ""

	customName := strings.TrimSpace(in.DisplayName)
	customGroup := strings.TrimSpace(in.DisplayGroup)

	sourceName := "[Relay] " + src.BookSourceName
	if customName != "" {
		sourceName = customName
	}

	var sourceGroup string
	switch {
	case customGroup != "":
		sourceGroup = customGroup
	case customName != "":
		// 自定义对外名称时默认不再透传上游原分组，避免间接暴露上游标识
		sourceGroup = "Relay"
	default:
		groups := []string{"Relay"}
		if g := strings.TrimSpace(src.BookSourceGroup); g != "" {
			groups = append(groups, g)
		}
		sourceGroup = strings.Join(groups, ",")
	}

	listRule := &BookListRule{
		BookList:    "$.data",
		Name:        "$.name",
		Author:      "$.author",
		Kind:        "$.kind",
		Intro:       "$.intro",
		CoverURL:    coverField,
		LastChapter: "$.lastChapter",
		WordCount:   "$.wordCount",
		BookURL:     "$.bookApiUrl",
	}

	publicType := src.BookSourceType
	if in.DisplayType != nil && *in.DisplayType >= BookSourceTypeText && *in.DisplayType <= BookSourceTypeVideo {
		publicType = *in.DisplayType
	}

	imageStyle := ""
	if src.RuleContent != nil {
		imageStyle = strings.TrimSpace(src.RuleContent.ImageStyle)
	}
	if publicType == BookSourceTypeImage && imageStyle == "" {
		imageStyle = "FULL"
	}

	out := BookSource{
		BookSourceURL:     base + "/api/v1/s/" + url.PathEscape(id),
		BookSourceName:    sourceName,
		BookSourceGroup:   sourceGroup,
		BookSourceType:    publicType,
		BookSourceComment: "由 BookSource Relay 自动生成的零 JS 薄书源（sourceId=" + id + "）。上游脚本、登录会话与限流均在服务端统一托管。",
		Enabled:           &enabledTrue,
		EnabledExplore:    &exploreEnabled,
		CustomOrder:       src.CustomOrder,
		Header:            header,
		RuleSearch:        listRule,
		RuleBookInfo: &BookInfoRule{
			Name:        "$.data.name",
			Author:      "$.data.author",
			Intro:       "$.data.intro",
			Kind:        "$.data.kind",
			CoverURL:    bookCoverField,
			LastChapter: "$.data.lastChapter",
			WordCount:   "$.data.wordCount",
			TocURL:      "$.data.tocApiUrl",
		},
		RuleToc: &TocRule{
			ChapterList: "$.data",
			ChapterName: "$.title",
			ChapterURL:  "$.contentApiUrl",
			IsVolume:    "$.isVolume",
			IsVip:       "$.isVip",
		},
		RuleContent: &ContentRule{
			Title:      "$.data.title",
			Content:    "$.data.content",
			ImageStyle: imageStyle,
		},
	}
	if hasSearch {
		out.SearchURL = base + "/api/v1/search?source=" + url.QueryEscape(id) + "&q={{key}}&page={{page}}"
	}
	if exploreEnabled {
		out.ExploreURL = exploreURL
		out.RuleExplore = listRule
	}
	return out
}

func buildAggregateThinBookSource(opts ThinSourceOptions) BookSource {
	base := strings.TrimRight(opts.BaseURL, "/")
	header := buildThinAuthHeader(opts.ClientAPIKey)
	coverField := "$.coverUrl"
	bookCoverField := "$.data.coverUrl"
	if opts.ProxyCover {
		coverField = "$.coverProxyUrl"
		bookCoverField = "$.data.coverProxyUrl"
	}
	t := true
	f := false
	return BookSource{
		BookSourceURL:     base + "/api/v1/s/all",
		BookSourceName:    "[Relay] 全源聚合",
		BookSourceGroup:   "Relay",
		BookSourceType:    BookSourceTypeText,
		BookSourceComment: "由 BookSource Relay 自动生成的全源聚合薄书源：一次搜索自动并发查询全部已启用书源。",
		Enabled:           &t,
		EnabledExplore:    &f,
		CustomOrder:       -100,
		Header:            header,
		SearchURL:         base + "/api/v1/search?source=all&q={{key}}&page={{page}}",
		RuleSearch: &BookListRule{
			BookList:    "$.data",
			Name:        "$.name",
			Author:      "$.author",
			Kind:        "$.kind",
			Intro:       "$.intro",
			CoverURL:    coverField,
			LastChapter: "$.lastChapter",
			WordCount:   "$.wordCount",
			BookURL:     "$.bookApiUrl",
		},
		RuleBookInfo: &BookInfoRule{
			Name:        "$.data.name",
			Author:      "$.data.author",
			Intro:       "$.data.intro",
			Kind:        "$.data.kind",
			CoverURL:    bookCoverField,
			LastChapter: "$.data.lastChapter",
			WordCount:   "$.data.wordCount",
			TocURL:      "$.data.tocApiUrl",
		},
		RuleToc: &TocRule{
			ChapterList: "$.data",
			ChapterName: "$.title",
			ChapterURL:  "$.contentApiUrl",
			IsVolume:    "$.isVolume",
			IsVip:       "$.isVip",
		},
		RuleContent: &ContentRule{
			Title:   "$.data.title",
			Content: "$.data.content",
		},
	}
}

func BuildThinBookSourceList(list []ThinSourceInput, opts ThinSourceOptions) []BookSource {
	enabled := make([]ThinSourceInput, 0, len(list))
	for _, m := range list {
		if m.Enabled {
			enabled = append(enabled, m)
		}
	}
	if len(enabled) == 0 {
		return []BookSource{}
	}
	if opts.AggregateOnly {
		return []BookSource{buildAggregateThinBookSource(opts)}
	}
	out := make([]BookSource, 0, len(enabled)+1)
	if opts.IncludeAggregate {
		out = append(out, buildAggregateThinBookSource(opts))
	}
	for _, m := range enabled {
		out = append(out, buildThinBookSource(m, opts))
	}
	return out
}
