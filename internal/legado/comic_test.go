package legado

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackma15115/relay-legado/internal/netx"
)

func TestFormatHTMLKeepImgPreservesLazyAndNestedOptions(t *testing.T) {
	raw := `
		<div class="comic">
			<!-- comment -->
			<script>var bad = '<img src="/evil.jpg">';</script>
			<p>第一页说明</p>
			<img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" data-original="/pics/01.jpg" />
			<img src="/pics/02.jpg,{"headers":{"Referer":"https://comic.example.com/ch/1"}}" alt="p2">
			<img data-src="//cdn.example.com/pics/03.webp">
		</div>
	`
	got := FormatHTMLKeepImg(raw, "https://comic.example.com/chapter/1")
	lines := strings.Split(got, "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines, got %d:\n%s", len(lines), got)
	}
	if lines[0] != "第一页说明" {
		t.Fatalf("unexpected line[0]: %q", lines[0])
	}
	if lines[1] != `<img src="https://comic.example.com/pics/01.jpg">` {
		t.Fatalf("unexpected line[1]: %q", lines[1])
	}
	if lines[2] != `<img src="https://comic.example.com/pics/02.jpg,{"headers":{"Referer":"https://comic.example.com/ch/1"}}">` {
		t.Fatalf("unexpected line[2]: %q", lines[2])
	}
	if lines[3] != `<img src="https://cdn.example.com/pics/03.webp">` {
		t.Fatalf("unexpected line[3]: %q", lines[3])
	}
}

func TestRewriteContentImgSrcHandlesNestedHeadersAndSkipsDataURI(t *testing.T) {
	content := strings.Join([]string{
		`<img src="https://img.example.com/1.jpg,{"headers":{"Referer":"https://comic.example.com"}}">`,
		`<img src="data:image/png;base64,AAAA">`,
		`普通文字段落`,
	}, "\n")

	var seen []string
	rewritten := RewriteContentImgSrc(content, func(rawSrc string) string {
		seen = append(seen, rawSrc)
		return "https://relay.example.com/api/v1/asset?u=" + rawSrc
	})

	if len(seen) != 1 {
		t.Fatalf("expected 1 rewritten img, got %d (%v)", len(seen), seen)
	}
	if seen[0] != `https://img.example.com/1.jpg,{"headers":{"Referer":"https://comic.example.com"}}` {
		t.Fatalf("nested headers option truncated: %q", seen[0])
	}
	if !strings.Contains(rewritten, `<img src="data:image/png;base64,AAAA">`) {
		t.Fatalf("data URI should stay untouched: %s", rewritten)
	}
	if !strings.Contains(rewritten, "普通文字段落") {
		t.Fatalf("plain text line lost: %s", rewritten)
	}
}

func TestParseURLOptionHeaders(t *testing.T) {
	urlPart, opt := SplitURLAndOption(`https://img.example.com/1.jpg,{"headers":{"Referer":"https://ref.example","X-Token":"abc"}}`)
	if urlPart != "https://img.example.com/1.jpg" {
		t.Fatalf("unexpected urlPart: %q", urlPart)
	}
	hdrs := ParseURLOptionHeaders(opt)
	if hdrs["Referer"] != "https://ref.example" || hdrs["X-Token"] != "abc" {
		t.Fatalf("unexpected headers: %+v", hdrs)
	}
}

func TestExecImageDecodeXOR(t *testing.T) {
	plainPNG := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02}
	encrypted := make([]byte, len(plainPNG))
	for i, b := range plainPNG {
		encrypted[i] = b ^ 0x5A
	}

	src := BookSource{
		BookSourceURL:  "https://comic.example.com",
		BookSourceName: "加密漫画源",
		BookSourceType: BookSourceTypeImage,
		RuleContent: &ContentRule{
			ImageDecode: `
				var out = new Uint8Array(result.length);
				for (var i = 0; i < result.length; i++) {
					out[i] = result[i] ^ 0x5A;
				}
				out;
			`,
		},
	}

	session := NewJSSession(
		context.Background(),
		5*time.Second,
		src,
		NewMemoryCookieJar(nil),
		NewMemoryKVStore(nil),
		"test-dev",
		func(ctx context.Context, req netx.Request) (*netx.Response, error) {
			return nil, nil
		},
	)
	defer session.Close()

	res, err := ExecImageDecode(session, nil, "https://comic.example.com/1.enc", encrypted, false)
	if err != nil {
		t.Fatalf("ExecImageDecode failed: %v", err)
	}
	if !bytes.Equal(res.Data, plainPNG) {
		t.Fatalf("decoded bytes mismatch: got %x want %x", res.Data, plainPNG)
	}
}
