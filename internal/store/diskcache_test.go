package store

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHybridCacheDiskPersistenceReloadAndClear(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache-resp")

	c1 := NewHybridCache(dir, 1<<20, 4<<20, 100)
	c1.Set("s1:content:ch1", "第一章 持久化正文", 600)
	c1.Set("s1:content:ch2", "第二章 持久化正文", 600)
	c1.Set("s2:content:ch1", "另一书源正文", 600)

	var got string
	if !c1.GetInto("s1:content:ch1", &got) || got != "第一章 持久化正文" {
		t.Fatalf("expected cache hit on c1, got %q", got)
	}
	st1 := c1.Stats()
	if st1.DiskEntries != 3 || st1.DiskBytes <= 0 {
		t.Fatalf("expected 3 disk entries, got %+v", st1)
	}

	// 模拟进程重启：用同一磁盘目录新建 HybridCache，内存 L1 为空，必须从 L2 磁盘恢复命中
	c2 := NewHybridCache(dir, 1<<20, 4<<20, 100)
	st2 := c2.Stats()
	if st2.DiskEntries != 3 || st2.MemEntries != 0 {
		t.Fatalf("expected 3 disk entries and 0 mem entries after reload, got %+v", st2)
	}
	got = ""
	if !c2.GetInto("s1:content:ch2", &got) || got != "第二章 持久化正文" {
		t.Fatalf("expected disk hit after restart, got %q", got)
	}

	// DeletePrefix 应同步删除对应磁盘文件
	c2.DeletePrefix("s1:")
	if c2.GetInto("s1:content:ch1", &got) || c2.GetInto("s1:content:ch2", &got) {
		t.Fatal("expected s1 entries deleted")
	}
	if !c2.GetInto("s2:content:ch1", &got) || got != "另一书源正文" {
		t.Fatalf("expected s2 entry preserved, got %q", got)
	}

	// Clear 应清空磁盘目录所有 .cache 文件
	c2.Clear()
	if c2.Stats().DiskEntries != 0 || c2.Stats().MemEntries != 0 {
		t.Fatalf("expected empty stats after Clear, got %+v", c2.Stats())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("expected 0 files remaining on disk after Clear, got %d", len(entries))
	}
}

func TestHybridCacheLargeItemSkipsL1AndEnforcesDiskByteBudget(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache-budget")

	// L1 上限 512 KiB，L2 上限 400 KiB
	c := NewHybridCache(dir, 512<<10, 400<<10, 100)

	// 构造不可压缩随机数据 ~155 KiB（base64 后再 gzip 压缩约 158~162 KiB，稳定 > 128 KiB 阈值）：
	// 单条必须跳过 L1 只落盘 L2，且 3 条合计 ~480 KiB 必然远超 400 KiB 磁盘配额触发 LRU 淘汰
	makeIncompressible := func(n int) string {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return base64.RawStdEncoding.EncodeToString(b)
	}

	big1 := makeIncompressible(155 << 10)
	big2 := makeIncompressible(155 << 10)
	big3 := makeIncompressible(155 << 10)

	c.Set("s1:search:1", big1, 600)
	st := c.Stats()
	if st.MemEntries != 0 || st.MemBytes != 0 {
		t.Fatalf("expected large item to bypass L1 RAM, got %+v", st)
	}
	if st.DiskEntries != 1 {
		t.Fatalf("expected large item stored on disk, got %+v", st)
	}

	// 写入第 2、3 个大对象，总大小超过 400 KiB 上限，必须按 LRU 淘汰最旧的 big1
	c.Set("s1:search:2", big2, 600)
	c.Set("s1:search:3", big3, 600)

	st = c.Stats()
	if st.DiskBytes > 400<<10 {
		t.Fatalf("disk bytes exceeded budget: %d > %d", st.DiskBytes, 400<<10)
	}
	var out string
	if c.GetInto("s1:search:1", &out) {
		t.Fatal("expected oldest big1 evicted from disk cache")
	}
	if !c.GetInto("s1:search:3", &out) || out != big3 {
		t.Fatal("expected newest big3 still readable from disk cache")
	}
}

func TestHybridCacheCorruptFileAndExpiry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache-corrupt")
	c := NewHybridCache(dir, 0, 1<<20, 100) // 纯磁盘模式（L1=0）

	c.Set("k:short", "soon-expired", 1)
	c.Set("k:corrupt", "will-be-corrupted", 600)

	// 破坏磁盘文件内容，GetInto 必须优雅降级返回 miss 并自动清理坏文件
	corruptPath := filepath.Join(dir, cacheFileName("k:corrupt"))
	if err := os.WriteFile(corruptPath, bytes.Repeat([]byte("bad"), 10), 0o600); err != nil {
		t.Fatal(err)
	}
	var got string
	if c.GetInto("k:corrupt", &got) {
		t.Fatal("expected miss on corrupted disk cache file")
	}
	if _, err := os.Stat(corruptPath); !os.IsNotExist(err) {
		t.Fatal("expected corrupted cache file removed")
	}

	// 等待 1 秒 TTL 过期后验证自动清理
	time.Sleep(1100 * time.Millisecond)
	if c.GetInto("k:short", &got) {
		t.Fatal("expected expired entry to miss")
	}
}
