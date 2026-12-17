package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxDiskEntries = 10000
	maxL1ItemBytesWithL2  = 128 << 10 // 128 KiB compressed (~500 KB raw): 大搜索结果直走磁盘不占 RAM
)

type CacheStats struct {
	Entries      int   `json:"entries"`
	MemEntries   int   `json:"memEntries"`
	MemBytes     int64 `json:"memBytes"`
	MemMaxBytes  int64 `json:"memMaxBytes"`
	DiskEntries  int   `json:"diskEntries"`
	DiskBytes    int64 `json:"diskBytes"`
	DiskMaxBytes int64 `json:"diskMaxBytes"`
}

type diskHeader struct {
	Key       string `json:"k"`
	ExpiresAt int64  `json:"e"` // unix millis
}

type memCacheEntry struct {
	key       string
	gzData    []byte
	expiresAt time.Time
}

type diskCacheEntry struct {
	key       string
	fileName  string
	sizeBytes int64
	expiresAt time.Time
}

// HybridCache 是面向小内存机器（如 2C1G）设计的磁盘优先双层 LRU 缓存：
//   - L1（内存）：严格按字节上限淘汰，且只存 gzip 压缩后的无指针 []byte（GC 零扫描开销）；
//     当启用 L2 磁盘层时，超过 128 KiB（压缩后）的大对象自动跳过 L1 直写磁盘。
//   - L2（磁盘）：将响应以「1 行 JSON 元数据头 + gzip 压缩 JSON 体」原子写入 <dir>/*.cache，
//     严格按磁盘总字节数与条目上限 LRU 淘汰，且支持服务重启后自动恢复热缓存。
type HybridCache struct {
	dir            string
	maxMemBytes    int64
	maxDiskBytes   int64
	maxDiskEntries int

	mu       sync.Mutex
	gen      uint64
	memOrder *list.List
	memMap   map[string]*list.Element
	memBytes int64

	diskOrder *list.List
	diskMap   map[string]*list.Element
	diskBytes int64
}

var (
	cacheGzipWriterPool = sync.Pool{
		New: func() any {
			gw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
			return gw
		},
	}
)

func NewHybridCache(dir string, maxMemBytes, maxDiskBytes int64, maxDiskEntries int) *HybridCache {
	if maxMemBytes < 0 {
		maxMemBytes = 0
	}
	if maxDiskBytes < 0 {
		maxDiskBytes = 0
	}
	if maxDiskEntries <= 0 {
		maxDiskEntries = defaultMaxDiskEntries
	}
	c := &HybridCache{
		dir:            dir,
		maxMemBytes:    maxMemBytes,
		maxDiskBytes:   maxDiskBytes,
		maxDiskEntries: maxDiskEntries,
		memOrder:       list.New(),
		memMap:         make(map[string]*list.Element),
		diskOrder:      list.New(),
		diskMap:        make(map[string]*list.Element),
	}
	if c.maxDiskBytes > 0 && strings.TrimSpace(dir) != "" {
		_ = os.MkdirAll(dir, 0o700)
		c.loadExistingDiskEntries()
	}
	return c
}

func cacheFileName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:]) + ".cache"
}

func encodeGzipJSON(val any) ([]byte, error) {
	raw, err := json.Marshal(val)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.Grow(len(raw)/3 + 64)
	gw := cacheGzipWriterPool.Get().(*gzip.Writer)
	gw.Reset(&buf)
	_, wErr := gw.Write(raw)
	cErr := gw.Close()
	gw.Reset(io.Discard)
	cacheGzipWriterPool.Put(gw)
	if wErr != nil {
		return nil, wErr
	}
	if cErr != nil {
		return nil, cErr
	}
	return buf.Bytes(), nil
}

func decodeGzipJSON(gzBytes []byte, dst any) error {
	gr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return err
	}
	defer gr.Close()
	return json.NewDecoder(gr).Decode(dst)
}

func (c *HybridCache) l1ItemLimit() int64 {
	if c.maxMemBytes <= 0 {
		return 0
	}
	if c.maxDiskBytes > 0 {
		if maxL1ItemBytesWithL2 < c.maxMemBytes {
			return maxL1ItemBytesWithL2
		}
		return c.maxMemBytes
	}
	// 纯内存模式（关闭磁盘层）时允许缓存到上限的一半
	half := c.maxMemBytes / 2
	if half < 64<<10 {
		return c.maxMemBytes
	}
	return half
}

func (c *HybridCache) loadExistingDiskEntries() {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	type scanned struct {
		entry   diskCacheEntry
		modTime time.Time
	}
	now := time.Now()
	found := make([]scanned, 0, len(entries))

	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		fullPath := filepath.Join(c.dir, name)
		if strings.HasPrefix(name, ".tmp-") {
			_ = os.Remove(fullPath)
			continue
		}
		if !strings.HasSuffix(name, ".cache") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		hdr, ok := readDiskHeader(fullPath)
		if !ok || hdr.Key == "" {
			_ = os.Remove(fullPath)
			continue
		}
		exp := time.UnixMilli(hdr.ExpiresAt)
		if !now.Before(exp) {
			_ = os.Remove(fullPath)
			continue
		}
		found = append(found, scanned{
			entry: diskCacheEntry{
				key:       hdr.Key,
				fileName:  name,
				sizeBytes: info.Size(),
				expiresAt: exp,
			},
			modTime: info.ModTime(),
		})
	}

	// 按修改时间从旧到新依次 PushFront，使最新的位于 LRU 头部
	sort.Slice(found, func(i, j int) bool {
		return found[i].modTime.Before(found[j].modTime)
	})

	c.mu.Lock()
	var toRemove []string
	for _, s := range found {
		e := s.entry
		if prevEl, exists := c.diskMap[e.key]; exists {
			prev := prevEl.Value.(*diskCacheEntry)
			c.diskBytes -= prev.sizeBytes
			c.diskOrder.Remove(prevEl)
		}
		el := c.diskOrder.PushFront(&e)
		c.diskMap[e.key] = el
		c.diskBytes += e.sizeBytes
	}
	toRemove = append(toRemove, c.evictDiskLocked()...)
	c.mu.Unlock()

	for _, p := range toRemove {
		_ = os.Remove(p)
	}
}

func readDiskHeader(path string) (diskHeader, bool) {
	f, err := os.Open(path)
	if err != nil {
		return diskHeader{}, false
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 512)
	line, err := r.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return diskHeader{}, false
	}
	var hdr diskHeader
	if err := json.Unmarshal(bytes.TrimSpace(line), &hdr); err != nil {
		return diskHeader{}, false
	}
	return hdr, true
}

func readDiskPayload(path string) ([]byte, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	nl := bytes.IndexByte(raw, '\n')
	if nl < 0 || nl+1 >= len(raw) {
		return nil, false
	}
	return raw[nl+1:], true
}

func (c *HybridCache) writeDiskFile(fileName string, hdrLine, gzBytes []byte) (int64, error) {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(c.dir, ".tmp-*")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	n1, err := tmp.Write(hdrLine)
	if err != nil {
		_ = tmp.Close()
		return 0, err
	}
	n2, err := tmp.Write(gzBytes)
	if err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	dst := filepath.Join(c.dir, fileName)
	if err := os.Rename(tmpName, dst); err != nil {
		return 0, err
	}
	ok = true
	return int64(n1 + n2), nil
}

func (c *HybridCache) putMemLocked(key string, gzBytes []byte, exp time.Time) {
	limit := c.l1ItemLimit()
	size := int64(len(gzBytes))
	if limit <= 0 || size == 0 || size > limit {
		return
	}
	if el, exists := c.memMap[key]; exists {
		ent := el.Value.(*memCacheEntry)
		c.memBytes -= int64(len(ent.gzData))
		ent.gzData = gzBytes
		ent.expiresAt = exp
		c.memBytes += size
		c.memOrder.MoveToFront(el)
	} else {
		el := c.memOrder.PushFront(&memCacheEntry{
			key:       key,
			gzData:    gzBytes,
			expiresAt: exp,
		})
		c.memMap[key] = el
		c.memBytes += size
	}
	for c.memBytes > c.maxMemBytes {
		back := c.memOrder.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*memCacheEntry)
		c.memOrder.Remove(back)
		delete(c.memMap, ent.key)
		c.memBytes -= int64(len(ent.gzData))
	}
}

func (c *HybridCache) removeMemLocked(key string) {
	if el, ok := c.memMap[key]; ok {
		ent := el.Value.(*memCacheEntry)
		c.memOrder.Remove(el)
		delete(c.memMap, key)
		c.memBytes -= int64(len(ent.gzData))
	}
}

func (c *HybridCache) evictDiskLocked() []string {
	var removed []string
	for (c.maxDiskBytes > 0 && c.diskBytes > c.maxDiskBytes) || c.diskOrder.Len() > c.maxDiskEntries {
		back := c.diskOrder.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*diskCacheEntry)
		c.diskOrder.Remove(back)
		delete(c.diskMap, ent.key)
		c.diskBytes -= ent.sizeBytes
		removed = append(removed, filepath.Join(c.dir, ent.fileName))
	}
	return removed
}

func (c *HybridCache) GetInto(key string, dst any) bool {
	now := time.Now()

	// 1. 先查 L1 内存热点缓存
	c.mu.Lock()
	if el, ok := c.memMap[key]; ok {
		ent := el.Value.(*memCacheEntry)
		if !ent.expiresAt.IsZero() && now.After(ent.expiresAt) {
			c.memOrder.Remove(el)
			delete(c.memMap, key)
			c.memBytes -= int64(len(ent.gzData))
		} else {
			gz := ent.gzData
			c.memOrder.MoveToFront(el)
			c.mu.Unlock()
			if err := decodeGzipJSON(gz, dst); err == nil {
				return true
			}
			c.mu.Lock()
			c.removeMemLocked(key)
			c.mu.Unlock()
			return false
		}
	}

	// 2. 再查 L2 磁盘缓存索引
	if c.maxDiskBytes <= 0 {
		c.mu.Unlock()
		return false
	}
	el, ok := c.diskMap[key]
	if !ok {
		c.mu.Unlock()
		return false
	}
	ent := el.Value.(*diskCacheEntry)
	filePath := filepath.Join(c.dir, ent.fileName)
	exp := ent.expiresAt
	if !exp.IsZero() && now.After(exp) {
		c.diskOrder.Remove(el)
		delete(c.diskMap, key)
		c.diskBytes -= ent.sizeBytes
		c.mu.Unlock()
		_ = os.Remove(filePath)
		return false
	}
	c.diskOrder.MoveToFront(el)
	c.mu.Unlock()

	// 3. 在锁外读取并解码磁盘压缩文件
	gz, readOK := readDiskPayload(filePath)
	if !readOK {
		c.dropDiskEntry(key, filePath, true)
		return false
	}
	if err := decodeGzipJSON(gz, dst); err != nil {
		c.dropDiskEntry(key, filePath, true)
		return false
	}

	// 4. 符合小体积阈值时回填到 L1 热点缓存
	if c.l1ItemLimit() > 0 && int64(len(gz)) <= c.l1ItemLimit() {
		c.mu.Lock()
		if _, stillOnDisk := c.diskMap[key]; stillOnDisk {
			c.putMemLocked(key, gz, exp)
		}
		c.mu.Unlock()
	}
	return true
}

func (c *HybridCache) dropDiskEntry(key, filePath string, removeFile bool) {
	c.mu.Lock()
	if el, ok := c.diskMap[key]; ok {
		ent := el.Value.(*diskCacheEntry)
		c.diskOrder.Remove(el)
		delete(c.diskMap, key)
		c.diskBytes -= ent.sizeBytes
	}
	c.removeMemLocked(key)
	c.mu.Unlock()
	if removeFile && filePath != "" {
		_ = os.Remove(filePath)
	}
}

func (c *HybridCache) Set(key string, val any, ttlSec int) {
	if ttlSec <= 0 {
		return
	}
	if c.maxMemBytes <= 0 && c.maxDiskBytes <= 0 {
		return
	}

	gzBytes, err := encodeGzipJSON(val)
	if err != nil {
		return
	}
	exp := time.Now().Add(time.Duration(ttlSec) * time.Second)

	c.mu.Lock()
	startGen := c.gen
	c.mu.Unlock()

	var wroteFile string
	var wroteSize int64
	if c.maxDiskBytes > 0 && strings.TrimSpace(c.dir) != "" {
		hdrRaw, hErr := json.Marshal(diskHeader{Key: key, ExpiresAt: exp.UnixMilli()})
		if hErr == nil {
			hdrLine := append(hdrRaw, '\n')
			if int64(len(hdrLine)+len(gzBytes)) <= c.maxDiskBytes {
				fname := cacheFileName(key)
				if sz, wErr := c.writeDiskFile(fname, hdrLine, gzBytes); wErr == nil {
					wroteFile = fname
					wroteSize = sz
				}
			}
		}
	}

	var evictedPaths []string
	c.mu.Lock()
	if c.gen != startGen {
		c.mu.Unlock()
		if wroteFile != "" {
			_ = os.Remove(filepath.Join(c.dir, wroteFile))
		}
		return
	}
	if wroteFile != "" {
		if el, exists := c.diskMap[key]; exists {
			ent := el.Value.(*diskCacheEntry)
			c.diskBytes -= ent.sizeBytes
			ent.fileName = wroteFile
			ent.sizeBytes = wroteSize
			ent.expiresAt = exp
			c.diskBytes += wroteSize
			c.diskOrder.MoveToFront(el)
		} else {
			el := c.diskOrder.PushFront(&diskCacheEntry{
				key:       key,
				fileName:  wroteFile,
				sizeBytes: wroteSize,
				expiresAt: exp,
			})
			c.diskMap[key] = el
			c.diskBytes += wroteSize
		}
		evictedPaths = c.evictDiskLocked()
	}
	// 大对象自动跳过 L1（若之前存在旧值则顺带移除避免脏读）
	if int64(len(gzBytes)) <= c.l1ItemLimit() {
		c.putMemLocked(key, gzBytes, exp)
	} else {
		c.removeMemLocked(key)
	}
	c.mu.Unlock()

	for _, p := range evictedPaths {
		_ = os.Remove(p)
	}
}

func (c *HybridCache) DeletePrefix(prefix string) {
	var filesToRemove []string
	c.mu.Lock()
	c.gen++
	for k, el := range c.memMap {
		if strings.HasPrefix(k, prefix) {
			ent := el.Value.(*memCacheEntry)
			c.memOrder.Remove(el)
			delete(c.memMap, k)
			c.memBytes -= int64(len(ent.gzData))
		}
	}
	for k, el := range c.diskMap {
		if strings.HasPrefix(k, prefix) {
			ent := el.Value.(*diskCacheEntry)
			c.diskOrder.Remove(el)
			delete(c.diskMap, k)
			c.diskBytes -= ent.sizeBytes
			filesToRemove = append(filesToRemove, filepath.Join(c.dir, ent.fileName))
		}
	}
	c.mu.Unlock()

	for _, p := range filesToRemove {
		_ = os.Remove(p)
	}
}

func (c *HybridCache) Clear() {
	c.mu.Lock()
	c.gen++
	c.memOrder.Init()
	c.memMap = make(map[string]*list.Element)
	c.memBytes = 0
	c.diskOrder.Init()
	c.diskMap = make(map[string]*list.Element)
	c.diskBytes = 0
	dir := c.dir
	hasDisk := c.maxDiskBytes > 0 && strings.TrimSpace(dir) != ""
	c.mu.Unlock()

	if hasDisk {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, de := range entries {
				if de.IsDir() {
					continue
				}
				name := de.Name()
				if strings.HasSuffix(name, ".cache") || strings.HasPrefix(name, ".tmp-") {
					_ = os.Remove(filepath.Join(dir, name))
				}
			}
		}
	}
}

func (c *HybridCache) Len() int {
	return c.Stats().Entries
}

func (c *HybridCache) Stats() CacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	entries := len(c.diskMap)
	if len(c.memMap) > 0 {
		for k := range c.memMap {
			if _, onDisk := c.diskMap[k]; !onDisk {
				entries++
			}
		}
	}
	return CacheStats{
		Entries:      entries,
		MemEntries:   len(c.memMap),
		MemBytes:     c.memBytes,
		MemMaxBytes:  c.maxMemBytes,
		DiskEntries:  len(c.diskMap),
		DiskBytes:    c.diskBytes,
		DiskMaxBytes: c.maxDiskBytes,
	}
}
