package legado

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/dop251/goja"
)

func bytesToJSUint8Array(vm *goja.Runtime, data []byte) goja.Value {
	cp := make([]byte, len(data))
	copy(cp, data)
	ab := vm.NewArrayBuffer(cp)
	if ctor, ok := goja.AssertConstructor(vm.Get("Uint8Array")); ok {
		if obj, err := ctor(nil, vm.ToValue(ab)); err == nil {
			return obj
		}
	}
	return vm.ToValue(cp)
}

func extractLiveByteSlice(vm *goja.Runtime, v goja.Value) ([]byte, bool) {
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return nil, false
	}
	if b, ok := v.Export().([]byte); ok {
		return b, true
	}
	if ab, ok := v.Export().(goja.ArrayBuffer); ok {
		return ab.Bytes(), true
	}
	obj := v.ToObject(vm)
	if obj != nil {
		if bufVal := obj.Get("buffer"); bufVal != nil && !goja.IsUndefined(bufVal) && !goja.IsNull(bufVal) {
			if ab, ok := bufVal.Export().(goja.ArrayBuffer); ok {
				raw := ab.Bytes()
				off := 0
				length := len(raw)
				if ov := obj.Get("byteOffset"); ov != nil && !goja.IsUndefined(ov) {
					off = int(ov.ToInteger())
				}
				if lv := obj.Get("byteLength"); lv != nil && !goja.IsUndefined(lv) {
					length = int(lv.ToInteger())
				}
				if off >= 0 && length >= 0 && off+length <= len(raw) {
					return raw[off : off+length], true
				}
			}
		}
	}
	return nil, false
}

func jsValToBytes(vm *goja.Runtime, v goja.Value) []byte {
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return nil
	}
	if b, ok := extractLiveByteSlice(vm, v); ok {
		cp := make([]byte, len(b))
		copy(cp, b)
		return cp
	}
	exp := v.Export()
	switch x := exp.(type) {
	case string:
		return []byte(x)
	case []byte:
		cp := make([]byte, len(x))
		copy(cp, x)
		return cp
	case []any:
		out := make([]byte, len(x))
		for i, item := range x {
			switch n := item.(type) {
			case int64:
				out[i] = byte(n)
			case float64:
				out[i] = byte(int(n))
			case int:
				out[i] = byte(n)
			}
		}
		return out
	}
	if obj := v.ToObject(vm); obj != nil {
		if lv := obj.Get("length"); lv != nil && !goja.IsUndefined(lv) && !goja.IsNull(lv) {
			n := int(lv.ToInteger())
			if n >= 0 && n <= 32<<20 {
				out := make([]byte, n)
				for i := 0; i < n; i++ {
					if ev := obj.Get(strconv.Itoa(i)); ev != nil && !goja.IsUndefined(ev) {
						out[i] = byte(ev.ToInteger())
					}
				}
				return out
			}
		}
	}
	return toBytes(exp)
}

func toBytes(v any) []byte {
	switch x := v.(type) {
	case nil:
		return nil
	case []byte:
		return x
	case string:
		return []byte(x)
	default:
		return []byte(fmt.Sprint(x))
	}
}

func computeHMAC(data []byte, alg string, key []byte) []byte {
	low := strings.ToLower(strings.TrimSpace(alg))
	switch {
	case strings.Contains(low, "md5"):
		m := hmac.New(md5.New, key)
		m.Write(data)
		return m.Sum(nil)
	case strings.Contains(low, "sha1"):
		m := hmac.New(sha1.New, key)
		m.Write(data)
		return m.Sum(nil)
	default:
		m := hmac.New(sha256.New, key)
		m.Write(data)
		return m.Sum(nil)
	}
}

func pkcs7Pad(src []byte, blockSize int) []byte {
	pad := blockSize - (len(src) % blockSize)
	out := make([]byte, len(src)+pad)
	copy(out, src)
	for i := len(src); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(src []byte, blockSize int) ([]byte, error) {
	if len(src) == 0 || len(src)%blockSize != 0 {
		return nil, errors.New("invalid padded length")
	}
	n := int(src[len(src)-1])
	if n == 0 || n > blockSize || n > len(src) {
		return nil, errors.New("invalid padding byte")
	}
	for i := len(src) - n; i < len(src); i++ {
		if src[i] != byte(n) {
			return nil, errors.New("padding mismatch")
		}
	}
	return src[:len(src)-n], nil
}

func SymmetricEncrypt(transformation string, key, iv, plain []byte) ([]byte, error) {
	upper := strings.ToUpper(strings.TrimSpace(transformation))
	parts := strings.Split(upper, "/")
	alg := parts[0]
	mode := "ECB"
	padding := "PKCS5PADDING"
	if len(parts) >= 2 && parts[1] != "" {
		mode = parts[1]
	}
	if len(parts) >= 3 && parts[2] != "" {
		padding = parts[2]
	}

	var block cipher.Block
	var err error
	switch alg {
	case "DES":
		block, err = des.NewCipher(key)
	default:
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		return nil, err
	}

	if mode == "GCM" {
		gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
		if err != nil {
			return nil, err
		}
		return gcm.Seal(nil, iv, plain, nil), nil
	}

	data := plain
	if !strings.Contains(padding, "NOPADDING") {
		data = pkcs7Pad(plain, block.BlockSize())
	} else if len(data)%block.BlockSize() != 0 {
		return nil, errors.New("input not multiple of block size")
	}

	out := make([]byte, len(data))
	switch mode {
	case "CBC":
		if len(iv) != block.BlockSize() {
			return nil, errors.New("invalid CBC IV length")
		}
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	default:
		bs := block.BlockSize()
		for i := 0; i < len(data); i += bs {
			block.Encrypt(out[i:i+bs], data[i:i+bs])
		}
	}
	return out, nil
}

func SymmetricDecrypt(transformation string, key, iv, ciphertext []byte) ([]byte, error) {
	upper := strings.ToUpper(strings.TrimSpace(transformation))
	parts := strings.Split(upper, "/")
	alg := parts[0]
	mode := "ECB"
	padding := "PKCS5PADDING"
	if len(parts) >= 2 && parts[1] != "" {
		mode = parts[1]
	}
	if len(parts) >= 3 && parts[2] != "" {
		padding = parts[2]
	}

	var block cipher.Block
	var err error
	switch alg {
	case "DES":
		block, err = des.NewCipher(key)
	default:
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		return nil, err
	}

	if mode == "GCM" {
		gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
		if err != nil {
			return nil, err
		}
		return gcm.Open(nil, iv, ciphertext, nil)
	}

	bs := block.BlockSize()
	if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
		return nil, errors.New("invalid ciphertext length")
	}
	out := make([]byte, len(ciphertext))
	switch mode {
	case "CBC":
		if len(iv) != bs {
			return nil, errors.New("invalid CBC IV length")
		}
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	default:
		for i := 0; i < len(ciphertext); i += bs {
			block.Decrypt(out[i:i+bs], ciphertext[i:i+bs])
		}
	}
	if strings.Contains(padding, "NOPADDING") {
		return out, nil
	}
	return pkcs7Unpad(out, bs)
}

func decodeCipherInput(v any) []byte {
	switch x := v.(type) {
	case []byte:
		return x
	case string:
		s := strings.TrimSpace(x)
		if dec, err := base64.StdEncoding.DecodeString(s); err == nil {
			return dec
		}
		if dec, err := hex.DecodeString(s); err == nil {
			return dec
		}
		return []byte(s)
	default:
		return toBytes(v)
	}
}

func buildSymmetricCryptoJS(vm *goja.Runtime, transformation string, key, iv []byte) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("encryptBase64", func(plain any) string {
		enc, err := SymmetricEncrypt(transformation, key, iv, toBytes(plain))
		if err != nil {
			return ""
		}
		return base64.StdEncoding.EncodeToString(enc)
	})
	_ = obj.Set("encryptHex", func(plain any) string {
		enc, err := SymmetricEncrypt(transformation, key, iv, toBytes(plain))
		if err != nil {
			return ""
		}
		return hex.EncodeToString(enc)
	})
	_ = obj.Set("decryptStr", func(cipherIn any) string {
		dec, err := SymmetricDecrypt(transformation, key, iv, decodeCipherInput(cipherIn))
		if err != nil {
			return ""
		}
		return string(dec)
	})
	_ = obj.Set("decrypt", func(cipherIn any) goja.Value {
		dec, err := SymmetricDecrypt(transformation, key, iv, decodeCipherInput(cipherIn))
		if err != nil {
			return goja.Null()
		}
		return bytesToJSUint8Array(vm, dec)
	})
	return obj
}

func buildJavaxCryptoPackage(vm *goja.Runtime) *goja.Object {
	javaxCrypto := vm.NewObject()

	secretKeySpecCtor := func(call goja.ConstructorCall) *goja.Object {
		var keyBytes []byte
		alg := "AES"
		if len(call.Arguments) >= 1 {
			keyBytes = jsValToBytes(vm, call.Arguments[0])
		}
		if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Arguments[1]) {
			alg = call.Arguments[1].String()
		}
		obj := vm.NewObject()
		_ = obj.Set("__keyBytes", keyBytes)
		_ = obj.Set("__alg", alg)
		_ = obj.Set("getAlgorithm", func() string { return alg })
		_ = obj.Set("getEncoded", func() goja.Value { return bytesToJSUint8Array(vm, keyBytes) })
		return obj
	}

	gcmSpecCtor := func(call goja.ConstructorCall) *goja.Object {
		tLen := 128
		var ivBytes []byte
		if len(call.Arguments) >= 1 {
			tLen = int(call.Arguments[0].ToInteger())
		}
		if len(call.Arguments) >= 2 {
			ivBytes = jsValToBytes(vm, call.Arguments[1])
		}
		obj := vm.NewObject()
		_ = obj.Set("__tLen", tLen)
		_ = obj.Set("__ivBytes", ivBytes)
		return obj
	}

	ivSpecCtor := func(call goja.ConstructorCall) *goja.Object {
		var ivBytes []byte
		if len(call.Arguments) >= 1 {
			ivBytes = jsValToBytes(vm, call.Arguments[0])
		}
		obj := vm.NewObject()
		_ = obj.Set("__ivBytes", ivBytes)
		return obj
	}

	specObj := vm.NewObject()
	_ = specObj.Set("SecretKeySpec", secretKeySpecCtor)
	_ = specObj.Set("GCMParameterSpec", gcmSpecCtor)
	_ = specObj.Set("IvParameterSpec", ivSpecCtor)
	_ = javaxCrypto.Set("spec", specObj)

	cipherClass := vm.NewObject()
	_ = cipherClass.Set("ENCRYPT_MODE", 1)
	_ = cipherClass.Set("DECRYPT_MODE", 2)
	_ = cipherClass.Set("getInstance", func(transformation string) *goja.Object {
		inst := vm.NewObject()
		mode := 2
		var keyBytes []byte
		var ivBytes []byte
		tagBits := 128

		_ = inst.Set("init", func(call goja.FunctionCall) goja.Value {
			if len(call.Arguments) >= 1 {
				mode = int(call.Arguments[0].ToInteger())
			}
			if len(call.Arguments) >= 2 && call.Arguments[1] != nil && !goja.IsNull(call.Arguments[1]) {
				kObj := call.Arguments[1].ToObject(vm)
				if kv := kObj.Get("__keyBytes"); kv != nil && !goja.IsUndefined(kv) {
					keyBytes = jsValToBytes(vm, kv)
				}
			}
			if len(call.Arguments) >= 3 && call.Arguments[2] != nil && !goja.IsNull(call.Arguments[2]) && !goja.IsUndefined(call.Arguments[2]) {
				pObj := call.Arguments[2].ToObject(vm)
				if ivv := pObj.Get("__ivBytes"); ivv != nil && !goja.IsUndefined(ivv) {
					ivBytes = jsValToBytes(vm, ivv)
				}
				if tv := pObj.Get("__tLen"); tv != nil && !goja.IsUndefined(tv) {
					tagBits = int(tv.ToInteger())
				}
			}
			return goja.Undefined()
		})

		_ = inst.Set("doFinal", func(call goja.FunctionCall) goja.Value {
			var input []byte
			if len(call.Arguments) >= 1 {
				input = jsValToBytes(vm, call.Arguments[0])
			}
			upper := strings.ToUpper(strings.TrimSpace(transformation))
			if strings.Contains(upper, "GCM") {
				block, err := aes.NewCipher(keyBytes)
				if err != nil {
					panic(vm.NewGoError(err))
				}
				var aead cipher.AEAD
				tagBytes := tagBits / 8
				if tagBytes > 0 && tagBytes != 16 && len(ivBytes) == 12 {
					aead, err = cipher.NewGCMWithTagSize(block, tagBytes)
				} else {
					aead, err = cipher.NewGCMWithNonceSize(block, len(ivBytes))
				}
				if err != nil {
					panic(vm.NewGoError(err))
				}
				if mode == 1 {
					out := aead.Seal(nil, ivBytes, input, nil)
					return bytesToJSUint8Array(vm, out)
				}
				plain, err := aead.Open(nil, ivBytes, input, nil)
				if err != nil {
					panic(vm.NewGoError(err))
				}
				return bytesToJSUint8Array(vm, plain)
			}

			var out []byte
			var err error
			if mode == 1 {
				out, err = SymmetricEncrypt(transformation, keyBytes, ivBytes, input)
			} else {
				out, err = SymmetricDecrypt(transformation, keyBytes, ivBytes, input)
			}
			if err != nil {
				panic(vm.NewGoError(err))
			}
			return bytesToJSUint8Array(vm, out)
		})
		return inst
	})
	_ = javaxCrypto.Set("Cipher", cipherClass)
	return javaxCrypto
}

func buildWordArrayJS(vm *goja.Runtime, data []byte) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("__bytes", data)
	_ = obj.Set("toString", func(enc ...any) string {
		if len(enc) > 0 {
			if m, ok := enc[0].(map[string]any); ok {
				if fn, ok := m["stringify"].(func(any) string); ok {
					return fn(data)
				}
			}
		}
		return hex.EncodeToString(data)
	})
	return obj
}

func extractWordBytes(v any) []byte {
	if v == nil {
		return nil
	}
	if b, ok := v.([]byte); ok {
		return b
	}
	if m, ok := v.(map[string]any); ok {
		if b, ok := m["__bytes"].([]byte); ok {
			return b
		}
	}
	return toBytes(v)
}

func buildCryptoJSObject(vm *goja.Runtime) *goja.Object {
	obj := vm.NewObject()
	encUtf8 := map[string]any{
		"parse":     func(s string) *goja.Object { return buildWordArrayJS(vm, []byte(s)) },
		"stringify": func(v any) string { return string(extractWordBytes(v)) },
	}
	encBase64 := map[string]any{
		"parse": func(s string) *goja.Object {
			b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
			return buildWordArrayJS(vm, b)
		},
		"stringify": func(v any) string { return base64.StdEncoding.EncodeToString(extractWordBytes(v)) },
	}
	encHex := map[string]any{
		"parse": func(s string) *goja.Object {
			b, _ := hex.DecodeString(strings.TrimSpace(s))
			return buildWordArrayJS(vm, b)
		},
		"stringify": func(v any) string { return hex.EncodeToString(extractWordBytes(v)) },
	}
	_ = obj.Set("enc", map[string]any{"Utf8": encUtf8, "Base64": encBase64, "Hex": encHex, "Latin1": encUtf8})
	_ = obj.Set("mode", map[string]any{"CBC": "CBC", "ECB": "ECB"})
	_ = obj.Set("pad", map[string]any{"Pkcs7": "PKCS7PADDING", "NoPadding": "NOPADDING"})
	_ = obj.Set("MD5", func(v any) *goja.Object {
		sum := md5.Sum(extractWordBytes(v))
		return buildWordArrayJS(vm, sum[:])
	})
	_ = obj.Set("SHA1", func(v any) *goja.Object {
		sum := sha1.Sum(extractWordBytes(v))
		return buildWordArrayJS(vm, sum[:])
	})
	_ = obj.Set("SHA256", func(v any) *goja.Object {
		sum := sha256.Sum256(extractWordBytes(v))
		return buildWordArrayJS(vm, sum[:])
	})
	_ = obj.Set("HmacSHA256", func(msg, key any) *goja.Object {
		return buildWordArrayJS(vm, computeHMAC(extractWordBytes(msg), "sha256", extractWordBytes(key)))
	})
	_ = obj.Set("AES", map[string]any{
		"encrypt": func(plain, key any, cfg ...map[string]any) *goja.Object {
			mode, pad := "CBC", "PKCS7PADDING"
			var iv []byte
			if len(cfg) > 0 && cfg[0] != nil {
				if m, ok := cfg[0]["mode"].(string); ok && m != "" {
					mode = m
				}
				if p, ok := cfg[0]["padding"].(string); ok && p != "" {
					pad = p
				}
				iv = extractWordBytes(cfg[0]["iv"])
			}
			enc, _ := SymmetricEncrypt("AES/"+mode+"/"+pad, extractWordBytes(key), iv, extractWordBytes(plain))
			res := vm.NewObject()
			_ = res.Set("ciphertext", buildWordArrayJS(vm, enc))
			_ = res.Set("toString", func() string { return base64.StdEncoding.EncodeToString(enc) })
			return res
		},
		"decrypt": func(cipherIn, key any, cfg ...map[string]any) *goja.Object {
			mode, pad := "CBC", "PKCS7PADDING"
			var iv []byte
			if len(cfg) > 0 && cfg[0] != nil {
				if m, ok := cfg[0]["mode"].(string); ok && m != "" {
					mode = m
				}
				if p, ok := cfg[0]["padding"].(string); ok && p != "" {
					pad = p
				}
				iv = extractWordBytes(cfg[0]["iv"])
			}
			dec, _ := SymmetricDecrypt("AES/"+mode+"/"+pad, extractWordBytes(key), iv, decodeCipherInput(cipherIn))
			return buildWordArrayJS(vm, dec)
		},
	})
	return obj
}
