package hash

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"hash/crc64"
	"hash/fnv"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

func toString(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case []byte:
		return string(val)
	case int:
		return strconv.Itoa(val)
	case int8:
		return strconv.FormatInt(int64(val), 10)
	case int16:
		return strconv.FormatInt(int64(val), 10)
	case int32:
		return strconv.FormatInt(int64(val), 10)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint:
		return strconv.FormatUint(uint64(val), 10)
	case uint8:
		return strconv.FormatUint(uint64(val), 10)
	case uint16:
		return strconv.FormatUint(uint64(val), 10)
	case uint32:
		return strconv.FormatUint(uint64(val), 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case float32:
		return strconv.FormatFloat(float64(val), 'g', -1, 32)
	case float64:
		return strconv.FormatFloat(val, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(val)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func toBytes(v any) []byte {
	switch val := v.(type) {
	case []byte:
		return val
	case string:
		return []byte(val)
	case int:
		return []byte(strconv.Itoa(val))
	case int8:
		return []byte(strconv.FormatInt(int64(val), 10))
	case int16:
		return []byte(strconv.FormatInt(int64(val), 10))
	case int32:
		return []byte(strconv.FormatInt(int64(val), 10))
	case int64:
		return []byte(strconv.FormatInt(val, 10))
	case uint:
		return []byte(strconv.FormatUint(uint64(val), 10))
	case uint8:
		return []byte(strconv.FormatUint(uint64(val), 10))
	case uint16:
		return []byte(strconv.FormatUint(uint64(val), 10))
	case uint32:
		return []byte(strconv.FormatUint(uint64(val), 10))
	case uint64:
		return []byte(strconv.FormatUint(val, 10))
	case float32:
		return []byte(strconv.FormatFloat(float64(val), 'g', -1, 32))
	case float64:
		return []byte(strconv.FormatFloat(val, 'g', -1, 64))
	case bool:
		return []byte(strconv.FormatBool(val))
	default:
		return []byte(fmt.Sprintf("%v", v))
	}
}

func CRC32(v any) uint32 {
	h := crc32.NewIEEE()
	h.Write(toBytes(v))
	return h.Sum32()
}

func CRC32String(v any) string {
	return fmt.Sprintf("%08x", CRC32(v))
}

func CRC64(v any) uint64 {
	h := crc64.New(crc64.MakeTable(crc64.ISO))
	h.Write(toBytes(v))
	return h.Sum64()
}

func CRC64String(v any) string {
	return fmt.Sprintf("%016x", CRC64(v))
}

func FNV32(v any) uint32 {
	h := fnv.New32a()
	h.Write(toBytes(v))
	return h.Sum32()
}

func FNV32String(v any) string {
	return fmt.Sprintf("%08x", FNV32(v))
}

func FNV64(v any) uint64 {
	h := fnv.New64a()
	h.Write(toBytes(v))
	return h.Sum64()
}

func FNV64String(v any) string {
	return fmt.Sprintf("%016x", FNV64(v))
}

func Base64Encode(v any) string {
	return base64.StdEncoding.EncodeToString(toBytes(v))
}

func Base64Decode(v any) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(toString(v))
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

func Hex2Decimal(v any) (int64, error) {
	hexStr := toString(v)
	return strconv.ParseInt(hexStr, 16, 64)
}

func Decimal2Hex(v any) string {
	switch val := v.(type) {
	case int:
		return strconv.FormatInt(int64(val), 16)
	case int8:
		return strconv.FormatInt(int64(val), 16)
	case int16:
		return strconv.FormatInt(int64(val), 16)
	case int32:
		return strconv.FormatInt(int64(val), 16)
	case int64:
		return strconv.FormatInt(val, 16)
	case uint:
		return strconv.FormatUint(uint64(val), 16)
	case uint8:
		return strconv.FormatUint(uint64(val), 16)
	case uint16:
		return strconv.FormatUint(uint64(val), 16)
	case uint32:
		return strconv.FormatUint(uint64(val), 16)
	case uint64:
		return strconv.FormatUint(val, 16)
	case string:
		if parsed, err := strconv.ParseInt(val, 10, 64); err == nil {
			return strconv.FormatInt(parsed, 16)
		}
		return ""
	default:
		str := toString(v)
		if parsed, err := strconv.ParseInt(str, 10, 64); err == nil {
			return strconv.FormatInt(parsed, 16)
		}
		return ""
	}
}

func MD5(v any) string {
	h := md5.Sum(toBytes(v))
	return fmt.Sprintf("%x", h)
}

func SHA1(v any) string {
	h := sha1.Sum(toBytes(v))
	return fmt.Sprintf("%x", h)
}

func SHA256(v any) string {
	h := sha256.Sum256(toBytes(v))
	return fmt.Sprintf("%x", h)
}

func SHA384(v any) string {
	h := sha512.Sum384(toBytes(v))
	return fmt.Sprintf("%x", h)
}

func SHA512(v any) string {
	h := sha512.Sum512(toBytes(v))
	return fmt.Sprintf("%x", h)
}

func Base32Encode(v any) string {
	return base32.StdEncoding.EncodeToString(toBytes(v))
}

func Base32Decode(v any) (string, error) {
	decoded, err := base32.StdEncoding.DecodeString(toString(v))
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

func URLBase64Encode(v any) string {
	return base64.URLEncoding.EncodeToString(toBytes(v))
}

func URLBase64Decode(v any) (string, error) {
	decoded, err := base64.URLEncoding.DecodeString(toString(v))
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

func Binary2Hex(v any) string {
	str := toString(v)
	str = strings.ReplaceAll(str, " ", "")
	bytes := make([]byte, 0, len(str)/8)
	for i := 0; i < len(str); i += 8 {
		end := i + 8
		if end > len(str) {
			end = len(str)
		}
		if b, err := strconv.ParseUint(str[i:end], 2, 8); err == nil {
			bytes = append(bytes, byte(b))
		}
	}
	return hex.EncodeToString(bytes)
}

func Hex2Binary(v any) (string, error) {
	hexStr := toString(v)
	bytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return "", err
	}
	var result strings.Builder
	for i, b := range bytes {
		if i > 0 {
			result.WriteString(" ")
		}
		result.WriteString(fmt.Sprintf("%08b", b))
	}
	return result.String(), nil
}

func ASCII2Hex(v any) string {
	return hex.EncodeToString(toBytes(v))
}

func Hex2ASCII(v any) (string, error) {
	hexStr := toString(v)
	bytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

func Random(length int) string {
	bytes := make([]byte, length/2)
	rand.Read(bytes)
	return hex.EncodeToString(bytes)[:length]
}

func UUID() string {
	return uuid.New().String()
}

func Timestamp() string {
	return strconv.FormatInt(time.Now().Unix(), 10)
}

func HMACMD5(key, data any) string {
	h := hmac.New(md5.New, toBytes(key))
	h.Write(toBytes(data))
	return fmt.Sprintf("%x", h.Sum(nil))
}

func HMACSHA1(key, data any) string {
	h := hmac.New(sha1.New, toBytes(key))
	h.Write(toBytes(data))
	return fmt.Sprintf("%x", h.Sum(nil))
}

func HMACSHA256(key, data any) string {
	h := hmac.New(sha256.New, toBytes(key))
	h.Write(toBytes(data))
	return fmt.Sprintf("%x", h.Sum(nil))
}

func CRC32File(filepath string) (uint32, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	h := crc32.NewIEEE()
	if _, err := io.Copy(h, file); err != nil {
		return 0, err
	}
	return h.Sum32(), nil
}

func CRC64File(filepath string) (uint64, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	h := crc64.New(crc64.MakeTable(crc64.ISO))
	if _, err := io.Copy(h, file); err != nil {
		return 0, err
	}
	return h.Sum64(), nil
}

func MD5File(filepath string) (string, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	h := md5.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func SHA1File(filepath string) (string, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	h := sha1.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func RandomBytes(length int) []byte {
	bytes := make([]byte, length)
	rand.Read(bytes)
	return bytes
}

func SecureRandom(length int) string {
	bytes := RandomBytes((length + 1) / 2)
	return hex.EncodeToString(bytes)[:length]
}

func CompareHash(hash1, hash2 string) bool {
	return subtle.ConstantTimeCompare([]byte(hash1), []byte(hash2)) == 1
}

func URLEscape(v any) string {
	return url.QueryEscape(toString(v))
}

func URLUnescape(v any) (string, error) {
	return url.QueryUnescape(toString(v))
}
