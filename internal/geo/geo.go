// Package geo resolves IP addresses to a country name, ISO 3166-1 alpha-2
// code, and flag emoji using the embedded ip2region v4 database.
package geo

import (
	_ "embed"
	"strings"
	"sync"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

//go:embed ip2region_v4.xdb
var xdbData []byte

var (
	searcher *xdb.Searcher
	once     sync.Once
	initErr  error
)

func ensureSearcher() error {
	once.Do(func() {
		s, err := xdb.NewWithBuffer(xdb.IPv4, xdbData)
		if err != nil {
			initErr = err
			return
		}
		searcher = s
	})
	return initErr
}

// Country is the resolved location for an IP.
type Country struct {
	// Name is the English country name. Regions the database still emits in
	// Chinese (primarily 中国, which also covers HK/MO/TW) are mapped to their
	// English equivalent; everything else is already English.
	Name string `json:"country,omitempty"`
	// Code is the ISO 3166-1 alpha-2 country code, empty when unknown.
	Code string `json:"country_code,omitempty"`
	// Flag is the flag emoji derived from Code, empty when unknown.
	Flag string `json:"flag,omitempty"`
}

// cnToEn maps the few Chinese country names ip2region v4 still emits to their
// English name. The database uses English names for non-Chinese regions and
// "中国" for the mainland plus HK/MO/TW.
var cnToEn = map[string]string{
	"中国": "China",
}

// Lookup resolves an IP to its country. On any failure (unparseable IP,
// uninitialized database, unknown or private/reserved region) it returns a
// zero Country.
func Lookup(ip string) Country {
	if ip == "" {
		return Country{}
	}
	if err := ensureSearcher(); err != nil {
		return Country{}
	}
	region, err := searcher.Search(ip)
	if err != nil || region == "" {
		return Country{}
	}

	// ip2region v4 region format: "国家|区域|省份|城市|ISP", where the first
	// field is the country (Chinese for 中国, English otherwise) and the last
	// field is the ISO 3166-1 alpha-2 code.
	parts := strings.Split(region, "|")
	name := strings.TrimSpace(parts[0])
	if name == "" || name == "0" || name == "Reserved" || name == "局域网" || name == "内网IP" {
		return Country{}
	}

	code := ""
	if len(parts) >= 5 {
		code = strings.ToUpper(strings.TrimSpace(parts[4]))
	}
	if !isAlpha2(code) {
		code = ""
	}

	if en, ok := cnToEn[name]; ok {
		name = en
	}
	return Country{Name: name, Code: code, Flag: flagEmoji(code)}
}

func isAlpha2(s string) bool {
	if len(s) != 2 {
		return false
	}
	return s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

// flagEmoji converts a two-letter ISO 3166-1 alpha-2 code into its flag emoji
// using regional indicator symbols.
func flagEmoji(code string) string {
	if !isAlpha2(code) {
		return ""
	}
	const base = rune(0x1F1E6)
	a := base + rune(code[0]) - 'A'
	b := base + rune(code[1]) - 'A'
	return string([]rune{a, b})
}
