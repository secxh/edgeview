package geo

import "testing"

func TestLookupKnownIPs(t *testing.T) {
	cases := []struct {
		ip       string
		wantCode string
		wantName string
	}{
		{"114.114.114.114", "CN", "China"},     // 中国
		{"8.8.8.8", "US", "United States"},     // 美国
		{"77.88.8.8", "RU", "Russia"},          // 俄罗斯
		{"103.2.56.22", "JP", "Japan"},         // 日本
		{"149.129.226.181", "ID", "Indonesia"}, // 印度尼西亚
		{"1.1.1.1", "AU", "Australia"},         // 澳大利亚
	}
	for _, c := range cases {
		got := Lookup(c.ip)
		if got.Code != c.wantCode {
			t.Errorf("Lookup(%s).Code = %q, want %q (Name=%q Flag=%q)", c.ip, got.Code, c.wantCode, got.Name, got.Flag)
		}
		if got.Name != c.wantName {
			t.Errorf("Lookup(%s).Name = %q, want %q", c.ip, got.Name, c.wantName)
		}
		if got.Flag != flagEmoji(c.wantCode) {
			t.Errorf("Lookup(%s).Flag = %q, want %q", c.ip, got.Flag, flagEmoji(c.wantCode))
		}
	}
}

func TestLookupEmptyAndPrivate(t *testing.T) {
	if got := Lookup(""); got != (Country{}) {
		t.Errorf("Lookup(\"\") = %+v, want zero", got)
	}
	// Private/reserved ranges have no meaningful country; result should be zero.
	if got := Lookup("127.0.0.1"); got != (Country{}) {
		t.Errorf("Lookup(127.0.0.1) = %+v, want zero", got)
	}
}

func TestFlagEmoji(t *testing.T) {
	if got := flagEmoji("US"); got != "🇺🇸" {
		t.Errorf("flagEmoji(US) = %q, want 🇺🇸", got)
	}
	if got := flagEmoji("CN"); got != "🇨🇳" {
		t.Errorf("flagEmoji(CN) = %q, want 🇨🇳", got)
	}
	if got := flagEmoji(""); got != "" {
		t.Errorf("flagEmoji(\"\") = %q, want empty", got)
	}
	if got := flagEmoji("USA"); got != "" {
		t.Errorf("flagEmoji(USA) = %q, want empty", got)
	}
}
