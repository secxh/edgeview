package owasp

import "testing"

func TestClassifyAttempts(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		id   string
		tech string
	}{
		{"sqli", Input{URI: "/search?q=1%20union%20select%201"}, "A03:2021", "SQL 注入"},
		{"xss", Input{URI: "/", Body: "<script>alert(1)</script>"}, "A03:2021", "跨站脚本"},
		{"traversal", Input{URI: "/download?f=../../etc/passwd"}, "A01:2021", "路径穿越"},
		{"ssrf", Input{URI: "/fetch?url=http://169.254.169.254/latest/meta-data"}, "A10:2021", "服务端请求伪造"},
		{"env", Input{URI: "/.env"}, "A05:2021", "敏感配置或备份探测"},
		{"login", Input{URI: "/wp-login.php", Method: "POST"}, "A07:2021", "登录或认证尝试"},
		{"log4j", Input{UserAgent: "${jndi:ldap://x}"}, "A06:2021", "Log4Shell 探测"},
		{"ssh-login", Input{Protocol: "SSH", User: "root", Password: "toor", Msg: "New SSH Login Attempt"}, "A07:2021", "登录或认证尝试"},
		{"benign", Input{URI: "/about", Method: "GET", UserAgent: "Mozilla/5.0"}, "", ""},
		{"login-asset", Input{URI: "/wp-admin/css/login.min.css"}, "A01:2021", "管理入口或越权探测"},
		{"login-php", Input{URI: "/login.php"}, "A07:2021", "登录或认证尝试"},
	}
	for _, c := range cases {
		got := Classify(c.in)
		if got.ID != c.id || got.Technique != c.tech {
			t.Errorf("%s: got %+v", c.name, got)
		}
		if c.id != "" && got.Name == "" {
			t.Errorf("%s: missing name", c.name)
		}
	}
}
