package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
)

func TestIsPrivateOnlyRequest(t *testing.T) {
	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		xri        string
		want       bool
	}{
		{"lan direct", "192.168.31.51:12345", "", "", true},
		{"loopback direct", "127.0.0.1:21114", "", "", true},
		{"ipv6 loopback", "[::1]:21114", "", "", true},
		{"tailscale ipv4", "100.64.0.2:12345", "", "", true},
		{"tailscale ipv6 ula", "[fd7a:115c:a1e0::1]:12345", "", "", true},
		{"public direct", "8.8.8.8:12345", "", "", false},
		{"public via lucky", "127.0.0.1:12345", "2408:840d:8f20:bfb8:9c72:fdff:fe91:2860", "", false},
		{"public ipv4 via lucky", "127.0.0.1:12345", "180.153.162.7", "", false},
		{"lan via lucky", "127.0.0.1:12345", "192.168.31.51", "", true},
		{"tailscale via lucky", "127.0.0.1:12345", "100.64.0.2", "", true},
		{"spoofed private first entry", "127.0.0.1:12345", "192.168.31.51, 180.153.162.7", "", false},
		{"spoofed XFF private, public X-Real-IP", "127.0.0.1:12345", "192.168.31.51", "180.153.162.7", false},
		{"spoofed X-Real-IP private, public XFF", "127.0.0.1:12345", "180.153.162.7", "192.168.31.51", false},
		{"invalid xff", "127.0.0.1:12345", "not-an-ip", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodGet, "/api/admin/login-options", nil)
			c.Request.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				c.Request.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.xri != "" {
				c.Request.Header.Set("X-Real-IP", tc.xri)
			}
			if got := isPrivateOnlyRequest(c); got != tc.want {
				t.Fatalf("isPrivateOnlyRequest() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAdminPrivateOnlyMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	old := global.Config.Admin.RestrictPrivate
	defer func() { global.Config.Admin.RestrictPrivate = old }()
	global.Config.Admin.RestrictPrivate = true

	r := gin.New()
	r.GET("/api/admin/ping", AdminPrivateOnly(), func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	do := func(remote, xff string) (int, string) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/admin/ping", nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}

	if code, body := do("192.168.31.51:1234", ""); code != http.StatusOK || body != "ok" {
		t.Fatalf("lan request got %d %q, want 200 ok", code, body)
	}
	if code, _ := do("127.0.0.1:1234", "180.153.162.7"); code != http.StatusForbidden {
		t.Fatalf("public request got %d, want 403", code)
	}
}
