package middleware

import (
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
)

// AdminPrivateOnly restricts /api/admin to loopback, LAN and Tailscale (CGNAT) clients.
// Public reverse-proxy requests are rejected even when they reach the API via localhost.
func AdminPrivateOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !global.Config.Admin.RestrictPrivate {
			c.Next()
			return
		}
		if isPrivateOnlyRequest(c) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"code":    403,
			"message": "Admin API is restricted to private networks (LAN/Tailscale)",
			"data":    nil,
		})
	}
}

func isPrivateOnlyRequest(c *gin.Context) bool {
	ips := make([]string, 0, 3)

	// Lucky / reverse proxies append the real client IP to the end of X-Forwarded-For.
	// Use the right-most value instead of Gin's ClientIP() to avoid spoofing the first entry.
	if xff := c.GetHeader("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		last := strings.TrimSpace(parts[len(parts)-1])
		if last == "" {
			return false
		}
		ips = append(ips, last)
	}
	if xri := strings.TrimSpace(c.GetHeader("X-Real-IP")); xri != "" {
		ips = append(ips, xri)
	}
	remote := strings.TrimSpace(c.Request.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if remote != "" {
		ips = append(ips, remote)
	}
	if len(ips) == 0 {
		return false
	}
	// Every available source must be private; this blocks spoofed private values in a
	// single header when the proxy supplies another header with the real public IP.
	for _, ip := range ips {
		if !isPrivateOrLocalIP(ip) {
			return false
		}
	}
	return true
}

func isPrivateOrLocalIP(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Tailscale IPv4 uses the 100.64.0.0/10 CGNAT range.
		return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
	}
	return false
}
