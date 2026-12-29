package jwt

import (
	"fmt"
	"github.com/golang-jwt/jwt/v5"
	"time"
)

type Jwt struct {
	Key                 []byte
	TokenExpireDuration time.Duration
}

// hbbs 在 MUST_LOGIN=Y 时会校验 JWT 的 exp 字段（jsonwebtoken Claims 要求 exp 必填且未过期），
// 因此永不过期 token 仍写入一个 100 年后的 exp 以满足 hbbs；API 侧永不过期模式忽略 exp 校验。
const neverExpireExpiry = 100 * 365 * 24 * time.Hour

type UserClaims struct {
	UserId uint `json:"user_id"`
	jwt.RegisteredClaims
}

func NewJwt(key string, tokenExpireDuration time.Duration) *Jwt {
	return &Jwt{
		Key:                 []byte(key),
		TokenExpireDuration: tokenExpireDuration,
	}
}

// NeverExpire 0 或负数表示 token 永不过期
func (s *Jwt) NeverExpire() bool {
	return s.TokenExpireDuration <= 0
}

func (s *Jwt) GenerateToken(userId uint) string {
	if len(s.Key) == 0 {
		fmt.Println("jwt key is nil")
		return ""
	}
	claims := UserClaims{
		UserId: userId,
	}
	if !s.NeverExpire() {
		claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(s.TokenExpireDuration))
	} else {
		// hbbs 的 verify_token 会解码 exp 并判断 exp > now，缺少 exp 会报
		// "Token error, please log out and log back in!"，这里给一个实际上的远期时间。
		claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(neverExpireExpiry))
	}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token, err := t.SignedString(s.Key)
	if err != nil {
		fmt.Printf("jwt token generate error: %v", err)
		return ""
	}
	return token
}

func (s *Jwt) ParseToken(tokenString string) (uint, error) {
	opts := make([]jwt.ParserOption, 0, 1)
	if s.NeverExpire() {
		// 永不过期模式：仍然校验签名，但忽略旧 token 里已到期的 exp
		opts = append(opts, jwt.WithoutClaimsValidation())
	}
	token, err := jwt.ParseWithClaims(tokenString, &UserClaims{}, func(token *jwt.Token) (interface{}, error) {
		return s.Key, nil
	}, opts...)
	if err != nil {
		return 0, err
	}
	if claims, ok := token.Claims.(*UserClaims); ok && token.Valid {
		return claims.UserId, nil
	}
	return 0, err
}
