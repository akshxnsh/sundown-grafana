package rendering

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/metrics"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
)

const renderKeyPrefix = "render-%s"

var (
	errRenderKeyNotJWT         = errors.New("render key is not a JWT")
	errInvalidRenderKey        = errors.New("render key is invalid")
	errRenderKeyWithoutExpiry  = errors.New("render key has no expiry")
	errRenderKeyWithoutUser    = errors.New("render key has no render user")
	errRenderKeyWrongNamespace = errors.New("render key is for another namespace")
)

type RenderUser struct {
	OrgID     int64  `json:"org_id"`
	UserID    int64  `json:"user_id"`
	OrgRole   string `json:"org_role"`
	Namespace string `json:"namespace"` // only used for validation
}

type renderJWT struct {
	RenderUser *RenderUser
	jwt.RegisteredClaims
}

func (rs *RenderingService) GetRenderUser(ctx context.Context, key string, orgID int64) (*RenderUser, bool) {
	if rs.perRequestRenderKeyProvider == nil {
		// Rendering is not configured. Just reject the token; it has no reasonable use here.
		return nil, false
	}

	var from string
	start := time.Now()

	renderUser, found := rs.perRequestRenderKeyProvider.validate(ctx, key, orgID)
	success := strconv.FormatBool(found)
	metrics.MRenderingUserLookupSummary.WithLabelValues(success, from).Observe(float64(time.Since(start)))

	return renderUser, found
}

type jwtRenderKeyProvider struct {
	log        log.Logger
	authToken  []byte
	keyExpiry  time.Duration
	namespacer request.NamespaceMapper
}

func (j *jwtRenderKeyProvider) get(_ context.Context, opts AuthOpts) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS512, j.buildJWTClaims(opts))
	return token.SignedString(j.authToken)
}

func (j *jwtRenderKeyProvider) buildJWTClaims(opts AuthOpts) renderJWT {
	return renderJWT{
		RenderUser: &RenderUser{
			OrgID:     opts.OrgID,
			UserID:    opts.UserID,
			OrgRole:   string(opts.OrgRole),
			Namespace: j.namespacer(opts.OrgID),
		},
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().UTC().Add(j.keyExpiry)),
		},
	}
}

func (j *jwtRenderKeyProvider) afterRequest(_ context.Context, _ AuthOpts, _ string) {
	// do nothing - the JWT will just expire
}

func (j *jwtRenderKeyProvider) validate(_ context.Context, key string, orgID int64) (*RenderUser, bool) {
	if !IsJWTRenderKey(key) {
		return nil, false
	}
	renderUser, err := ValidateRenderKey(j.authToken, key, orgID, j.namespacer)
	if err != nil {
		j.log.Error("Could not get render user from JWT", "err", err)
		return nil, false
	}
	return renderUser, true
}

func ValidateRenderKey(authToken []byte, key string, orgID int64, namespacer request.NamespaceMapper) (*RenderUser, error) {
	if !IsJWTRenderKey(key) {
		return nil, errRenderKeyNotJWT
	}

	claims := new(renderJWT)
	tkn, err := jwt.ParseWithClaims(key, claims, func(_ *jwt.Token) (any, error) {
		return authToken, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS512.Alg()}))
	if err != nil {
		return nil, fmt.Errorf("verify render key: %w", err)
	}
	if !tkn.Valid {
		return nil, errInvalidRenderKey
	}
	// jwt/v4 only checks exp when present, and every key Grafana issues has one.
	if claims.ExpiresAt == nil {
		return nil, errRenderKeyWithoutExpiry
	}
	if claims.RenderUser == nil {
		return nil, errRenderKeyWithoutUser
	}

	// Public asset requests carry the render cookie without an org ID.
	if orgID == 0 {
		orgID = claims.RenderUser.OrgID
	}

	namespace := namespacer(orgID)
	if !types.NamespaceMatches(claims.RenderUser.Namespace, namespace) {
		return nil, fmt.Errorf("%w: render user namespace %q, request namespace %q", errRenderKeyWrongNamespace, claims.RenderUser.Namespace, namespace)
	}

	return claims.RenderUser, nil
}

// IsJWTRenderKey reports whether key is a JWT render key rather than a random
// key kept in the remote cache.
func IsJWTRenderKey(key string) bool {
	return strings.HasPrefix(key, "eyJ")
}
