package httpcatalog

import (
	"github.com/swan-swan-swan/iam-core-sdk-go/v3/runtime/authzcontract"
	"regexp"
	"strings"
)

// domainLabel 限制显示名字符和长度，避免控制字符和标记进入显示文本。
var domainLabel = regexp.MustCompile(`^[\p{L}\p{N} ·/（）()_.-]{1,48}$`)
var domainWord = regexp.MustCompile(`[\p{L}\p{N}]`)

// validDomainName 排除内置域、保留别名及纯分隔符。
func validDomainName(key, label string) bool {
	return !strings.HasPrefix(key, "iam:") && !strings.HasPrefix(key, "opsws:") && strings.TrimSpace(label) == label && domainLabel.MatchString(label) && domainWord.MatchString(label)
}

// domainKey 只从已校验的三级动作提取域坐标。
func domainKey(action string) string {
	a, err := authzcontract.ParseAction(action)
	if err != nil {
		return ""
	}
	return a.Server + ":" + a.Domain
}

// RegisterDomainDisplayName 在登记路由之后、同步之前声明 server:domain 的显示名。同名幂等，异名拒绝。
func (r *Registry) RegisterDomainDisplayName(key, label string) error {
	if r == nil || key == "" || !validDomainName(key, label) {
		return errCatalogRegistration
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.domainDisplayNames[key]; ok {
		if old == label {
			return nil
		}
		return errCatalogRegistration
	}
	found := false
	for _, route := range r.routes {
		if domainKey(route.Action) == key {
			found = true
			break
		}
	}
	for _, route := range r.classifiedRoutes {
		if domainKey(route.Action) == key {
			found = true
			break
		}
	}
	if !found {
		return errCatalogRegistration
	}
	if r.domainDisplayNames == nil {
		r.domainDisplayNames = make(map[string]string)
	}
	r.domainDisplayNames[key] = label
	r.routesVersion++
	r.synced = false
	r.lastErr = errCatalogRegistration
	return nil
}
