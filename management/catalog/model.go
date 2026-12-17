package catalog

import (
	"slices"
	"time"
)

// ResourceServer is one HTTP authorization resource server.
type ResourceServer struct {
	OpenID            string
	ApplicationOpenID string
	Code              string
	Name              string
	Active            bool
	Service           string
}

// Resource is one HTTP route resource in a resource server.
type Resource struct {
	OpenID               string
	ApplicationOpenID    string
	ResourceServerOpenID string
	Code                 string
	Name                 string
	RouteTemplate        string
	CanonicalResource    string
	Active               bool
	RouteName            string
	Service              string
}

// Action is one stable authorization action.
type Action struct {
	OpenID               string
	ApplicationOpenID    string
	ResourceServerOpenID string
	Code                 string
	Name                 string
	Active               bool
	Service              string
}

// MethodMapping associates an HTTP method and resource with an action.
type MethodMapping struct {
	OpenID            string
	ApplicationOpenID string
	ResourceOpenID    string
	ActionOpenID      string
	Method            string
	Active            bool
	PolicyClass       string
	Service           string
}

// DomainName 描述当前业务域的生效名称、来源和移除管理员覆盖后使用的默认名称。
type DomainName struct {
	Key          string `json:"key"`
	ActionOpenID string `json:"action_open_id"`
	DisplayName  string `json:"display_name"`
	DefaultName  string `json:"default_name"`
	Source       string `json:"source"`
}

// RouteLifecycle 表示服务对单个 HTTP 路由和方法的发布或废弃记录。
type RouteLifecycle struct {
	Service              string     `json:"service"`
	RouteName            string     `json:"route_name"`
	HTTPMethod           string     `json:"http_method"`
	ResourceServer       string     `json:"resource_server"`
	RouteTemplate        string     `json:"route_template"`
	ActionCode           string     `json:"action_code"`
	PolicyClass          string     `json:"policy_class,omitempty"`
	LifecycleStatus      string     `json:"lifecycle_status"`
	LifecycleReason      string     `json:"lifecycle_reason"`
	LastConfirmedAt      *time.Time `json:"last_confirmed_at,omitempty"`
	DeprecatedAt         *time.Time `json:"deprecated_at,omitempty"`
	DeploymentGeneration uint64     `json:"deployment_generation"`
	ManifestHash         string     `json:"manifest_hash"`
}

// Catalog is the complete HTTP authorization catalog snapshot.
type Catalog struct {
	ResourceServers []ResourceServer
	Resources       []Resource
	Actions         []Action
	MethodMappings  []MethodMapping
	Mode            string
	SystemManaged   bool
	ReadOnly        bool
	Version         string
	Hash            string
	SyncStatus      string
	RouteLifecycles []RouteLifecycle
	DomainNames     []DomainName
}

// ResourceServerInput contains editable resource server fields.
type ResourceServerInput struct{ Code, Name string }

// ResourceInput contains editable HTTP resource fields.
type ResourceInput struct{ ResourceServerOpenID, Code, Name, RouteTemplate string }

// ActionInput contains editable HTTP action fields.
type ActionInput struct{ ResourceServerOpenID, Code, Name string }

// MethodMappingInput contains an HTTP method mapping's complete editable state.
type MethodMappingInput struct{ ResourceOpenID, ActionOpenID, Method string }

// EntityType identifies the typed catalog entity in a deactivate path.
type EntityType string

const (
	EntityResourceServer EntityType = "resource_server"
	EntityResource       EntityType = "resource"
	EntityAction         EntityType = "action"
	EntityMethodMapping  EntityType = "method_mapping"
)

// ReferenceBlock is the non-sensitive reference summary supplied when a Catalog entity cannot be deactivated.
type ReferenceBlock struct {
	References []string `json:"references"`
}

type resourceServerWire struct {
	ID                uint64 `json:"id"`
	UniID             string `json:"uni_id"`
	OpenID            string `json:"open_id"`
	ApplicationOpenID string `json:"application_open_id"`
	Code              string `json:"code"`
	Name              string `json:"name"`
	Active            bool   `json:"active"`
	Service           string `json:"service"`
}

func (w resourceServerWire) value() ResourceServer {
	return ResourceServer{
		OpenID:            w.OpenID,
		ApplicationOpenID: w.ApplicationOpenID,
		Code:              w.Code,
		Name:              w.Name,
		Active:            w.Active,
		Service:           w.Service,
	}
}

type resourceWire struct {
	ID                   uint64 `json:"id"`
	UniID                string `json:"uni_id"`
	OpenID               string `json:"open_id"`
	ApplicationOpenID    string `json:"application_open_id"`
	ResourceServerID     uint64 `json:"resource_server_id"`
	ResourceServerOpenID string `json:"resource_server_open_id"`
	Code                 string `json:"code"`
	Name                 string `json:"name"`
	RouteTemplate        string `json:"route_template"`
	CanonicalResource    string `json:"canonical_resource"`
	Active               bool   `json:"active"`
	RouteName            string `json:"route_name"`
	Service              string `json:"service"`
}

func (w resourceWire) value() Resource {
	return Resource{
		OpenID:               w.OpenID,
		ApplicationOpenID:    w.ApplicationOpenID,
		ResourceServerOpenID: w.ResourceServerOpenID,
		Code:                 w.Code,
		Name:                 w.Name,
		RouteTemplate:        w.RouteTemplate,
		CanonicalResource:    w.CanonicalResource,
		Active:               w.Active,
		Service:              w.Service,
		RouteName:            w.RouteName,
	}
}

type actionWire struct {
	ID                   uint64 `json:"id"`
	UniID                string `json:"uni_id"`
	OpenID               string `json:"open_id"`
	ApplicationOpenID    string `json:"application_open_id"`
	ResourceServerID     uint64 `json:"resource_server_id"`
	ResourceServerOpenID string `json:"resource_server_open_id"`
	Code                 string `json:"code"`
	Name                 string `json:"name"`
	Active               bool   `json:"active"`
	Service              string `json:"service"`
}

func (w actionWire) value() Action {
	return Action{
		OpenID:               w.OpenID,
		ApplicationOpenID:    w.ApplicationOpenID,
		ResourceServerOpenID: w.ResourceServerOpenID,
		Code:                 w.Code,
		Name:                 w.Name,
		Active:               w.Active,
		Service:              w.Service,
	}
}

type methodMappingWire struct {
	ID                uint64 `json:"id"`
	UniID             string `json:"uni_id"`
	OpenID            string `json:"open_id"`
	ApplicationOpenID string `json:"application_open_id"`
	ResourceID        uint64 `json:"resource_id"`
	ResourceOpenID    string `json:"resource_open_id"`
	ActionID          uint64 `json:"action_id"`
	ActionOpenID      string `json:"action_open_id"`
	Method            string `json:"method"`
	Active            bool   `json:"active"`
	PolicyClass       string `json:"policy_class"`
	Service           string `json:"service"`
}

func (w methodMappingWire) value() MethodMapping {
	return MethodMapping{
		OpenID:            w.OpenID,
		ApplicationOpenID: w.ApplicationOpenID,
		ResourceOpenID:    w.ResourceOpenID,
		ActionOpenID:      w.ActionOpenID,
		Method:            w.Method,
		Active:            w.Active,
		Service:           w.Service,
		PolicyClass:       w.PolicyClass,
	}
}

// routeLifecycleWire 仅在传输层接收资源内部主键。
type routeLifecycleWire struct {
	RouteLifecycle
	HTTPResourceID *uint64 `json:"http_resource_id,omitempty"`
}

type catalogWire struct {
	RouteLifecycles []routeLifecycleWire `json:"route_lifecycles,omitempty"`
	DomainNames     []DomainName         `json:"domain_names,omitempty"`
	ResourceServers []resourceServerWire `json:"resource_servers"`
	Resources       []resourceWire       `json:"resources"`
	Actions         []actionWire         `json:"actions"`
	MethodMappings  []methodMappingWire  `json:"method_mappings"`
	Mode            string               `json:"catalog_mode"`
	SystemManaged   bool                 `json:"system_managed"`
	ReadOnly        bool                 `json:"read_only"`
	Version         string               `json:"catalog_version"`
	Hash            string               `json:"catalog_hash"`
	SyncStatus      string               `json:"sync_status"`
}

func (w catalogWire) value() Catalog {
	result := Catalog{Mode: w.Mode, SystemManaged: w.SystemManaged, ReadOnly: w.ReadOnly, Version: w.Version, Hash: w.Hash, SyncStatus: w.SyncStatus}
	result.ResourceServers = make([]ResourceServer, len(w.ResourceServers))
	for i := range w.ResourceServers {
		result.ResourceServers[i] = w.ResourceServers[i].value()
	}
	result.Resources = make([]Resource, len(w.Resources))
	for i := range w.Resources {
		result.Resources[i] = w.Resources[i].value()
	}
	result.Actions = make([]Action, len(w.Actions))
	for i := range w.Actions {
		result.Actions[i] = w.Actions[i].value()
	}
	result.MethodMappings = make([]MethodMapping, len(w.MethodMappings))
	for i := range w.MethodMappings {
		result.MethodMappings[i] = w.MethodMappings[i].value()
	}
	result.DomainNames = slices.Clone(w.DomainNames)
	result.RouteLifecycles = make([]RouteLifecycle, len(w.RouteLifecycles))
	for i, row := range w.RouteLifecycles {
		if row.LastConfirmedAt != nil {
			confirmed := *row.LastConfirmedAt
			row.LastConfirmedAt = &confirmed
		}
		if row.DeprecatedAt != nil {
			deprecated := *row.DeprecatedAt
			row.DeprecatedAt = &deprecated
		}
		result.RouteLifecycles[i] = row.RouteLifecycle
	}
	return result
}
