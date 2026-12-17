package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	management "github.com/swan-swan-swan/iam-core-sdk-go/v3/management/client"
)

// catalogTestToken 仅供回环测试服务使用。
type catalogTestToken struct{}

func (catalogTestToken) AccessToken(context.Context) (string, error) { return "catalog-test", nil }

// readCatalog 通过正式 Transport 的响应解码器验证 data，而非宽松的模拟反序列化。
func readCatalog(t *testing.T, data string) (Catalog, management.Metadata, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/applications/"+testApplicationOpenID+"/http-resource-catalog" {
			t.Error("unexpected catalog request")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"code":0,"message":"success","request_id":"trace-1","data":%s}`, data)
	}))
	defer server.Close()
	tr, err := management.New(management.Config{BaseURL: server.URL, TokenSource: catalogTestToken{}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(tr)
	if err != nil {
		t.Fatal(err)
	}
	return c.Get(t.Context(), testApplicationOpenID)
}

// v1.13.5 的目录响应使用 route_name，生命周期中可包含内部资源 ID。
const currentCatalog = `{
 "resource_servers":[{"id":1,"open_id":"rs","service":"reports","code":"opshub","active":true}],
 "resources":[{"id":2,"resource_server_id":1,"service":"reports","route_name":"report.item.list","route_template":"/reports","canonical_resource":"http:opshub:report.item.list"}],
 "actions":[{"id":3,"service":"reports","code":"opshub:report:select"}],
 "method_mappings":[{"resource_id":2,"action_id":3,"service":"reports","method":"GET","policy_class":"ReadOnlyAccess"}],
 "catalog_mode":"managed","system_managed":false,"read_only":false,"catalog_hash":"sha256:current","sync_status":"not_applicable",
 "route_lifecycles":[{"service":"reports","route_name":"report.item.list","http_method":"GET","resource_server":"opshub","route_template":"/reports","action_code":"opshub:report:select","http_resource_id":2,"policy_class":"ReadOnlyAccess","lifecycle_status":"active","lifecycle_reason":"","last_confirmed_at":"2026-12-17T08:00:00Z","deployment_generation":7,"manifest_hash":"sha256:manifest"},
 {"service":"old","lifecycle_status":"deprecated","lifecycle_reason":"expired","deprecated_at":"2026-12-16T08:00:00Z"}]
}`

const domainNames = `"domain_names":[{"key":"opshub:report","action_open_id":"op_act_0123456789abcdefghj","display_name":"审计记录","default_name":"审计日志","source":"admin"}]`

func TestCatalogGetCompatibility(t *testing.T) {
	legacy, err := json.Marshal(catalogResponse())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, data string }{
		{"legacy", string(legacy)},
		{"empty", `{"resource_servers":[],"resources":[],"actions":[],"method_mappings":[]}`},
		{"current", currentCatalog},
		{"domain-names", "{" + domainNames + "," + currentCatalog[1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, meta, err := readCatalog(t, tc.data)
			if err != nil || meta.RequestID != "trace-1" {
				t.Fatalf("get %v metadata %+v", err, meta)
			}
			if tc.name != "domain-names" && len(got.DomainNames) != 0 {
				t.Fatal("unexpected domain names")
			}
			if tc.name == "domain-names" {
				want := []DomainName{{Key: "opshub:report", ActionOpenID: testActionOpenID, DisplayName: "审计记录", DefaultName: "审计日志", Source: "admin"}}
				if !reflect.DeepEqual(got.DomainNames, want) {
					t.Fatalf("domain names = %+v", got.DomainNames)
				}
			}
			switch tc.name {
			case "legacy":
				if got.Version != "managed-v1" || len(got.Resources) != 1 || got.Resources[0].Code != "jobs" {
					t.Fatal("legacy fields lost")
				}
			case "empty":
				if len(got.Resources) != 0 {
					t.Fatal("unexpected resources")
				}
			default:
				if got.Hash != "sha256:current" || len(got.ResourceServers) != 1 || len(got.Actions) != 1 || len(got.Resources) != 1 || len(got.MethodMappings) != 1 {
					t.Fatal("incomplete catalog")
				}
				if got.ResourceServers[0].Service != "reports" || got.Resources[0].Service != "reports" ||
					got.Actions[0].Service != "reports" || got.MethodMappings[0].Service != "reports" ||
					got.MethodMappings[0].PolicyClass != "ReadOnlyAccess" || got.Resources[0].RouteName != "report.item.list" {
					t.Fatal("service, route or classification lost")
				}
				confirmed := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
				retired := confirmed.Add(-24 * time.Hour)
				want := []RouteLifecycle{
					{Service: "reports", RouteName: "report.item.list", HTTPMethod: "GET", ResourceServer: "opshub", RouteTemplate: "/reports", ActionCode: "opshub:report:select", PolicyClass: "ReadOnlyAccess", LifecycleStatus: "active", LastConfirmedAt: &confirmed, DeploymentGeneration: 7, ManifestHash: "sha256:manifest"},
					{Service: "old", LifecycleStatus: "deprecated", LifecycleReason: "expired", DeprecatedAt: &retired},
				}
				if !reflect.DeepEqual(got.RouteLifecycles, want) {
					t.Fatalf("lifecycles = %+v", got.RouteLifecycles)
				}
				if _, ok := reflect.TypeOf(got.RouteLifecycles[0]).FieldByName("HTTPResourceID"); ok {
					t.Fatal("internal resource ID exposed")
				}
			}
		})
	}
}

func TestCatalogGetRejectsInvalidResponse(t *testing.T) {
	for name, data := range map[string]string{
		"top":         `{"future":true}`,
		"server":      `{"resource_servers":[{"service":"reports","future":true}]}`,
		"resource":    `{"resources":[{"route_name":"report.item.list","future":true}]}`,
		"action":      `{"actions":[{"service":"reports","future":true}]}`,
		"mapping":     `{"method_mappings":[{"policy_class":"FullAccess","future":true}]}`,
		"lifecycle":   `{"route_lifecycles":[{"future":true}]}`,
		"domain":      `{"domain_names":[{"future":true}]}`,
		"domain-type": `{"domain_names":[{"display_name":17}]}`,
		"timestamp":   `{"route_lifecycles":[{"deprecated_at":"yesterday"}]}`,
		"duplicate":   `{"domain_names":[{"key":"a","key":"b"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			got, _, err := readCatalog(t, data)
			var e *management.Error
			if !errors.As(err, &e) || e.Kind != management.KindProtocol || e.StatusCode != 200 || !reflect.DeepEqual(got, Catalog{}) {
				t.Fatalf("expected protocol error and empty result, got %v", err)
			}
		})
	}
}
