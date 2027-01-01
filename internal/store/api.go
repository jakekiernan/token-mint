package store

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jakekiernan/token-mint/pkg/verify"
)

const DefaultRefundLimitCents int64 = 10000

type Order struct {
	ID     string `json:"id"`
	Item   string `json:"item"`
	Status string `json:"status"`
}

type Item struct {
	SKU string `json:"sku"`
	Qty int    `json:"qty"`
}

type Refund struct {
	ID          string `json:"id"`
	OrderID     string `json:"order_id"`
	AmountCents int64  `json:"amount_cents"`
	Status      string `json:"status"`
}

type User struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Event struct {
	Time     string `json:"time"`
	ClientID string `json:"client_id"`
	Action   string `json:"action"`
	Detail   string `json:"detail,omitempty"`
}

// Metadata is the RFC 9728 document served by the sample resource server.
type Metadata struct {
	Resource             string
	AuthorizationServers []string
	Scopes               []string
}

type API struct {
	v           *verify.Verifier
	refundLimit int64
	now         func() time.Time
	meta        Metadata

	mu        sync.Mutex
	orders    []Order
	inventory []Item
	refunds   []Refund
	users     []User
	audit     []Event
	nextOrder int
	nextRef   int
	nextUser  int
}

func New(v *verify.Verifier, refundLimitCents int64) *API {
	if refundLimitCents <= 0 {
		refundLimitCents = DefaultRefundLimitCents
	}
	return &API{
		v:           v,
		refundLimit: refundLimitCents,
		now:         time.Now,
		orders:      []Order{{ID: "ord_1001", Item: "widget", Status: "open"}},
		inventory:   []Item{{SKU: "widget", Qty: 12}},
		users:       []User{{ID: "usr_1", Name: "demo-operator"}},
		nextOrder:   1002,
		nextRef:     1,
		nextUser:    2,
	}
}

func (a *API) SetMetadata(m Metadata) {
	a.meta = m
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	if a.meta.Resource != "" {
		mux.HandleFunc("GET /.well-known/oauth-protected-resource", a.protectedResourceMetadata)
	}
	mux.Handle("GET /v1/orders", a.v.RequireScopes("orders:read")(http.HandlerFunc(a.listOrders)))
	mux.Handle("POST /v1/orders", a.v.RequireScopes("orders:write")(http.HandlerFunc(a.createOrder)))
	mux.Handle("GET /v1/admin/stats", a.v.RequireScopes("orders:admin")(http.HandlerFunc(a.stats)))
	mux.Handle("GET /v1/inventory", a.v.RequireScopes("inventory:read")(http.HandlerFunc(a.listInventory)))
	mux.Handle("POST /v1/inventory", a.v.RequireScopes("inventory:write")(http.HandlerFunc(a.updateInventory)))
	mux.Handle("GET /v1/refunds", a.v.RequireScopes("refunds:read")(http.HandlerFunc(a.listRefunds)))
	mux.Handle("POST /v1/refunds", a.v.RequireScopes("refunds:write")(http.HandlerFunc(a.createRefund)))
	mux.Handle("GET /v1/reports", a.v.RequireScopes("reports:read")(http.HandlerFunc(a.reports)))
	mux.Handle("GET /v1/audit", a.v.RequireScopes("audit:read")(http.HandlerFunc(a.listAudit)))
	mux.Handle("GET /v1/admin/users", a.v.RequireRoles("admin")(http.HandlerFunc(a.listUsers)))
	mux.Handle("POST /v1/admin/users", a.v.RequireRoles("admin")(http.HandlerFunc(a.createUser)))
	return mux
}

func (a *API) protectedResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	doc := map[string]any{
		"resource":                          a.meta.Resource,
		"bearer_methods_supported":          []string{"header"},
		"dpop_signing_alg_values_supported": []string{"ES256", "RS256"},
		"resource_name":                     "store",
	}
	if len(a.meta.AuthorizationServers) > 0 {
		doc["authorization_servers"] = a.meta.AuthorizationServers
	}
	if len(a.meta.Scopes) > 0 {
		doc["scopes_supported"] = a.meta.Scopes
	}
	writeJSON(w, http.StatusOK, doc)
}

func (a *API) listOrders(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"orders": a.orders})
}

func (a *API) createOrder(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Item string `json:"item"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil || in.Item == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	a.mu.Lock()
	created := Order{ID: fmt.Sprintf("ord_%d", a.nextOrder), Item: in.Item, Status: "open"}
	a.nextOrder++
	a.orders = append(a.orders, created)
	a.recordLocked(r, "order.create", created.ID)
	a.mu.Unlock()
	writeJSON(w, http.StatusCreated, created)
}

func (a *API) stats(w http.ResponseWriter, r *http.Request) {
	claims, _ := verify.ClaimsFromContext(r.Context())
	a.mu.Lock()
	n := len(a.orders)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"order_count": n,
		"client_id":   claims.ClientID,
	})
}

func (a *API) listInventory(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"inventory": a.inventory})
}

func (a *API) updateInventory(w http.ResponseWriter, r *http.Request) {
	var in Item
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil || in.SKU == "" || in.Qty < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	a.mu.Lock()
	found := false
	for i := range a.inventory {
		if a.inventory[i].SKU == in.SKU {
			a.inventory[i].Qty = in.Qty
			found = true
			break
		}
	}
	if !found {
		a.inventory = append(a.inventory, in)
	}
	a.recordLocked(r, "inventory.update", in.SKU)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, in)
}

func (a *API) listRefunds(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"refunds": a.refunds})
}

func (a *API) createRefund(w http.ResponseWriter, r *http.Request) {
	var in struct {
		OrderID     string `json:"order_id"`
		AmountCents int64  `json:"amount_cents"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil || in.OrderID == "" || in.AmountCents <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if in.AmountCents > a.refundLimit {
		claims, _ := verify.ClaimsFromContext(r.Context())
		if !verify.HasRole(claims, "admin") {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_role"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"insufficient_role"}`))
			return
		}
	}
	a.mu.Lock()
	created := Refund{
		ID:          fmt.Sprintf("rf_%d", a.nextRef),
		OrderID:     in.OrderID,
		AmountCents: in.AmountCents,
		Status:      "posted",
	}
	a.nextRef++
	a.refunds = append(a.refunds, created)
	a.recordLocked(r, "refund.create", created.ID)
	a.mu.Unlock()
	writeJSON(w, http.StatusCreated, created)
}

func (a *API) reports(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"order_count":  len(a.orders),
		"refund_count": len(a.refunds),
		"sku_count":    len(a.inventory),
	})
}

func (a *API) listAudit(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"events": a.audit})
}

func (a *API) listUsers(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"users": a.users})
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil || in.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	a.mu.Lock()
	created := User{ID: fmt.Sprintf("usr_%d", a.nextUser), Name: in.Name}
	a.nextUser++
	a.users = append(a.users, created)
	a.recordLocked(r, "user.create", created.ID)
	a.mu.Unlock()
	writeJSON(w, http.StatusCreated, created)
}

func (a *API) recordLocked(r *http.Request, action, detail string) {
	clientID := ""
	if claims, ok := verify.ClaimsFromContext(r.Context()); ok {
		clientID = claims.ClientID
	}
	a.audit = append(a.audit, Event{
		Time:     a.now().UTC().Format(time.RFC3339),
		ClientID: clientID,
		Action:   action,
		Detail:   detail,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
