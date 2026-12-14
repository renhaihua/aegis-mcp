package im

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWebhookBusinessErrorIsNotRetried(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":93000,"errmsg":"invalid webhook url"}`))
	}))
	defer srv.Close()

	wc := NewWeComAdapter(ChannelConfig{WebhookURL: srv.URL})
	_, err := wc.SendApprovalCard(context.Background(), ApprovalCard{ApprovalID: 1})
	if err == nil || !strings.Contains(err.Error(), "errcode=93000") {
		t.Fatalf("expected business error, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("business rejection must not be retried, hits=%d", hits.Load())
	}
}

func TestWebhookRepliesAcceptedAndMessageIDCaptured(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"feishu success", `{"code":0,"msg":"success","data":{"message_id":"om_123"}}`},
		{"wecom success", `{"errcode":0,"errmsg":"ok"}`},
		{"dingtalk success", `{"errcode":0,"errmsg":"ok"}`},
		{"empty body", ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			fs := NewFeishuAdapter(ChannelConfig{WebhookURL: srv.URL})
			msgID, err := fs.SendApprovalCard(context.Background(), ApprovalCard{ApprovalID: 2})
			if err != nil {
				t.Fatalf("send failed: %v", err)
			}
			if msgID == "" {
				t.Fatal("expected a message id")
			}
			if tc.name == "feishu success" && msgID != "om_123" {
				t.Fatalf("expected platform message id, got %q", msgID)
			}
		})
	}
}

func TestFeishuUpdateStatusPatchesCardInPlace(t *testing.T) {
	var patched atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/open-apis/auth/v3/tenant_access_token/internal", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["app_id"] != "cli_app" || body["app_secret"] != "cli_secret" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "tenant_access_token": "t-token", "expire": 7200})
	})
	mux.HandleFunc("/open-apis/im/v1/messages/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer t-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, ok := body["content"]; !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		patched.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "msg": "success"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	fs := NewFeishuAdapter(ChannelConfig{WebhookURL: srv.URL, AppKey: "cli_app", AppSecret: "cli_secret", APIBase: srv.URL})
	if err := fs.UpdateApprovalStatus(context.Background(), "om_123", "approved", "alice"); err != nil {
		t.Fatalf("update status: %v", err)
	}
	if patched.Load() != 1 {
		t.Fatalf("expected one card patch, got %d", patched.Load())
	}
}

func TestFeishuUpdateStatusFallsBackToWebhook(t *testing.T) {
	var webhookHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer srv.Close()

	// No app credentials -> cannot patch, must post a follow-up instead.
	fs := NewFeishuAdapter(ChannelConfig{WebhookURL: srv.URL})
	if err := fs.UpdateApprovalStatus(context.Background(), "om_123", "rejected", "bob"); err != nil {
		t.Fatalf("fallback update: %v", err)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected webhook fallback, hits=%d", webhookHits.Load())
	}

	// Credentials present but token exchange fails -> also falls back.
	fs = NewFeishuAdapter(ChannelConfig{WebhookURL: srv.URL, AppKey: "k", AppSecret: "s", APIBase: "http://127.0.0.1:1"})
	if err := fs.UpdateApprovalStatus(context.Background(), "om_123", "approved", "bob"); err != nil {
		t.Fatalf("fallback after token failure: %v", err)
	}
}

func TestFeishuStatusTemplate(t *testing.T) {
	cases := map[string]string{
		"approved": "green", "success": "green",
		"rejected": "red", "failed": "red", "execution_failed": "red",
		"pending": "grey", "": "grey",
	}
	for in, want := range cases {
		if got := feishuStatusTemplate(in); got != want {
			t.Fatalf("feishuStatusTemplate(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWebhookEmptyURLAndHTTPError(t *testing.T) {
	wc := NewWeComAdapter(ChannelConfig{})
	if _, err := wc.SendApprovalCard(context.Background(), ApprovalCard{ApprovalID: 1}); err == nil {
		t.Fatal("expected empty webhook url error")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream down"))
	}))
	defer srv.Close()
	wc = NewWeComAdapter(ChannelConfig{WebhookURL: srv.URL})
	if _, err := wc.SendApprovalCard(context.Background(), ApprovalCard{ApprovalID: 1}); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected HTTP error with status, got %v", err)
	}
}
