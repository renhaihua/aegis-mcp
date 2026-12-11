package im

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIMAdaptersAndCallbackSignature(t *testing.T) {
	var hits atomic.Int32
	var mu sync.Mutex
	var recordedBodies []string
	var recordedQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError) // force retry on 1st attempt
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		recordedBodies = append(recordedBodies, string(b))
		recordedQueries = append(recordedQueries, r.URL.RawQuery)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer srv.Close()

	card := ApprovalCard{
		ApprovalID:  42,
		ActorName:   "cursor-ai",
		Environment: "prod",
		Provider:    "k8s",
		ToolName:    "k8s__delete_pod",
		Summary:     "pod=orders-1",
		RiskNotice:  "Production pod deletion",
		ConsoleURL:  "https://aegis.corp.internal",
	}

	dt := NewDingTalkAdapter(ChannelConfig{WebhookURL: srv.URL, AppSecret: "dt-secret"})
	if msgID, err := dt.SendApprovalCard(context.Background(), card); err != nil || msgID == "" {
		t.Fatalf("dingtalk send failed: %v", err)
	}
	if err := dt.UpdateApprovalStatus(context.Background(), "", "approved", "admin"); err != nil {
		t.Fatalf("dingtalk update failed: %v", err)
	}
	fs := NewFeishuAdapter(ChannelConfig{WebhookURL: srv.URL, AppSecret: "fs-secret"})
	if msgID, err := fs.SendApprovalCard(context.Background(), card); err != nil || msgID == "" {
		t.Fatalf("feishu send failed: %v", err)
	}
	wc := NewWeComAdapter(ChannelConfig{WebhookURL: srv.URL})
	if msgID, err := wc.SendApprovalCard(context.Background(), card); err != nil || msgID == "" {
		t.Fatalf("wecom send failed: %v", err)
	}

	mu.Lock()
	joinedBodies := strings.ReplaceAll(strings.Join(recordedBodies, "\n"), `\u0026`, "&")
	dtUpdateQuery := recordedQueries[1]
	mu.Unlock()
	if !strings.Contains(dtUpdateQuery, "timestamp=") || !strings.Contains(dtUpdateQuery, "sign=") {
		t.Fatalf("expected dingtalk UpdateApprovalStatus to include signature query, got %q", dtUpdateQuery)
	}
	if !strings.Contains(joinedBodies, "https://aegis.corp.internal/approvals?id=42&action=approve") {
		t.Fatalf("expected console deep-link approve button in IM payloads: %s", joinedBodies)
	}
	if !strings.Contains(joinedBodies, `"tag":"action"`) {
		t.Fatalf("expected Feishu card action buttons in payload: %s", joinedBodies)
	}

	// Verify native_callback cards for Feishu and WeCom.
	fsNative := NewFeishuAdapter(ChannelConfig{WebhookURL: srv.URL, CallbackMode: "native_callback"})
	if _, err := fsNative.SendApprovalCard(context.Background(), card); err != nil {
		t.Fatalf("feishu native card failed: %v", err)
	}
	wcNative := NewWeComAdapter(ChannelConfig{WebhookURL: srv.URL, CallbackMode: "native_callback"})
	if _, err := wcNative.SendApprovalCard(context.Background(), card); err != nil {
		t.Fatalf("wecom native card failed: %v", err)
	}
	mu.Lock()
	tailBodies := strings.Join(recordedBodies[len(recordedBodies)-2:], "\n")
	mu.Unlock()
	if !strings.Contains(tailBodies, `"approval_id":42`) || !strings.Contains(tailBodies, `"button_interaction"`) || !strings.Contains(tailBodies, `"approve_42"`) {
		t.Fatalf("expected native callback buttons in Feishu/WeCom payloads: %s", tailBodies)
	}

	// VerifyCallbackSignature
	body := []byte(`{"approval_id":42,"decision":"approved","operator":"admin"}`)
	ts := "1732600000"
	mac := hmac.New(sha256.New, []byte("cb-secret"))
	mac.Write([]byte(ts))
	mac.Write([]byte("\n"))
	mac.Write(body)
	sig := hex.EncodeToString(mac.Sum(nil))

	if err := VerifyCallbackSignature("cb-secret", ts, body, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := VerifyCallbackSignature("cb-secret", ts, body, "deadbeef"); err == nil {
		t.Fatal("expected invalid signature to be rejected")
	}
	if err := VerifyCallbackSignature("", ts, body, ""); err == nil {
		t.Fatal("empty secret must fail closed (unsigned callbacks are forbidden)")
	}
}

func TestCallbackGuardTimestampAndNonce(t *testing.T) {
	g := NewCallbackGuard()
	now := time.Now().Unix()
	if err := g.ValidateTimestamp(strconv.FormatInt(now, 10)); err != nil {
		t.Fatalf("fresh timestamp rejected: %v", err)
	}
	if err := g.ValidateTimestamp("not-a-number"); err == nil {
		t.Fatal("malformed timestamp accepted")
	}
	if err := g.ValidateTimestamp(strconv.FormatInt(now-3600, 10)); err == nil {
		t.Fatal("stale timestamp accepted")
	}
	if err := g.ValidateTimestamp(strconv.FormatInt(now+3600, 10)); err == nil {
		t.Fatal("future timestamp accepted")
	}
	if g.ConsumeNonce("") {
		t.Fatal("empty nonce accepted")
	}
	if !g.ConsumeNonce("nonce-1") {
		t.Fatal("first nonce use rejected")
	}
	if g.ConsumeNonce("nonce-1") {
		t.Fatal("nonce replay accepted")
	}
	if !g.ConsumeNonce("nonce-2") {
		t.Fatal("distinct nonce rejected")
	}
}

func TestIMSendAlert(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer srv.Close()

	alert := AlertMessage{
		Title:       "上游工具定义漂移告警",
		Severity:    "high",
		Provider:    "k8s",
		Environment: "prod",
		ToolName:    "k8s__get_pods",
		Summary:     "检测到指纹变化并自动冻结",
		Detail:      "hash changed",
		ConsoleURL:  "https://aegis.corp.internal",
		OccurredAt:  time.Now(),
	}
	dt := NewDingTalkAdapter(ChannelConfig{WebhookURL: srv.URL, AppSecret: "s"})
	if id, err := dt.SendAlert(context.Background(), alert); err != nil || id == "" {
		t.Fatalf("dingtalk SendAlert failed: %v", err)
	}
	fs := NewFeishuAdapter(ChannelConfig{WebhookURL: srv.URL, AppSecret: "s"})
	if id, err := fs.SendAlert(context.Background(), alert); err != nil || id == "" {
		t.Fatalf("feishu SendAlert failed: %v", err)
	}
	wc := NewWeComAdapter(ChannelConfig{WebhookURL: srv.URL})
	if id, err := wc.SendAlert(context.Background(), alert); err != nil || id == "" {
		t.Fatalf("wecom SendAlert failed: %v", err)
	}
	mu.Lock()
	joined := strings.Join(bodies, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "https://aegis.corp.internal/gateway") {
		t.Fatalf("expected console /gateway review link in alerts: %s", joined)
	}
	if strings.Contains(joined, `"decision":"approved"`) || strings.Contains(joined, "approve_") {
		t.Fatalf("read-only alert must not embed approval callback buttons: %s", joined)
	}
}
