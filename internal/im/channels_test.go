package im

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestIMAdaptersAndCallbackSignature(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError) // force retry on 1st attempt
			return
		}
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
		ConsoleURL:  "http://localhost:8080",
	}

	dt := NewDingTalkAdapter(ChannelConfig{WebhookURL: srv.URL, AppSecret: "dt-secret"})
	if msgID, err := dt.SendApprovalCard(context.Background(), card); err != nil || msgID == "" {
		t.Fatalf("dingtalk send failed: %v", err)
	}
	fs := NewFeishuAdapter(ChannelConfig{WebhookURL: srv.URL, AppSecret: "fs-secret"})
	if msgID, err := fs.SendApprovalCard(context.Background(), card); err != nil || msgID == "" {
		t.Fatalf("feishu send failed: %v", err)
	}
	wc := NewWeComAdapter(ChannelConfig{WebhookURL: srv.URL})
	if msgID, err := wc.SendApprovalCard(context.Background(), card); err != nil || msgID == "" {
		t.Fatalf("wecom send failed: %v", err)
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
}
