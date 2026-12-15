package im

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func pkcs7PadForTest(data []byte, blockSize int) []byte {
	pad := blockSize - (len(data) % blockSize)
	if pad == 0 {
		pad = blockSize
	}
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func encryptFeishuTestPayload(encryptKey string, plain []byte) string {
	key := sha256.Sum256([]byte(encryptKey))
	iv := []byte("0123456789abcdef")
	padded := pkcs7PadForTest(plain, aes.BlockSize)
	ct := make([]byte, len(padded))
	block, _ := aes.NewCipher(key[:])
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	return base64.StdEncoding.EncodeToString(append(iv, ct...))
}

func encryptWeComTestPayload(encodingAESKey string, msg []byte, receiveID string) string {
	key, _ := base64.StdEncoding.DecodeString(encodingAESKey + "=")
	var buf bytes.Buffer
	buf.WriteString("0123456789abcdef") // 16 random bytes
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(msg)))
	buf.Write(lenBuf[:])
	buf.Write(msg)
	buf.WriteString(receiveID)
	padded := pkcs7PadForTest(buf.Bytes(), 32)
	ct := make([]byte, len(padded))
	block, _ := aes.NewCipher(key)
	cipher.NewCBCEncrypter(block, key[:aes.BlockSize]).CryptBlocks(ct, padded)
	return base64.StdEncoding.EncodeToString(ct)
}

func weComTestSig(token, ts, nonce, encrypt string) string {
	parts := []string{token, ts, nonce, encrypt}
	sort.Strings(parts)
	sum := sha1.Sum([]byte(strings.Join(parts, "")))
	return hex.EncodeToString(sum[:])
}

func TestFeishuNativeCallbackVerificationAndDecryption(t *testing.T) {
	cfg := ChannelConfig{
		VerificationToken: "fs-ver-token",
		EncryptKey:        "fs-encrypt-key",
	}

	// 1. url_verification challenge (encrypted)
	challengePlain, _ := json.Marshal(map[string]any{
		"type":      "url_verification",
		"token":     "fs-ver-token",
		"challenge": "chal-xyz",
	})
	encChallenge, _ := json.Marshal(map[string]string{
		"encrypt": encryptFeishuTestPayload(cfg.EncryptKey, challengePlain),
	})
	ts := "1732600000"
	nonce := "n1"
	h := sha256.New()
	h.Write([]byte(ts + nonce + cfg.EncryptKey))
	h.Write(encChallenge)
	sig := hex.EncodeToString(h.Sum(nil))

	res, err := ParseFeishuNativeCallback(cfg, ts, nonce, sig, encChallenge)
	if err != nil || res.ChallengeResponse["challenge"] != "chal-xyz" {
		t.Fatalf("feishu url_verification failed: res=%+v err=%v", res, err)
	}

	// 2. interactive card action
	actionPlain, _ := json.Marshal(map[string]any{
		"token":   "fs-ver-token",
		"open_id": "ou_12345",
		"action": map[string]any{
			"value": map[string]any{"approval_id": 77, "decision": "approved"},
		},
	})
	encAction, _ := json.Marshal(map[string]string{
		"encrypt": encryptFeishuTestPayload(cfg.EncryptKey, actionPlain),
	})
	h2 := sha256.New()
	h2.Write([]byte(ts + nonce + cfg.EncryptKey))
	h2.Write(encAction)
	sig2 := hex.EncodeToString(h2.Sum(nil))

	res, err = ParseFeishuNativeCallback(cfg, ts, nonce, sig2, encAction)
	if err != nil || res.ApprovalID != 77 || res.Decision != "approved" || res.ExternalUserID != "ou_12345" {
		t.Fatalf("feishu action failed: res=%+v err=%v", res, err)
	}
	if len(res.ExternalUserIDs) == 0 || res.ExternalUserIDs[0] != "ou_12345" {
		t.Fatalf("feishu candidate ids missing: %+v", res.ExternalUserIDs)
	}

	// 3. invalid signature rejected
	if _, err := ParseFeishuNativeCallback(cfg, ts, nonce, "bad-sig", encAction); err == nil {
		t.Fatal("expected invalid feishu signature error")
	}
}

func TestDingTalkNativeCallbackSignatureAndPayload(t *testing.T) {
	cfg := ChannelConfig{AppSecret: "dt-native-secret"}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(cfg.AppSecret))
	mac.Write([]byte(ts + "\n" + cfg.AppSecret))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	body := []byte(`{"senderStaffId":"dt-staff-1","content":"{\"cardPrivateData\":{\"params\":{\"approval_id\":88,\"decision\":\"rejected\"}}}"}`)
	res, err := ParseDingTalkNativeCallback(cfg, ts, sig, body)
	if err != nil || res.ApprovalID != 88 || res.Decision != "rejected" || res.ExternalUserID != "dt-staff-1" {
		t.Fatalf("dingtalk native callback failed: res=%+v err=%v", res, err)
	}

	// Both userId and senderStaffId are exposed as candidate identities.
	bothBody := []byte(`{"userId":"dt-user-1","senderStaffId":"dt-staff-1","content":"{\"cardPrivateData\":{\"params\":{\"approval_id\":89,\"decision\":\"approved\"}}}"}`)
	res, err = ParseDingTalkNativeCallback(cfg, ts, sig, bothBody)
	if err != nil || res.ApprovalID != 89 || len(res.ExternalUserIDs) != 2 ||
		res.ExternalUserIDs[0] != "dt-user-1" || res.ExternalUserIDs[1] != "dt-staff-1" {
		t.Fatalf("dingtalk candidate ids failed: res=%+v err=%v", res, err)
	}

	if _, err := ParseDingTalkNativeCallback(cfg, ts, "bad-sign", body); err == nil {
		t.Fatal("expected invalid dingtalk signature error")
	}
}

func TestWeComNativeCallbackURLVerifyAndEventDecrypt(t *testing.T) {
	// 43 base64url chars (representing 32 AES key bytes).
	aesKey := base64.StdEncoding.EncodeToString([]byte("12345678901234567890123456789012"))
	aesKey = strings.TrimRight(aesKey, "=")
	cfg := ChannelConfig{
		VerificationToken: "wc-token",
		EncryptKey:        aesKey,
	}
	ts := "1732600001"
	nonce := "n-wc"

	// 1. GET echostr verification
	echostr := encryptWeComTestPayload(aesKey, []byte("echo-ok-123"), "corp1")
	sig := weComTestSig(cfg.VerificationToken, ts, nonce, echostr)
	plainEcho, err := VerifyWeComURL(cfg, sig, ts, nonce, echostr)
	if err != nil || plainEcho != "echo-ok-123" {
		t.Fatalf("wecom echostr failed: got %q err=%v", plainEcho, err)
	}

	// 2. POST encrypted XML event
	xmlMsg := []byte(`<xml><FromUserName><![CDATA[zhangsan]]></FromUserName><EventKey><![CDATA[approve_99]]></EventKey></xml>`)
	encMsg := encryptWeComTestPayload(aesKey, xmlMsg, "corp1")
	postSig := weComTestSig(cfg.VerificationToken, ts, nonce, encMsg)
	rawBody := []byte(fmt.Sprintf(`<xml><Encrypt><![CDATA[%s]]></Encrypt></xml>`, encMsg))

	res, err := ParseWeComNativeCallback(cfg, postSig, ts, nonce, rawBody)
	if err != nil || res.ApprovalID != 99 || res.Decision != "approved" || res.ExternalUserID != "zhangsan" {
		t.Fatalf("wecom native callback failed: res=%+v err=%v", res, err)
	}
	if len(res.ExternalUserIDs) != 1 || res.ExternalUserIDs[0] != "zhangsan" {
		t.Fatalf("wecom candidate ids failed: %+v", res.ExternalUserIDs)
	}

	if _, err := ParseWeComNativeCallback(cfg, "deadbeef", ts, nonce, rawBody); err == nil {
		t.Fatal("expected invalid wecom signature error")
	}
}
