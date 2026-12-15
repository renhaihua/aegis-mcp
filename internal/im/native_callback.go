package im

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NativeCallbackResult is the normalized output of parsing a native IM platform
// interactive card callback or URL verification challenge.
type NativeCallbackResult struct {
	ChallengeResponse map[string]any // Non-nil for Feishu url_verification
	PlainChallenge    string         // Non-empty for WeCom GET echostr verification
	ApprovalID        uint
	Decision          string // approved | rejected
	ExternalUserID    string
	// ExternalUserIDs carries every candidate external identifier extracted from
	// the callback (e.g. DingTalk userId + senderStaffId) for identity mapping.
	ExternalUserIDs []string
	Operator        string
	Note            string
}

// ParseFeishuNativeCallback verifies and decodes a Feishu interactive card
// callback or url_verification challenge. Fail-closed: requires VerificationToken
// or EncryptKey to be configured.
func ParseFeishuNativeCallback(cfg ChannelConfig, timestamp, nonce, sig string, rawBody []byte) (*NativeCallbackResult, error) {
	verToken := strings.TrimSpace(cfg.VerificationToken)
	encKey := strings.TrimSpace(cfg.EncryptKey)
	if verToken == "" && encKey == "" {
		return nil, errors.New("feishu verification_token or encrypt_key must be configured for native callback")
	}

	payload := rawBody
	var envelope struct {
		Encrypt string `json:"encrypt"`
	}
	if err := json.Unmarshal(rawBody, &envelope); err == nil && strings.TrimSpace(envelope.Encrypt) != "" {
		if encKey == "" {
			return nil, errors.New("feishu encrypt_key is not configured")
		}
		if strings.TrimSpace(sig) != "" {
			if err := verifyFeishuSignature(timestamp, nonce, encKey, rawBody, sig); err != nil {
				return nil, err
			}
		} else {
			return nil, errors.New("missing X-Lark-Signature header")
		}
		dec, err := decryptFeishuPayload(encKey, envelope.Encrypt)
		if err != nil {
			return nil, err
		}
		payload = dec
	} else if encKey != "" && strings.TrimSpace(sig) != "" {
		if err := verifyFeishuSignature(timestamp, nonce, encKey, rawBody, sig); err != nil {
			return nil, err
		}
	}

	var msg struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Token     string `json:"token"`
		Header    struct {
			Token string `json:"token"`
		} `json:"header"`
		OpenID   string `json:"open_id"`
		UserID   string `json:"user_id"`
		Operator struct {
			OpenID string `json:"open_id"`
			UserID string `json:"user_id"`
		} `json:"operator"`
		Action struct {
			Value map[string]any `json:"value"`
		} `json:"action"`
		Event struct {
			Operator struct {
				OpenID string `json:"open_id"`
				UserID string `json:"user_id"`
			} `json:"operator"`
			Action struct {
				Value map[string]any `json:"value"`
			} `json:"action"`
		} `json:"event"`
	}
	if err := json.Unmarshal(payload, &msg); err != nil {
		return nil, fmt.Errorf("invalid feishu callback JSON: %w", err)
	}

	providedToken := firstNonEmptyStr(msg.Token, msg.Header.Token)
	if verToken != "" {
		if subtle.ConstantTimeCompare([]byte(providedToken), []byte(verToken)) != 1 {
			return nil, errors.New("invalid feishu verification token")
		}
	} else if strings.TrimSpace(sig) == "" {
		return nil, errors.New("feishu callback could not be authenticated")
	}

	if msg.Type == "url_verification" {
		return &NativeCallbackResult{
			ChallengeResponse: map[string]any{"challenge": msg.Challenge},
		}, nil
	}

	val := msg.Action.Value
	if len(val) == 0 {
		val = msg.Event.Action.Value
	}
	approvalID := extractUintFromMap(val, "approval_id")
	decision, _ := val["decision"].(string)
	extUsers := uniqueNonEmptyStrings(msg.Operator.OpenID, msg.Operator.UserID, msg.Event.Operator.OpenID, msg.Event.Operator.UserID, msg.OpenID, msg.UserID)
	if approvalID == 0 || strings.TrimSpace(decision) == "" {
		return nil, errors.New("missing approval_id or decision in feishu callback")
	}
	return &NativeCallbackResult{
		ApprovalID:      approvalID,
		Decision:        strings.ToLower(strings.TrimSpace(decision)),
		ExternalUserID:  firstNonEmptyStr(extUsers...),
		ExternalUserIDs: extUsers,
		Note:            "Approved/Rejected via Feishu card",
	}, nil
}

func verifyFeishuSignature(timestamp, nonce, encryptKey string, body []byte, providedSig string) error {
	if strings.TrimSpace(timestamp) == "" || strings.TrimSpace(nonce) == "" {
		return errors.New("missing feishu timestamp or nonce header")
	}
	h := sha256.New()
	h.Write([]byte(timestamp))
	h.Write([]byte(nonce))
	h.Write([]byte(encryptKey))
	h.Write(body)
	expected := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(providedSig))), []byte(expected)) != 1 {
		return errors.New("invalid feishu callback signature")
	}
	return nil
}

func decryptFeishuPayload(encryptKey, cipherB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cipherB64))
	if err != nil {
		return nil, fmt.Errorf("decode feishu encrypt payload: %w", err)
	}
	if len(raw) < aes.BlockSize || len(raw)%aes.BlockSize != 0 {
		return nil, errors.New("invalid feishu ciphertext length")
	}
	key := sha256.Sum256([]byte(encryptKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	iv := raw[:aes.BlockSize]
	ct := raw[aes.BlockSize:]
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
	return pkcs7Unpad(plain, aes.BlockSize)
}

// ParseDingTalkNativeCallback verifies DingTalk's timestamp + HMAC-SHA256 sign
// and extracts approval decision fields.
func ParseDingTalkNativeCallback(cfg ChannelConfig, timestamp, sign string, rawBody []byte) (*NativeCallbackResult, error) {
	secret := strings.TrimSpace(cfg.AppSecret)
	if secret == "" {
		return nil, errors.New("dingtalk app_secret is not configured")
	}
	tsNum, err := strconv.ParseInt(strings.TrimSpace(timestamp), 10, 64)
	if err != nil {
		return nil, errors.New("invalid dingtalk timestamp")
	}
	// DingTalk sends Unix milliseconds (or seconds in bridge testing).
	tsTime := time.UnixMilli(tsNum)
	if tsNum < 1_000_000_000_000 {
		tsTime = time.Unix(tsNum, 0)
	}
	now := time.Now()
	if now.Sub(tsTime) > CallbackTimestampTolerance || tsTime.Sub(now) > CallbackTimestampTolerance {
		return nil, errors.New("stale dingtalk callback timestamp")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strings.TrimSpace(timestamp) + "\n" + secret))
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(sign)), []byte(expected)) != 1 {
		return nil, errors.New("invalid dingtalk callback signature")
	}

	var body struct {
		ApprovalID    uint   `json:"approval_id"`
		Decision      string `json:"decision"`
		OutTrackID    string `json:"outTrackId"`
		UserID        string `json:"userId"`
		SenderStaffID string `json:"senderStaffId"`
		Operator      string `json:"operator"`
		Content       string `json:"content"`
	}
	if err := json.Unmarshal(rawBody, &body); err != nil {
		return nil, fmt.Errorf("invalid dingtalk callback JSON: %w", err)
	}
	approvalID := body.ApprovalID
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	if (approvalID == 0 || decision == "") && strings.TrimSpace(body.Content) != "" {
		var cardData struct {
			CardPrivateData struct {
				Params map[string]any `json:"params"`
			} `json:"cardPrivateData"`
		}
		if json.Unmarshal([]byte(body.Content), &cardData) == nil {
			if approvalID == 0 {
				approvalID = extractUintFromMap(cardData.CardPrivateData.Params, "approval_id")
			}
			if decision == "" {
				if d, ok := cardData.CardPrivateData.Params["decision"].(string); ok {
					decision = strings.ToLower(strings.TrimSpace(d))
				}
			}
		}
	}
	if approvalID == 0 && strings.HasPrefix(body.OutTrackID, "aegis_approval_") {
		if id, parsedDec := parseActionToken(strings.TrimPrefix(body.OutTrackID, "aegis_approval_")); id > 0 {
			approvalID = id
			if decision == "" {
				decision = parsedDec
			}
		}
	}
	if approvalID == 0 || decision == "" {
		return nil, errors.New("missing approval_id or decision in dingtalk callback")
	}
	extUsers := uniqueNonEmptyStrings(body.UserID, body.SenderStaffID)
	return &NativeCallbackResult{
		ApprovalID:      approvalID,
		Decision:        decision,
		ExternalUserID:  firstNonEmptyStr(extUsers...),
		ExternalUserIDs: extUsers,
		Operator:        strings.TrimSpace(body.Operator),
		Note:            "Approved/Rejected via DingTalk card",
	}, nil
}

// VerifyWeComURL verifies and decrypts WeCom's GET echostr callback validation.
func VerifyWeComURL(cfg ChannelConfig, msgSig, timestamp, nonce, echostr string) (string, error) {
	token := strings.TrimSpace(cfg.VerificationToken)
	encKey := strings.TrimSpace(cfg.EncryptKey)
	if token == "" || encKey == "" {
		return "", errors.New("wecom verification_token and encrypt_key must be configured")
	}
	if err := verifyWeComSignature(token, timestamp, nonce, echostr, msgSig); err != nil {
		return "", err
	}
	plain, err := decryptWeComPayload(encKey, echostr)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// ParseWeComNativeCallback verifies WeCom msg_signature, decrypts the XML/JSON
// payload, and extracts approval decision fields.
func ParseWeComNativeCallback(cfg ChannelConfig, msgSig, timestamp, nonce string, rawBody []byte) (*NativeCallbackResult, error) {
	token := strings.TrimSpace(cfg.VerificationToken)
	encKey := strings.TrimSpace(cfg.EncryptKey)
	if token == "" || encKey == "" {
		return nil, errors.New("wecom verification_token and encrypt_key must be configured")
	}

	var encEnvelope struct {
		Encrypt string `xml:"Encrypt" json:"encrypt"`
	}
	trimmed := bytes.TrimSpace(rawBody)
	if bytes.HasPrefix(trimmed, []byte("<")) {
		_ = xml.Unmarshal(trimmed, &encEnvelope)
	} else {
		_ = json.Unmarshal(trimmed, &encEnvelope)
	}
	if strings.TrimSpace(encEnvelope.Encrypt) == "" {
		return nil, errors.New("missing Encrypt field in wecom callback")
	}
	if err := verifyWeComSignature(token, timestamp, nonce, encEnvelope.Encrypt, msgSig); err != nil {
		return nil, err
	}
	plain, err := decryptWeComPayload(encKey, encEnvelope.Encrypt)
	if err != nil {
		return nil, err
	}

	var event struct {
		FromUserName string `xml:"FromUserName" json:"from_user_name"`
		EventKey     string `xml:"EventKey" json:"event_key"`
		ApprovalID   uint   `json:"approval_id"`
		Decision     string `json:"decision"`
		Operator     string `json:"operator"`
	}
	plainTrim := bytes.TrimSpace(plain)
	if bytes.HasPrefix(plainTrim, []byte("<")) {
		if err := xml.Unmarshal(plainTrim, &event); err != nil {
			return nil, fmt.Errorf("invalid decrypted wecom XML: %w", err)
		}
	} else {
		if err := json.Unmarshal(plainTrim, &event); err != nil {
			return nil, fmt.Errorf("invalid decrypted wecom JSON: %w", err)
		}
	}

	approvalID := event.ApprovalID
	decision := strings.ToLower(strings.TrimSpace(event.Decision))
	if approvalID == 0 || decision == "" {
		if id, dec := parseActionToken(event.EventKey); id > 0 {
			approvalID = id
			decision = dec
		}
	}
	if approvalID == 0 || decision == "" {
		return nil, errors.New("missing approval_id/EventKey in wecom callback")
	}
	extUsers := uniqueNonEmptyStrings(event.FromUserName)
	return &NativeCallbackResult{
		ApprovalID:      approvalID,
		Decision:        decision,
		ExternalUserID:  firstNonEmptyStr(extUsers...),
		ExternalUserIDs: extUsers,
		Operator:        strings.TrimSpace(event.Operator),
		Note:            "Approved/Rejected via WeCom card",
	}, nil
}

func verifyWeComSignature(token, timestamp, nonce, encrypt, providedSig string) error {
	if strings.TrimSpace(providedSig) == "" {
		return errors.New("missing wecom msg_signature")
	}
	parts := []string{token, strings.TrimSpace(timestamp), strings.TrimSpace(nonce), strings.TrimSpace(encrypt)}
	sort.Strings(parts)
	sum := sha1.Sum([]byte(strings.Join(parts, "")))
	expected := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(providedSig))), []byte(expected)) != 1 {
		return errors.New("invalid wecom msg_signature")
	}
	return nil
}

func decryptWeComPayload(encodingAESKey, cipherB64 string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encodingAESKey) + "=")
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid wecom encrypt_key (must be 43-char EncodingAESKey)")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cipherB64))
	if err != nil {
		return nil, fmt.Errorf("decode wecom ciphertext: %w", err)
	}
	if len(raw) < aes.BlockSize || len(raw)%aes.BlockSize != 0 {
		return nil, errors.New("invalid wecom ciphertext length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, key[:aes.BlockSize]).CryptBlocks(plain, raw)
	unpadded, err := pkcs7Unpad(plain, 32)
	if err != nil {
		// Fallback to standard 16-byte PKCS#7 if caller padded at 16-byte block.
		unpadded, err = pkcs7Unpad(plain, aes.BlockSize)
		if err != nil {
			return nil, err
		}
	}
	// Format: 16 random bytes | 4-byte network-order msgLen | msg | receiveid
	if len(unpadded) < 20 {
		return nil, errors.New("decrypted wecom payload too short")
	}
	msgLen := int(binary.BigEndian.Uint32(unpadded[16:20]))
	if msgLen < 0 || 20+msgLen > len(unpadded) {
		return nil, errors.New("invalid wecom payload message length")
	}
	return unpadded[20 : 20+msgLen], nil
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty padded data")
	}
	pad := int(data[len(data)-1])
	if pad < 1 || pad > blockSize || pad > len(data) {
		return nil, errors.New("invalid PKCS#7 padding")
	}
	for i := len(data) - pad; i < len(data); i++ {
		if int(data[i]) != pad {
			return nil, errors.New("invalid PKCS#7 padding bytes")
		}
	}
	return data[:len(data)-pad], nil
}

func parseActionToken(key string) (uint, string) {
	key = strings.ToLower(strings.TrimSpace(key))
	switch {
	case strings.HasPrefix(key, "approve_"):
		id, err := strconv.ParseUint(strings.TrimPrefix(key, "approve_"), 10, 64)
		if err == nil && id > 0 {
			return uint(id), "approved"
		}
	case strings.HasPrefix(key, "reject_"):
		id, err := strconv.ParseUint(strings.TrimPrefix(key, "reject_"), 10, 64)
		if err == nil && id > 0 {
			return uint(id), "rejected"
		}
	}
	return 0, ""
}

func extractUintFromMap(m map[string]any, key string) uint {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		if v > 0 {
			return uint(v)
		}
	case int:
		if v > 0 {
			return uint(v)
		}
	case string:
		if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil {
			return uint(n)
		}
	}
	return 0
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func uniqueNonEmptyStrings(vals ...string) []string {
	out := make([]string, 0, len(vals))
	seen := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		s := strings.TrimSpace(v)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
