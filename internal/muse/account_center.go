package muse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"

	mcrypto "muse-go/internal/crypto"
)

const (
	AuthMetaBootstrapURL          = "https://auth.meta.com/hatch/session/bootstrap/"
	MobileAccountsCenterCookieURL = "https://meta.graph.meta.com/get_accounts_center_cookie"
	AccountsCenterBase            = "https://accountscenter.meta.com"
	TwoFactorURL                  = AccountsCenterBase + "/password_and_security/two_factor"
	GraphQLURL                    = AccountsCenterBase + "/api/graphql/"
	BootloaderTOTPQRURL           = AccountsCenterBase + "/ajax/bootloader-endpoint/?modules=FXAccountsCenterTwoFactorTOTPQRCodeDialog.react&__a=1"

	DocIDGenerateTOTPKey = "9634936833259775"
	DocIDAddTOTPKey      = "24502031332719008"

	// Passwordless account password creation via Account Center GraphQL (bypasses web recovery-start 429).
	DocIDPasswordlessCreatePage     = "29525226197091144"
	DocIDPasswordlessSendNonce      = "24436815775908056"
	DocIDPasswordlessValidateNonce  = "8716389258464462"
	DocIDPasswordlessCreatePassword = "9477168352380713"
)

// FetchMobileAccountsCenterCookie aligns with AuraAccountsCenterActivity,
// exchanging a native frl_access_token for an accountscenter.meta.com fs session_cookie.
func FetchMobileAccountsCenterCookie(mc *StefiMobileClient, frlAccessToken string) (string, error) {
	if mc == nil {
		return "", &MuseError{Step: "get_accounts_center_cookie", Message: "missing mobile client"}
	}
	tok := strings.TrimSpace(frlAccessToken)
	if tok == "" {
		tok = strings.TrimSpace(mc.FRLAccessToken)
	}
	if tok == "" {
		return "", &MuseError{Step: "get_accounts_center_cookie", Message: "缺少 frl_access_token，无法换取账户中心 Cookie"}
	}
	var r *rawResp
	var err error
	if mc.doHTTPFn != nil {
		r, err = mc.doHTTPFn("POST", MobileAccountsCenterCookieURL, "get_accounts_center_cookie", false, false, []byte(""))
	} else {
		reqCtx := mc.ctx
		if reqCtx == nil {
			reqCtx = context.Background()
		}
		var lastErr error
		for attempt := 0; attempt < 3; attempt++ {
			if reqCtx.Err() != nil {
				return "", &MuseError{Step: "get_accounts_center_cookie", Message: fmt.Sprintf("get_accounts_center_cookie 已取消: %v", reqCtx.Err())}
			}
			req, reqErr := http.NewRequestWithContext(reqCtx, "POST", MobileAccountsCenterCookieURL, bytes.NewReader([]byte("")))
			if reqErr != nil {
				return "", &MuseError{Step: "get_accounts_center_cookie", Message: reqErr.Error()}
			}
			req.Header.Set("Authorization", "OAuth "+tok)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if mc.UserAgent != "" {
				req.Header.Set("User-Agent", mc.UserAgent)
			}
			resp, doErr := mc.Bundle.Client.Do(req)
			if doErr != nil {
				lastErr = doErr
				if IsTransientTLSError(doErr) && attempt < 2 {
					select {
					case <-time.After(time.Duration(1000+rand.Intn(1500)) * time.Millisecond):
					case <-reqCtx.Done():
						return "", &MuseError{Step: "get_accounts_center_cookie", Message: fmt.Sprintf("get_accounts_center_cookie 已取消: %v", reqCtx.Err())}
					}
					continue
				}
				return "", &MuseError{Step: "get_accounts_center_cookie", Message: fmt.Sprintf("get_accounts_center_cookie 网络异常: %v", doErr)}
			}
			rb, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			resp.Body.Close()
			if readErr != nil {
				lastErr = readErr
				if IsTransientTLSError(readErr) && attempt < 2 {
					select {
					case <-time.After(time.Duration(1000+rand.Intn(1500)) * time.Millisecond):
					case <-reqCtx.Done():
						return "", &MuseError{Step: "get_accounts_center_cookie", StatusCode: resp.StatusCode, Message: fmt.Sprintf("get_accounts_center_cookie 已取消: %v", reqCtx.Err())}
					}
					continue
				}
				return "", &MuseError{Step: "get_accounts_center_cookie", StatusCode: resp.StatusCode, Message: fmt.Sprintf("get_accounts_center_cookie 读取响应失败: %v", readErr)}
			}
			r = &rawResp{StatusCode: resp.StatusCode, Body: rb, Headers: resp.Header, FinalURL: MobileAccountsCenterCookieURL}
			err = nil
			break
		}
		if r == nil && err == nil {
			err = &MuseError{Step: "get_accounts_center_cookie", Message: fmt.Sprintf("get_accounts_center_cookie 网络异常: %v", lastErr)}
		}
	}
	if err != nil {
		return "", err
	}
	if r.StatusCode != 200 {
		snip := string(r.Body)
		if len(snip) > 200 {
			snip = snip[:200]
		}
		return "", &MuseError{
			Step:       "get_accounts_center_cookie",
			StatusCode: r.StatusCode,
			Message:    fmt.Sprintf("get_accounts_center_cookie 返回 %d: %s", r.StatusCode, snip),
		}
	}
	m := parseJSONMap(r.Body)
	cookie, _ := m["session_cookie"].(string)
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		return "", &MuseError{Step: "get_accounts_center_cookie", Message: "get_accounts_center_cookie 未返回 session_cookie", Payload: m}
	}
	return cookie, nil
}

// ApplyAccountsCenterCookie writes the fs session_cookie onto Meta Account Center domains.
func ApplyAccountsCenterCookie(wc *Client, sessionCookie string) {
	if wc == nil || strings.TrimSpace(sessionCookie) == "" {
		return
	}
	for _, dom := range []string{".meta.com", ".auth.meta.com", "accountscenter.meta.com"} {
		wc.SetCookie("https://accountscenter.meta.com/", "fs", sessionCookie, dom)
	}
}

// BootstrapAuthMeta aligns with browser hidden-form cross-site top-level navigation to auth.meta.com.
func (c *Client) BootstrapAuthMeta(frlAccessToken string) (string, error) {
	if frlAccessToken == "" {
		return "", nil
	}
	form := url.Values{}
	form.Set("frl_access_token", frlAccessToken)
	r, err := c.doReq("POST", AuthMetaBootstrapURL, "auth_meta_bootstrap", map[string]string{
		"accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
		"content-type":              "application/x-www-form-urlencoded",
		"origin":                    BaseURL,
		"referer":                   BaseURL + "/",
		"sec-fetch-site":            "cross-site",
		"sec-fetch-mode":            "navigate",
		"sec-fetch-dest":            "document",
		"upgrade-insecure-requests": "1",
	}, []byte(form.Encode()), true)
	if err != nil {
		return "", err
	}
	return r.FinalURL, nil
}

type AccountCenterClient struct {
	MC                *Client
	AccountID         string
	AccountType       string
	ActorID           string
	DeviceID          string
	FBDTSG            string
	LSD               string
	Jazoest           string
	Rev               string
	HSI               string
	GenerateTOTPDocID string
}

func NewAccountCenterClient(mc *Client) *AccountCenterClient {
	return &AccountCenterClient{
		MC:                mc,
		AccountID:         mc.AccountID,
		AccountType:       "FRL",
		DeviceID:          "device_id_fetch_datr",
		GenerateTOTPDocID: DocIDGenerateTOTPKey,
	}
}

var (
	rsrcJSRe          = regexp.MustCompile(`https://static\.xx\.fbcdn\.net/rsrc\.php[^"\\]+\.js`)
	genTOTPMutationRe = regexp.MustCompile(`params:\{id:"([^"]+)",metadata:\{\},name:"useFXSettingsTwoFactorGenerateTOTPKeyMutation"`)
)

// DiscoverGenerateTOTPDocID fetches the live GraphQL doc_id from Meta bootloader scripts when needed.
func (ac *AccountCenterClient) DiscoverGenerateTOTPDocID() (string, error) {
	r, err := ac.MC.doReq("GET", BootloaderTOTPQRURL, "bootloader_totp_qr", map[string]string{
		"accept":          "*/*",
		"accept-language": ac.MC.AcceptLanguage,
	}, nil, true)
	if err != nil {
		return "", err
	}
	if r.StatusCode != 200 {
		return "", fmt.Errorf("bootloader HTTP %d", r.StatusCode)
	}
	for _, jsURL := range rsrcJSRe.FindAllString(string(r.Body), -1) {
		jr, jErr := ac.MC.doReq("GET", jsURL, "bootloader_rsrc_js", map[string]string{"accept": "*/*"}, nil, true)
		if jErr != nil || jr == nil || jr.StatusCode != 200 {
			continue
		}
		if m := genTOTPMutationRe.FindStringSubmatch(string(jr.Body)); len(m) > 1 && m[1] != "" {
			ac.GenerateTOTPDocID = m[1]
			return m[1], nil
		}
	}
	return "", fmt.Errorf("未能从 bootloader 脚本定位 GenerateTOTPKeyMutation doc_id")
}

func extractFirstRegex(text string, patterns []string) string {
	for _, pat := range patterns {
		re := regexp.MustCompile(pat)
		if m := re.FindStringSubmatch(text); len(m) > 1 && m[1] != "" {
			return m[1]
		}
	}
	return ""
}

func (ac *AccountCenterClient) LoadContext() error {
	r, err := ac.MC.doReq("GET", TwoFactorURL, "account_center_2fa", ac.MC.headersHTML(true), nil, true)
	if err != nil {
		return err
	}
	html := string(r.Body)
	ac.FBDTSG = extractFirstRegex(html, []string{
		`"DTSGInitialData",\[\],\{"token":"([^"]+)"`,
		`name="fb_dtsg"\s+value="([^"]+)"`,
		`"dtsg":\{"token":"([^"]+)"`,
	})
	ac.LSD = extractFirstRegex(html, []string{
		`"LSD",\[\],\{"token":"([^"]+)"`,
		`name="lsd"\s+value="([^"]+)"`,
	})
	ac.Jazoest = extractFirstRegex(html, []string{
		`jazoest=(\d+)`,
		`name="jazoest"\s+value="(\d+)"`,
	})
	ac.Rev = extractFirstRegex(html, []string{
		`"client_revision":(\d+)`,
		`"__rev":(\d+)`,
	})
	ac.HSI = extractFirstRegex(html, []string{`"hsi":"([^"]+)"`})
	if ac.AccountID == "" {
		ac.AccountID = extractFirstRegex(html, []string{`"XFBFXFRLAccountInfo"[^}]*"id":"(\d+)"`})
	}
	ac.ActorID = extractFirstRegex(html, []string{
		`"ACCOUNT_ID":"([1-9]\d+)"`,
		`"USER_ID":"([1-9]\d+)"`,
		`"actorID":"([1-9]\d+)"`,
		`"actor_id":"([1-9]\d+)"`,
	})
	if ac.ActorID == "" {
		ac.ActorID = ac.AccountID
	}
	if ac.FBDTSG == "" {
		return &MuseError{
			Step:       "account_center_2fa",
			StatusCode: r.StatusCode,
			Message:    fmt.Sprintf("未能从 accountscenter.meta.com 解析出 fb_dtsg (url=%s)", r.FinalURL),
		}
	}
	return nil
}

func (ac *AccountCenterClient) graphql(friendlyName, docID string, variables map[string]any) (map[string]any, error) {
	if ac.FBDTSG == "" && ac.LSD == "" {
		if err := ac.LoadContext(); err != nil {
			return nil, err
		}
	}
	varBytes, _ := json.Marshal(variables)
	form := url.Values{}
	form.Set("__a", "1")
	form.Set("__user", "0")
	form.Set("fb_api_caller_class", "RelayModern")
	form.Set("fb_api_req_friendly_name", friendlyName)
	form.Set("variables", string(varBytes))
	form.Set("server_timestamps", "true")
	form.Set("doc_id", docID)
	if ac.FBDTSG != "" {
		form.Set("fb_dtsg", ac.FBDTSG)
	}
	if ac.LSD != "" {
		form.Set("lsd", ac.LSD)
	}
	if ac.Jazoest != "" {
		form.Set("jazoest", ac.Jazoest)
	}
	if ac.Rev != "" {
		form.Set("__rev", ac.Rev)
	}
	if ac.HSI != "" {
		form.Set("__hsi", ac.HSI)
	}

	headers := map[string]string{
		"accept":           "*/*",
		"content-type":     "application/x-www-form-urlencoded",
		"origin":           AccountsCenterBase,
		"referer":          TwoFactorURL,
		"x-asbd-id":        "359341",
		"x-fb-friendly-name": friendlyName,
	}
	if ac.LSD != "" {
		headers["x-fb-lsd"] = ac.LSD
	}
	r, err := ac.MC.doReq("POST", GraphQLURL, "graphql:"+friendlyName, headers, []byte(form.Encode()), true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, &MuseError{Step: friendlyName, StatusCode: r.StatusCode, Message: fmt.Sprintf("GraphQL %s HTTP %d", friendlyName, r.StatusCode)}
	}
	txt := strings.TrimPrefix(string(r.Body), "for (;;);")
	m := parseJSONMap([]byte(txt))
	if errs, ok := m["errors"]; ok && errs != nil {
		return nil, &MuseError{Step: friendlyName, Message: fmt.Sprintf("GraphQL %s error: %v", friendlyName, errs), Payload: m}
	}
	return m, nil
}

type TOTPSetupResult struct {
	KeyID            string `json:"key_id"`
	KeyText          string `json:"key_text"`
	Secret           string `json:"secret"`
	TOTPURL          string `json:"totp_url"`
	VerificationCode string `json:"verification_code"`
}

func (ac *AccountCenterClient) EnableTOTPSetup(keyName, urlTemplate string) (*TOTPSetupResult, error) {
	if keyName == "" {
		keyName = "Authenticator"
	}
	if err := ac.LoadContext(); err != nil {
		return nil, err
	}
	aid := ac.AccountID
	if aid == "" {
		return nil, fmt.Errorf("missing account_id for 2FA setup")
	}
	actor := ac.ActorID
	if actor == "" {
		actor = aid
	}
	runGen := func(docID string) (map[string]any, map[string]any, bool, error) {
		resp, gErr := ac.graphql("useFXSettingsTwoFactorGenerateTOTPKeyMutation", docID, map[string]any{
			"input": map[string]any{
				"actor_id":           actor,
				"account_id":         aid,
				"account_type":       ac.AccountType,
				"client_mutation_id": uuid.NewString(),
				"device_id":          ac.DeviceID,
				"fdid":               ac.DeviceID,
			},
		})
		if gErr != nil {
			return resp, nil, false, gErr
		}
		dObj, _ := resp["data"].(map[string]any)
		gObj, _ := dObj["xfb_two_factor_generate_totp_key"].(map[string]any)
		sOK, _ := gObj["success"].(bool)
		tKey, _ := gObj["totp_key"].(map[string]any)
		return resp, gObj, sOK && tKey != nil, nil
	}

	genResp, genObj, okGen, err := runGen(ac.GenerateTOTPDocID)
	if (err != nil || !okGen) && ac.GenerateTOTPDocID == DocIDGenerateTOTPKey {
		if discID, dErr := ac.DiscoverGenerateTOTPDocID(); dErr == nil && discID != "" && discID != DocIDGenerateTOTPKey {
			genResp, genObj, okGen, err = runGen(discID)
		}
	}
	if err != nil {
		return nil, err
	}
	if !okGen {
		raw, _ := json.Marshal(genObj)
		if len(raw) == 0 || string(raw) == "null" {
			raw, _ = json.Marshal(genResp)
		}
		if len(raw) > 240 {
			raw = raw[:240]
		}
		return nil, fmt.Errorf("generate TOTP key failed: %s", string(raw))
	}
	tk, _ := genObj["totp_key"].(map[string]any)
	keyID, _ := tk["key_id"].(string)
	keyText, _ := tk["key_text"].(string)
	secret, err := mcrypto.NormalizeSecret(keyText)
	if err != nil {
		return nil, err
	}
	code, err := mcrypto.ComputeTOTPSafe(secret, 0)
	if err != nil {
		return nil, err
	}
	addResp, err := ac.graphql("useFXSettingsTwoFactorAddTOTPKeyMutation", DocIDAddTOTPKey, map[string]any{
		"input": map[string]any{
			"actor_id":           actor,
			"account_id":         aid,
			"account_type":       ac.AccountType,
			"totp_key_id":        keyID,
			"totp_key_name":      keyName,
			"verification_code":  code,
			"client_mutation_id": uuid.NewString(),
			"device_id":          ac.DeviceID,
			"fdid":               ac.DeviceID,
		},
	})
	if err != nil {
		return nil, err
	}
	addData, _ := addResp["data"].(map[string]any)
	addObj, _ := addData["xfb_two_factor_add_totp_key"].(map[string]any)
	if ok, _ := addObj["success"].(bool); !ok {
		return nil, fmt.Errorf("submit 2FA verification code failed")
	}
	return &TOTPSetupResult{
		KeyID:            keyID,
		KeyText:          keyText,
		Secret:           secret,
		TOTPURL:          mcrypto.TOTPReaderURL(secret, urlTemplate),
		VerificationCode: code,
	}, nil
}

// CreatePasswordlessPassword creates a login password for a passwordless Meta account
// via Account Center GraphQL (bypassing muse.ai Web recovery-start 429 limits).
func (ac *AccountCenterClient) CreatePasswordlessPassword(newPassword string, nonceProvider func() (string, error), accountID, accountType, entrypoint string) (map[string]any, error) {
	if ac.FBDTSG == "" && ac.LSD == "" {
		if err := ac.LoadContext(); err != nil {
			return nil, err
		}
	}
	aid := strings.TrimSpace(accountID)
	if aid == "" {
		aid = strings.TrimSpace(ac.AccountID)
	}
	if aid == "" {
		return nil, &MuseError{Step: "create_passwordless_password", Message: "缺少 account_id，无法创建密码"}
	}
	atype := strings.TrimSpace(accountType)
	if atype == "" {
		atype = strings.TrimSpace(ac.AccountType)
	}
	if atype == "" {
		atype = "FRL"
	}
	ep := strings.TrimSpace(entrypoint)
	if ep == "" {
		ep = "META_PW_CREATION"
	}

	q, err := ac.graphql("FXPasswordlessCreateNewPasswordDialogPageQuery", DocIDPasswordlessCreatePage, map[string]any{
		"account_id": aid,
		"device_id":  ac.DeviceID,
	})
	if err != nil {
		return nil, err
	}
	qData, _ := q["data"].(map[string]any)
	screen, _ := qData["fx_passwordless_create_password_screen_content"].(map[string]any)
	pk, _ := screen["public_key_and_id_for_encryption"].(map[string]any)
	pubKey, _ := pk["public_key"].(string)
	keyID := -1
	switch v := pk["key_id"].(type) {
	case float64:
		keyID = int(v)
	case int:
		keyID = v
	case string:
		if parsed, pErr := strconv.Atoi(strings.TrimSpace(v)); pErr == nil {
			keyID = parsed
		}
	}
	if keyID < 0 || strings.TrimSpace(pubKey) == "" {
		return nil, &MuseError{Step: "create_passwordless_password", Message: "账户中心未返回密码加密公钥", Payload: q}
	}

	sn, err := ac.graphql("useFXPasswordlessSendNonceMutation", DocIDPasswordlessSendNonce, map[string]any{
		"account_id":            aid,
		"account_type":          atype,
		"client_mutation_id":    uuid.NewString(),
		"entrypoint":            ep,
		"selected_account_id":   aid,
		"selected_account_type": atype,
	})
	if err != nil {
		return nil, err
	}
	snData, _ := sn["data"].(map[string]any)
	snRes, _ := snData["fxcal_passwordless_send_nonce"].(map[string]any)
	if ok, _ := snRes["success"].(bool); !ok {
		return nil, &MuseError{
			Step:    "useFXPasswordlessSendNonceMutation",
			Message: fmt.Sprintf("账户中心发送建密验证码失败: %v", snRes["error_dialog_type"]),
			Payload: sn,
		}
	}
	numElig, _ := snRes["numeric_code_eligible"].(bool)

	if nonceProvider == nil {
		return nil, &MuseError{Step: "create_passwordless_password", Message: "未提供建密邮箱验证码读取器"}
	}
	code, err := nonceProvider()
	if err != nil {
		return nil, &MuseError{Step: "create_passwordless_password", Message: fmt.Sprintf("获取账户中心建密邮箱验证码失败: %v", err)}
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, &MuseError{Step: "create_passwordless_password", Message: "未获取到账户中心建密邮箱验证码"}
	}

	vn, err := ac.graphql("useFXPasswordlessValidateNonceMutation", DocIDPasswordlessValidateNonce, map[string]any{
		"account_id":            aid,
		"account_type":          atype,
		"client_mutation_id":    uuid.NewString(),
		"entrypoint":            ep,
		"nonce":                 map[string]any{"sensitive_string_value": code},
		"numeric_code_eligible": numElig,
		"selected_account_id":   aid,
		"selected_account_type": atype,
	})
	if err != nil {
		return nil, err
	}
	vnData, _ := vn["data"].(map[string]any)
	vnRes, _ := vnData["fxcal_passwordless_validate_nonce"].(map[string]any)
	if ok, _ := vnRes["success"].(bool); !ok {
		return nil, &MuseError{
			Step:    "useFXPasswordlessValidateNonceMutation",
			Message: fmt.Sprintf("账户中心校验建密验证码失败: %v", vnRes["error_message"]),
			Payload: vn,
		}
	}
	nonceTok, _ := vnRes["token"].(string)
	if strings.TrimSpace(nonceTok) == "" {
		nonceTok = code
	}

	encPwd, err := mcrypto.EncryptBrowserPassword(newPassword, keyID, pubKey, 0)
	if err != nil {
		return nil, &MuseError{Step: "create_passwordless_password", Message: err.Error()}
	}
	cp, err := ac.graphql("useFXPasswordlessNewPasswordMutation", DocIDPasswordlessCreatePassword, map[string]any{
		"account_id":            aid,
		"account_type":          atype,
		"client_mutation_id":    uuid.NewString(),
		"entrypoint":            ep,
		"family_device_id":      ac.DeviceID,
		"new_password":          map[string]any{"sensitive_string_value": encPwd},
		"nonce":                 map[string]any{"sensitive_string_value": nonceTok},
		"selected_account_id":   aid,
		"selected_account_type": atype,
	})
	if err != nil {
		return nil, err
	}
	cpData, _ := cp["data"].(map[string]any)
	cpRes, _ := cpData["fxcal_passwordless_create_password"].(map[string]any)
	if ok, _ := cpRes["success"].(bool); !ok {
		return nil, &MuseError{
			Step:    "useFXPasswordlessNewPasswordMutation",
			Message: fmt.Sprintf("账户中心创建密码失败: %v", cpRes["error_message"]),
			Payload: cp,
		}
	}
	return map[string]any{
		"success":    true,
		"account_id": aid,
		"response":   cpRes,
	}, nil
}
