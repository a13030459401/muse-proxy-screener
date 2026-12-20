package muse

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"muse-go/internal/store"
)

type stubTLSClient struct {
	tls_client.HttpClient
	fn func(req *fhttp.Request) (*fhttp.Response, error)
}

func (s *stubTLSClient) Do(req *fhttp.Request) (*fhttp.Response, error) {
	return s.fn(req)
}

func (s *stubTLSClient) SetFollowRedirect(bool) {}

func newStubResponse(status int, body string) *fhttp.Response {
	return &fhttp.Response{
		StatusCode: status,
		Header:     fhttp.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func newTestVerifyEngineAndClient(t *testing.T, handler func(req *fhttp.Request) (*fhttp.Response, error)) (*Engine, *Client, *store.AccountRecord) {
	t.Helper()
	st, err := store.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acc := &store.AccountRecord{
		Email:            "verify@example.com",
		Status:           StatusLive,
		Cookies:          "datr=orig; hatch_sess=orig_old_cookie",
		KeepaliveEnabled: true,
		KeepaliveStatus:  "ok",
	}
	id, err := st.UpsertAccount(acc)
	if err != nil {
		t.Fatalf("upsert account: %v", err)
	}
	acc.ID = id

	wc, err := NewClient(context.Background(), "", "chrome131", "en-US", 10)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	wc.Bundle.Client = &stubTLSClient{
		HttpClient: wc.Bundle.Client,
		fn:         handler,
	}
	t.Cleanup(wc.Close)

	return &Engine{Store: st}, wc, acc
}

func TestVerifyWebCookiesAfterSync(t *testing.T) {
	tests := []struct {
		name           string
		sessionStatus  int
		sessionBody    string
		authStatus     int
		authBody       string
		inviteStatus   int
		wantErr        bool
		wantErrSubstr  string
		wantAccStatus  string
		wantKAEnabled  bool
		wantKAStatus   string
		wantVMID       string
		wantKeepCookie bool
	}{
		{
			name:           "session_401_marks_dead_checkpoint",
			sessionStatus:  401,
			sessionBody:    `{"error":"unauthorized"}`,
			wantErr:        true,
			wantErrSubstr:  "HTTP 401",
			wantAccStatus:  StatusDeadCheckpoint,
			wantKAEnabled:  false,
			wantKAStatus:   "stopped_dead",
			wantKeepCookie: true,
		},
		{
			name:           "session_403_marks_dead_checkpoint",
			sessionStatus:  403,
			sessionBody:    `{"error":"forbidden"}`,
			wantErr:        true,
			wantErrSubstr:  "HTTP 403",
			wantAccStatus:  StatusDeadCheckpoint,
			wantKAEnabled:  false,
			wantKAStatus:   "stopped_dead",
			wantKeepCookie: true,
		},
		{
			name:           "session_502_fails_without_marking_dead",
			sessionStatus:  502,
			sessionBody:    `bad gateway`,
			wantErr:        true,
			wantErrSubstr:  "HTTP 502",
			wantAccStatus:  StatusLive,
			wantKAEnabled:  true,
			wantKAStatus:   "ok",
			wantKeepCookie: true,
		},
		{
			name:           "auth_check_checkpoint_marks_dead_checkpoint",
			sessionStatus:  200,
			sessionBody:    `{"vm_id":"vm-dead-1"}`,
			authStatus:     200,
			authBody:       `{"type":"checkpointRequired","reason":"risk"}`,
			wantErr:        true,
			wantErrSubstr:  "checkpointRequired",
			wantAccStatus:  StatusDeadCheckpoint,
			wantKAEnabled:  false,
			wantKAStatus:   "stopped_dead",
			wantKeepCookie: true,
		},
		{
			name:           "auth_check_401_marks_dead_checkpoint",
			sessionStatus:  200,
			sessionBody:    `{"vm_id":"vm-401-1"}`,
			authStatus:     401,
			authBody:       `{"error":"invalid"}`,
			wantErr:        true,
			wantErrSubstr:  "dead_checkpoint",
			wantAccStatus:  StatusDeadCheckpoint,
			wantKAEnabled:  false,
			wantKAStatus:   "stopped_dead",
			wantKeepCookie: true,
		},
		{
			name:           "auth_check_403_marks_dead_checkpoint",
			sessionStatus:  200,
			sessionBody:    `{"vm_id":"vm-403-1"}`,
			authStatus:     403,
			authBody:       `{"type":"forbidden","reason":"blocked"}`,
			wantErr:        true,
			wantErrSubstr:  "dead_checkpoint",
			wantAccStatus:  StatusDeadCheckpoint,
			wantKAEnabled:  false,
			wantKAStatus:   "stopped_dead",
			wantKeepCookie: true,
		},
		{
			name:           "auth_check_503_fails_without_marking_dead",
			sessionStatus:  200,
			sessionBody:    `{"vm_id":"vm-503-1"}`,
			authStatus:     503,
			authBody:       `unavailable`,
			wantErr:        true,
			wantErrSubstr:  "临时异常",
			wantAccStatus:  StatusLive,
			wantKAEnabled:  true,
			wantKAStatus:   "ok",
			wantKeepCookie: true,
		},
		{
			name:          "live_account_passes_and_harvests_vmid",
			sessionStatus: 200,
			sessionBody:   `{"vm_id":"11111111-2222-3333-4444-555555555555"}`,
			authStatus:    200,
			authBody:      `{"type":"ok"}`,
			inviteStatus:  200,
			wantErr:       false,
			wantAccStatus: StatusLive,
			wantKAEnabled: true,
			wantKAStatus:  "ok",
			wantVMID:      "11111111-2222-3333-4444-555555555555",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			eng, wc, acc := newTestVerifyEngineAndClient(t, func(req *fhttp.Request) (*fhttp.Response, error) {
				switch req.URL.Path {
				case "/api/session":
					return newStubResponse(tc.sessionStatus, tc.sessionBody), nil
				case "/api/auth/check":
					return newStubResponse(tc.authStatus, tc.authBody), nil
				case "/api/hatch/age-verification/status":
					return newStubResponse(200, `{"status":"verified"}`), nil
				case "/api/hatch/invite/status":
					return newStubResponse(tc.inviteStatus, `{"ok":true}`), nil
				default:
					return newStubResponse(404, `{}`), nil
				}
			})

			newHdr := "datr=new; hatch_sess=fresh_candidate_token"
			origCookies := acc.Cookies
			gotHdr, _, err := eng.verifyWebCookiesAfterSync(wc, acc, nil, map[string]int64{}, newHdr, nil)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantErrSubstr)
				}
				if tc.wantErrSubstr != "" && !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("expected error containing %q, got %q", tc.wantErrSubstr, err.Error())
				}
				if gotHdr != "" {
					t.Fatalf("expected empty verified hdr on failure, got %q", gotHdr)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if gotHdr != newHdr {
					t.Fatalf("expected verified hdr %q, got %q", newHdr, gotHdr)
				}
			}

			stored, gErr := eng.Store.GetAccountByID(acc.ID)
			if gErr != nil {
				t.Fatalf("GetAccountByID: %v", gErr)
			}
			if stored.Status != tc.wantAccStatus {
				t.Fatalf("stored status = %q, want %q", stored.Status, tc.wantAccStatus)
			}
			if stored.KeepaliveEnabled != tc.wantKAEnabled {
				t.Fatalf("stored KeepaliveEnabled = %v, want %v", stored.KeepaliveEnabled, tc.wantKAEnabled)
			}
			if stored.KeepaliveStatus != tc.wantKAStatus {
				t.Fatalf("stored KeepaliveStatus = %q, want %q", stored.KeepaliveStatus, tc.wantKAStatus)
			}
			if tc.wantKeepCookie && stored.Cookies != origCookies {
				t.Fatalf("stored Cookies mutated on failure: got %q want %q", stored.Cookies, origCookies)
			}
			if tc.wantVMID != "" && acc.VMID != tc.wantVMID {
				t.Fatalf("acc.VMID = %q, want %q", acc.VMID, tc.wantVMID)
			}
		})
	}
}
