package store

import (
	"path/filepath"
	"testing"
)

func TestAccountsFiltersOwnInviteProgressAndDefaults(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	// Seed 12 accounts to verify default page_size=10
	for i := 1; i <= 12; i++ {
		acc := &AccountRecord{
			Email:           "u" + string(rune('a'+i-1)) + "@example.com",
			Status:          "live",
			KeepaliveStatus: "ok",
		}
		switch i {
		case 1:
			acc.MobileSession = `{"abra_access_token":"tok"}`
			acc.Cookies = "datr=1"
			acc.OwnInviteCode = "OWN3DONE"
			acc.KeepaliveStatus = "stopped_proxy"
		case 2:
			acc.MobileSession = `{"abra_access_token":"tok2"}`
			acc.Cookies = "datr=2; hatch_sess=live"
			acc.OwnInviteCode = "OWNPART"
		case 3:
			acc.RedeemedInviteCode = "OWN3DONE"
		case 4:
			acc.RedeemedInviteCode = "OWN3DONE"
		case 5:
			acc.RedeemedInviteCode = "OWN3DONE"
		case 6:
			acc.RedeemedInviteCode = "OWNPART"
		case 7:
			acc.MobileSession = `{"abra_access_token":"tok_win"}`
			acc.DeviceInfoJSON = `{"platform":"windows","model":"PC","os_version":"10.0.22621","tls_profile":"chrome_131"}`
		case 8:
			acc.MobileSession = `{"abra_access_token":"tok_win_ck"}`
			acc.Cookies = "datr=8; hatch_sess=live"
			acc.DeviceInfoJSON = `{"platform":"windows","model":"PC","os_version":"10.0.26100","tls_profile":"chrome_131"}`
		case 9:
			acc.MobileSession = `{"abra_access_token":"tok_and"}`
			acc.DeviceInfoJSON = `{"platform":"android","model":"Pixel 8","os_version":"14","tls_profile":"okhttp"}`
		}
		if _, err := st.UpsertAccount(acc); err != nil {
			t.Fatalf("upsert #%d: %v", i, err)
		}
	}

	// Default page_size should be 10
	items, total, page, err := st.ListAccountsPagedFilteredEx(AccountFilterOptions{Page: 1, PageSize: 0})
	if err != nil {
		t.Fatalf("ListAccountsPagedFilteredEx default: %v", err)
	}
	if total != 12 || page != 1 || len(items) != 10 {
		t.Fatalf("expected total=12 page=1 len=10, got total=%d page=%d len=%d", total, page, len(items))
	}

	// ios_only=true returns only #1 (excludes windows #7 and android #9)
	iosItems, iosTotal, _, err := st.ListAccountsPagedFilteredEx(AccountFilterOptions{IOSOnly: true, Page: 1, PageSize: 10})
	if err != nil || iosTotal != 1 || len(iosItems) != 1 || iosItems[0].Platform != "ios" {
		t.Fatalf("expected 1 ios_only account, got total=%d len=%d items=%+v err=%v", iosTotal, len(iosItems), iosItems, err)
	}

	// win_only=true returns only #7 (windows without hatch_sess)
	winOnlyItems, winOnlyTotal, _, err := st.ListAccountsPagedFilteredEx(AccountFilterOptions{WinOnly: true, Page: 1, PageSize: 10})
	if err != nil || winOnlyTotal != 1 || len(winOnlyItems) != 1 || winOnlyItems[0].Platform != "windows" {
		t.Fatalf("expected 1 win_only account, got total=%d len=%d items=%+v err=%v", winOnlyTotal, len(winOnlyItems), winOnlyItems, err)
	}

	// platform=windows returns both #7 and #8
	winAllItems, winAllTotal, _, err := st.ListAccountsPagedFilteredEx(AccountFilterOptions{Platform: "windows", Page: 1, PageSize: 10})
	if err != nil || winAllTotal != 2 || len(winAllItems) != 2 {
		t.Fatalf("expected 2 windows accounts, got total=%d len=%d err=%v", winAllTotal, len(winAllItems), err)
	}

	// own_invite_state=done returns OWN3DONE (3/3 via fallback redeemed_invite_code count)
	doneItems, doneTotal, _, err := st.ListAccountsPagedFilteredEx(AccountFilterOptions{OwnInviteState: "done", Page: 1, PageSize: 10})
	if err != nil || doneTotal != 1 || doneItems[0].OwnInviteCode != "OWN3DONE" || doneItems[0].OwnInviteUsed != 3 || doneItems[0].OwnInviteMax != 3 || !doneItems[0].OwnInviteDone {
		t.Fatalf("unexpected done own-invite result: total=%d items=%+v err=%v", doneTotal, doneItems, err)
	}

	// own_invite_state=incomplete returns OWNPART (1/3)
	incItems, incTotal, _, err := st.ListAccountsPagedFilteredEx(AccountFilterOptions{OwnInviteState: "incomplete", Page: 1, PageSize: 10})
	if err != nil || incTotal != 1 || incItems[0].OwnInviteCode != "OWNPART" || incItems[0].OwnInviteUsed != 1 || incItems[0].OwnInviteMax != 3 || incItems[0].OwnInviteDone {
		t.Fatalf("unexpected incomplete own-invite result: total=%d items=%+v err=%v", incTotal, incItems, err)
	}

	// Summary counts
	cnt := st.CountAccountsSummary()
	if cnt.All != 12 || cnt.Live != 12 || cnt.StoppedProxy != 1 || cnt.IOSOnly != 1 || cnt.WinOnly != 1 || cnt.WinTotal != 2 || cnt.AndroidTotal != 1 || cnt.IOSTotal != 9 || cnt.OwnInviteDone != 1 || cnt.OwnInviteIncomplete != 1 {
		t.Fatalf("unexpected counts: %+v", cnt)
	}
}

func TestSummarizeDeviceInfoJSONPlatforms(t *testing.T) {
	win := SummarizeDeviceInfoJSON(`{"platform":"windows","model":"PC","os_version":"10.0.22621","tls_profile":"chrome_131"}`)
	if win != "PC · Windows 10.0.22621 · chrome_131" {
		t.Fatalf("unexpected windows summary: %q", win)
	}
	ios := SummarizeDeviceInfoJSON(`{"platform":"ios","model":"iPhone15,2","os_version":"26.0","tls_profile":"safari260_ios"}`)
	if ios != "iPhone15,2 · iOS 26.0 · safari260_ios" {
		t.Fatalf("unexpected ios summary: %q", ios)
	}
	and := SummarizeDeviceInfoJSON(`{"platform":"android","model":"Pixel 8","os_version":"14","tls_profile":"okhttp"}`)
	if and != "Pixel 8 · Android 14 · okhttp" {
		t.Fatalf("unexpected android summary: %q", and)
	}
}
