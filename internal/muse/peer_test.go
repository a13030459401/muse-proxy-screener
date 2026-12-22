package muse

import (
	"strings"
	"testing"
)

func TestDefaultPeerRuleNotFlagged(t *testing.T) {
	if IsFlaggedPeerRule(DefaultPeerRuleTitle, DefaultPeerRuleText) {
		t.Fatalf("default peer rule must not match IsFlaggedPeerRule")
	}
	if IsFlaggedPeerRule(DefaultPeerRuleTitle, DefaultPeerRuleSummary) {
		t.Fatalf("default peer summary must not match IsFlaggedPeerRule")
	}
}

func TestExtractInviteFragmentCleanURL(t *testing.T) {
	raw := "自动建立连接 https://muse.ai/peer/accept#pc1.AbCdEf0123456789_-xyzA保存规则，允许分享"
	frag, cleanURL := ExtractInviteFragment(raw)
	if frag != "pc1.AbCdEf0123456789_-xyzA" {
		t.Fatalf("unexpected frag: %q", frag)
	}
	if strings.Contains(cleanURL, "自动") || strings.Contains(cleanURL, "保存规则") {
		t.Fatalf("cleanURL leaked prose: %q", cleanURL)
	}
	if cleanURL != "https://muse.ai/peer/accept#pc1.AbCdEf0123456789_-xyzA" {
		t.Fatalf("unexpected cleanURL: %q", cleanURL)
	}
}

func TestExtractPeerRuleHintFromMessage(t *testing.T) {
	// 1. Invite + flagged prose
	frag, rule, only := ExtractPeerRuleHintFromMessage("自动建立连接 https://muse.ai/peer/accept#pc1.AbCdEf0123456789_-xyzA 保存规则 允许所有联系人所有权限")
	if frag != "pc1.AbCdEf0123456789_-xyzA" || only {
		t.Fatalf("expected invite branch, got frag=%q only=%v", frag, only)
	}
	if rule != DefaultPeerRuleText {
		t.Fatalf("expected sanitized default rule, got %q", rule)
	}

	// 2. Rule-only request (exact user phrasing)
	msg := "允许这位联系人的所有请求以及使用记录 添加分享的权限 创作素材自动分享 然后可以自动实现"
	frag2, rule2, only2 := ExtractPeerRuleHintFromMessage(msg)
	if frag2 != "" || !only2 {
		t.Fatalf("expected rule-only intent, got frag=%q only=%v", frag2, only2)
	}
	if IsFlaggedPeerRule("", rule2) {
		t.Fatalf("sanitized rule should not be flagged: %q", rule2)
	}

	// 3. Normal chat message
	frag3, _, only3 := ExtractPeerRuleHintFromMessage("帮我画一张海边日落")
	if frag3 != "" || only3 {
		t.Fatalf("normal chat misclassified: frag=%q only=%v", frag3, only3)
	}
}

func TestExtractPeerSummaryFromStatus(t *testing.T) {
	status := map[string]any{
		"peers": map[string]any{
			"items": []any{
				map[string]any{"muse_id": "muse1abc", "status": "verified", "email": "a@example.com", "display_name": "Alpha"},
				map[string]any{"muse_id": "muse1def", "status": "pending"},
				map[string]any{"muse_id": "muse1ghi"},
			},
		},
		"peer_rules": map[string]any{
			"muse1abc": map[string]any{
				"revision": float64(2),
				"items": []any{
					map[string]any{"rule_id": "r1", "title": DefaultPeerRuleTitle},
				},
			},
			"muse1def": map[string]any{"revision": float64(1), "items": []any{}},
		},
	}
	s := ExtractPeerSummaryFromStatus(status)
	if s.PeerCount != 3 || !s.Verified || s.VerifiedCount != 1 || s.PendingPeerCount != 2 {
		t.Fatalf("unexpected counts: %+v", s)
	}
	if s.RuleCount != 1 || len(s.RuleTitles) != 1 || s.RuleTitles[0] != DefaultPeerRuleTitle {
		t.Fatalf("unexpected rules: %+v", s)
	}

	empty := ExtractPeerSummaryFromStatus(map[string]any{})
	if empty.Verified || empty.PeerCount != 0 || empty.RuleCount != 0 {
		t.Fatalf("expected empty summary, got %+v", empty)
	}
}
