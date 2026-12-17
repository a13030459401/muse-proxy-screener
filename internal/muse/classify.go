package muse

import (
	"fmt"
	"strings"
	"time"
)

// AccountStatus defines the 5 canonical instant classification states required by the business workflow.
const (
	StatusLive                = "live"                  // 活号（已激活）
	StatusWaitlist            = "waitlist"              // 等待名单（可切激活专用IP二次校验激活）
	StatusPendingActivation   = "pending_activation"    // 待激活（非死号，可切激活专用IP复核救活）
	StatusDeadCheckpoint      = "dead_checkpoint"       // 死号（风控检查点 checkpointRequired）
	StatusDeadAgeVerification = "dead_age_verification" // 死号（触发年龄验证 /access/verification）
)

type Classification struct {
	Status string `json:"status"`
	Label  string `json:"label"`
	Tag    string `json:"tag"`
}

// IsDeadAgeError reports whether an error/status string indicates age/CCV verification death.
func IsDeadAgeError(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	return strings.Contains(low, "ageconfirmationrequired") ||
		strings.Contains(low, "age_verification") ||
		strings.Contains(low, "access/verification") ||
		strings.Contains(low, "ccv_required")
}

// IsDeadCheckpointError reports whether an error/status string indicates checkpoint/session/suspension risk death.
func IsDeadCheckpointError(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	return strings.Contains(low, "checkpointrequired") ||
		strings.Contains(low, "checkpoint_or_verification") ||
		strings.Contains(low, "session_invalid") ||
		strings.Contains(low, "session_revoked") ||
		strings.Contains(low, "suspend") ||
		strings.Contains(low, "account_disabled") ||
		strings.Contains(low, "account_locked") ||
		strings.Contains(low, "banned")
}

// ClassifyRedeemFailureDead inspects a redeem failure reason and returns a dead status + label when the failure indicates a dead account.
func ClassifyRedeemFailureDead(reason string) (string, string) {
	r := strings.TrimSpace(reason)
	if r == "" {
		return "", ""
	}
	if IsDeadAgeError(r) {
		return StatusDeadAgeVerification, "死号（兑码触发年龄验证）"
	}
	low := strings.ToLower(r)
	if IsDeadCheckpointError(r) || strings.HasPrefix(low, "http-401") || strings.Contains(low, "unauthorized") || strings.Contains(low, "invalid token") {
		return StatusDeadCheckpoint, fmt.Sprintf("死号（风控/会话失效: %s）", r)
	}
	return "", ""
}

// ClassifyRegisteredAccount deterministically classifies an account immediately after registration/recheck.
func ClassifyRegisteredAccount(
	live bool,
	waitlistJoined bool,
	waitlistStatus string,
	authCheckType string,
	authCheckReason string,
	ageRequired bool,
	wlReason string,
	bootURL string,
) Classification {
	today := time.Now().Format("2006-01-02")
	if live {
		return Classification{
			Status: StatusLive,
			Label:  "活号（已激活）",
			Tag:    "LIVE:" + today,
		}
	}
	if waitlistJoined {
		st := strings.TrimSpace(waitlistStatus)
		if st == "" {
			st = "waitlisted"
		}
		return Classification{
			Status: StatusWaitlist,
			Label:  fmt.Sprintf("等待名单（%s，可切激活专用IP二次校验激活）", st),
			Tag:    fmt.Sprintf("WAITLIST:%s:%s", st, today),
		}
	}
	if ageRequired || strings.Contains(bootURL, "/access/verification") || IsDeadAgeError(authCheckType) || IsDeadAgeError(authCheckReason) {
		return Classification{
			Status: StatusDeadAgeVerification,
			Label:  "死号（触发年龄验证 /access/verification）",
			Tag:    "DEAD:age_verification:" + today,
		}
	}
	if authCheckType == "checkpointRequired" || wlReason == "checkpoint_or_verification" || IsDeadCheckpointError(authCheckType) {
		if strings.EqualFold(strings.TrimSpace(authCheckType), "session_revoked") {
			return Classification{
				Status: StatusDeadCheckpoint,
				Label:  "死号（已确认凭据吊销 revoked）",
				Tag:    "DEAD:session_revoked:" + today,
			}
		}
		if strings.EqualFold(strings.TrimSpace(authCheckType), "session_invalid") {
			return Classification{
				Status: StatusDeadCheckpoint,
				Label:  "死号（风控/会话失效 session_invalid）",
				Tag:    "DEAD:session_invalid:" + today,
			}
		}
		return Classification{
			Status: StatusDeadCheckpoint,
			Label:  "死号（风控检查点 checkpointRequired）",
			Tag:    "DEAD:checkpoint:" + today,
		}
	}
	reason := authCheckReason
	if reason == "" {
		reason = wlReason
	}
	if reason == "" {
		reason = "unactivated"
	}
	return Classification{
		Status: StatusPendingActivation,
		Label:  fmt.Sprintf("待激活（非死号，原因=%s，可切激活专用IP复核救活）", reason),
		Tag:    fmt.Sprintf("PENDING:%s:%s", reason, today),
	}
}
