package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	_ "github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

var (
	cstLoc             = time.FixedZone("CST", 8*3600)
	validInviteCodeRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{2,64}$`)
	validKeyPrefixRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,16}$`)
)

func todayCST() string {
	return time.Now().In(cstLoc).Format("2006-01-02")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func escapeLikePattern(q string) string {
	r := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	return r.Replace(q)
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "unique") || strings.Contains(low, "duplicate") || strings.Contains(low, "constraint failed")
}

const (
	TierCandidate       = "candidate"
	TierUnusable        = "unusable"
	TierWaitlistOnly    = "waitlist_only"
	TierActivationOnly  = "activation_only"
	TierBlacklisted     = "blacklisted"
	TierAgeVerification = "age_verification"
	TierRegSuccess      = "reg_success" // virtual filter view for proxies with live registrations >= 1
)

// IsBlockedTier reports whether a proxy tier is permanently blocked from registration/waitlist reuse.
func IsBlockedTier(tier string) bool {
	return tier == TierBlacklisted || tier == TierAgeVerification
}

type Store struct {
	DB     *sql.DB
	Driver string
	mu     sync.Mutex

	summaryMu      sync.Mutex
	summaryCache   map[string]any
	summaryCacheAt time.Time

	ipSetMu       sync.RWMutex
	actIPSetCache map[string]bool
	actIPSetAt    time.Time
	blIPSetCache  map[string]bool
	blIPSetAt     time.Time

	metricsMu        sync.Mutex
	metricsPending   int
	metricsUnred     int
	metricsRedeemed  int
	metricsCacheAt   time.Time

	ipGeoCacheMu sync.Mutex
	ipGeoCache   map[string]string

	countryCacheMu sync.Mutex
	countryCache   []string
	countryCacheAt time.Time
}

const (
	DefaultOwnInviteMaxUses = 3
	DefaultPeerMaxLimit     = 100
	autoEligibleAccountSQL  = "COALESCE(is_sold,0) = 0 AND COALESCE(peer_connected,0) = 0 AND COALESCE(peer_role,'') <> 'controller'"
	unredeemedLiveSQL       = "status = 'live' AND TRIM(COALESCE(redeemed_invite_code, '')) = '' AND (TRIM(COALESCE(cookies, '')) <> '' OR TRIM(COALESCE(mobile_session, '')) <> '')"
	winAccountSQL           = "(LOWER(COALESCE(device_info_json, '')) LIKE '%\"platform\":\"windows\"%' OR LOWER(COALESCE(device_info_json, '')) LIKE '%\"platform\": \"windows\"%')"
	androidAccountSQL       = "(LOWER(COALESCE(device_info_json, '')) LIKE '%\"platform\":\"android\"%' OR LOWER(COALESCE(device_info_json, '')) LIKE '%\"platform\": \"android\"%')"
	iosOnlyAccountSQL       = "TRIM(COALESCE(mobile_session, '')) <> '' AND COALESCE(cookies, '') NOT LIKE '%hatch_sess=%' AND NOT " + winAccountSQL + " AND NOT " + androidAccountSQL
	winOnlyAccountSQL       = "TRIM(COALESCE(mobile_session, '')) <> '' AND COALESCE(cookies, '') NOT LIKE '%hatch_sess=%' AND " + winAccountSQL
	hasOwnInviteSQL         = "TRIM(COALESCE(own_invite_code, '')) <> ''"
	ownInviteUsedExpr       = "COALESCE((SELECT ic.used_count FROM muse_invite_codes ic WHERE ic.code = UPPER(TRIM(muse_accounts.own_invite_code)) LIMIT 1), (SELECT COUNT(1) FROM muse_accounts a2 WHERE a2.redeemed_invite_code = UPPER(TRIM(muse_accounts.own_invite_code))))"
	ownInviteMaxExpr        = "COALESCE((SELECT CASE WHEN ic.max_uses > 0 THEN ic.max_uses ELSE 3 END FROM muse_invite_codes ic WHERE ic.code = UPPER(TRIM(muse_accounts.own_invite_code)) LIMIT 1), 3)"
)

type AccountFilterOptions struct {
	Status         string
	Query          string
	Country        string
	KAStatus       string
	IOSOnly        bool
	WinOnly        bool
	Platform       string // "", "all", "ios", "windows", "android"
	OwnInviteState string // "", "all", "incomplete", "done", "none"
	Sold           string // "", "all", "sold", "unsold"
	PeerState      string // "", "all", "unconnected", "connected", "controller"
	Page           int
	PageSize       int
}

type AccountFilterCounts struct {
	All                  int `json:"all"`
	Live                 int `json:"live"`
	Unredeemed           int `json:"unredeemed"`
	Waitlist             int `json:"waitlist"`
	PendingActivation    int `json:"pending_activation"`
	DeadCheckpoint       int `json:"dead_checkpoint"`
	DeadAgeVerification  int `json:"dead_age_verification"`
	StoppedProxy         int `json:"stopped_proxy"`
	IOSOnly              int `json:"ios_only"`
	WinOnly              int `json:"win_only"`
	IOSTotal             int `json:"ios_total"`
	WinTotal             int `json:"win_total"`
	AndroidTotal         int `json:"android_total"`
	OwnInviteIncomplete  int `json:"own_invite_incomplete"`
	OwnInviteDone        int `json:"own_invite_done"`
	Sold                 int `json:"sold"`
	Unsold               int `json:"unsold"`
	PeerConnected        int `json:"peer_connected"`
	PeerController       int `json:"peer_controller"`
	PeerUnconnected      int `json:"peer_unconnected"`
}

type PeerLinkRecord struct {
	ID                  int64  `json:"id"`
	ControllerAccountID int64  `json:"controller_account_id"`
	ControlledAccountID int64  `json:"controlled_account_id"`
	ControllerEmail     string `json:"controller_email"`
	ControllerName      string `json:"controller_name"`
	ControlledEmail     string `json:"controlled_email"`
	ControlledName      string `json:"controlled_name"`
	PeerMuseID          string `json:"peer_muse_id"`
	InviteFragment      string `json:"invite_fragment"`
	Mode                string `json:"mode"`
	Status              string `json:"status"`
	CreatedAt           string `json:"created_at"`
}

type ProxyRecord struct {
	ID               int64     `json:"id"`
	DedupKey         string    `json:"dedup_key"`
	URI              string    `json:"uri"`
	Protocol         string    `json:"protocol"`
	ExitIP           string    `json:"exit_ip"`
	CountryCode      string    `json:"country_code"`
	City             string    `json:"city"`
	ISP              string    `json:"isp"`
	PTR              string    `json:"ptr"`
	FraudScore       int       `json:"fraud_score"`
	FraudRisk        string    `json:"fraud_risk"`
	LatencyMS        int       `json:"latency_ms"`
	Tier             string    `json:"tier"`
	Source           string    `json:"source"`
	LockedActivation bool      `json:"locked_activation"`
	Remark           string    `json:"remark"`
	LastError        string    `json:"last_error"`
	SuccessCount         int    `json:"success_count"`
	FailCount            int    `json:"fail_count"`
	RegSuccessCount      int    `json:"reg_success_count"`
	WaitlistSuccessCount int    `json:"waitlist_success_count"`
	ActivationDeadStreak int    `json:"activation_dead_streak"`
	DailyRegCount        int    `json:"daily_reg_count"`
	DailyRegDate         string `json:"daily_reg_date"`
	DailyActCount        int    `json:"daily_act_count"`
	DailyActDate         string `json:"daily_act_date"`
	LastRegAt            string `json:"last_reg_at"`
	LastActAt            string `json:"last_act_at"`
	RegBlockedStreak     int    `json:"reg_blocked_streak"`
	LastCheckedAt        string `json:"last_checked_at"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
}

type AccountRecord struct {
	ID                  int64  `json:"id"`
	Email               string `json:"email"`
	Password            string `json:"password"`
	TOTPSecret          string `json:"totp_secret"`
	TOTPURL             string `json:"totp_url"`
	Cookies             string `json:"cookies"`
	FirstName           string `json:"first_name"`
	LastName            string `json:"last_name"`
	DateOfBirth         string `json:"date_of_birth"`
	Status              string `json:"status"`
	StatusDetail        string `json:"status_detail"`
	StatusTag           string `json:"status_tag"`
	RegisterIP          string `json:"register_ip"`
	RegisterProxy       string `json:"register_proxy"`
	ActivationIP        string `json:"activation_ip"`
	ActivationProxy     string `json:"activation_proxy"`
	RegisterCountry     string `json:"register_country"`
	ActivationCountry   string `json:"activation_country"`
	VMID                string `json:"vm_id"`
	RedeemedInviteCode  string `json:"redeemed_invite_code"`
	OwnInviteCode       string `json:"own_invite_code"`
	OwnInviteID         int64  `json:"own_invite_id"`
	OwnInviteUsed       int    `json:"own_invite_used"`
	OwnInviteMax        int    `json:"own_invite_max"`
	OwnInviteInPool     bool   `json:"own_invite_in_pool"`
	OwnInviteDone       bool   `json:"own_invite_done"`
	AccountIDMeta       string `json:"account_id_meta"`
	MobileSession       string `json:"mobile_session"`
	DeviceInfoJSON      string `json:"device_info_json"`
	CookiesExpJSON      string `json:"cookies_exp_json"`
	KeepaliveEnabled    bool   `json:"keepalive_enabled"`
	KeepaliveCount      int    `json:"keepalive_count"`
	LastKeepaliveAt     string `json:"last_keepalive_at"`
	LastVMWakeAt        string `json:"last_vm_wake_at"`
	KeepaliveStatus     string `json:"keepalive_status"`
	KeepaliveNote       string `json:"keepalive_note"`
	KeepaliveFailStreak int    `json:"keepalive_fail_streak"`
	IsSold              bool   `json:"is_sold"`
	SoldAt              string `json:"sold_at"`
	Remark              string `json:"remark"`
	PeerConnected       bool   `json:"peer_connected"`
	PeerRole            string `json:"peer_role"`
	PeerTargetAccountID int64  `json:"peer_target_account_id"`
	PeerTargetEmail     string `json:"peer_target_email"`
	PeerTargetName      string `json:"peer_target_name"`
	PeerTargetMuseID    string `json:"peer_target_muse_id"`
	PeerConnectedAt     string `json:"peer_connected_at"`
	PeerCount           int    `json:"peer_count"`
	PeerMaxLimit        int    `json:"peer_max_limit"`
	PeerNote            string `json:"peer_note"`
	CreatedAt           string `json:"created_at"`
	UpdatedAt           string `json:"updated_at"`
}

// IsAutoProtected reports whether automated workflows (keepalive, warmup, batch redeem, batch check/recheck, batch peer pairing) must skip this account.
func (a *AccountRecord) IsAutoProtected() bool {
	if a == nil {
		return false
	}
	return a.IsSold || a.PeerConnected || strings.EqualFold(strings.TrimSpace(a.PeerRole), "controller")
}

// DisplayFullName returns the account's registered name formatted cleanly ("First Last").
func (a *AccountRecord) DisplayFullName() string {
	if a == nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimSpace(a.FirstName) + " " + strings.TrimSpace(a.LastName))
}

// AccountListItem is the lightweight account row returned by paginated list queries without multi-KB session/cookie blobs.
type AccountListItem struct {
	ID                  int64  `json:"id"`
	Email               string `json:"email"`
	Password            string `json:"password"`
	TOTPSecret          string `json:"totp_secret"`
	TOTPURL             string `json:"totp_url"`
	HasWebCookies       bool   `json:"has_web_cookies"`
	HasHatchSess        bool   `json:"has_hatch_sess"`
	HasOneTap           bool   `json:"has_one_tap"`
	WebCookiesLen       int    `json:"web_cookies_len"`
	HasIOSKey           bool   `json:"has_ios_key"`
	IOSKeyLen           int    `json:"ios_key_len"`
	FirstName           string `json:"first_name"`
	LastName            string `json:"last_name"`
	DateOfBirth         string `json:"date_of_birth"`
	Status              string `json:"status"`
	StatusDetail        string `json:"status_detail"`
	StatusTag           string `json:"status_tag"`
	RegisterIP          string `json:"register_ip"`
	RegisterCountry     string `json:"register_country"`
	ActivationIP        string `json:"activation_ip"`
	ActivationCountry   string `json:"activation_country"`
	VMID                string `json:"vm_id"`
	RedeemedInviteCode  string `json:"redeemed_invite_code"`
	OwnInviteCode       string `json:"own_invite_code"`
	OwnInviteID         int64  `json:"own_invite_id"`
	OwnInviteUsed       int    `json:"own_invite_used"`
	OwnInviteMax        int    `json:"own_invite_max"`
	OwnInviteInPool     bool   `json:"own_invite_in_pool"`
	OwnInviteDone       bool   `json:"own_invite_done"`
	AccountIDMeta       string `json:"account_id_meta"`
	DeviceInfoJSON      string `json:"device_info_json"`
	DeviceSummary       string `json:"device_summary"`
	DeviceRegion        string `json:"device_region"`
	DeviceLang          string `json:"device_lang"`
	Platform            string `json:"platform"`
	KeepaliveEnabled    bool   `json:"keepalive_enabled"`
	KeepaliveCount      int    `json:"keepalive_count"`
	LastKeepaliveAt     string `json:"last_keepalive_at"`
	LastVMWakeAt        string `json:"last_vm_wake_at"`
	KeepaliveStatus     string `json:"keepalive_status"`
	KeepaliveNote       string `json:"keepalive_note"`
	KeepaliveFailStreak int    `json:"keepalive_fail_streak"`
	IsSold              bool   `json:"is_sold"`
	SoldAt              string `json:"sold_at"`
	Remark              string `json:"remark"`
	PeerConnected       bool   `json:"peer_connected"`
	PeerRole            string `json:"peer_role"`
	PeerTargetAccountID int64  `json:"peer_target_account_id"`
	PeerTargetEmail     string `json:"peer_target_email"`
	PeerTargetName      string `json:"peer_target_name"`
	PeerTargetMuseID    string `json:"peer_target_muse_id"`
	PeerConnectedAt     string `json:"peer_connected_at"`
	PeerCount           int    `json:"peer_count"`
	PeerMaxLimit        int    `json:"peer_max_limit"`
	PeerNote            string `json:"peer_note"`
	CreatedAt           string `json:"created_at"`
	UpdatedAt           string `json:"updated_at"`
}

type DealerRecord struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	DealerKey  string `json:"dealer_key"`
	Status     string `json:"status"` // active | paused
	Note       string `json:"note"`
	UsedCalls  int64  `json:"used_calls"`
	LastUsedAt string `json:"last_used_at"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

type InviteCodeRecord struct {
	ID             int64  `json:"id"`
	Code           string `json:"code"`
	Source         string `json:"source"` // manual | auto | license_key
	OwnerAccountID int64  `json:"owner_account_id"`
	OwnerEmail     string `json:"owner_email"`
	MaxUses        int    `json:"max_uses"`
	UsedCount      int    `json:"used_count"`
	Status         string `json:"status"` // active | exhausted | invalid | paused
	Note           string `json:"note"`
	LicenseKey     string `json:"license_key"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

type LicenseKeyRecord struct {
	ID              int64  `json:"id"`
	LicenseKey      string `json:"license_key"`
	MaxUses         int    `json:"max_uses"`
	UsedCount       int    `json:"used_count"`
	Remaining       int    `json:"remaining"`
	Status          string `json:"status"` // active | exhausted | paused
	BoundInviteCode string `json:"bound_invite_code"`
	BoundInviteID   int64  `json:"bound_invite_id"`
	Note            string `json:"note"`
	ActivatedAt     string `json:"activated_at"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

type LicenseKeyLogRecord struct {
	ID                int64  `json:"id"`
	LicenseKeyID      int64  `json:"license_key_id"`
	LicenseKey        string `json:"license_key"`
	InviteCode        string `json:"invite_code"`
	RedeemedAccountID int64  `json:"redeemed_account_id"`
	RedeemedEmail     string `json:"redeemed_email"`
	Delta             int    `json:"delta"`
	RemainingAfter    int    `json:"remaining_after"`
	Result            string `json:"result"`
	Detail            string `json:"detail"`
	CreatedAt         string `json:"created_at"`
}

type InviteLogRecord struct {
	ID                int64  `json:"id"`
	InviteCodeID      int64  `json:"invite_code_id"`
	InviteCode        string `json:"invite_code"`
	RedeemedAccountID int64  `json:"redeemed_account_id"`
	RedeemedEmail     string `json:"redeemed_email"`
	Result            string `json:"result"`
	Detail            string `json:"detail"`
	CreatedAt         string `json:"created_at"`
}

type TaskRecord struct {
	ID        int64  `json:"id"`
	TaskType  string `json:"task_type"`
	Status    string `json:"status"`
	Total     int    `json:"total"`
	Done      int    `json:"done"`
	Success   int    `json:"success"`
	Failed    int    `json:"failed"`
	Summary   string `json:"summary"`
	LogText   string `json:"log_text"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type WebhookLogRecord struct {
	ID            int64  `json:"id"`
	SourceIP      string `json:"source_ip"`
	BatchID       string `json:"batch_id"`
	ReceivedCount int    `json:"received_count"`
	InsertedCount int    `json:"inserted_count"`
	UpdatedCount  int    `json:"updated_count"`
	DedupSkipped  int    `json:"dedup_skipped"`
	Status        string `json:"status"`
	Detail        string `json:"detail"`
	CreatedAt     string `json:"created_at"`
}

func Open(driver, dsn string) (*Store, error) {
	if driver == "" {
		driver = "sqlite"
	}
	if driver == "sqlite" && !strings.Contains(dsn, "_pragma=") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		dsn = dsn + sep + "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
	}
	if driver == "mysql" && !strings.Contains(dsn, "parseTime=") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		dsn = dsn + sep + "parseTime=false&charset=utf8mb4&timeout=10s&readTimeout=30s&writeTimeout=30s"
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}
	if driver == "sqlite" {
		db.SetMaxOpenConns(1)
	} else {
		maxOpen := 20
		if envMax, err := strconv.Atoi(strings.TrimSpace(os.Getenv("MUSE_DB_MAX_OPEN"))); err == nil && envMax > 0 && envMax <= 64 {
			maxOpen = envMax
		}
		db.SetMaxOpenConns(maxOpen)
		db.SetMaxIdleConns(8)
		db.SetConnMaxIdleTime(60 * time.Second)
		db.SetConnMaxLifetime(3 * time.Minute)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("db ping (%s): %w", driver, err)
	}
	if err := initSchema(db, driver); err != nil {
		_ = db.Close()
		return nil, err
	}
	st := &Store{DB: db, Driver: driver}
	if err := st.ensureDefaultSettings(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.migrateAgeVerificationProxies(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.migrateProxyRegCounts(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := st.ReconcileSplitTierExitIPs(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := st.ReconcileDeadPeerLinks(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.migrateV160DefaultsAndKeepalive(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.migrateV161Defaults(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.migrateV162Fixes(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.migrateV163Defaults(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.migrateV164DomainsAndDefaults(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.migrateV165Defaults(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

// migrateProxyRegCounts performs a one-time backfill of per-IP live & waitlist registration counts from existing accounts.
func (s *Store) migrateProxyRegCounts() error {
	if v, ok := s.GetSetting("migrated_proxy_reg_counts_v1"); ok && v == "1" {
		return nil
	}
	now := s.nowStr()
	if rows, err := s.DB.Query(`SELECT COALESCE(NULLIF(activation_ip,''), register_ip) AS ip, COUNT(1)
		FROM muse_accounts
		WHERE status = 'live' AND COALESCE(NULLIF(activation_ip,''), register_ip) <> ''
		GROUP BY ip`); err == nil {
		type ipCnt struct {
			ip  string
			cnt int
		}
		var list []ipCnt
		for rows.Next() {
			var x ipCnt
			if rows.Scan(&x.ip, &x.cnt) == nil && x.ip != "" && x.cnt > 0 {
				list = append(list, x)
			}
		}
		rows.Close()
		for _, x := range list {
			_, _ = s.DB.Exec("UPDATE muse_proxies SET reg_success_count = CASE WHEN reg_success_count < ? THEN ? ELSE reg_success_count END, updated_at = ? WHERE exit_ip = ?",
				x.cnt, x.cnt, now, x.ip)
		}
	}
	if rows, err := s.DB.Query(`SELECT register_ip, COUNT(1)
		FROM muse_accounts
		WHERE status IN ('waitlist', 'pending_activation') AND register_ip <> ''
		GROUP BY register_ip`); err == nil {
		type ipCnt struct {
			ip  string
			cnt int
		}
		var list []ipCnt
		for rows.Next() {
			var x ipCnt
			if rows.Scan(&x.ip, &x.cnt) == nil && x.ip != "" && x.cnt > 0 {
				list = append(list, x)
			}
		}
		rows.Close()
		for _, x := range list {
			_, _ = s.DB.Exec("UPDATE muse_proxies SET waitlist_success_count = CASE WHEN waitlist_success_count < ? THEN ? ELSE waitlist_success_count END, updated_at = ? WHERE exit_ip = ?",
				x.cnt, x.cnt, now, x.ip)
		}
	}
	_ = s.SetSetting("migrated_proxy_reg_counts_v1", "1")
	return nil
}

// migrateAgeVerificationProxies moves previously blacklisted age-verification proxies into TierAgeVerification.
func (s *Store) migrateAgeVerificationProxies() error {
	now := s.nowStr()
	_, err := s.DB.Exec(
		`UPDATE muse_proxies
		 SET tier = ?, updated_at = ?
		 WHERE tier <> ? AND tier <> ? AND locked_activation = 0
		   AND (last_error = 'dead_age_verification' OR LOWER(last_error) LIKE '%age_verification%')`,
		TierAgeVerification, now, TierAgeVerification, TierActivationOnly,
	)
	return err
}

func (s *Store) Close() error {
	if s == nil || s.DB == nil {
		return nil
	}
	return s.DB.Close()
}

func (s *Store) nowStr() string {
	return time.Now().In(cstLoc).Format("2006-01-02 15:04:05")
}

func (s *Store) ensureDefaultSettings() error {
	defaults := map[string]string{
		"default_client_mode":             "ios",
		"default_impersonate":             "safari260_ios",
		"default_ui_locale":               "zh_CN",
		"enable_2fa":                      "false",
		"set_password_after_activation":   "false",
		"auto_record_activation_ips":      "true",
		"rotate_activation_proxies":       "true",
		"totp_key_name":                   "Authenticator",
		"totp_url_template":               "https://2fa.520290.xyz?key={key}",
		"auto_add_scratched_invite":       "false",
		"default_max_consecutive_fail":    "0",
		"default_reg_workers":             "10",
		"webhook_auto_register":           "true",
		"webhook_auto_register_workers":   "2",
		"webhook_daily_ip_limit":          "5",
		"activation_same_country_only":    "true",
		"activation_daily_ip_limit":       "3",
		"max_concurrency":                 "2",
		"github_workflow":                 "screen_proxies.yml",
		"github_branch":                   "main",
		"github_auto_interval_min":        "60",
		"github_min_waitlist_threshold":   "5",
		"github_filter_max_nodes":         "1000",
		"github_filter_max_fraud":         "50",
		"keepalive_enabled":               "true",
		"keepalive_interval_min":          "60",
		"keepalive_cooldown_min":          "360",
		"keepalive_proxy_fail_threshold":  "3",
		"imap_host":                       "imap.163.com",
		"imap_port":                       "993",
		"imap_folder":                     "INBOX",
	}
	for k, v := range defaults {
		if _, ok := s.GetSetting(k); !ok {
			_ = s.SetSetting(k, v)
		}
	}
	// One-time upgrade migration so existing installs switch default protocol from android -> ios.
	if v, ok := s.GetSetting("migrated_default_client_mode_ios_v1"); !ok || v != "1" {
		if cur, ok2 := s.GetSetting("default_client_mode"); ok2 && (strings.TrimSpace(cur) == "" || strings.EqualFold(strings.TrimSpace(cur), "android")) {
			_ = s.SetSetting("default_client_mode", "ios")
		}
		_ = s.SetSetting("migrated_default_client_mode_ios_v1", "1")
	}
	// Ensure initial login password "qwe123"
	if _, ok := s.GetSetting("admin_password_hash"); !ok {
		hash, err := bcrypt.GenerateFromPassword([]byte("qwe123"), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		if err := s.SetSetting("admin_password_hash", string(hash)); err != nil {
			return err
		}
	}
	return nil
}

// migrateV160DefaultsAndKeepalive applies one-time v1.6.0 settings defaults and enables iOS keepalive on live accounts.
func (s *Store) migrateV160DefaultsAndKeepalive() error {
	if v, ok := s.GetSetting("migrated_defaults_v160"); ok && v == "1" {
		return nil
	}
	updates := map[string]string{
		"default_client_mode":            "ios",
		"default_impersonate":            "safari260_ios",
		"enable_2fa":                     "false",
		"set_password_after_activation":  "false",
		"auto_add_scratched_invite":      "false",
		"default_max_consecutive_fail":   "0",
		"default_reg_workers":            "10",
		"webhook_auto_register":          "true",
		"webhook_auto_register_workers":  "2",
		"webhook_daily_ip_limit":         "5",
		"github_auto_interval_min":       "60",
		"github_filter_max_nodes":        "1000",
		"github_filter_max_fraud":        "50",
		"keepalive_enabled":              "true",
		"keepalive_interval_min":         "60",
		"keepalive_cooldown_min":         "360",
		"keepalive_proxy_fail_threshold": "3",
	}
	for k, val := range updates {
		_ = s.SetSetting(k, val)
	}
	_, _ = s.DB.Exec(`UPDATE muse_accounts
		SET keepalive_enabled = 1, keepalive_status = 'active'
		WHERE status = 'live' AND keepalive_enabled = 0 AND COALESCE(keepalive_status, '') = ''`)
	_ = s.SetSetting("migrated_defaults_v160", "1")
	return nil
}

// migrateV161Defaults disables background automatic keepalive once on upgrade so keepalive is manual-only unless explicitly re-enabled.
func (s *Store) migrateV161Defaults() error {
	if v, ok := s.GetSetting("migrated_defaults_v161"); ok && v == "1" {
		return nil
	}
	_ = s.SetSetting("keepalive_enabled", "false")
	_ = s.SetSetting("migrated_defaults_v161", "1")
	return nil
}

// migrateV162Fixes cleans up dead accounts whose keepalive_status remained non-stopped_dead and backfills persisted account countries from proxies.
func (s *Store) migrateV162Fixes() error {
	if v, ok := s.GetSetting("migrated_defaults_v162"); ok && v == "1" {
		return nil
	}
	_, _ = s.DB.Exec(`UPDATE muse_accounts
		SET keepalive_enabled = 0, keepalive_status = 'stopped_dead'
		WHERE status IN ('dead_checkpoint', 'dead_age_verification')
		  AND (keepalive_enabled <> 0 OR COALESCE(keepalive_status,'') <> 'stopped_dead')`)
	_ = s.BackfillAccountCountriesFromProxies(false)
	_ = s.SetSetting("migrated_defaults_v162", "1")
	return nil
}

// migrateV163Defaults initializes v1.6.3 anti-ban activation defaults once on upgrade without overwriting user overrides.
func (s *Store) migrateV163Defaults() error {
	if v, ok := s.GetSetting("migrated_defaults_v163"); ok && v == "1" {
		return nil
	}
	if _, ok := s.GetSetting("activation_same_country_only"); !ok {
		_ = s.SetSetting("activation_same_country_only", "true")
	}
	if _, ok := s.GetSetting("activation_daily_ip_limit"); !ok {
		_ = s.SetSetting("activation_daily_ip_limit", "3")
	}
	if _, ok := s.GetSetting("ip_cycle_cooldown_min"); !ok {
		_ = s.SetSetting("ip_cycle_cooldown_min", "31")
	}
	if _, ok := s.GetSetting("ip_cycle_share_activation"); !ok {
		_ = s.SetSetting("ip_cycle_share_activation", "true")
	}
	if _, ok := s.GetSetting("reg_blocked_max_streak"); !ok {
		_ = s.SetSetting("reg_blocked_max_streak", "3")
	}
	_ = s.SetSetting("migrated_defaults_v163", "1")
	return nil
}

const DefaultShopProductsJSON = `[
  {"id":"muse-key-30","badge":"热销 · 自动秒发","category":"Muse 生态","name":"Muse 商业授权邀请加速 Key (30次)","desc":"绑定单个 Meta / Muse 邀请码后自动调度活号队列完成 30 次助力激活，支持 Web 进度查询与实时扣次明细。","price":"联系客服获取","stock":"充足 · 自动排队","specs":["单 Key 绑定 1 个邀请码","支持 24 小时自助 /redeem 提交","支持实时进度查询与自动扣次明细","严格原始 iOS 设备防封通道"],"cta":"前往自助兑换","url":"/redeem"},
  {"id":"muse-pro-acc","badge":"精选成品","category":"Meta / AI 账号","name":"Meta / Muse 独享活号（含 2FA + 原生会话）","desc":"注册-激活双阶段原 IP 绑定，附带邮箱、密码、2FA 密钥、https://2fa.520290.xyz 取码链接与一键查码支持。","price":"¥ 按量定制","stock":"现货现筛","specs":["完整 12 段规范卡密格式","支持本站一键拆分复制 & .txt 下载","支持 2fa.520290.xyz 实时取码","支持专属邮箱后缀实时收取 OTP"],"cta":"联系客服下单","url":"#contact"}
]`

// migrateV164DomainsAndDefaults migrates xingxuan.si/2fa URLs to 2fa.520290.xyz and seeds default AI商城 storefront settings.
func (s *Store) migrateV164DomainsAndDefaults() error {
	shopDefaults := map[string]string{
		"shop_title":        "AI商城 · NOVA SELECT",
		"shop_subtitle":     "一站式 AI 账号、Muse 商业授权 Key、隐私 2FA 验证器与极速接码工作台",
		"shop_announcement": "欢迎访问 AI商城 (520290.xyz)！全新自建隐私 2FA 验证器 (2fa.520290.xyz) 与极速邮箱查码工作台已上线：所有 2FA 计算完全在本地或自有节点完成，绝不向第三方回传密钥；支持商业 Key 自助兑换与智能卡密一键拆分复制。",
		"shop_contact_text": "如需批量采购账号或商业 Key 批发，请联系客服 / 商务对接。",
		"shop_contact_url":  "https://520290.xyz/redeem",
		"shop_products_json": DefaultShopProductsJSON,
	}
	for k, v := range shopDefaults {
		if _, ok := s.GetSetting(k); !ok {
			_ = s.SetSetting(k, v)
		}
	}
	if v, ok := s.GetSetting("migrated_defaults_v164"); ok && v == "1" {
		return nil
	}
	if cur, ok := s.GetSetting("totp_url_template"); !ok || strings.TrimSpace(cur) == "" || strings.Contains(strings.ToLower(cur), "xingxuan.si/2fa") {
		_ = s.SetSetting("totp_url_template", "https://2fa.520290.xyz?key={key}")
	}
	_, _ = s.DB.Exec(`UPDATE muse_accounts
		SET totp_url = REPLACE(REPLACE(totp_url, 'https://xingxuan.si/2fa?key=', 'https://2fa.520290.xyz?key='), 'http://xingxuan.si/2fa?key=', 'https://2fa.520290.xyz?key='),
		    updated_at = ?
		WHERE totp_url LIKE '%xingxuan.si/2fa%'`, s.nowStr())
	_ = s.SetSetting("migrated_defaults_v164", "1")
	return nil
}

// migrateV165Defaults sets keepalive auto mode enabled by default once on upgrade
// and removes the deprecated last two storefront product cards (AI 算力与工具 / 工具服务).
func (s *Store) migrateV165Defaults() error {
	if v, ok := s.GetSetting("migrated_defaults_v165"); ok && v == "1" {
		return nil
	}
	_ = s.SetSetting("keepalive_enabled", "true")
	if raw, ok := s.GetSetting("shop_products_json"); ok && strings.TrimSpace(raw) != "" {
		var items []map[string]any
		if json.Unmarshal([]byte(raw), &items) == nil {
			changed := false
			kept := make([]map[string]any, 0, len(items))
			for _, it := range items {
				id, _ := it["id"].(string)
				cat, _ := it["category"].(string)
				if id == "ai-plus-bundle" || id == "custom-domain-mail" || cat == "AI 算力与工具" || cat == "工具服务" {
					changed = true
					continue
				}
				if specsRaw, ok := it["specs"].([]any); ok {
					for i, sp := range specsRaw {
						if sStr, ok2 := sp.(string); ok2 && strings.Contains(sStr, "OpenAPI") {
							specsRaw[i] = "支持实时进度查询与自动扣次明细"
							changed = true
						}
					}
				}
				kept = append(kept, it)
			}
			if changed {
				if b, err := json.MarshalIndent(kept, "", "  "); err == nil {
					_ = s.SetSetting("shop_products_json", string(b))
				}
			}
		}
	} else {
		_ = s.SetSetting("shop_products_json", DefaultShopProductsJSON)
	}
	_ = s.SetSetting("migrated_defaults_v165", "1")
	return nil
}

// RememberIPCountry caches a resolved country code for an exit IP in memory (bounded to 4096 entries).
func (s *Store) RememberIPCountry(ip, cc string) {
	if s == nil {
		return
	}
	ip = strings.TrimSpace(ip)
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if ip == "" || cc == "" {
		return
	}
	s.ipGeoCacheMu.Lock()
	defer s.ipGeoCacheMu.Unlock()
	if s.ipGeoCache == nil {
		s.ipGeoCache = make(map[string]string, 128)
	}
	if len(s.ipGeoCache) >= 4096 {
		n := 0
		for k := range s.ipGeoCache {
			delete(s.ipGeoCache, k)
			n++
			if n >= 512 {
				break
			}
		}
	}
	s.ipGeoCache[ip] = cc
}

// LookupCachedIPCountry returns a cached or DB-recorded country code for an exit IP.
func (s *Store) LookupCachedIPCountry(ip string) string {
	if s == nil {
		return ""
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	s.ipGeoCacheMu.Lock()
	if s.ipGeoCache != nil {
		if str, ok := s.ipGeoCache[ip]; ok && str != "" {
			s.ipGeoCacheMu.Unlock()
			return str
		}
	}
	s.ipGeoCacheMu.Unlock()
	var cc string
	if err := s.DB.QueryRow(
		"SELECT country_code FROM muse_proxies WHERE exit_ip = ? AND country_code <> '' ORDER BY updated_at DESC, id DESC LIMIT 1",
		ip,
	).Scan(&cc); err == nil {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if cc != "" {
			s.RememberIPCountry(ip, cc)
			return cc
		}
	}
	return ""
}

// BackfillProxyGeoByExitIP fills empty country/city/isp metadata on muse_proxies rows matching exitIP.
func (s *Store) BackfillProxyGeoByExitIP(exitIP, cc, city, isp string) int64 {
	return s.UpdateProxyGeoByExitIP(exitIP, cc, city, isp, false)
}

// UpdateProxyGeoByExitIP updates country/city/isp metadata on muse_proxies rows matching exitIP.
// When overwriteCountry is false, only empty country_code values are filled.
func (s *Store) UpdateProxyGeoByExitIP(exitIP, cc, city, isp string, overwriteCountry bool) int64 {
	if s == nil {
		return 0
	}
	ip := strings.TrimSpace(exitIP)
	cc = strings.ToUpper(strings.TrimSpace(cc))
	city = strings.TrimSpace(city)
	isp = strings.TrimSpace(isp)
	if ip == "" || cc == "" {
		return 0
	}
	s.RememberIPCountry(ip, cc)
	now := s.nowStr()
	var (
		res sql.Result
		err error
	)
	if overwriteCountry {
		res, err = s.DB.Exec(`UPDATE muse_proxies SET
			country_code = ?,
			city = CASE WHEN COALESCE(city,'') = '' AND ? <> '' THEN ? ELSE city END,
			isp = CASE WHEN COALESCE(isp,'') = '' AND ? <> '' THEN ? ELSE isp END,
			updated_at = ?
			WHERE exit_ip = ? AND (UPPER(COALESCE(country_code,'')) <> ? OR (COALESCE(city,'') = '' AND ? <> '') OR (COALESCE(isp,'') = '' AND ? <> ''))`,
			cc, city, city, isp, isp, now, ip, cc, city, isp,
		)
	} else {
		res, err = s.DB.Exec(`UPDATE muse_proxies SET
			country_code = CASE WHEN COALESCE(country_code,'') = '' THEN ? ELSE country_code END,
			city = CASE WHEN COALESCE(city,'') = '' AND ? <> '' THEN ? ELSE city END,
			isp = CASE WHEN COALESCE(isp,'') = '' AND ? <> '' THEN ? ELSE isp END,
			updated_at = ?
			WHERE exit_ip = ? AND (COALESCE(country_code,'') = '' OR (COALESCE(city,'') = '' AND ? <> '') OR (COALESCE(isp,'') = '' AND ? <> ''))`,
			cc, city, city, isp, isp, now, ip, city, isp,
		)
	}
	if err != nil {
		return 0
	}
	n, _ := res.RowsAffected()
	return n
}

// BackfillAccountCountriesFromProxies populates persisted register_country and activation_country on muse_accounts from muse_proxies.
func (s *Store) BackfillAccountCountriesFromProxies(overwrite bool) int {
	if s == nil {
		return 0
	}
	countryByIP := map[string]string{}
	if rows, err := s.DB.Query("SELECT exit_ip, country_code FROM muse_proxies WHERE exit_ip <> '' AND country_code <> '' ORDER BY updated_at ASC, id ASC"); err == nil {
		for rows.Next() {
			var eip, cc string
			if rows.Scan(&eip, &cc) == nil {
				eip = strings.TrimSpace(eip)
				cc = strings.ToUpper(strings.TrimSpace(cc))
				if eip != "" && cc != "" {
					countryByIP[eip] = cc
					s.RememberIPCountry(eip, cc)
				}
			}
		}
		rows.Close()
	}
	if len(countryByIP) == 0 {
		return 0
	}
	type accGeoRow struct {
		id  int64
		rip string
		rcc string
		aip string
		acc string
	}
	var toUpdate []accGeoRow
	if rows, err := s.DB.Query("SELECT id, COALESCE(register_ip,''), COALESCE(register_country,''), COALESCE(activation_ip,''), COALESCE(activation_country,'') FROM muse_accounts"); err == nil {
		for rows.Next() {
			var r accGeoRow
			if rows.Scan(&r.id, &r.rip, &r.rcc, &r.aip, &r.acc) == nil {
				newRC := strings.ToUpper(strings.TrimSpace(r.rcc))
				newAC := strings.ToUpper(strings.TrimSpace(r.acc))
				if cc := countryByIP[strings.TrimSpace(r.rip)]; cc != "" && (newRC == "" || (overwrite && newRC != cc)) {
					newRC = cc
				}
				if cc := countryByIP[strings.TrimSpace(r.aip)]; cc != "" && (newAC == "" || (overwrite && newAC != cc)) {
					newAC = cc
				}
				if newRC != strings.TrimSpace(r.rcc) || newAC != strings.TrimSpace(r.acc) {
					r.rcc = newRC
					r.acc = newAC
					toUpdate = append(toUpdate, r)
				}
			}
		}
		rows.Close()
	}
	updated := 0
	for _, r := range toUpdate {
		if _, err := s.DB.Exec("UPDATE muse_accounts SET register_country = ?, activation_country = ? WHERE id = ?", r.rcc, r.acc, r.id); err == nil {
			updated++
		}
	}
	return updated
}

// ListDistinctAccountCountries returns sorted unique non-empty country codes present on accounts or fallback proxies.
func (s *Store) ListDistinctAccountCountries() []string {
	s.countryCacheMu.Lock()
	if s.countryCache != nil && time.Since(s.countryCacheAt) < 20*time.Second {
		cp := make([]string, len(s.countryCache))
		copy(cp, s.countryCache)
		s.countryCacheMu.Unlock()
		return cp
	}
	s.countryCacheMu.Unlock()

	set := map[string]bool{}
	collect := func(q string) {
		if rows, err := s.DB.Query(q); err == nil {
			for rows.Next() {
				var c string
				if rows.Scan(&c) == nil {
					c = strings.ToUpper(strings.TrimSpace(c))
					if c != "" {
						set[c] = true
					}
				}
			}
			rows.Close()
		}
	}
	collect("SELECT DISTINCT register_country FROM muse_accounts WHERE COALESCE(register_country,'') <> ''")
	collect("SELECT DISTINCT activation_country FROM muse_accounts WHERE COALESCE(activation_country,'') <> ''")
	collect("SELECT DISTINCT country_code FROM muse_proxies WHERE COALESCE(country_code,'') <> ''")
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)

	s.countryCacheMu.Lock()
	s.countryCache = make([]string, len(out))
	copy(s.countryCache, out)
	s.countryCacheAt = time.Now()
	s.countryCacheMu.Unlock()
	return out
}

func (s *Store) VerifyPassword(plain string) bool {
	hash, ok := s.GetSetting("admin_password_hash")
	if !ok || strings.TrimSpace(hash) == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

func (s *Store) UpdatePassword(newPlain string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(newPlain), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.SetSetting("admin_password_hash", string(hash))
}

func (s *Store) GetSetting(key string) (string, bool) {
	var v string
	err := s.DB.QueryRow("SELECT v FROM muse_settings WHERE k = ?", key).Scan(&v)
	if err != nil {
		return "", false
	}
	return v, true
}

func (s *Store) GetSettingDefault(key, def string) string {
	if v, ok := s.GetSetting(key); ok && v != "" {
		return v
	}
	return def
}

func (s *Store) SetSetting(key, val string) error {
	now := s.nowStr()
	if s.Driver == "mysql" {
		_, err := s.DB.Exec(
			"INSERT INTO muse_settings (k, v, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE v=VALUES(v), updated_at=VALUES(updated_at)",
			key, val, now,
		)
		return err
	}
	_, err := s.DB.Exec(
		"INSERT INTO muse_settings (k, v, updated_at) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated_at=excluded.updated_at",
		key, val, now,
	)
	return err
}

func (s *Store) AllSettings() (map[string]string, error) {
	rows, err := s.DB.Query("SELECT k, v FROM muse_settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err == nil {
			out[k] = v
		}
	}
	return out, nil
}

// ---------- Proxy Pool (Dedup + Classification + Activation-Only Protection) ----------

func ComputeProxyDedupKey(uri, exitIP string) (dedupKey, protocol string) {
	cleanURI := strings.TrimSpace(uri)
	if idx := strings.Index(cleanURI, "#"); idx >= 0 {
		cleanURI = strings.TrimSpace(cleanURI[:idx])
	}
	protocol = "http"
	if u, err := url.Parse(cleanURI); err == nil && u.Scheme != "" {
		protocol = strings.ToLower(u.Scheme)
		if protocol == "openvpn" {
			protocol = "ovpn"
		}
		if exitIP == "" && u.Host != "" {
			return fmt.Sprintf("%s://%s", protocol, strings.ToLower(u.Host)), protocol
		}
	}
	ip := strings.TrimSpace(exitIP)
	if ip != "" {
		return "ip:" + ip, protocol
	}
	low := strings.ToLower(cleanURI)
	if len(low) > 191 {
		sum := sha256.Sum256([]byte(low))
		return "sha256:" + hex.EncodeToString(sum[:]), protocol
	}
	return low, protocol
}

type UpsertProxyStats struct {
	Received int `json:"received"`
	Inserted int `json:"inserted"`
	Updated  int `json:"updated"`
	Skipped  int `json:"skipped"`
}

// UpsertProxies deduplicates incoming proxies by exit_ip (or host:port) and NEVER downgrades locked activation_only IPs.
func (s *Store) UpsertProxies(items []ProxyRecord, allowTierChange bool) (*UpsertProxyStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stats := &UpsertProxyStats{Received: len(items)}
	seenBatch := map[string]bool{}
	now := s.nowStr()

	for _, p := range items {
		p.URI = strings.TrimSpace(p.URI)
		if idx := strings.Index(p.URI, "#"); idx >= 0 {
			if p.Remark == "" {
				p.Remark = strings.TrimSpace(p.URI[idx+1:])
			}
			p.URI = strings.TrimSpace(p.URI[:idx])
		}
		if p.URI == "" {
			stats.Skipped++
			continue
		}
		dk, proto := ComputeProxyDedupKey(p.URI, p.ExitIP)
		if p.Protocol == "" {
			p.Protocol = proto
		}
		if seenBatch[dk] {
			stats.Skipped++
			continue
		}
		seenBatch[dk] = true

		if p.Tier == "" {
			p.Tier = TierCandidate
		}
		if p.Source == "" {
			p.Source = "manual"
		}
		p.CountryCode = strings.ToUpper(strings.TrimSpace(p.CountryCode))
		if p.CountryCode == "" && strings.TrimSpace(p.ExitIP) != "" {
			p.CountryCode = s.LookupCachedIPCountry(p.ExitIP)
		} else if p.CountryCode != "" && strings.TrimSpace(p.ExitIP) != "" {
			s.RememberIPCountry(p.ExitIP, p.CountryCode)
		}

		// Check if an existing row matches dedup_key OR exit_ip.
		// Prefer the highest-priority tier row when duplicate exit_ips exist so blocked/activation_only
		// status is never shadowed by a stale lower-tier row.
		var existID int64
		var existTier string
		var existLocked int
		var existLastError string
		err := s.DB.QueryRow(
			"SELECT id, tier, locked_activation, last_error FROM muse_proxies WHERE dedup_key = ? OR (exit_ip <> '' AND exit_ip = ?) ORDER BY CASE WHEN tier IN ('blacklisted','age_verification') THEN 0 WHEN tier = 'activation_only' OR locked_activation = 1 THEN 1 WHEN tier = 'waitlist_only' THEN 2 ELSE 3 END, id ASC LIMIT 1",
			dk, p.ExitIP,
		).Scan(&existID, &existTier, &existLocked, &existLastError)

		if err == sql.ErrNoRows {
			locked := 0
			if p.Tier == TierActivationOnly || p.LockedActivation {
				locked = 1
			}
			p.LastError = truncateRunes(strings.TrimSpace(p.LastError), 250)
			_, insErr := s.DB.Exec(`INSERT INTO muse_proxies
				(dedup_key, uri, protocol, exit_ip, country_code, city, isp, ptr, fraud_score, fraud_risk, latency_ms, tier, source, locked_activation, remark, last_error, last_checked_at, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				dk, p.URI, p.Protocol, p.ExitIP, p.CountryCode, p.City, p.ISP, p.PTR, p.FraudScore, p.FraudRisk, p.LatencyMS, p.Tier, p.Source, locked, truncateRunes(p.Remark, 250), p.LastError, now, now, now,
			)
			if insErr != nil {
				stats.Skipped++
				continue
			}
			stats.Inserted++
			continue
		}
		if err != nil {
			stats.Skipped++
			continue
		}

		// Existing proxy found: protect activation_only from auto-downgrade AND protect blacklisted from auto-re-enabling!
		newTier := existTier
		newLocked := existLocked
		if allowTierChange {
			if existTier == TierActivationOnly || existLocked == 1 {
				newTier = TierActivationOnly
				newLocked = 1
			} else if IsBlockedTier(existTier) && !IsBlockedTier(p.Tier) {
				// Never let automated webhook/import resurrect a blacklisted or age-verification IP
				newTier = existTier
			} else if p.Tier != "" && p.Tier != TierCandidate {
				newTier = p.Tier
				if newTier == TierActivationOnly {
					newLocked = 1
				}
			}
		}
		newLastErr := truncateRunes(strings.TrimSpace(p.LastError), 250)
		if newLastErr == "" && IsBlockedTier(newTier) {
			newLastErr = truncateRunes(existLastError, 250)
		}

		_, updErr := s.DB.Exec(`UPDATE muse_proxies SET
			uri = CASE WHEN ? LIKE 'ip://%' AND COALESCE(uri,'') <> '' AND uri NOT LIKE 'ip://%' THEN uri ELSE ? END,
			protocol = CASE WHEN ? <> '' THEN ? ELSE protocol END,
			exit_ip = CASE WHEN ? <> '' THEN ? ELSE exit_ip END,
			country_code = CASE WHEN ? <> '' THEN ? ELSE country_code END,
			city = CASE WHEN ? <> '' THEN ? ELSE city END,
			isp = CASE WHEN ? <> '' THEN ? ELSE isp END,
			ptr = CASE WHEN ? <> '' THEN ? ELSE ptr END,
			fraud_score = CASE WHEN ? >= 0 THEN ? ELSE fraud_score END,
			fraud_risk = CASE WHEN ? <> '' THEN ? ELSE fraud_risk END,
			latency_ms = CASE WHEN ? > 0 THEN ? ELSE latency_ms END,
			tier = ?,
			locked_activation = ?,
			remark = CASE WHEN ? <> '' THEN ? ELSE remark END,
			last_error = ?,
			last_checked_at = ?,
			updated_at = ?
			WHERE id = ?`,
			p.URI, p.URI,
			p.Protocol, p.Protocol,
			p.ExitIP, p.ExitIP,
			p.CountryCode, p.CountryCode,
			p.City, p.City,
			p.ISP, p.ISP,
			p.PTR, p.PTR,
			p.FraudScore, p.FraudScore,
			p.FraudRisk, p.FraudRisk,
			p.LatencyMS, p.LatencyMS,
			newTier, newLocked,
			truncateRunes(p.Remark, 250), truncateRunes(p.Remark, 250),
			newLastErr, now, now, existID,
		)
		if updErr == nil {
			stats.Updated++
		} else {
			stats.Skipped++
		}
	}
	if stats.Inserted > 0 || stats.Updated > 0 {
		_, _ = s.reconcileSplitTierExitIPsLocked()
		s.InvalidateIPSetCache()
	}
	return stats, nil
}

func scanProxyRows(rows *sql.Rows) []ProxyRecord {
	out := []ProxyRecord{}
	for rows.Next() {
		var p ProxyRecord
		var locked int
		if err := rows.Scan(
			&p.ID, &p.DedupKey, &p.URI, &p.Protocol, &p.ExitIP, &p.CountryCode, &p.City, &p.ISP, &p.PTR,
			&p.FraudScore, &p.FraudRisk, &p.LatencyMS, &p.Tier, &p.Source, &locked, &p.Remark, &p.LastError,
			&p.SuccessCount, &p.FailCount, &p.RegSuccessCount, &p.WaitlistSuccessCount,
			&p.ActivationDeadStreak, &p.DailyRegCount, &p.DailyRegDate, &p.DailyActCount, &p.DailyActDate,
			&p.LastRegAt, &p.LastActAt, &p.RegBlockedStreak,
			&p.LastCheckedAt, &p.CreatedAt, &p.UpdatedAt,
		); err == nil {
			p.LockedActivation = locked == 1
			out = append(out, p)
		}
	}
	return out
}

const proxySelectCols = `id, dedup_key, uri, protocol, exit_ip, country_code, city, isp, ptr, fraud_score, fraud_risk, latency_ms,
	tier, source, locked_activation, remark, last_error, success_count, fail_count, reg_success_count, waitlist_success_count,
	COALESCE(activation_dead_streak,0), COALESCE(daily_reg_count,0), COALESCE(daily_reg_date,''),
	COALESCE(daily_act_count,0), COALESCE(daily_act_date,''),
	COALESCE(last_reg_at,''), COALESCE(last_act_at,''), COALESCE(reg_blocked_streak,0),
	COALESCE(last_checked_at,''), COALESCE(created_at,''), COALESCE(updated_at,'')`

func (s *Store) ListProxies(tier string) ([]ProxyRecord, error) {
	q := "SELECT " + proxySelectCols + " FROM muse_proxies"
	var args []any
	switch tier {
	case "", "all":
		q += " ORDER BY id DESC"
	case TierRegSuccess:
		q += " WHERE reg_success_count > 0 ORDER BY reg_success_count DESC, waitlist_success_count DESC, id DESC"
	default:
		q += " WHERE tier = ? ORDER BY id DESC"
		args = append(args, tier)
	}
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyRows(rows), nil
}

// ListProxiesByIDs returns proxy records matching the specified ID list.
func (s *Store) ListProxiesByIDs(ids []int64) ([]ProxyRecord, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}
	}
	if len(placeholders) == 0 {
		return nil, nil
	}
	q := "SELECT " + proxySelectCols + " FROM muse_proxies WHERE id IN (" + strings.Join(placeholders, ",") + ") ORDER BY id DESC"
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyRows(rows), nil
}

// FindProxiesByExitIP returns stored proxies matching an exit IP, prioritizing activation_only and waitlist_only tiers.
func (s *Store) FindProxiesByExitIP(ip string) ([]ProxyRecord, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil, nil
	}
	rows, err := s.DB.Query("SELECT "+proxySelectCols+` FROM muse_proxies WHERE exit_ip = ?
		ORDER BY CASE tier WHEN 'activation_only' THEN 0 WHEN 'waitlist_only' THEN 1 WHEN 'candidate' THEN 2 ELSE 3 END, updated_at DESC, id DESC`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyRows(rows), nil
}

func (s *Store) GetProxyByID(id int64) (*ProxyRecord, error) {
	var p ProxyRecord
	var locked int
	err := s.DB.QueryRow("SELECT "+proxySelectCols+" FROM muse_proxies WHERE id = ?", id).Scan(
		&p.ID, &p.DedupKey, &p.URI, &p.Protocol, &p.ExitIP, &p.CountryCode, &p.City, &p.ISP, &p.PTR,
		&p.FraudScore, &p.FraudRisk, &p.LatencyMS, &p.Tier, &p.Source, &locked, &p.Remark, &p.LastError,
		&p.SuccessCount, &p.FailCount, &p.RegSuccessCount, &p.WaitlistSuccessCount,
		&p.ActivationDeadStreak, &p.DailyRegCount, &p.DailyRegDate, &p.DailyActCount, &p.DailyActDate,
		&p.LastRegAt, &p.LastActAt, &p.RegBlockedStreak,
		&p.LastCheckedAt, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	p.LockedActivation = locked == 1
	return &p, nil
}

func (s *Store) SetProxyTier(id int64, tier string, forceUnlock bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	locked := 0
	if tier == TierActivationOnly {
		locked = 1
		_, err := s.DB.Exec("UPDATE muse_proxies SET tier = ?, locked_activation = ?, updated_at = ? WHERE id = ?", tier, locked, s.nowStr(), id)
		s.InvalidateSummaryCache()
		return err
	}
	if !forceUnlock {
		var curTier string
		var curLocked int
		if err := s.DB.QueryRow("SELECT tier, locked_activation FROM muse_proxies WHERE id = ?", id).Scan(&curTier, &curLocked); err != nil {
			return err
		}
		if curLocked == 1 || curTier == TierActivationOnly {
			return fmt.Errorf("该代理已锁定为激活专用 IP，需显式解锁才可降级")
		}
		res, err := s.DB.Exec("UPDATE muse_proxies SET tier = ?, locked_activation = 0, updated_at = ? WHERE id = ? AND locked_activation = 0 AND tier <> ?", tier, s.nowStr(), id, TierActivationOnly)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("该代理已锁定为激活专用 IP，需显式解锁才可降级")
		}
		s.InvalidateSummaryCache()
		return nil
	}
	_, err := s.DB.Exec("UPDATE muse_proxies SET tier = ?, locked_activation = ?, updated_at = ? WHERE id = ?", tier, locked, s.nowStr(), id)
	s.InvalidateSummaryCache()
	return err
}

func (s *Store) UpdateProxyProbeResult(id int64, exitIP, cc, city, isp, ptr string, fraudScore int, fraudRisk string, latencyMS int, tier, lastErr string, ok bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowStr()
	// Protect activation_only lock and blocked tiers
	var curTier string
	var locked int
	if err := s.DB.QueryRow("SELECT tier, locked_activation FROM muse_proxies WHERE id = ?", id).Scan(&curTier, &locked); err != nil {
		return err
	}
	if curTier == TierActivationOnly || locked == 1 {
		tier = TierActivationOnly
	} else if IsBlockedTier(curTier) {
		tier = curTier
	}
	lastErr = truncateRunes(strings.TrimSpace(lastErr), 250)
	incCol := "fail_count = fail_count + 1"
	if ok {
		incCol = "success_count = success_count + 1"
	}
	_, err := s.DB.Exec(fmt.Sprintf(`UPDATE muse_proxies SET
		exit_ip = CASE WHEN ? <> '' THEN ? ELSE exit_ip END,
		country_code = CASE WHEN ? <> '' THEN ? ELSE country_code END,
		city = CASE WHEN ? <> '' THEN ? ELSE city END,
		isp = CASE WHEN ? <> '' THEN ? ELSE isp END,
		ptr = CASE WHEN ? <> '' THEN ? ELSE ptr END,
		fraud_score = CASE WHEN ? >= 0 THEN ? ELSE fraud_score END,
		fraud_risk = CASE WHEN ? <> '' THEN ? ELSE fraud_risk END,
		latency_ms = CASE WHEN ? > 0 THEN ? ELSE latency_ms END,
		tier = CASE WHEN locked_activation = 1 OR tier IN ('activation_only','blacklisted','age_verification') THEN tier WHEN ? <> '' THEN ? ELSE tier END,
		locked_activation = CASE WHEN locked_activation = 1 THEN 1 WHEN ? = 'activation_only' AND tier NOT IN ('blacklisted','age_verification') THEN 1 ELSE locked_activation END,
		last_error = ?,
		%s,
		last_checked_at = ?,
		updated_at = ?
		WHERE id = ?`, incCol),
		exitIP, exitIP, cc, cc, city, city, isp, isp, ptr, ptr,
		fraudScore, fraudScore, fraudRisk, fraudRisk,
		latencyMS, latencyMS, tier, tier, tier, lastErr, now, now, id,
	)
	if err == nil && strings.TrimSpace(exitIP) != "" && strings.TrimSpace(cc) != "" {
		s.RememberIPCountry(exitIP, cc)
	}
	s.InvalidateSummaryCache()
	return err
}

// ListKeepaliveBlacklistedProxies returns dialable proxies historically blacklisted by keepalive on session_invalid errors (excluding revoked/age_verification).
func (s *Store) ListKeepaliveBlacklistedProxies() ([]ProxyRecord, error) {
	rows, err := s.DB.Query(
		"SELECT "+proxySelectCols+` FROM muse_proxies
		WHERE tier = ?
		  AND uri NOT LIKE 'ip://%'
		  AND last_error LIKE '%保活死号自动拉黑%'
		  AND last_error LIKE '%session_invalid%'
		  AND source <> 'auto_age_verification'
		ORDER BY reg_success_count DESC, waitlist_success_count DESC, id DESC`,
		TierBlacklisted,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyRows(rows), nil
}

// RestoreProbedProxyFromKeepaliveBlacklist restores a verified-healthy proxy out of blacklisted into targetTier.
func (s *Store) RestoreProbedProxyFromKeepaliveBlacklist(id int64, exitIP, cc, city, isp, ptr string, fraudScore int, fraudRisk string, latencyMS int, targetTier string, lockActivation bool) error {
	now := s.nowStr()
	locked := 0
	if lockActivation || targetTier == TierActivationOnly {
		locked = 1
	}
	_, err := s.DB.Exec(`UPDATE muse_proxies SET
		exit_ip = CASE WHEN ? <> '' THEN ? ELSE exit_ip END,
		country_code = CASE WHEN ? <> '' THEN ? ELSE country_code END,
		city = CASE WHEN ? <> '' THEN ? ELSE city END,
		isp = CASE WHEN ? <> '' THEN ? ELSE isp END,
		ptr = CASE WHEN ? <> '' THEN ? ELSE ptr END,
		fraud_score = CASE WHEN ? >= 0 THEN ? ELSE fraud_score END,
		fraud_risk = CASE WHEN ? <> '' THEN ? ELSE fraud_risk END,
		latency_ms = CASE WHEN ? > 0 THEN ? ELSE latency_ms END,
		tier = ?,
		locked_activation = ?,
		activation_dead_streak = 0,
		fail_count = 0,
		success_count = success_count + 1,
		last_error = '',
		last_checked_at = ?,
		updated_at = ?
		WHERE id = ?`,
		exitIP, exitIP, cc, cc, city, city, isp, isp, ptr, ptr,
		fraudScore, fraudScore, fraudRisk, fraudRisk, latencyMS, latencyMS,
		targetTier, locked, now, now, id,
	)
	if err == nil {
		if ip := strings.TrimSpace(exitIP); ip != "" {
			_, _ = s.DB.Exec(
				"DELETE FROM muse_proxies WHERE tier = ? AND uri = ? AND last_error LIKE '%保活死号自动拉黑%' AND last_error LIKE '%session_invalid%'",
				TierBlacklisted, "ip://"+ip,
			)
			if strings.TrimSpace(cc) != "" {
				s.RememberIPCountry(ip, cc)
			}
		}
		s.InvalidateSummaryCache()
	}
	return err
}

func (s *Store) DeleteProxy(id int64) error {
	_, err := s.DB.Exec("DELETE FROM muse_proxies WHERE id = ?", id)
	if err == nil {
		s.InvalidateIPSetCache()
	}
	return err
}

// BatchDeleteProxies deletes selected proxy IDs, skipping locked activation_only nodes unless forceUnlock is true.
func (s *Store) BatchDeleteProxies(ids []int64, forceUnlock bool) (deleted int64, skippedLocked int64, err error) {
	if len(ids) == 0 {
		return 0, 0, nil
	}
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}
	}
	if len(placeholders) == 0 {
		return 0, 0, nil
	}
	inClause := "(" + strings.Join(placeholders, ",") + ")"
	if !forceUnlock {
		_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_proxies WHERE id IN "+inClause+" AND (locked_activation = 1 OR tier = ?)", append(append([]any{}, args...), TierActivationOnly)...).Scan(&skippedLocked)
		res, e := s.DB.Exec("DELETE FROM muse_proxies WHERE id IN "+inClause+" AND locked_activation = 0 AND tier <> ?", append(append([]any{}, args...), TierActivationOnly)...)
		if e != nil {
			return 0, skippedLocked, e
		}
		deleted, _ = res.RowsAffected()
		if deleted > 0 {
			s.InvalidateIPSetCache()
		}
		return deleted, skippedLocked, nil
	}
	res, e := s.DB.Exec("DELETE FROM muse_proxies WHERE id IN "+inClause, args...)
	if e != nil {
		return 0, 0, e
	}
	deleted, _ = res.RowsAffected()
	if deleted > 0 {
		s.InvalidateIPSetCache()
	}
	return deleted, 0, nil
}

// ClearProxiesByTier deletes proxies matching tier (or all), skipping locked activation_only nodes unless forceUnlock is true.
func (s *Store) ClearProxiesByTier(tier string, forceUnlock bool) (deleted int64, skippedLocked int64, err error) {
	where := "1=1"
	var args []any
	switch tier {
	case "", "all":
	case TierRegSuccess:
		where = "reg_success_count > 0"
	default:
		where = "tier = ?"
		args = append(args, tier)
	}
	if !forceUnlock {
		lockCond := "(locked_activation = 1 OR tier = ?)"
		_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_proxies WHERE "+where+" AND "+lockCond, append(append([]any{}, args...), TierActivationOnly)...).Scan(&skippedLocked)
		res, e := s.DB.Exec("DELETE FROM muse_proxies WHERE "+where+" AND locked_activation = 0 AND tier <> ?", append(append([]any{}, args...), TierActivationOnly)...)
		if e != nil {
			return 0, skippedLocked, e
		}
		deleted, _ = res.RowsAffected()
		if deleted > 0 {
			s.InvalidateIPSetCache()
		}
		return deleted, skippedLocked, nil
	}
	res, e := s.DB.Exec("DELETE FROM muse_proxies WHERE "+where, args...)
	if e != nil {
		return 0, 0, e
	}
	deleted, _ = res.RowsAffected()
	if deleted > 0 {
		s.InvalidateIPSetCache()
	}
	return deleted, 0, nil
}

const ipSetCacheTTL = 5 * time.Second

func cloneStringBoolMap(src map[string]bool) map[string]bool {
	out := make(map[string]bool, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// InvalidateIPSetCache clears the short-TTL cached activation_only and blacklisted IP sets.
func (s *Store) InvalidateIPSetCache() {
	s.ipSetMu.Lock()
	s.actIPSetCache = nil
	s.actIPSetAt = time.Time{}
	s.blIPSetCache = nil
	s.blIPSetAt = time.Time{}
	s.ipSetMu.Unlock()
}

// GetActivationOnlyIPSetErr returns all exit IPs locked or classified as activation_only, propagating DB query/scan errors.
func (s *Store) GetActivationOnlyIPSetErr() (map[string]bool, error) {
	s.ipSetMu.RLock()
	if s.actIPSetCache != nil && time.Since(s.actIPSetAt) < ipSetCacheTTL {
		cloned := cloneStringBoolMap(s.actIPSetCache)
		s.ipSetMu.RUnlock()
		return cloned, nil
	}
	s.ipSetMu.RUnlock()

	out := map[string]bool{}
	rows, err := s.DB.Query("SELECT exit_ip FROM muse_proxies WHERE (tier = ? OR locked_activation = 1) AND exit_ip <> ''", TierActivationOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		if sErr := rows.Scan(&ip); sErr != nil {
			return nil, sErr
		}
		if ip = strings.TrimSpace(ip); ip != "" {
			out[ip] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.ipSetMu.Lock()
	s.actIPSetCache = out
	s.actIPSetAt = time.Now()
	s.ipSetMu.Unlock()
	return cloneStringBoolMap(out), nil
}

// GetActivationOnlyIPSet returns all exit IPs locked or classified as activation_only (for anti-misuse guard).
func (s *Store) GetActivationOnlyIPSet() map[string]bool {
	out, err := s.GetActivationOnlyIPSetErr()
	if err != nil {
		return map[string]bool{}
	}
	return out
}

// GetBlacklistedIPSetErr returns all exit IPs marked as blacklisted or isolated for age verification, propagating errors.
func (s *Store) GetBlacklistedIPSetErr() (map[string]bool, error) {
	s.ipSetMu.RLock()
	if s.blIPSetCache != nil && time.Since(s.blIPSetAt) < ipSetCacheTTL {
		cloned := cloneStringBoolMap(s.blIPSetCache)
		s.ipSetMu.RUnlock()
		return cloned, nil
	}
	s.ipSetMu.RUnlock()

	out := map[string]bool{}
	rows, err := s.DB.Query("SELECT exit_ip FROM muse_proxies WHERE tier IN (?, ?) AND exit_ip <> ''", TierBlacklisted, TierAgeVerification)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		if sErr := rows.Scan(&ip); sErr != nil {
			return nil, sErr
		}
		if ip = strings.TrimSpace(ip); ip != "" {
			out[ip] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.ipSetMu.Lock()
	s.blIPSetCache = out
	s.blIPSetAt = time.Now()
	s.ipSetMu.Unlock()
	return cloneStringBoolMap(out), nil
}

// GetBlacklistedIPSet returns all exit IPs marked as blacklisted or isolated for age verification.
func (s *Store) GetBlacklistedIPSet() map[string]bool {
	out, err := s.GetBlacklistedIPSetErr()
	if err != nil {
		return map[string]bool{}
	}
	return out
}

// GetAgeVerificationIPSet returns all exit IPs isolated in the age_verification tier.
func (s *Store) GetAgeVerificationIPSet() map[string]bool {
	out := map[string]bool{}
	rows, err := s.DB.Query("SELECT exit_ip FROM muse_proxies WHERE tier = ? AND exit_ip <> ''", TierAgeVerification)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil && ip != "" {
			out[strings.TrimSpace(ip)] = true
		}
	}
	if rows.Err() != nil {
		return map[string]bool{}
	}
	return out
}

func (s *Store) recordBlockedIP(exitIP, uri, targetTier, source, reason string) (bool, error) {
	ip := strings.TrimSpace(exitIP)
	if ip == "" {
		return false, nil
	}
	actSet, err := s.GetActivationOnlyIPSetErr()
	if err != nil {
		return false, err
	}
	if actSet[ip] {
		return false, nil // never block activation_only IP
	}
	reason = truncateRunes(strings.TrimSpace(reason), 250)
	now := s.nowStr()
	res, err := s.DB.Exec("UPDATE muse_proxies SET tier = ?, last_error = ?, fail_count = fail_count + 1, updated_at = ? WHERE exit_ip = ? AND locked_activation = 0 AND tier <> ?",
		targetTier, reason, now, ip, TierActivationOnly)
	if err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			s.InvalidateSummaryCache()
			return true, nil
		}
	}
	if strings.TrimSpace(uri) == "" {
		uri = "ip://" + ip
	}
	stats, err := s.UpsertProxies([]ProxyRecord{{
		URI:       uri,
		ExitIP:    ip,
		Tier:      targetTier,
		Source:    source,
		LastError: reason,
	}}, true)
	if err != nil {
		return false, err
	}
	return (stats.Inserted + stats.Updated) > 0, nil
}

// ReconcileSplitTierExitIPs unifies historical proxy rows that share the same exit_ip
// but drifted into conflicting tiers:
//   - Any exit_ip with blacklisted or age_verification propagates that blocked tier & locked_activation=0
//     across all rows sharing that exit_ip (age_verification wins when both exist).
//   - Otherwise, any exit_ip with activation_only (locked_activation=1) promotes healthy waitlist_only/candidate
//     rows sharing that exit_ip to activation_only (leaving dead/unusable URIs untouched so broken ports are not resurrected).
func (s *Store) ReconcileSplitTierExitIPs() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reconcileSplitTierExitIPsLocked()
}

func (s *Store) reconcileSplitTierExitIPsLocked() (int64, error) {
	rows, err := s.DB.Query(`SELECT id, exit_ip, tier, locked_activation, last_error FROM muse_proxies WHERE exit_ip <> ''`)
	if err != nil {
		return 0, err
	}
	type rowInfo struct {
		id     int64
		tier   string
		locked int
		errMsg string
	}
	byIP := map[string][]rowInfo{}
	for rows.Next() {
		var r rowInfo
		var ip string
		if err := rows.Scan(&r.id, &ip, &r.tier, &r.locked, &r.errMsg); err != nil {
			rows.Close()
			return 0, err
		}
		ip = strings.TrimSpace(ip)
		if ip != "" {
			byIP[ip] = append(byIP[ip], r)
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	now := s.nowStr()
	var updated int64
	for ip, group := range byIP {
		if len(group) < 2 {
			continue
		}
		hasAge, hasBL, hasAct := false, false, false
		blockReason := ""
		for _, r := range group {
			switch r.tier {
			case TierAgeVerification:
				hasAge = true
				if blockReason == "" {
					blockReason = r.errMsg
				}
			case TierBlacklisted:
				hasBL = true
				if !hasAge && blockReason == "" {
					blockReason = r.errMsg
				}
			case TierActivationOnly:
				hasAct = true
			}
			if r.locked == 1 && !hasAge && !hasBL {
				hasAct = true
			}
		}
		if hasAge || hasBL {
			target := TierBlacklisted
			if hasAge {
				target = TierAgeVerification
			}
			if strings.TrimSpace(blockReason) == "" {
				blockReason = "同出口IP状态对齐隔离"
			}
			blockReason = truncateRunes(strings.TrimSpace(blockReason), 250)
			res, err := s.DB.Exec(
				`UPDATE muse_proxies SET tier = ?, locked_activation = 0, last_error = CASE WHEN COALESCE(last_error,'') = '' THEN ? ELSE last_error END, updated_at = ? WHERE exit_ip = ? AND (tier <> ? OR locked_activation <> 0)`,
				target, blockReason, now, ip, target,
			)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					updated += n
				}
			}
		} else if hasAct {
			res, err := s.DB.Exec(
				`UPDATE muse_proxies SET tier = ?, locked_activation = 1, updated_at = ? WHERE exit_ip = ? AND tier IN (?, ?) AND (tier <> ? OR locked_activation <> 1)`,
				TierActivationOnly, now, ip, TierWaitlistOnly, TierCandidate, TierActivationOnly,
			)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					updated += n
				}
			}
		}
	}
	if updated > 0 {
		s.InvalidateSummaryCache()
	}
	return updated, nil
}

// RecordDeadIP marks an exit IP as blacklisted unless it is protected as activation_only.
// It returns true if the IP was recorded/updated as blacklisted, or false if skipped (empty or protected).
func (s *Store) RecordDeadIP(exitIP, uri, reason string) (bool, error) {
	return s.recordBlockedIP(exitIP, uri, TierBlacklisted, "auto_blacklist", reason)
}

// RecordAgeVerificationIP isolates an exit IP that triggered age verification into TierAgeVerification unless protected.
func (s *Store) RecordAgeVerificationIP(exitIP, uri, reason string) (bool, error) {
	return s.recordBlockedIP(exitIP, uri, TierAgeVerification, "auto_age_verification", reason)
}

// RecordWaitlistIP promotes a non-locked, non-blocked exit IP to waitlist_only when registration reaches waitlist.
func (s *Store) RecordWaitlistIP(exitIP, uri string) {
	ip := strings.TrimSpace(exitIP)
	if ip == "" {
		return
	}
	actSet, err := s.GetActivationOnlyIPSetErr()
	if err != nil || actSet[ip] {
		return
	}
	blSet, err := s.GetBlacklistedIPSetErr()
	if err != nil || blSet[ip] {
		return
	}
	now := s.nowStr()
	_, _ = s.DB.Exec("UPDATE muse_proxies SET tier = ?, success_count = success_count + 1, waitlist_success_count = waitlist_success_count + 1, last_error = '', updated_at = ? WHERE exit_ip = ? AND locked_activation = 0 AND tier NOT IN (?, ?)",
		TierWaitlistOnly, now, ip, TierBlacklisted, TierAgeVerification)
	s.InvalidateIPSetCache()
}

// RecordActivationOutcome tracks activation_only IP outcomes:
//   - "live": resets activation_dead_streak to 0 and increments waitlist_success_count & success_count.
//   - "dead_checkpoint" / "dead_age_verification": increments activation_dead_streak; when streak >= 2,
//     unlocks locked_activation=0 and moves the IP into TierBlacklisted.
//   - other states (waitlist/pending): increments success_count (tried) without touching activation_dead_streak.
func (s *Store) RecordActivationOutcome(proxyID int64, exitIP string, accountStatus string) (blacklisted bool, streak int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowStr()
	ip := strings.TrimSpace(exitIP)
	st := strings.ToLower(strings.TrimSpace(accountStatus))
	if st == "dead_checkpoint" || st == "dead_age_verification" {
		targetTier := TierBlacklisted
		if st == "dead_age_verification" {
			targetTier = TierAgeVerification
		}
		if ip == "" && proxyID > 0 {
			_ = s.DB.QueryRow(`SELECT COALESCE(exit_ip,'') FROM muse_proxies WHERE id = ?`, proxyID).Scan(&ip)
			ip = strings.TrimSpace(ip)
		}
		if ip != "" {
			_, _ = s.DB.Exec(
				`UPDATE muse_proxies SET fail_count = fail_count + 1, activation_dead_streak = activation_dead_streak + 1, last_checked_at = ?, updated_at = ? WHERE exit_ip = ? AND (tier = ? OR locked_activation = 1)`,
				now, now, ip, TierActivationOnly,
			)
			_ = s.DB.QueryRow(`SELECT COALESCE(MAX(activation_dead_streak),0) FROM muse_proxies WHERE exit_ip = ? AND (tier = ? OR locked_activation = 1)`, ip, TierActivationOnly).Scan(&streak)
			if streak >= 2 {
				reason := truncateRunes(fmt.Sprintf("激活专用IP连续%d次死号(%s)，自动解锁并移出", streak, st), 250)
				_, _ = s.DB.Exec(`UPDATE muse_proxies SET tier = ?, locked_activation = 0, last_error = ?, updated_at = ? WHERE exit_ip = ? AND (tier IN (?, ?, ?) OR locked_activation = 1)`,
					targetTier, reason, now, ip, TierActivationOnly, TierWaitlistOnly, TierCandidate)
				blacklisted = true
			}
		} else if proxyID > 0 {
			_, _ = s.DB.Exec(
				`UPDATE muse_proxies SET fail_count = fail_count + 1, activation_dead_streak = activation_dead_streak + 1, last_checked_at = ?, updated_at = ? WHERE id = ?`,
				now, now, proxyID,
			)
			_ = s.DB.QueryRow(`SELECT COALESCE(activation_dead_streak,0) FROM muse_proxies WHERE id = ?`, proxyID).Scan(&streak)
			if streak >= 2 {
				reason := truncateRunes(fmt.Sprintf("激活专用IP连续%d次死号(%s)，自动解锁并移出", streak, st), 250)
				_, _ = s.DB.Exec(`UPDATE muse_proxies SET tier = ?, locked_activation = 0, last_error = ?, updated_at = ? WHERE id = ? AND activation_dead_streak >= 2`,
					targetTier, reason, now, proxyID)
				blacklisted = true
			}
		}
		s.InvalidateSummaryCache()
		return blacklisted, streak
	}

	if st == "live" {
		today := todayCST()
		if proxyID > 0 {
			_, _ = s.DB.Exec(
				`UPDATE muse_proxies
				 SET success_count = success_count + 1,
				     waitlist_success_count = waitlist_success_count + 1,
				     activation_dead_streak = 0,
				     daily_act_count = CASE WHEN COALESCE(daily_act_date,'') = ? THEN daily_act_count + 1 WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_count ELSE 1 END,
				     daily_act_date = CASE WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_date ELSE ? END,
				     last_checked_at = ?,
				     updated_at = ?
				 WHERE id = ?`,
				today, today, today, today, now, now, proxyID,
			)
		} else if ip != "" {
			_, _ = s.DB.Exec(
				`UPDATE muse_proxies
				 SET success_count = success_count + 1,
				     waitlist_success_count = waitlist_success_count + 1,
				     activation_dead_streak = 0,
				     daily_act_count = CASE WHEN COALESCE(daily_act_date,'') = ? THEN daily_act_count + 1 WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_count ELSE 1 END,
				     daily_act_date = CASE WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_date ELSE ? END,
				     last_checked_at = ?,
				     updated_at = ?
				 WHERE exit_ip = ? AND tier = ?`,
				today, today, today, today, now, now, ip, TierActivationOnly,
			)
		}
		s.InvalidateSummaryCache()
		return false, 0
	}

	if proxyID > 0 {
		_, _ = s.DB.Exec(
			`UPDATE muse_proxies SET success_count = success_count + 1, last_checked_at = ?, updated_at = ? WHERE id = ?`,
			now, now, proxyID,
		)
	} else if ip != "" {
		_, _ = s.DB.Exec(
			`UPDATE muse_proxies SET success_count = success_count + 1, last_checked_at = ?, updated_at = ? WHERE exit_ip = ? AND tier = ?`,
			now, now, ip, TierActivationOnly,
		)
	}
	return false, 0
}

// IncrementActivationOutcome increments success_count on activation attempts and waitlist_success_count when activated.
func (s *Store) IncrementActivationOutcome(proxyID int64, exitIP string, activated bool) {
	if activated {
		_, _ = s.RecordActivationOutcome(proxyID, exitIP, "live")
		return
	}
	_, _ = s.RecordActivationOutcome(proxyID, exitIP, "waitlist")
}

// ForceBlacklistProxyByExitIP moves a proxy row into TierBlacklisted even if previously locked as activation_only.
func (s *Store) ForceBlacklistProxyByExitIP(exitIP, uri, reason string) bool {
	ip := strings.TrimSpace(exitIP)
	cleanURI := strings.TrimSpace(uri)
	if ip == "" && cleanURI == "" {
		return false
	}
	msg := strings.TrimSpace(reason)
	if msg == "" {
		msg = "保活确认死号自动拉黑"
	}
	msg = truncateRunes(msg, 250)
	now := s.nowStr()
	if ip != "" {
		res, err := s.DB.Exec(`UPDATE muse_proxies
			SET tier = ?, locked_activation = 0, fail_count = fail_count + 1, last_error = ?, updated_at = ?
			WHERE exit_ip = ? AND tier <> ?`,
			TierBlacklisted, msg, now, ip, TierBlacklisted,
		)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				s.InvalidateSummaryCache()
				return true
			}
		}
	}
	if cleanURI != "" && !strings.EqualFold(cleanURI, "direct") {
		dk, _ := ComputeProxyDedupKey(cleanURI, ip)
		res, err := s.DB.Exec(`UPDATE muse_proxies
			SET tier = ?, locked_activation = 0, fail_count = fail_count + 1, last_error = ?, updated_at = ?
			WHERE dedup_key = ? AND tier <> ?`,
			TierBlacklisted, msg, now, dk, TierBlacklisted,
		)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				s.InvalidateSummaryCache()
				return true
			}
		}
	}
	if ip != "" {
		uriVal := cleanURI
		if uriVal == "" || strings.EqualFold(uriVal, "direct") {
			uriVal = "ip://" + ip
		}
		if stats, uErr := s.UpsertProxies([]ProxyRecord{{
			URI:       uriVal,
			ExitIP:    ip,
			Tier:      TierBlacklisted,
			Source:    "keepalive_blacklist",
			LastError: msg,
		}}, true); uErr == nil && (stats.Inserted+stats.Updated) > 0 {
			s.InvalidateSummaryCache()
			return true
		}
	}
	return false
}

// ProxyRemainingDailyQuota returns how many registrations remain today (CST date YYYY-MM-DD) for this proxy.
func ProxyRemainingDailyQuota(p ProxyRecord, maxPerDay int, today string) int {
	if maxPerDay <= 0 {
		return 1
	}
	if today == "" {
		today = todayCST()
	}
	if strings.TrimSpace(p.DailyRegDate) != today {
		return maxPerDay
	}
	rem := maxPerDay - p.DailyRegCount
	if rem < 0 {
		return 0
	}
	return rem
}

// ProxyLastCycleTime parses the latest registration or activation timestamp recorded for a proxy.
func ProxyLastCycleTime(p ProxyRecord) time.Time {
	var best time.Time
	for _, raw := range []string{p.LastRegAt, p.LastActAt} {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if len(s) > 19 {
			s = s[:19]
		}
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", s, cstLoc); err == nil {
			if t.After(best) {
				best = t
			}
		}
	}
	return best
}

// ProxyCycleReady reports whether a proxy has completed the cooldown window (in minutes)
// since its most recent registration or activation attempt. When cooldownMin <= 0, cycle
// gating is disabled and it returns (true, 0).
func ProxyCycleReady(p ProxyRecord, cooldownMin int, now time.Time) (bool, time.Duration) {
	if cooldownMin <= 0 {
		return true, 0
	}
	last := ProxyLastCycleTime(p)
	if last.IsZero() {
		return true, 0
	}
	if now.IsZero() {
		now = time.Now().In(cstLoc)
	} else {
		now = now.In(cstLoc)
	}
	need := time.Duration(cooldownMin) * time.Minute
	elapsed := now.Sub(last)
	if elapsed >= need {
		return true, 0
	}
	return false, need - elapsed
}

// ResetProxyRegBlockedStreak clears consecutive registrationBlocked strikes after a non-dead result.
func (s *Store) ResetProxyRegBlockedStreak(proxyID int64, exitIP string) {
	now := s.nowStr()
	if proxyID > 0 {
		_, _ = s.DB.Exec("UPDATE muse_proxies SET reg_blocked_streak = 0, updated_at = ? WHERE id = ? AND reg_blocked_streak > 0", now, proxyID)
	} else if ip := strings.TrimSpace(exitIP); ip != "" {
		_, _ = s.DB.Exec("UPDATE muse_proxies SET reg_blocked_streak = 0, updated_at = ? WHERE exit_ip = ? AND reg_blocked_streak > 0", now, ip)
	}
}

// RecordRegBlockedStrike records a 403 registrationBlocked hit, stamps last_reg_at (starting the
// cycle cooldown immediately), and only permanently blacklists the IP once consecutive strikes
// reach maxStreak (<= 0 falls back to immediate blacklist).
func (s *Store) RecordRegBlockedStrike(proxyID int64, exitIP, uri string, maxStreak int) (blacklisted bool, streak int, err error) {
	now := s.nowStr()
	s.mu.Lock()
	if proxyID > 0 {
		_, err = s.DB.Exec("UPDATE muse_proxies SET reg_blocked_streak = reg_blocked_streak + 1, fail_count = fail_count + 1, last_reg_at = ?, last_error = 'registrationBlocked', updated_at = ? WHERE id = ?", now, now, proxyID)
		if err == nil {
			_ = s.DB.QueryRow("SELECT COALESCE(reg_blocked_streak,0) FROM muse_proxies WHERE id = ?", proxyID).Scan(&streak)
		}
	} else if ip := strings.TrimSpace(exitIP); ip != "" {
		_, err = s.DB.Exec("UPDATE muse_proxies SET reg_blocked_streak = reg_blocked_streak + 1, fail_count = fail_count + 1, last_reg_at = ?, last_error = 'registrationBlocked', updated_at = ? WHERE exit_ip = ?", now, now, ip)
		if err == nil {
			_ = s.DB.QueryRow("SELECT COALESCE(MAX(reg_blocked_streak),0) FROM muse_proxies WHERE exit_ip = ?", ip).Scan(&streak)
		}
	}
	s.mu.Unlock()
	if maxStreak <= 0 || streak >= maxStreak {
		bl, blErr := s.RecordDeadIP(exitIP, uri, "registrationBlocked")
		if err == nil {
			err = blErr
		}
		return bl, streak, err
	}
	return false, streak, err
}

// IncrementProxyDailyReg atomically increments today's registration counter for a proxy, resetting if date changed.
func (s *Store) IncrementProxyDailyReg(proxyID int64, exitIP, today string) (int, error) {
	if today == "" {
		today = todayCST()
	}
	now := s.nowStr()
	s.mu.Lock()
	defer s.mu.Unlock()
	if proxyID > 0 {
		ip := strings.TrimSpace(exitIP)
		if ip == "" {
			_ = s.DB.QueryRow(`SELECT COALESCE(exit_ip,'') FROM muse_proxies WHERE id = ?`, proxyID).Scan(&ip)
			ip = strings.TrimSpace(ip)
		}
		if ip != "" {
			_, err := s.DB.Exec(`UPDATE muse_proxies
				SET daily_reg_count = CASE WHEN COALESCE(daily_reg_date,'') = ? THEN daily_reg_count + 1 WHEN COALESCE(daily_reg_date,'') > ? THEN daily_reg_count ELSE 1 END,
				    daily_reg_date = CASE WHEN COALESCE(daily_reg_date,'') > ? THEN daily_reg_date ELSE ? END,
				    last_reg_at = ?,
				    updated_at = ?
				WHERE id = ? OR exit_ip = ?`, today, today, today, today, now, now, proxyID, ip)
			if err != nil {
				return 0, err
			}
			var cnt int
			_ = s.DB.QueryRow(`SELECT COALESCE(MAX(daily_reg_count),0) FROM muse_proxies WHERE id = ? OR exit_ip = ?`, proxyID, ip).Scan(&cnt)
			return cnt, nil
		}
		_, err := s.DB.Exec(`UPDATE muse_proxies
			SET daily_reg_count = CASE WHEN COALESCE(daily_reg_date,'') = ? THEN daily_reg_count + 1 WHEN COALESCE(daily_reg_date,'') > ? THEN daily_reg_count ELSE 1 END,
			    daily_reg_date = CASE WHEN COALESCE(daily_reg_date,'') > ? THEN daily_reg_date ELSE ? END,
			    last_reg_at = ?,
			    updated_at = ?
			WHERE id = ?`, today, today, today, today, now, now, proxyID)
		if err != nil {
			return 0, err
		}
		var cnt int
		_ = s.DB.QueryRow(`SELECT COALESCE(daily_reg_count,0) FROM muse_proxies WHERE id = ?`, proxyID).Scan(&cnt)
		return cnt, nil
	}
	ip := strings.TrimSpace(exitIP)
	if ip != "" {
		_, err := s.DB.Exec(`UPDATE muse_proxies
			SET daily_reg_count = CASE WHEN COALESCE(daily_reg_date,'') = ? THEN daily_reg_count + 1 WHEN COALESCE(daily_reg_date,'') > ? THEN daily_reg_count ELSE 1 END,
			    daily_reg_date = CASE WHEN COALESCE(daily_reg_date,'') > ? THEN daily_reg_date ELSE ? END,
			    last_reg_at = ?,
			    updated_at = ?
			WHERE exit_ip = ?`, today, today, today, today, now, now, ip)
		if err != nil {
			return 0, err
		}
		var cnt int
		_ = s.DB.QueryRow(`SELECT COALESCE(MAX(daily_reg_count),0) FROM muse_proxies WHERE exit_ip = ?`, ip).Scan(&cnt)
		return cnt, nil
	}
	return 0, nil
}

// ProxyRemainingDailyActQuota returns how many activations remain today (CST date YYYY-MM-DD) for this proxy.
// When maxPerDay <= 0, daily activation limit is disabled and a large quota is returned.
func ProxyRemainingDailyActQuota(p ProxyRecord, maxPerDay int, today string) int {
	if maxPerDay <= 0 {
		return 999999
	}
	if today == "" {
		today = todayCST()
	}
	if strings.TrimSpace(p.DailyActDate) != today {
		return maxPerDay
	}
	rem := maxPerDay - p.DailyActCount
	if rem < 0 {
		return 0
	}
	return rem
}

// IncrementProxyDailyAct atomically increments today's activation counter for a proxy, resetting if date changed.
func (s *Store) IncrementProxyDailyAct(proxyID int64, exitIP, today string) (int, error) {
	if today == "" {
		today = todayCST()
	}
	now := s.nowStr()
	s.mu.Lock()
	defer s.mu.Unlock()
	if proxyID > 0 {
		ip := strings.TrimSpace(exitIP)
		if ip == "" {
			_ = s.DB.QueryRow(`SELECT COALESCE(exit_ip,'') FROM muse_proxies WHERE id = ?`, proxyID).Scan(&ip)
			ip = strings.TrimSpace(ip)
		}
		if ip != "" {
			_, err := s.DB.Exec(`UPDATE muse_proxies
				SET daily_act_count = CASE WHEN COALESCE(daily_act_date,'') = ? THEN daily_act_count + 1 WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_count ELSE 1 END,
				    daily_act_date = CASE WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_date ELSE ? END,
				    last_act_at = ?,
				    updated_at = ?
				WHERE id = ? OR exit_ip = ?`, today, today, today, today, now, now, proxyID, ip)
			if err != nil {
				return 0, err
			}
			var cnt int
			_ = s.DB.QueryRow(`SELECT COALESCE(MAX(daily_act_count),0) FROM muse_proxies WHERE id = ? OR exit_ip = ?`, proxyID, ip).Scan(&cnt)
			return cnt, nil
		}
		_, err := s.DB.Exec(`UPDATE muse_proxies
			SET daily_act_count = CASE WHEN COALESCE(daily_act_date,'') = ? THEN daily_act_count + 1 WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_count ELSE 1 END,
			    daily_act_date = CASE WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_date ELSE ? END,
			    last_act_at = ?,
			    updated_at = ?
			WHERE id = ?`, today, today, today, today, now, now, proxyID)
		if err != nil {
			return 0, err
		}
		var cnt int
		_ = s.DB.QueryRow(`SELECT COALESCE(daily_act_count,0) FROM muse_proxies WHERE id = ?`, proxyID).Scan(&cnt)
		return cnt, nil
	}
	ip := strings.TrimSpace(exitIP)
	if ip != "" {
		_, err := s.DB.Exec(`UPDATE muse_proxies
			SET daily_act_count = CASE WHEN COALESCE(daily_act_date,'') = ? THEN daily_act_count + 1 WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_count ELSE 1 END,
			    daily_act_date = CASE WHEN COALESCE(daily_act_date,'') > ? THEN daily_act_date ELSE ? END,
			    last_act_at = ?,
			    updated_at = ?
			WHERE exit_ip = ?`, today, today, today, today, now, now, ip)
		if err != nil {
			return 0, err
		}
		var cnt int
		_ = s.DB.QueryRow(`SELECT COALESCE(MAX(daily_act_count),0) FROM muse_proxies WHERE exit_ip = ?`, ip).Scan(&cnt)
		return cnt, nil
	}
	return 0, nil
}

// RecordLiveProxySuccess increments reg_success_count for an exit IP that directly registered/activated a live account.
func (s *Store) RecordLiveProxySuccess(exitIP, uri string) {
	ip := strings.TrimSpace(exitIP)
	cleanURI := strings.TrimSpace(uri)
	if ip == "" && (cleanURI == "" || strings.EqualFold(cleanURI, "direct")) {
		return
	}
	now := s.nowStr()
	if ip != "" {
		res, err := s.DB.Exec("UPDATE muse_proxies SET reg_success_count = reg_success_count + 1, success_count = success_count + 1, last_error = '', updated_at = ? WHERE exit_ip = ?", now, ip)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				return
			}
		}
	}
	if cleanURI != "" && !strings.EqualFold(cleanURI, "direct") {
		_, _ = s.UpsertProxies([]ProxyRecord{{
			URI:    cleanURI,
			ExitIP: ip,
			Tier:   TierCandidate,
			Source: "auto_live_record",
		}}, false)
		if ip != "" {
			_, _ = s.DB.Exec("UPDATE muse_proxies SET reg_success_count = reg_success_count + 1, success_count = success_count + 1, updated_at = ? WHERE exit_ip = ?", now, ip)
		}
	}
}

// PromoteActivationProxy automatically promotes a proxy/exit IP that directly yielded a live account
// into TierActivationOnly (locked_activation = 1). Returns true when newly promoted/inserted.
func (s *Store) PromoteActivationProxy(exitIP, uri, source string) (bool, error) {
	ip := strings.TrimSpace(exitIP)
	cleanURI := strings.TrimSpace(uri)
	if ip == "" && (cleanURI == "" || strings.EqualFold(cleanURI, "direct")) {
		return false, nil
	}
	if ip != "" && s.GetActivationOnlyIPSet()[ip] {
		return false, nil
	}
	src := strings.TrimSpace(source)
	if src == "" {
		src = "auto_activation_promote"
	}
	now := s.nowStr()
	if ip != "" {
		res, err := s.DB.Exec(
			"UPDATE muse_proxies SET tier = ?, locked_activation = 1, success_count = success_count + 1, activation_dead_streak = 0, last_error = '', updated_at = ? WHERE exit_ip = ? AND tier NOT IN (?, ?)",
			TierActivationOnly, now, ip, TierBlacklisted, TierAgeVerification,
		)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				s.InvalidateSummaryCache()
				return true, nil
			}
		}
	}
	if cleanURI != "" && !strings.EqualFold(cleanURI, "direct") {
		stats, err := s.UpsertProxies([]ProxyRecord{{
			URI:              cleanURI,
			ExitIP:           ip,
			Tier:             TierActivationOnly,
			LockedActivation: true,
			Source:           src,
		}}, true)
		if err != nil {
			return false, err
		}
		return (stats.Inserted + stats.Updated) > 0, nil
	}
	return false, nil
}

// RecordProxyRuntimeFailure increments fail_count and saves last_error on transient/tunnel errors (e.g. ovpn session closed)
// so failing nodes automatically sink behind fresh 0-fail nodes in registration pools.
func (s *Store) RecordProxyRuntimeFailure(id int64, errStr string) {
	if id <= 0 {
		return
	}
	msg := truncateRunes(strings.TrimSpace(errStr), 250)
	_, _ = s.DB.Exec("UPDATE muse_proxies SET fail_count = fail_count + 1, last_error = ?, updated_at = ? WHERE id = ?",
		msg, s.nowStr(), id)
	s.InvalidateSummaryCache()
}

// MoveProxyToUnusable moves a non-locked, non-blocked proxy into TierUnusable on fatal runtime tunnel interruptions
// (e.g. ovpn session closed), while preserving activation_only lock and blacklisted/age_verification isolation.
func (s *Store) MoveProxyToUnusable(id int64, errStr string) bool {
	if id <= 0 {
		return false
	}
	msg := truncateRunes(strings.TrimSpace(errStr), 250)
	now := s.nowStr()
	res, err := s.DB.Exec(`UPDATE muse_proxies
		SET tier = ?, fail_count = fail_count + 1, last_error = ?, updated_at = ?
		WHERE id = ? AND locked_activation = 0 AND tier <> ? AND tier NOT IN (?, ?)`,
		TierUnusable, msg, now, id, TierActivationOnly, TierBlacklisted, TierAgeVerification)
	if err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			s.InvalidateSummaryCache()
			return true
		}
	}
	// If protected (activation_only / blacklisted), preserve lock/tier while recording fail_count and 31m cycle cooldown
	_, _ = s.DB.Exec("UPDATE muse_proxies SET fail_count = fail_count + 1, last_reg_at = ?, last_error = ?, updated_at = ? WHERE id = ?",
		now, msg, now, id)
	s.InvalidateSummaryCache()
	return false
}

// RecordProxyDriftOrGuardBlock persists cooldown/failure state when a runtime pool guard rejects a proxy.
// If a non-locked proxy drifted onto a blacklisted/age_verification exit IP, its exit_ip and blocked tier
// are persisted immediately so subsequent tasks do not re-dial it. Locked activation_only nodes keep their lock.
func (s *Store) RecordProxyDriftOrGuardBlock(proxyID int64, driftedExitIP, errMsg string) {
	if proxyID <= 0 {
		return
	}
	now := s.nowStr()
	msg := truncateRunes(strings.TrimSpace(errMsg), 250)
	drifted := strings.TrimSpace(driftedExitIP)
	if drifted != "" && strings.Contains(errMsg, "黑名单/触发年龄验证 IP 运行时拦截") {
		targetTier := ""
		if s.GetAgeVerificationIPSet()[drifted] {
			targetTier = TierAgeVerification
		} else if s.GetBlacklistedIPSet()[drifted] {
			targetTier = TierBlacklisted
		}
		if targetTier != "" {
			res, err := s.DB.Exec(
				`UPDATE muse_proxies SET exit_ip = ?, tier = ?, fail_count = fail_count + 1, last_reg_at = ?, last_error = ?, updated_at = ? WHERE id = ? AND locked_activation = 0 AND tier <> ?`,
				drifted, targetTier, now, msg, now, proxyID, TierActivationOnly,
			)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					s.InvalidateSummaryCache()
					return
				}
			}
		}
	}
	if strings.Contains(errMsg, "脏代理预检拦截") {
		var (
			res sql.Result
			err error
		)
		if drifted != "" {
			res, err = s.DB.Exec(
				`UPDATE muse_proxies SET exit_ip = ?, tier = ?, fail_count = fail_count + 1, last_reg_at = ?, last_error = ?, updated_at = ? WHERE id = ? AND locked_activation = 0 AND tier <> ?`,
				drifted, TierUnusable, now, msg, now, proxyID, TierActivationOnly,
			)
		} else {
			res, err = s.DB.Exec(
				`UPDATE muse_proxies SET tier = ?, fail_count = fail_count + 1, last_reg_at = ?, last_error = ?, updated_at = ? WHERE id = ? AND locked_activation = 0 AND tier <> ?`,
				TierUnusable, now, msg, now, proxyID, TierActivationOnly,
			)
		}
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				s.InvalidateSummaryCache()
				return
			}
		}
	}
	_, _ = s.DB.Exec(
		`UPDATE muse_proxies SET fail_count = fail_count + 1, last_reg_at = ?, last_error = ?, updated_at = ? WHERE id = ?`,
		now, msg, now, proxyID,
	)
	s.InvalidateSummaryCache()
}

// ---------- Accounts (5-State Classification) ----------

// SummarizeDeviceInfoJSON extracts a compact display badge such as "iPhone17,2 · iOS 26.2 · safari260_ios" from device_info_json.
func SummarizeDeviceInfoJSON(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "{") {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return ""
	}
	model, _ := m["model"].(string)
	osVer, _ := m["os_version"].(string)
	plat, _ := m["platform"].(string)
	tlsProf, _ := m["tls_profile"].(string)
	var parts []string
	if model != "" {
		parts = append(parts, model)
	}
	if osVer != "" {
		switch {
		case strings.EqualFold(plat, "android"):
			parts = append(parts, "Android "+osVer)
		case strings.EqualFold(plat, "windows"):
			parts = append(parts, "Windows "+osVer)
		default:
			parts = append(parts, "iOS "+osVer)
		}
	}
	if tlsProf != "" {
		parts = append(parts, tlsProf)
	}
	return strings.Join(parts, " · ")
}

// ParseDevicePlatformJSON extracts the normalized platform ("windows", "android", or "ios") from device_info_json.
func ParseDevicePlatformJSON(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "{") {
		return "ios"
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return "ios"
	}
	switch strings.ToLower(strings.TrimSpace(fmt.Sprint(m["platform"]))) {
	case "windows", "win":
		return "windows"
	case "android":
		return "android"
	default:
		return "ios"
	}
}

// ParseDeviceRegionAndLangJSON extracts the uppercased region and lang fields from a serialized DeviceProfile JSON blob.
func ParseDeviceRegionAndLangJSON(raw string) (region, lang string) {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "{") {
		return "", ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return "", ""
	}
	if r, ok := m["region"].(string); ok {
		region = strings.ToUpper(strings.TrimSpace(r))
	}
	if l, ok := m["lang"].(string); ok {
		lang = strings.TrimSpace(l)
	}
	return region, lang
}

const accountSelectCols = `id, email, password, totp_secret, totp_url, cookies, first_name, last_name, date_of_birth,
	status, status_detail, status_tag, register_ip, COALESCE(register_proxy,''), activation_ip, COALESCE(activation_proxy,''),
	COALESCE(register_country,''), COALESCE(activation_country,''),
	vm_id, redeemed_invite_code, own_invite_code, account_id_meta, COALESCE(mobile_session,''),
	COALESCE(device_info_json,''), COALESCE(cookies_exp_json,''),
	COALESCE(keepalive_enabled,0), COALESCE(keepalive_count,0), COALESCE(last_keepalive_at,''), COALESCE(last_vm_wake_at,''),
	COALESCE(keepalive_status,''), COALESCE(keepalive_note,''), COALESCE(keepalive_fail_streak,0),
	COALESCE(is_sold,0), COALESCE(sold_at,''), COALESCE(remark,''),
	COALESCE(peer_connected,0), COALESCE(peer_role,''), COALESCE(peer_target_account_id,0),
	COALESCE(peer_target_email,''), COALESCE(peer_target_name,''), COALESCE(peer_target_muse_id,''),
	COALESCE(peer_connected_at,''), COALESCE(peer_count,0), COALESCE(peer_max_limit,100), COALESCE(peer_note,''),
	COALESCE(created_at,''), COALESCE(updated_at,'')`

func (s *Store) UpsertAccount(a *AccountRecord) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowStr()
	a.Email = strings.TrimSpace(strings.ToLower(a.Email))
	if a.Email == "" {
		return 0, fmt.Errorf("email is empty")
	}
	a.RegisterCountry = strings.ToUpper(strings.TrimSpace(a.RegisterCountry))
	a.ActivationCountry = strings.ToUpper(strings.TrimSpace(a.ActivationCountry))
	if a.RegisterCountry == "" && strings.TrimSpace(a.RegisterIP) != "" {
		a.RegisterCountry = s.LookupCachedIPCountry(a.RegisterIP)
	} else if a.RegisterCountry != "" && strings.TrimSpace(a.RegisterIP) != "" {
		s.RememberIPCountry(a.RegisterIP, a.RegisterCountry)
	}
	if a.ActivationCountry == "" && strings.TrimSpace(a.ActivationIP) != "" {
		a.ActivationCountry = s.LookupCachedIPCountry(a.ActivationIP)
	} else if a.ActivationCountry != "" && strings.TrimSpace(a.ActivationIP) != "" {
		s.RememberIPCountry(a.ActivationIP, a.ActivationCountry)
	}

	var existID int64
	var prevStatus string
	var prevKAEnabled, prevIsSold, prevPeerConnected int
	var prevKAStatus, prevPeerRole string
	err := s.DB.QueryRow("SELECT id, status, COALESCE(keepalive_enabled,0), COALESCE(keepalive_status,''), COALESCE(is_sold,0), COALESCE(peer_connected,0), COALESCE(peer_role,'') FROM muse_accounts WHERE email = ?", a.Email).
		Scan(&existID, &prevStatus, &prevKAEnabled, &prevKAStatus, &prevIsSold, &prevPeerConnected, &prevPeerRole)
	if err == sql.ErrNoRows {
		createdAt := strings.TrimSpace(a.CreatedAt)
		if createdAt == "" {
			createdAt = now
		}
		kaEnabled := 0
		if a.KeepaliveEnabled {
			kaEnabled = 1
		}
		kaStatus := strings.TrimSpace(a.KeepaliveStatus)
		if a.Status == "live" && kaStatus == "" {
			kaEnabled = 1
			kaStatus = "active"
		} else if a.Status == "dead_checkpoint" || a.Status == "dead_age_verification" {
			kaEnabled = 0
			kaStatus = "stopped_dead"
		}
		if a.IsAutoProtected() && kaStatus != "stopped_dead" {
			kaEnabled = 0
			kaStatus = "paused"
		}
		peerMax := a.PeerMaxLimit
		if peerMax <= 0 {
			peerMax = DefaultPeerMaxLimit
		}
		res, err := s.DB.Exec(`INSERT INTO muse_accounts
			(email, password, totp_secret, totp_url, cookies, first_name, last_name, date_of_birth,
			 status, status_detail, status_tag, register_ip, register_proxy, activation_ip, activation_proxy,
			 register_country, activation_country,
			 vm_id, redeemed_invite_code, own_invite_code, account_id_meta, mobile_session,
			 device_info_json, cookies_exp_json, keepalive_enabled, keepalive_count, last_keepalive_at, last_vm_wake_at,
			 keepalive_status, keepalive_note, keepalive_fail_streak, is_sold, sold_at, remark,
			 peer_connected, peer_role, peer_target_account_id, peer_target_email, peer_target_name, peer_target_muse_id,
			 peer_connected_at, peer_count, peer_max_limit, peer_note, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.Email, a.Password, a.TOTPSecret, a.TOTPURL, a.Cookies, a.FirstName, a.LastName, a.DateOfBirth,
			a.Status, truncateRunes(a.StatusDetail, 500), a.StatusTag, a.RegisterIP, a.RegisterProxy, a.ActivationIP, a.ActivationProxy,
			a.RegisterCountry, a.ActivationCountry,
			a.VMID, a.RedeemedInviteCode, a.OwnInviteCode, a.AccountIDMeta, a.MobileSession,
			a.DeviceInfoJSON, a.CookiesExpJSON, kaEnabled, a.KeepaliveCount, a.LastKeepaliveAt, a.LastVMWakeAt,
			kaStatus, truncateRunes(a.KeepaliveNote, 480), a.KeepaliveFailStreak, boolToInt(a.IsSold), strings.TrimSpace(a.SoldAt), truncateRunes(strings.TrimSpace(a.Remark), 500),
			boolToInt(a.PeerConnected), strings.TrimSpace(a.PeerRole), a.PeerTargetAccountID, strings.TrimSpace(a.PeerTargetEmail), truncateRunes(strings.TrimSpace(a.PeerTargetName), 180), strings.TrimSpace(a.PeerTargetMuseID),
			strings.TrimSpace(a.PeerConnectedAt), a.PeerCount, peerMax, truncateRunes(strings.TrimSpace(a.PeerNote), 240), createdAt, now,
		)
		if err != nil {
			return 0, err
		}
		id, _ := res.LastInsertId()
		a.ID = id
		a.KeepaliveEnabled = kaEnabled == 1
		a.KeepaliveStatus = kaStatus
		s.InvalidateSummaryCache()
		return id, nil
	}
	if err != nil {
		return 0, err
	}

	nextKAEnabled := prevKAEnabled
	nextKAStatus := prevKAStatus
	nextKAFailStreakSQL := "keepalive_fail_streak"
	if a.KeepaliveEnabled {
		nextKAEnabled = 1
		if nextKAStatus == "" || nextKAStatus == "stopped_dead" || nextKAStatus == "stopped_proxy" {
			nextKAStatus = "active"
		}
	}
	if a.Status == "live" && prevStatus != "live" {
		nextKAEnabled = 1
		nextKAStatus = "active"
		nextKAFailStreakSQL = "0"
	} else if a.Status == "live" && prevKAStatus == "" && prevKAEnabled == 0 {
		nextKAEnabled = 1
		nextKAStatus = "active"
	}
	if strings.TrimSpace(a.KeepaliveStatus) != "" {
		nextKAStatus = strings.TrimSpace(a.KeepaliveStatus)
	}
	if a.Status == "dead_checkpoint" || a.Status == "dead_age_verification" {
		nextKAEnabled = 0
		nextKAStatus = "stopped_dead"
	} else if prevIsSold == 1 || prevPeerConnected == 1 || strings.EqualFold(strings.TrimSpace(prevPeerRole), "controller") {
		// Sold, connected-peer, and controller accounts never automatically re-enable keepalive on UpsertAccount.
		nextKAEnabled = 0
		if nextKAStatus != "stopped_dead" {
			nextKAStatus = "paused"
		}
	}

	_, err = s.DB.Exec(fmt.Sprintf(`UPDATE muse_accounts SET
		password = CASE WHEN ? <> '' THEN ? ELSE password END,
		totp_secret = CASE WHEN ? <> '' THEN ? ELSE totp_secret END,
		totp_url = CASE WHEN ? <> '' THEN ? ELSE totp_url END,
		cookies = CASE WHEN ? <> '' THEN ? ELSE cookies END,
		first_name = CASE WHEN ? <> '' THEN ? ELSE first_name END,
		last_name = CASE WHEN ? <> '' THEN ? ELSE last_name END,
		date_of_birth = CASE WHEN ? <> '' THEN ? ELSE date_of_birth END,
		status = CASE WHEN ? <> '' THEN ? ELSE status END,
		status_detail = CASE WHEN ? <> '' THEN ? ELSE status_detail END,
		status_tag = CASE WHEN ? <> '' THEN ? ELSE status_tag END,
		register_ip = CASE WHEN ? <> '' THEN ? ELSE register_ip END,
		register_proxy = CASE WHEN ? <> '' THEN ? ELSE register_proxy END,
		activation_ip = CASE WHEN ? <> '' THEN ? ELSE activation_ip END,
		activation_proxy = CASE WHEN ? <> '' THEN ? ELSE activation_proxy END,
		register_country = CASE WHEN ? <> '' THEN ? ELSE register_country END,
		activation_country = CASE WHEN ? <> '' THEN ? ELSE activation_country END,
		vm_id = CASE WHEN ? <> '' THEN ? ELSE vm_id END,
		redeemed_invite_code = CASE WHEN ? <> '' THEN ? ELSE redeemed_invite_code END,
		own_invite_code = CASE WHEN ? <> '' THEN ? ELSE own_invite_code END,
		account_id_meta = CASE WHEN ? <> '' THEN ? ELSE account_id_meta END,
		mobile_session = CASE WHEN ? <> '' THEN ? ELSE mobile_session END,
		device_info_json = CASE WHEN ? <> '' THEN ? ELSE device_info_json END,
		cookies_exp_json = CASE WHEN ? <> '' THEN ? ELSE cookies_exp_json END,
		keepalive_enabled = ?,
		keepalive_status = ?,
		last_vm_wake_at = CASE WHEN ? <> '' THEN ? ELSE last_vm_wake_at END,
		keepalive_note = CASE WHEN ? <> '' THEN ? ELSE keepalive_note END,
		keepalive_fail_streak = %s,
		updated_at = ?
		WHERE id = ?`, nextKAFailStreakSQL),
		a.Password, a.Password,
		a.TOTPSecret, a.TOTPSecret,
		a.TOTPURL, a.TOTPURL,
		a.Cookies, a.Cookies,
		a.FirstName, a.FirstName,
		a.LastName, a.LastName,
		a.DateOfBirth, a.DateOfBirth,
		a.Status, a.Status,
		truncateRunes(a.StatusDetail, 500), truncateRunes(a.StatusDetail, 500),
		a.StatusTag, a.StatusTag,
		a.RegisterIP, a.RegisterIP,
		a.RegisterProxy, a.RegisterProxy,
		a.ActivationIP, a.ActivationIP,
		a.ActivationProxy, a.ActivationProxy,
		a.RegisterCountry, a.RegisterCountry,
		a.ActivationCountry, a.ActivationCountry,
		a.VMID, a.VMID,
		a.RedeemedInviteCode, a.RedeemedInviteCode,
		a.OwnInviteCode, a.OwnInviteCode,
		a.AccountIDMeta, a.AccountIDMeta,
		a.MobileSession, a.MobileSession,
		a.DeviceInfoJSON, a.DeviceInfoJSON,
		a.CookiesExpJSON, a.CookiesExpJSON,
		nextKAEnabled, nextKAStatus,
		a.LastVMWakeAt, a.LastVMWakeAt,
		truncateRunes(a.KeepaliveNote, 480), truncateRunes(a.KeepaliveNote, 480),
		now, existID,
	)
	a.ID = existID
	a.KeepaliveEnabled = nextKAEnabled == 1
	a.KeepaliveStatus = nextKAStatus
	if err == nil && (a.Status == "dead_checkpoint" || a.Status == "dead_age_verification") {
		s.syncDeadAccountPeerLinksLocked(existID)
	}
	s.InvalidateSummaryCache()
	return existID, err
}

func scanAccountRow(scan func(dest ...any) error) (AccountRecord, error) {
	var a AccountRecord
	var kaEnabled, isSoldInt, peerConnInt int
	err := scan(
		&a.ID, &a.Email, &a.Password, &a.TOTPSecret, &a.TOTPURL, &a.Cookies,
		&a.FirstName, &a.LastName, &a.DateOfBirth, &a.Status, &a.StatusDetail, &a.StatusTag,
		&a.RegisterIP, &a.RegisterProxy, &a.ActivationIP, &a.ActivationProxy,
		&a.RegisterCountry, &a.ActivationCountry,
		&a.VMID, &a.RedeemedInviteCode, &a.OwnInviteCode, &a.AccountIDMeta, &a.MobileSession,
		&a.DeviceInfoJSON, &a.CookiesExpJSON,
		&kaEnabled, &a.KeepaliveCount, &a.LastKeepaliveAt, &a.LastVMWakeAt,
		&a.KeepaliveStatus, &a.KeepaliveNote, &a.KeepaliveFailStreak,
		&isSoldInt, &a.SoldAt, &a.Remark,
		&peerConnInt, &a.PeerRole, &a.PeerTargetAccountID,
		&a.PeerTargetEmail, &a.PeerTargetName, &a.PeerTargetMuseID,
		&a.PeerConnectedAt, &a.PeerCount, &a.PeerMaxLimit, &a.PeerNote,
		&a.CreatedAt, &a.UpdatedAt,
	)
	if err == nil {
		a.KeepaliveEnabled = kaEnabled == 1
		a.IsSold = isSoldInt == 1
		a.PeerConnected = peerConnInt == 1
		if a.PeerMaxLimit <= 0 {
			a.PeerMaxLimit = DefaultPeerMaxLimit
		}
	}
	return a, err
}

func scanAccountRows(rows *sql.Rows) []AccountRecord {
	out := []AccountRecord{}
	for rows.Next() {
		if a, err := scanAccountRow(rows.Scan); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func (s *Store) ListAccounts(status string) ([]AccountRecord, error) {
	q := "SELECT " + accountSelectCols + " FROM muse_accounts"
	var args []any
	if status == "unredeemed" {
		q += " WHERE " + unredeemedLiveSQL
	} else if status != "" && status != "all" {
		q += " WHERE status = ?"
		args = append(args, status)
	}
	q += " ORDER BY id DESC"
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAccountRows(rows), nil
}

// ListAccountsByIDs returns full account records matching the requested IDs in descending ID order.
func (s *Store) ListAccountsByIDs(ids []int64) ([]AccountRecord, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}
	}
	if len(placeholders) == 0 {
		return nil, nil
	}
	rows, err := s.DB.Query("SELECT "+accountSelectCols+" FROM muse_accounts WHERE id IN ("+strings.Join(placeholders, ",")+") ORDER BY id DESC", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAccountRows(rows), nil
}

// ListUnredeemedLiveAccounts returns live accounts with cookies or mobile_session and no redeemed invite code, excluding the target invite owner.
// Accounts are prioritized by keepalive health (ok/active first, stopped_proxy last) and newest ID descending so batch redeem matches active fresh accounts.
func (s *Store) ListUnredeemedLiveAccounts(excludeAccountID int64, excludeCode, excludeOwnerEmail string) ([]AccountRecord, error) {
	rows, err := s.DB.Query("SELECT " + accountSelectCols + `
		FROM muse_accounts
		WHERE ` + unredeemedLiveSQL + ` AND ` + autoEligibleAccountSQL + `
		ORDER BY CASE COALESCE(keepalive_status, '')
			WHEN 'ok' THEN 0
			WHEN 'active' THEN 0
			WHEN 'idle' THEN 1
			WHEN '' THEN 1
			WHEN 'proxy_retry' THEN 2
			WHEN 'error' THEN 3
			WHEN 'paused' THEN 4
			WHEN 'stopped_proxy' THEN 5
			ELSE 6
		END ASC,
		COALESCE(keepalive_fail_streak, 0) ASC,
		id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := scanAccountRows(rows)
	normCode := strings.ToUpper(strings.TrimSpace(excludeCode))
	normOwnerEmail := strings.ToLower(strings.TrimSpace(excludeOwnerEmail))
	out := make([]AccountRecord, 0, len(all))
	for _, a := range all {
		if excludeAccountID > 0 && a.ID == excludeAccountID {
			continue
		}
		if normCode != "" && strings.EqualFold(strings.TrimSpace(a.OwnInviteCode), normCode) {
			continue
		}
		if normOwnerEmail != "" && strings.EqualFold(strings.TrimSpace(a.Email), normOwnerEmail) {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *Store) GetAccountByID(id int64) (*AccountRecord, error) {
	a, err := scanAccountRow(s.DB.QueryRow("SELECT "+accountSelectCols+" FROM muse_accounts WHERE id = ?", id).Scan)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListAccountsDueForKeepalive returns live accounts with keepalive enabled whose last_keepalive_at is empty or older than cooldownMin.
func (s *Store) ListAccountsDueForKeepalive(cooldownMin int, limit int) ([]AccountRecord, error) {
	if cooldownMin < 0 {
		cooldownMin = 30
	}
	if limit <= 0 {
		limit = 100
	}
	cutoff := time.Now().Add(-time.Duration(cooldownMin) * time.Minute).Format("2006-01-02 15:04:05")
	rows, err := s.DB.Query("SELECT "+accountSelectCols+`
		FROM muse_accounts
		WHERE status = 'live' AND keepalive_enabled = 1 AND ` + autoEligibleAccountSQL + `
		  AND (COALESCE(last_keepalive_at,'') = '' OR last_keepalive_at <= ?)
		ORDER BY CASE WHEN COALESCE(last_keepalive_at,'') = '' THEN 0 ELSE 1 END, last_keepalive_at ASC, id ASC
		LIMIT ?`, cutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAccountRows(rows), nil
}

// ListSessionInvalidDeadAccounts returns dead_checkpoint accounts holding mobile_session that were marked DEAD:session_invalid for original-IP iOS rescue.
func (s *Store) ListSessionInvalidDeadAccounts(limit int) ([]AccountRecord, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := s.DB.Query("SELECT "+accountSelectCols+`
		FROM muse_accounts
		WHERE status = 'dead_checkpoint'
		  AND ` + autoEligibleAccountSQL + `
		  AND LENGTH(TRIM(COALESCE(mobile_session,''))) > 0
		  AND COALESCE(status_tag,'') NOT LIKE 'DEAD:session_revoked%'
		  AND (status_tag LIKE 'DEAD:session_invalid%' OR LOWER(status_detail) LIKE '%session_invalid%')
		ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAccountRows(rows), nil
}

// CountAccounts returns total accounts matching status without loading cookie/session blobs.
func (s *Store) CountAccounts(status string) (int, error) {
	q := "SELECT COUNT(1) FROM muse_accounts"
	var args []any
	if status == "unredeemed" {
		q += " WHERE " + unredeemedLiveSQL
	} else if status != "" && status != "all" {
		q += " WHERE status = ?"
		args = append(args, status)
	}
	var cnt int
	if err := s.DB.QueryRow(q, args...).Scan(&cnt); err != nil {
		return 0, err
	}
	return cnt, nil
}

// UpdateAccountLastVMWake records the timestamp when VM wake/lease renewal last succeeded.
func (s *Store) UpdateAccountLastVMWake(id int64, ts string) error {
	if id <= 0 {
		return fmt.Errorf("invalid account id")
	}
	if strings.TrimSpace(ts) == "" {
		ts = s.nowStr()
	}
	_, err := s.DB.Exec("UPDATE muse_accounts SET last_vm_wake_at = ?, updated_at = ? WHERE id = ?", ts, s.nowStr(), id)
	return err
}

// UpdateAccountKeepalive updates per-account keepalive counters, status, fail streak, and note.
func (s *Store) UpdateAccountKeepalive(id int64, enabled bool, incCount bool, status, note string, failStreak int, touchLast bool) error {
	if id <= 0 {
		return fmt.Errorf("invalid account id")
	}
	now := s.nowStr()
	en := 0
	if enabled {
		en = 1
	}
	note = truncateRunes(note, 480)
	cntExpr := "keepalive_count"
	if incCount {
		cntExpr = "keepalive_count + 1"
	}
	lastExpr := "last_keepalive_at"
	if touchLast {
		lastExpr = "?"
	}
	args := []any{en}
	if touchLast {
		args = append(args, now)
	}
	args = append(args, strings.TrimSpace(status), note, failStreak, now, id)
	_, err := s.DB.Exec(fmt.Sprintf(`UPDATE muse_accounts SET
		keepalive_enabled = ?,
		keepalive_count = %s,
		last_keepalive_at = %s,
		keepalive_status = ?,
		keepalive_note = ?,
		keepalive_fail_streak = ?,
		updated_at = ?
		WHERE id = ?`, cntExpr, lastExpr), args...)
	s.InvalidateSummaryCache()
	return err
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// UpdateAccountSaleInfo updates sold status, sold timestamp, and remark without touching session/keepalive fields.
// When isSold transitions to true and soldAt is empty/nil (and current DB sold_at is empty), sold_at is auto-filled with nowStr().
// When isSold transitions to false and soldAt is nil, sold_at is cleared.
func (s *Store) UpdateAccountSaleInfo(id int64, isSold *bool, soldAt *string, remark *string) (*AccountRecord, error) {
	if id <= 0 {
		return nil, fmt.Errorf("invalid account id")
	}
	var curSoldInt int
	var curSoldAt, curRemark string
	if err := s.DB.QueryRow("SELECT COALESCE(is_sold,0), COALESCE(sold_at,''), COALESCE(remark,'') FROM muse_accounts WHERE id = ?", id).
		Scan(&curSoldInt, &curSoldAt, &curRemark); err != nil {
		return nil, err
	}
	now := s.nowStr()
	nextSold := curSoldInt == 1
	nextSoldAt := curSoldAt
	nextRemark := curRemark
	if isSold != nil {
		nextSold = *isSold
		if *isSold {
			if soldAt != nil {
				nextSoldAt = strings.TrimSpace(*soldAt)
				if nextSoldAt == "" {
					nextSoldAt = now
				}
			} else if strings.TrimSpace(nextSoldAt) == "" {
				nextSoldAt = now
			}
		} else {
			if soldAt != nil {
				nextSoldAt = strings.TrimSpace(*soldAt)
			} else {
				nextSoldAt = ""
			}
		}
	} else if soldAt != nil {
		nextSoldAt = strings.TrimSpace(*soldAt)
	}
	if remark != nil {
		nextRemark = truncateRunes(strings.TrimSpace(*remark), 500)
	}
	if isSold != nil && *isSold && curSoldInt == 0 {
		// Switching an account to sold immediately stops auto-keepalive (manual operations still allowed).
		if _, err := s.DB.Exec(`UPDATE muse_accounts
			SET is_sold = 1, sold_at = ?, remark = ?, keepalive_enabled = 0,
			    keepalive_status = CASE WHEN COALESCE(keepalive_status,'') = 'stopped_dead' THEN 'stopped_dead' ELSE 'paused' END,
			    keepalive_note = CASE WHEN COALESCE(keepalive_status,'') = 'stopped_dead' THEN keepalive_note ELSE '账号已售出，已自动停止保活' END,
			    updated_at = ?
			WHERE id = ?`, nextSoldAt, nextRemark, now, id); err != nil {
			return nil, err
		}
	} else {
		if _, err := s.DB.Exec("UPDATE muse_accounts SET is_sold = ?, sold_at = ?, remark = ?, updated_at = ? WHERE id = ?",
			boolToInt(nextSold), nextSoldAt, nextRemark, now, id); err != nil {
			return nil, err
		}
	}
	s.InvalidateSummaryCache()
	return s.GetAccountByID(id)
}

// CountLiveAccountsByIP returns the number of live accounts currently pinned to each exit IP (effective original IP).
func (s *Store) CountLiveAccountsByIP() map[string]int {
	out := map[string]int{}
	rows, err := s.DB.Query(`SELECT COALESCE(NULLIF(activation_ip,''), register_ip) AS ip, COUNT(1)
		FROM muse_accounts
		WHERE status = 'live' AND COALESCE(NULLIF(activation_ip,''), register_ip) <> ''
		GROUP BY ip`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		var cnt int
		if rows.Scan(&ip, &cnt) == nil {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				out[ip] = cnt
			}
		}
	}
	return out
}

// UpdateAccountOriginalProxyWithCountry manually reassigns an account's pinned original proxy/IP and country code.
func (s *Store) UpdateAccountOriginalProxyWithCountry(id int64, proxyURI, exitIP, countryCode string) error {
	if id <= 0 {
		return fmt.Errorf("invalid account id")
	}
	now := s.nowStr()
	proxyURI = strings.TrimSpace(proxyURI)
	exitIP = strings.TrimSpace(exitIP)
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if cc == "" && exitIP != "" {
		cc = s.LookupCachedIPCountry(exitIP)
	}
	var oldRegProxy, oldRegIP, oldActProxy, oldActIP string
	_ = s.DB.QueryRow(`SELECT COALESCE(register_proxy,''), COALESCE(register_ip,''), COALESCE(activation_proxy,''), COALESCE(activation_ip,'') FROM muse_accounts WHERE id = ?`, id).
		Scan(&oldRegProxy, &oldRegIP, &oldActProxy, &oldActIP)
	oldRegProxy = strings.TrimSpace(oldRegProxy)
	oldRegIP = strings.TrimSpace(oldRegIP)
	oldActProxy = strings.TrimSpace(oldActProxy)
	oldActIP = strings.TrimSpace(oldActIP)
	updateReg := oldRegProxy == "" || oldRegProxy == oldActProxy || oldRegIP == "" || (oldActIP != "" && strings.EqualFold(oldRegIP, oldActIP))
	if updateReg {
		_, err := s.DB.Exec(`UPDATE muse_accounts SET
			activation_proxy = ?,
			activation_ip = CASE WHEN ? <> '' THEN ? ELSE activation_ip END,
			activation_country = CASE WHEN ? <> '' THEN ? ELSE activation_country END,
			register_proxy = ?,
			register_ip = CASE WHEN ? <> '' THEN ? ELSE register_ip END,
			register_country = CASE WHEN ? <> '' THEN ? ELSE register_country END,
			keepalive_fail_streak = 0,
			updated_at = ?
			WHERE id = ?`,
			proxyURI, exitIP, exitIP, cc, cc, proxyURI, exitIP, exitIP, cc, cc, now, id,
		)
		s.InvalidateSummaryCache()
		return err
	}
	_, err := s.DB.Exec(`UPDATE muse_accounts SET
		activation_proxy = ?,
		activation_ip = CASE WHEN ? <> '' THEN ? ELSE activation_ip END,
		activation_country = CASE WHEN ? <> '' THEN ? ELSE activation_country END,
		keepalive_fail_streak = 0,
		updated_at = ?
		WHERE id = ?`,
		proxyURI, exitIP, exitIP, cc, cc, now, id,
	)
	s.InvalidateSummaryCache()
	return err
}

// UpdateAccountOriginalProxy manually reassigns an account's pinned original proxy/IP (used when an operator swaps a dead original proxy and resumes keepalive).
func (s *Store) UpdateAccountOriginalProxy(id int64, proxyURI, exitIP string) error {
	return s.UpdateAccountOriginalProxyWithCountry(id, proxyURI, exitIP, "")
}

// UpdateAccountDeviceInfo persists the locked DeviceProfile JSON for an account.
func (s *Store) UpdateAccountDeviceInfo(id int64, deviceInfoJSON string) error {
	if id <= 0 || strings.TrimSpace(deviceInfoJSON) == "" {
		return nil
	}
	_, err := s.DB.Exec("UPDATE muse_accounts SET device_info_json = ?, updated_at = ? WHERE id = ?",
		deviceInfoJSON, s.nowStr(), id)
	return err
}

func (s *Store) DeleteAccount(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id > 0 {
		s.cleanupPeerLinksForDeletedLocked([]int64{id})
	}
	_, err := s.DB.Exec("DELETE FROM muse_accounts WHERE id = ?", id)
	s.InvalidateSummaryCache()
	return err
}

func (s *Store) BatchDeleteAccounts(ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	cleanIDs := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			cleanIDs = append(cleanIDs, id)
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}
	}
	if len(placeholders) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupPeerLinksForDeletedLocked(cleanIDs)
	res, err := s.DB.Exec("DELETE FROM muse_accounts WHERE id IN ("+strings.Join(placeholders, ",")+")", args...)
	if err != nil {
		return 0, err
	}
	s.InvalidateSummaryCache()
	n, _ := res.RowsAffected()
	return n, nil
}

// ListAccountsPaged returns lightweight paginated accounts without fetching multi-KB cookies/mobile_session blobs.
func (s *Store) ListAccountsPaged(status, query string, page, pageSize int) ([]AccountListItem, int, error) {
	items, total, _, err := s.ListAccountsPagedFiltered(status, query, "", "", page, pageSize)
	return items, total, err
}

// ListAccountsPagedFiltered returns filtered & page-clamped paginated accounts along with total count and clamped page number.
func (s *Store) ListAccountsPagedFiltered(status, query, country, kaStatus string, page, pageSize int) ([]AccountListItem, int, int, error) {
	return s.ListAccountsPagedFilteredEx(AccountFilterOptions{
		Status:   status,
		Query:    query,
		Country:  country,
		KAStatus: kaStatus,
		Page:     page,
		PageSize: pageSize,
	})
}

// CountAccountsSummary returns single-pass aggregate counts for account subtabs and quick filters.
func (s *Store) CountAccountsSummary() AccountFilterCounts {
	var c AccountFilterCounts
	q := fmt.Sprintf(`SELECT
		COUNT(1),
		SUM(CASE WHEN status = 'live' THEN 1 ELSE 0 END),
		SUM(CASE WHEN %s THEN 1 ELSE 0 END),
		SUM(CASE WHEN status = 'waitlist' THEN 1 ELSE 0 END),
		SUM(CASE WHEN status = 'pending_activation' THEN 1 ELSE 0 END),
		SUM(CASE WHEN status = 'dead_checkpoint' THEN 1 ELSE 0 END),
		SUM(CASE WHEN status = 'dead_age_verification' THEN 1 ELSE 0 END),
		SUM(CASE WHEN COALESCE(keepalive_status,'') = 'stopped_proxy' THEN 1 ELSE 0 END),
		SUM(CASE WHEN %s THEN 1 ELSE 0 END),
		SUM(CASE WHEN %s THEN 1 ELSE 0 END),
		SUM(CASE WHEN NOT %s AND NOT %s THEN 1 ELSE 0 END),
		SUM(CASE WHEN %s THEN 1 ELSE 0 END),
		SUM(CASE WHEN %s THEN 1 ELSE 0 END),
		SUM(CASE WHEN %s AND %s < %s THEN 1 ELSE 0 END),
		SUM(CASE WHEN %s AND %s >= %s THEN 1 ELSE 0 END),
		SUM(CASE WHEN COALESCE(is_sold,0) = 1 THEN 1 ELSE 0 END),
		SUM(CASE WHEN COALESCE(is_sold,0) = 0 THEN 1 ELSE 0 END),
		SUM(CASE WHEN COALESCE(peer_connected,0) = 1 AND COALESCE(peer_role,'') <> 'controller' THEN 1 ELSE 0 END),
		SUM(CASE WHEN COALESCE(peer_role,'') = 'controller' THEN 1 ELSE 0 END),
		SUM(CASE WHEN COALESCE(peer_connected,0) = 0 AND COALESCE(peer_role,'') <> 'controller' THEN 1 ELSE 0 END)
		FROM muse_accounts`,
		unredeemedLiveSQL,
		iosOnlyAccountSQL,
		winOnlyAccountSQL,
		winAccountSQL, androidAccountSQL,
		winAccountSQL,
		androidAccountSQL,
		hasOwnInviteSQL, ownInviteUsedExpr, ownInviteMaxExpr,
		hasOwnInviteSQL, ownInviteUsedExpr, ownInviteMaxExpr,
	)
	var live, unred, wl, pa, dc, da, sp, ios, winOnly, iosTot, winTot, andTot, invInc, invDone, sold, unsold, peerConn, peerCtrl, peerUnconn sql.NullInt64
	if err := s.DB.QueryRow(q).Scan(&c.All, &live, &unred, &wl, &pa, &dc, &da, &sp, &ios, &winOnly, &iosTot, &winTot, &andTot, &invInc, &invDone, &sold, &unsold, &peerConn, &peerCtrl, &peerUnconn); err == nil {
		c.Live = int(live.Int64)
		c.Unredeemed = int(unred.Int64)
		c.Waitlist = int(wl.Int64)
		c.PendingActivation = int(pa.Int64)
		c.DeadCheckpoint = int(dc.Int64)
		c.DeadAgeVerification = int(da.Int64)
		c.StoppedProxy = int(sp.Int64)
		c.IOSOnly = int(ios.Int64)
		c.WinOnly = int(winOnly.Int64)
		c.IOSTotal = int(iosTot.Int64)
		c.WinTotal = int(winTot.Int64)
		c.AndroidTotal = int(andTot.Int64)
		c.OwnInviteIncomplete = int(invInc.Int64)
		c.OwnInviteDone = int(invDone.Int64)
		c.Sold = int(sold.Int64)
		c.Unsold = int(unsold.Int64)
		c.PeerConnected = int(peerConn.Int64)
		c.PeerController = int(peerCtrl.Int64)
		c.PeerUnconnected = int(peerUnconn.Int64)
	}
	return c
}

// ListAccountsPagedFilteredEx returns filtered & page-clamped paginated accounts (default 10/page)
// with batched own-invite progress lookups (default max 3 uses when not yet in muse_invite_codes).
func (s *Store) ListAccountsPagedFilteredEx(opts AccountFilterOptions) ([]AccountListItem, int, int, error) {
	page := opts.Page
	pageSize := opts.PageSize
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	if pageSize > 500 {
		pageSize = 500
	}
	whereParts := []string{"1=1"}
	var args []any
	st := strings.TrimSpace(opts.Status)
	if st == "unredeemed" {
		whereParts = append(whereParts, unredeemedLiveSQL)
	} else if st != "" && st != "all" {
		whereParts = append(whereParts, "status = ?")
		args = append(args, st)
	}
	if c := strings.ToUpper(strings.TrimSpace(opts.Country)); c != "" && c != "ALL" {
		if c == "EMPTY" || c == "-" {
			whereParts = append(whereParts, "(COALESCE(register_country,'') = '' AND COALESCE(activation_country,'') = '')")
		} else {
			whereParts = append(whereParts, "(UPPER(COALESCE(register_country,'')) = ? OR UPPER(COALESCE(activation_country,'')) = ?)")
			args = append(args, c, c)
		}
	}
	switch strings.ToLower(strings.TrimSpace(opts.KAStatus)) {
	case "", "all":
	case "ok_active":
		whereParts = append(whereParts, "COALESCE(keepalive_enabled,0) = 1 AND COALESCE(keepalive_status,'') IN ('ok','active','idle','')")
	case "stopped_proxy":
		whereParts = append(whereParts, "COALESCE(keepalive_status,'') = 'stopped_proxy'")
	case "proxy_retry":
		whereParts = append(whereParts, "COALESCE(keepalive_status,'') = 'proxy_retry'")
	case "stopped_dead":
		whereParts = append(whereParts, "COALESCE(keepalive_status,'') = 'stopped_dead'")
	case "error":
		whereParts = append(whereParts, "COALESCE(keepalive_status,'') = 'error'")
	case "paused":
		whereParts = append(whereParts, "(COALESCE(keepalive_status,'') = 'paused' OR (status = 'live' AND COALESCE(keepalive_enabled,0) = 0 AND COALESCE(keepalive_status,'') NOT IN ('stopped_proxy','stopped_dead')))")
	}
	if opts.IOSOnly {
		whereParts = append(whereParts, iosOnlyAccountSQL)
	}
	if opts.WinOnly {
		whereParts = append(whereParts, winOnlyAccountSQL)
	}
	switch strings.ToLower(strings.TrimSpace(opts.Platform)) {
	case "", "all":
	case "windows", "win":
		whereParts = append(whereParts, winAccountSQL)
	case "android":
		whereParts = append(whereParts, androidAccountSQL)
	case "ios":
		whereParts = append(whereParts, "(NOT "+winAccountSQL+" AND NOT "+androidAccountSQL+")")
	}
	switch strings.ToLower(strings.TrimSpace(opts.OwnInviteState)) {
	case "", "all":
	case "none":
		whereParts = append(whereParts, "TRIM(COALESCE(own_invite_code,'')) = ''")
	case "incomplete":
		whereParts = append(whereParts, fmt.Sprintf("(%s AND %s < %s)", hasOwnInviteSQL, ownInviteUsedExpr, ownInviteMaxExpr))
	case "done":
		whereParts = append(whereParts, fmt.Sprintf("(%s AND %s >= %s)", hasOwnInviteSQL, ownInviteUsedExpr, ownInviteMaxExpr))
	}
	switch strings.ToLower(strings.TrimSpace(opts.Sold)) {
	case "", "all":
	case "sold", "1", "true":
		whereParts = append(whereParts, "COALESCE(is_sold,0) = 1")
	case "unsold", "0", "false":
		whereParts = append(whereParts, "COALESCE(is_sold,0) = 0")
	}
	switch strings.ToLower(strings.TrimSpace(opts.PeerState)) {
	case "", "all":
	case "unconnected":
		whereParts = append(whereParts, "COALESCE(peer_connected,0) = 0 AND COALESCE(peer_role,'') <> 'controller'")
	case "connected":
		whereParts = append(whereParts, "COALESCE(peer_connected,0) = 1 AND COALESCE(peer_role,'') <> 'controller'")
	case "controller":
		whereParts = append(whereParts, "COALESCE(peer_role,'') = 'controller'")
	}
	qStr := strings.TrimSpace(strings.ToLower(opts.Query))
	if qStr != "" {
		like := "%" + escapeLikePattern(qStr) + "%"
		whereParts = append(whereParts, `(LOWER(email) LIKE ? ESCAPE '!' OR LOWER(COALESCE(first_name,'')) LIKE ? ESCAPE '!' OR LOWER(COALESCE(last_name,'')) LIKE ? ESCAPE '!' OR LOWER(CONCAT_WS(' ', first_name, last_name)) LIKE ? ESCAPE '!' OR LOWER(register_ip) LIKE ? ESCAPE '!' OR LOWER(activation_ip) LIKE ? ESCAPE '!' OR LOWER(COALESCE(register_country,'')) LIKE ? ESCAPE '!' OR LOWER(COALESCE(activation_country,'')) LIKE ? ESCAPE '!' OR LOWER(own_invite_code) LIKE ? ESCAPE '!' OR LOWER(redeemed_invite_code) LIKE ? ESCAPE '!' OR LOWER(COALESCE(remark,'')) LIKE ? ESCAPE '!' OR LOWER(COALESCE(peer_target_email,'')) LIKE ? ESCAPE '!' OR LOWER(COALESCE(peer_target_name,'')) LIKE ? ESCAPE '!' OR LOWER(COALESCE(peer_target_muse_id,'')) LIKE ? ESCAPE '!')`)
		args = append(args, like, like, like, like, like, like, like, like, like, like, like, like, like, like)
	}
	whereSQL := strings.Join(whereParts, " AND ")

	var total int
	if err := s.DB.QueryRow("SELECT COUNT(1) FROM muse_accounts WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, 1, err
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}

	hatchExpr := "CASE WHEN cookies LIKE '%hatch_sess=%' THEN 1 ELSE 0 END"
	oneTapExpr := "CASE WHEN cookies LIKE '%__Host-hatch_one_tap=%' THEN 1 ELSE 0 END"
	offset := (page - 1) * pageSize
	selSQL := fmt.Sprintf(`SELECT id, email, password, totp_secret, totp_url,
		LENGTH(TRIM(COALESCE(cookies, ''))), %s, %s, LENGTH(TRIM(COALESCE(mobile_session, ''))),
		first_name, last_name, date_of_birth, status, status_detail, status_tag,
		register_ip, activation_ip, COALESCE(register_country,''), COALESCE(activation_country,''),
		vm_id, redeemed_invite_code, own_invite_code, account_id_meta,
		COALESCE(device_info_json,''), COALESCE(keepalive_enabled,0), COALESCE(keepalive_count,0),
		COALESCE(last_keepalive_at,''), COALESCE(keepalive_status,''), COALESCE(keepalive_note,''), COALESCE(keepalive_fail_streak,0),
		COALESCE(is_sold,0), COALESCE(sold_at,''), COALESCE(remark,''),
		COALESCE(peer_connected,0), COALESCE(peer_role,''), COALESCE(peer_target_account_id,0),
		COALESCE(peer_target_email,''), COALESCE(peer_target_name,''), COALESCE(peer_target_muse_id,''),
		COALESCE(peer_connected_at,''), COALESCE(peer_count,0), COALESCE(peer_max_limit,100), COALESCE(peer_note,''),
		COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_accounts WHERE %s ORDER BY id DESC LIMIT ? OFFSET ?`, hatchExpr, oneTapExpr, whereSQL)
	qArgs := append(append([]any{}, args...), pageSize, offset)
	rows, err := s.DB.Query(selSQL, qArgs...)
	if err != nil {
		return nil, 0, page, err
	}
	defer rows.Close()

	out := make([]AccountListItem, 0, pageSize)
	ipSet := map[string]bool{}
	for rows.Next() {
		var a AccountListItem
		var ckLen, hasHatchInt, hasOneTapInt, msLen, kaEnInt, isSoldInt, peerConnInt int
		if err := rows.Scan(
			&a.ID, &a.Email, &a.Password, &a.TOTPSecret, &a.TOTPURL,
			&ckLen, &hasHatchInt, &hasOneTapInt, &msLen,
			&a.FirstName, &a.LastName, &a.DateOfBirth, &a.Status, &a.StatusDetail, &a.StatusTag,
			&a.RegisterIP, &a.ActivationIP, &a.RegisterCountry, &a.ActivationCountry,
			&a.VMID, &a.RedeemedInviteCode, &a.OwnInviteCode, &a.AccountIDMeta,
			&a.DeviceInfoJSON, &kaEnInt, &a.KeepaliveCount,
			&a.LastKeepaliveAt, &a.KeepaliveStatus, &a.KeepaliveNote, &a.KeepaliveFailStreak,
			&isSoldInt, &a.SoldAt, &a.Remark,
			&peerConnInt, &a.PeerRole, &a.PeerTargetAccountID,
			&a.PeerTargetEmail, &a.PeerTargetName, &a.PeerTargetMuseID,
			&a.PeerConnectedAt, &a.PeerCount, &a.PeerMaxLimit, &a.PeerNote,
			&a.CreatedAt, &a.UpdatedAt,
		); err == nil {
			a.WebCookiesLen = ckLen
			a.HasWebCookies = ckLen > 0
			a.HasHatchSess = hasHatchInt == 1
			a.HasOneTap = hasOneTapInt == 1
			a.IOSKeyLen = msLen
			a.HasIOSKey = msLen > 0
			a.KeepaliveEnabled = kaEnInt == 1
			a.IsSold = isSoldInt == 1
			a.PeerConnected = peerConnInt == 1
			if a.PeerMaxLimit <= 0 {
				a.PeerMaxLimit = DefaultPeerMaxLimit
			}
			a.DeviceSummary = SummarizeDeviceInfoJSON(a.DeviceInfoJSON)
			a.DeviceRegion, a.DeviceLang = ParseDeviceRegionAndLangJSON(a.DeviceInfoJSON)
			a.Platform = ParseDevicePlatformJSON(a.DeviceInfoJSON)
			a.RegisterCountry = strings.ToUpper(strings.TrimSpace(a.RegisterCountry))
			a.ActivationCountry = strings.ToUpper(strings.TrimSpace(a.ActivationCountry))
			if a.RegisterCountry == "" {
				if ip := strings.TrimSpace(a.RegisterIP); ip != "" {
					ipSet[ip] = true
				}
			}
			if a.ActivationCountry == "" {
				if ip := strings.TrimSpace(a.ActivationIP); ip != "" {
					ipSet[ip] = true
				}
			}
			out = append(out, a)
		}
	}
	if len(ipSet) > 0 {
		placeholders := make([]string, 0, len(ipSet))
		ipArgs := make([]any, 0, len(ipSet))
		for ip := range ipSet {
			placeholders = append(placeholders, "?")
			ipArgs = append(ipArgs, ip)
		}
		countryByIP := map[string]string{}
		if cRows, cErr := s.DB.Query("SELECT exit_ip, country_code FROM muse_proxies WHERE exit_ip IN ("+strings.Join(placeholders, ",")+") AND country_code <> '' ORDER BY updated_at ASC, id ASC", ipArgs...); cErr == nil {
			for cRows.Next() {
				var eip, cc string
				if cRows.Scan(&eip, &cc) == nil && cc != "" {
					countryByIP[strings.TrimSpace(eip)] = strings.ToUpper(strings.TrimSpace(cc))
				}
			}
			cRows.Close()
		}
		for i := range out {
			if out[i].RegisterCountry == "" {
				if rip := strings.TrimSpace(out[i].RegisterIP); rip != "" {
					out[i].RegisterCountry = countryByIP[rip]
				}
			}
			if out[i].ActivationCountry == "" {
				if aip := strings.TrimSpace(out[i].ActivationIP); aip != "" {
					out[i].ActivationCountry = countryByIP[aip]
				}
			}
		}
	}
	// Batch-enrich own invite code usage (default max 3 uses when not yet in muse_invite_codes)
	ownSet := map[string]bool{}
	for i := range out {
		code := strings.ToUpper(strings.TrimSpace(out[i].OwnInviteCode))
		if code != "" {
			ownSet[code] = true
		}
	}
	if len(ownSet) > 0 {
		ph := make([]string, 0, len(ownSet))
		cArgs := make([]any, 0, len(ownSet))
		for code := range ownSet {
			ph = append(ph, "?")
			cArgs = append(cArgs, code)
		}
		type invInfo struct {
			id   int64
			used int
			max  int
		}
		invByCode := map[string]invInfo{}
		if rows, qErr := s.DB.Query("SELECT id, code, used_count, max_uses FROM muse_invite_codes WHERE code IN ("+strings.Join(ph, ",")+")", cArgs...); qErr == nil {
			for rows.Next() {
				var code string
				var info invInfo
				if rows.Scan(&info.id, &code, &info.used, &info.max) == nil {
					if info.max <= 0 {
						info.max = DefaultOwnInviteMaxUses
					}
					invByCode[strings.ToUpper(strings.TrimSpace(code))] = info
				}
			}
			rows.Close()
		}
		missing := make([]any, 0)
		missingPH := make([]string, 0)
		for code := range ownSet {
			if _, ok := invByCode[code]; !ok {
				missing = append(missing, code)
				missingPH = append(missingPH, "?")
			}
		}
		redeemedCnt := map[string]int{}
		if len(missing) > 0 {
			if rows, qErr := s.DB.Query("SELECT UPPER(TRIM(redeemed_invite_code)), COUNT(1) FROM muse_accounts WHERE redeemed_invite_code IN ("+strings.Join(missingPH, ",")+") GROUP BY UPPER(TRIM(redeemed_invite_code))", missing...); qErr == nil {
				for rows.Next() {
					var code string
					var cnt int
					if rows.Scan(&code, &cnt) == nil {
						redeemedCnt[strings.ToUpper(strings.TrimSpace(code))] = cnt
					}
				}
				rows.Close()
			}
		}
		for i := range out {
			code := strings.ToUpper(strings.TrimSpace(out[i].OwnInviteCode))
			if code == "" {
				continue
			}
			if info, ok := invByCode[code]; ok {
				out[i].OwnInviteID = info.id
				out[i].OwnInviteUsed = info.used
				out[i].OwnInviteMax = info.max
				out[i].OwnInviteInPool = true
				out[i].OwnInviteDone = info.used >= info.max
			} else {
				cnt := redeemedCnt[code]
				out[i].OwnInviteUsed = cnt
				out[i].OwnInviteMax = DefaultOwnInviteMaxUses
				out[i].OwnInviteInPool = false
				out[i].OwnInviteDone = cnt >= DefaultOwnInviteMaxUses
			}
		}
	}
	return out, total, page, nil
}

// KeepaliveSummary returns counts of live accounts and their keepalive state distribution.
func (s *Store) KeepaliveSummary() map[string]int {
	res := map[string]int{
		"live_total":     0,
		"enabled_total":  0,
		"enabled":        0,
		"total_runs":     0,
		"active":         0,
		"ok":             0,
		"stopped_proxy":  0,
		"stopped_dead":   0,
		"error":          0,
		"with_device":        0,
		"rescue_pending":     0,
		"missing_hatch_sess": 0,
	}
	var liveTotal, enabledTotal, totalRuns, withDevice, rescuePending, stoppedDead, missingHatchSess int
	_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_accounts WHERE status = 'live'").Scan(&liveTotal)
	_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_accounts WHERE status = 'live' AND keepalive_enabled = 1 AND " + autoEligibleAccountSQL).Scan(&enabledTotal)
	_ = s.DB.QueryRow("SELECT COALESCE(SUM(keepalive_count), 0) FROM muse_accounts").Scan(&totalRuns)
	_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_accounts WHERE LENGTH(TRIM(COALESCE(device_info_json,''))) > 0").Scan(&withDevice)
	_ = s.DB.QueryRow(`SELECT COUNT(1) FROM muse_accounts
		WHERE status = 'dead_checkpoint'
		  AND ` + autoEligibleAccountSQL + `
		  AND LENGTH(TRIM(COALESCE(mobile_session,''))) > 0
		  AND COALESCE(status_tag,'') NOT LIKE 'DEAD:session_revoked%'
		  AND (status_tag LIKE 'DEAD:session_invalid%' OR LOWER(status_detail) LIKE '%session_invalid%')`).Scan(&rescuePending)
	_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_accounts WHERE keepalive_status = 'stopped_dead'").Scan(&stoppedDead)
	_ = s.DB.QueryRow(`SELECT COUNT(1) FROM muse_accounts
		WHERE status = 'live'
		  AND ` + autoEligibleAccountSQL + `
		  AND LENGTH(TRIM(COALESCE(mobile_session,''))) > 0
		  AND COALESCE(cookies,'') NOT LIKE '%hatch_sess=%'`).Scan(&missingHatchSess)
	res["live_total"] = liveTotal
	res["enabled_total"] = enabledTotal
	res["enabled"] = enabledTotal
	res["total_runs"] = totalRuns
	res["with_device"] = withDevice
	res["rescue_pending"] = rescuePending
	res["missing_hatch_sess"] = missingHatchSess
	if rows, err := s.DB.Query("SELECT COALESCE(keepalive_status,''), COUNT(1) FROM muse_accounts WHERE status = 'live' AND " + autoEligibleAccountSQL + " GROUP BY COALESCE(keepalive_status,'')"); err == nil {
		for rows.Next() {
			var k string
			var c int
			if rows.Scan(&k, &c) == nil && k != "" {
				res[k] = c
			}
		}
		rows.Close()
	}
	res["stopped_dead"] = stoppedDead
	return res
}

// ListProxiesPaged returns paginated/filtered proxies for fast UI loading.
func (s *Store) ListProxiesPaged(tier, query, protocol string, page, pageSize int) ([]ProxyRecord, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 500 {
		pageSize = 500
	}
	whereParts := []string{"1=1"}
	var args []any
	orderSQL := "id DESC"
	switch tier {
	case "", "all":
	case TierRegSuccess:
		whereParts = append(whereParts, "reg_success_count > 0")
		orderSQL = "reg_success_count DESC, waitlist_success_count DESC, id DESC"
	default:
		whereParts = append(whereParts, "tier = ?")
		args = append(args, tier)
	}
	if p := strings.TrimSpace(strings.ToLower(protocol)); p != "" && p != "all" {
		switch p {
		case "http":
			whereParts = append(whereParts, "LOWER(protocol) IN ('http', 'https')")
		case "socks5":
			whereParts = append(whereParts, "LOWER(protocol) IN ('socks5', 'socks5h')")
		default:
			whereParts = append(whereParts, "LOWER(protocol) = ?")
			args = append(args, p)
		}
	}
	if qStr := strings.TrimSpace(strings.ToLower(query)); qStr != "" {
		like := "%" + escapeLikePattern(qStr) + "%"
		whereParts = append(whereParts, "(LOWER(exit_ip) LIKE ? ESCAPE '!' OR LOWER(country_code) LIKE ? ESCAPE '!' OR LOWER(isp) LIKE ? ESCAPE '!' OR LOWER(uri) LIKE ? ESCAPE '!' OR LOWER(remark) LIKE ? ESCAPE '!' OR LOWER(last_error) LIKE ? ESCAPE '!')")
		args = append(args, like, like, like, like, like, like)
	}
	whereSQL := strings.Join(whereParts, " AND ")
	var total int
	if err := s.DB.QueryRow("SELECT COUNT(1) FROM muse_proxies WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	offset := (page - 1) * pageSize
	q := "SELECT " + proxySelectCols + " FROM muse_proxies WHERE " + whereSQL + " ORDER BY " + orderSQL + " LIMIT ? OFFSET ?"
	qArgs := append(append([]any{}, args...), pageSize, offset)
	rows, err := s.DB.Query(q, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	return scanProxyRows(rows), total, nil
}

func (s *Store) AccountExists(email string) bool {
	var c int
	_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_accounts WHERE email = ?", strings.TrimSpace(strings.ToLower(email))).Scan(&c)
	return c > 0
}

// ---------- Invite Codes (Max 30 Uses + Strict Owner Account Binding) ----------

func (s *Store) AddInviteCode(code, source string, ownerAccountID int64, ownerEmail string, maxUses int, note string) error {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return fmt.Errorf("邀请码为空")
	}
	if source == "" {
		source = "manual"
	}
	if source == "auto" && (ownerAccountID <= 0 || strings.TrimSpace(ownerEmail) == "") {
		return fmt.Errorf("自动添加邀请码必须绑定对应的已注册活号 (owner_account_id & owner_email)")
	}
	if maxUses <= 0 {
		maxUses = 30
	}
	now := s.nowStr()
	if s.Driver == "mysql" {
		_, err := s.DB.Exec(`INSERT INTO muse_invite_codes (code, source, owner_account_id, owner_email, max_uses, used_count, status, note, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 0, 'active', ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				owner_account_id = CASE WHEN owner_account_id = 0 THEN VALUES(owner_account_id) ELSE owner_account_id END,
				owner_email = CASE WHEN owner_email = '' THEN VALUES(owner_email) ELSE owner_email END,
				updated_at = VALUES(updated_at)`,
			code, source, ownerAccountID, strings.TrimSpace(ownerEmail), maxUses, note, now, now,
		)
		return err
	}
	_, err := s.DB.Exec(`INSERT INTO muse_invite_codes (code, source, owner_account_id, owner_email, max_uses, used_count, status, note, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 0, 'active', ?, ?, ?)
		ON CONFLICT(code) DO UPDATE SET
			owner_account_id = CASE WHEN owner_account_id = 0 THEN excluded.owner_account_id ELSE owner_account_id END,
			owner_email = CASE WHEN owner_email = '' THEN excluded.owner_email ELSE owner_email END,
			updated_at = excluded.updated_at`,
		code, source, ownerAccountID, strings.TrimSpace(ownerEmail), maxUses, note, now, now,
	)
	return err
}

func (s *Store) ListInviteCodes() ([]InviteCodeRecord, error) {
	rows, err := s.DB.Query(`SELECT id, code, source, owner_account_id, owner_email, max_uses, used_count, status, note, COALESCE(license_key,''), COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_invite_codes ORDER BY CASE WHEN status='active' THEN 0 ELSE 1 END, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InviteCodeRecord{}
	for rows.Next() {
		var r InviteCodeRecord
		if rows.Scan(&r.ID, &r.Code, &r.Source, &r.OwnerAccountID, &r.OwnerEmail, &r.MaxUses, &r.UsedCount, &r.Status, &r.Note, &r.LicenseKey, &r.CreatedAt, &r.UpdatedAt) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Store) PickActiveInviteCode() (*InviteCodeRecord, error) {
	return s.PickActiveInviteCodeExcluding(0, "", "")
}

// PickActiveInviteCodeExcluding picks the oldest active invite code with remaining quota,
// optionally skipping codes owned by the caller account.
func (s *Store) PickActiveInviteCodeExcluding(ownerAccountID int64, ownerEmail, ownCode string) (*InviteCodeRecord, error) {
	q := `SELECT id, code, source, owner_account_id, owner_email, max_uses, used_count, status, note, COALESCE(license_key,''), COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_invite_codes WHERE status = 'active' AND used_count < max_uses`
	var args []any
	if ownerAccountID > 0 {
		q += " AND owner_account_id <> ?"
		args = append(args, ownerAccountID)
	}
	if em := strings.ToLower(strings.TrimSpace(ownerEmail)); em != "" {
		q += " AND LOWER(TRIM(owner_email)) <> ?"
		args = append(args, em)
	}
	if oc := strings.ToUpper(strings.TrimSpace(ownCode)); oc != "" {
		q += " AND UPPER(TRIM(code)) <> ?"
		args = append(args, oc)
	}
	q += " ORDER BY id ASC LIMIT 1"
	var r InviteCodeRecord
	err := s.DB.QueryRow(q, args...).Scan(
		&r.ID, &r.Code, &r.Source, &r.OwnerAccountID, &r.OwnerEmail, &r.MaxUses, &r.UsedCount, &r.Status, &r.Note, &r.LicenseKey, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func scanInviteCodeRow(row *sql.Row) (*InviteCodeRecord, error) {
	var r InviteCodeRecord
	err := row.Scan(
		&r.ID, &r.Code, &r.Source, &r.OwnerAccountID, &r.OwnerEmail, &r.MaxUses, &r.UsedCount, &r.Status, &r.Note, &r.LicenseKey, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// GetInviteCodeByID looks up a single invite code record by primary key ID.
func (s *Store) GetInviteCodeByID(id int64) (*InviteCodeRecord, error) {
	if id <= 0 {
		return nil, fmt.Errorf("邀请码 ID 无效")
	}
	return scanInviteCodeRow(s.DB.QueryRow(`SELECT id, code, source, owner_account_id, owner_email, max_uses, used_count, status, note, COALESCE(license_key,''), COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_invite_codes WHERE id = ? LIMIT 1`, id))
}

// GetInviteCodeByCode looks up a single invite code record by normalized code string.
func (s *Store) GetInviteCodeByCode(code string) (*InviteCodeRecord, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return nil, fmt.Errorf("邀请码为空")
	}
	return scanInviteCodeRow(s.DB.QueryRow(`SELECT id, code, source, owner_account_id, owner_email, max_uses, used_count, status, note, COALESCE(license_key,''), COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_invite_codes WHERE code = ? LIMIT 1`, code))
}

// RecordInviteRedemption atomically increments used_count, auto-exhausts at max_uses (30),
// syncs commercial license key quota deduction, and writes an audit log.
func (s *Store) RecordInviteRedemption(codeID int64, code string, redeemedAccountID int64, redeemedEmail, result, detail string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowStr()
	normCode := strings.ToUpper(strings.TrimSpace(code))
	detail = truncateRunes(detail, 500)

	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if codeID <= 0 && normCode != "" {
		_ = tx.QueryRow("SELECT id FROM muse_invite_codes WHERE code = ? LIMIT 1", normCode).Scan(&codeID)
	}
	if codeID > 0 {
		if result == "ok" || result == "redeemed" || result == "pending" {
			if redeemedAccountID > 0 {
				var dupCnt int
				_ = tx.QueryRow(`SELECT COUNT(1) FROM muse_invite_logs WHERE invite_code_id = ? AND redeemed_account_id = ? AND result IN ('ok', 'redeemed', 'pending')`, codeID, redeemedAccountID).Scan(&dupCnt)
				if dupCnt > 0 {
					if _, err := tx.Exec(`INSERT INTO muse_invite_logs (invite_code_id, invite_code, redeemed_account_id, redeemed_email, result, detail, created_at)
						VALUES (?, ?, ?, ?, ?, ?, ?)`,
						codeID, normCode, redeemedAccountID, redeemedEmail, "duplicate_blocked", "该账号已兑换/占用过此邀请码，拦截重复扣次", now,
					); err != nil {
						return err
					}
					return tx.Commit()
				}
			}
			// Meta consumes a code slot even when returning redemption_status=pending (waitlist_status=limited).
			// Increment used_count and auto-exhaust so local quota matches Meta, while only deducting license keys on confirmed ok/redeemed.
			// Evaluate status before incrementing used_count so MySQL (left-to-right SET) matches SQLite semantics.
			res, uErr := tx.Exec(`UPDATE muse_invite_codes
				SET status = CASE WHEN used_count + 1 >= max_uses THEN 'exhausted' ELSE status END,
				    used_count = used_count + 1,
				    updated_at = ?
				WHERE id = ? AND used_count < max_uses`, now, codeID)
			if uErr != nil {
				return uErr
			}
			if result != "pending" {
				if aff, _ := res.RowsAffected(); aff > 0 {
					if err := s.deductLicenseKeyTx(tx, codeID, normCode, redeemedAccountID, redeemedEmail, now); err != nil {
						return err
					}
				}
			}
		} else if result == "used_up" {
			if _, err := tx.Exec("UPDATE muse_invite_codes SET status = 'exhausted', updated_at = ? WHERE id = ?", now, codeID); err != nil {
				return err
			}
		} else if result == "invalid" {
			if _, err := tx.Exec("UPDATE muse_invite_codes SET status = 'invalid', updated_at = ? WHERE id = ?", now, codeID); err != nil {
				return err
			}
		}
	} else if (result == "ok" || result == "redeemed") && normCode != "" {
		if err := s.deductLicenseKeyTx(tx, 0, normCode, redeemedAccountID, redeemedEmail, now); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO muse_invite_logs (invite_code_id, invite_code, redeemed_account_id, redeemed_email, result, detail, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		codeID, normCode, redeemedAccountID, redeemedEmail, result, detail, now,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.InvalidateSummaryCache()
	return nil
}

func (s *Store) deductLicenseKeyTx(tx *sql.Tx, codeID int64, normCode string, redeemedAccountID int64, redeemedEmail, now string) error {
	var invKey string
	if codeID > 0 {
		_ = tx.QueryRow("SELECT COALESCE(license_key,'') FROM muse_invite_codes WHERE id = ? LIMIT 1", codeID).Scan(&invKey)
	}
	invKey = strings.ToUpper(strings.TrimSpace(invKey))
	var keyID int64
	var keyStr string
	var maxUses, usedCount int
	var err error
	if invKey != "" {
		err = tx.QueryRow(`SELECT id, license_key, max_uses, used_count FROM muse_license_keys
			WHERE license_key = ? AND status = 'active' AND used_count < max_uses LIMIT 1`, invKey).Scan(&keyID, &keyStr, &maxUses, &usedCount)
	} else if normCode != "" {
		err = tx.QueryRow(`SELECT id, license_key, max_uses, used_count FROM muse_license_keys
			WHERE bound_invite_code = ? AND status = 'active' AND used_count < max_uses ORDER BY id ASC LIMIT 1`, normCode).Scan(&keyID, &keyStr, &maxUses, &usedCount)
	}
	if err != nil || keyID <= 0 {
		return nil
	}
	res, err := tx.Exec(`UPDATE muse_license_keys
		SET status = CASE WHEN used_count + 1 >= max_uses THEN 'exhausted' ELSE status END,
		    used_count = used_count + 1,
		    updated_at = ?
		WHERE id = ? AND status = 'active' AND used_count < max_uses`, now, keyID)
	if err != nil {
		return err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil
	}
	remAfter := maxUses - (usedCount + 1)
	if remAfter < 0 {
		remAfter = 0
	}
	_, err = tx.Exec(`INSERT INTO muse_license_key_logs
		(license_key_id, license_key, invite_code, redeemed_account_id, redeemed_email, delta, remaining_after, result, detail, created_at)
		VALUES (?, ?, ?, ?, ?, -1, ?, 'ok', ?, ?)`,
		keyID, keyStr, normCode, redeemedAccountID, strings.TrimSpace(redeemedEmail), remAfter, "兑换成功自动扣减 1 次", now,
	)
	return err
}

func (s *Store) UpdateInviteCode(id int64, status string, maxUses int, usedCount *int, note string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.GetInviteCodeByID(id)
	if err != nil {
		return err
	}
	finalStatus := strings.TrimSpace(status)
	if finalStatus == "" {
		finalStatus = cur.Status
	}
	finalMax := maxUses
	if finalMax <= 0 {
		finalMax = cur.MaxUses
	}
	if finalMax <= 0 {
		finalMax = 30
	}
	finalUsed := cur.UsedCount
	if usedCount != nil {
		finalUsed = *usedCount
		if finalUsed < 0 {
			finalUsed = 0
		}
	}
	finalNote := note
	if finalNote == "" {
		finalNote = cur.Note
	}
	if finalUsed >= finalMax && finalStatus == "active" {
		finalStatus = "exhausted"
	} else if finalUsed < finalMax && finalStatus == "exhausted" {
		finalStatus = "active"
	}
	now := s.nowStr()
	if usedCount != nil {
		_, err = s.DB.Exec("UPDATE muse_invite_codes SET status = ?, max_uses = ?, used_count = ?, note = ?, updated_at = ? WHERE id = ?",
			finalStatus, finalMax, finalUsed, truncateRunes(finalNote, 250), now, id)
	} else {
		_, err = s.DB.Exec(`UPDATE muse_invite_codes
			SET status = CASE WHEN used_count >= ? AND ? = 'active' THEN 'exhausted' WHEN used_count < ? AND ? = 'exhausted' THEN 'active' ELSE ? END,
			    max_uses = ?,
			    note = ?,
			    updated_at = ?
			WHERE id = ?`,
			finalMax, finalStatus, finalMax, finalStatus, finalStatus, finalMax, truncateRunes(finalNote, 250), now, id)
	}
	s.InvalidateSummaryCache()
	return err
}

func (s *Store) DeleteInviteCode(id int64) error {
	_, err := s.DB.Exec("DELETE FROM muse_invite_codes WHERE id = ?", id)
	return err
}

func (s *Store) ListInviteLogs(limit int) ([]InviteLogRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.DB.Query(`SELECT id, invite_code_id, invite_code, redeemed_account_id, redeemed_email, result, detail, COALESCE(created_at,'')
		FROM muse_invite_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InviteLogRecord{}
	for rows.Next() {
		var l InviteLogRecord
		if rows.Scan(&l.ID, &l.InviteCodeID, &l.InviteCode, &l.RedeemedAccountID, &l.RedeemedEmail, &l.Result, &l.Detail, &l.CreatedAt) == nil {
			out = append(out, l)
		}
	}
	return out, nil
}

// ClearInviteLogs removes all invite redemption audit log entries without altering invite used_count or account state.
func (s *Store) ClearInviteLogs() (int64, error) {
	res, err := s.DB.Exec("DELETE FROM muse_invite_logs")
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ---------- Commercial License Keys (Max 30 Uses + Invite Pool Binding) ----------

const licenseKeyAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func randomLicenseSegment(length int) (string, error) {
	b := make([]byte, length)
	max := big.NewInt(int64(len(licenseKeyAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = licenseKeyAlphabet[n.Int64()]
	}
	return string(b), nil
}

func (s *Store) GenerateLicenseKeys(count, maxUses int, prefix, note string) ([]LicenseKeyRecord, error) {
	if count <= 0 {
		count = 1
	}
	if count > 200 {
		count = 200
	}
	if maxUses <= 0 || maxUses > 30 {
		maxUses = 30
	}
	pfx := strings.ToUpper(strings.TrimSpace(prefix))
	if pfx == "" {
		pfx = "MUSE"
	}
	if !validKeyPrefixRe.MatchString(pfx) {
		return nil, fmt.Errorf("商业 Key 前缀仅限 1-16 位字母/数字/下划线/短横线")
	}
	note = truncateRunes(strings.TrimSpace(note), 250)
	now := s.nowStr()
	created := make([]LicenseKeyRecord, 0, count)
	maxAttempts := count * 5

	for attempts := 0; len(created) < count && attempts < maxAttempts; attempts++ {
		s1, err := randomLicenseSegment(4)
		if err != nil {
			return created, err
		}
		s2, err := randomLicenseSegment(4)
		if err != nil {
			return created, err
		}
		s3, err := randomLicenseSegment(4)
		if err != nil {
			return created, err
		}
		keyStr := fmt.Sprintf("%s-%s-%s-%s", pfx, s1, s2, s3)
		res, err := s.DB.Exec(`INSERT INTO muse_license_keys
			(license_key, max_uses, used_count, status, bound_invite_code, bound_invite_id, note, created_at, updated_at)
			VALUES (?, ?, 0, 'active', '', 0, ?, ?, ?)`,
			keyStr, maxUses, note, now, now,
		)
		if err != nil {
			if isUniqueConstraintErr(err) {
				continue // collision retry
			}
			return created, err
		}
		id, _ := res.LastInsertId()
		created = append(created, LicenseKeyRecord{
			ID:         id,
			LicenseKey: keyStr,
			MaxUses:    maxUses,
			UsedCount:  0,
			Remaining:  maxUses,
			Status:     "active",
			Note:       note,
			CreatedAt:  now,
			UpdatedAt:  now,
		})
	}
	if len(created) < count {
		return created, fmt.Errorf("生成商业 Key 冲突过多，仅生成 %d/%d 个", len(created), count)
	}
	return created, nil
}

func scanLicenseKeyRow(scan func(dest ...any) error) (LicenseKeyRecord, error) {
	var k LicenseKeyRecord
	err := scan(
		&k.ID, &k.LicenseKey, &k.MaxUses, &k.UsedCount, &k.Status,
		&k.BoundInviteCode, &k.BoundInviteID, &k.Note, &k.ActivatedAt, &k.CreatedAt, &k.UpdatedAt,
	)
	if err == nil {
		k.Remaining = k.MaxUses - k.UsedCount
		if k.Remaining < 0 {
			k.Remaining = 0
		}
	}
	return k, err
}

const licenseKeySelectCols = `id, license_key, max_uses, used_count, status, COALESCE(bound_invite_code,''), bound_invite_id, COALESCE(note,''), COALESCE(activated_at,''), COALESCE(created_at,''), COALESCE(updated_at,'')`

func (s *Store) ListLicenseKeys(status string) ([]LicenseKeyRecord, error) {
	q := "SELECT " + licenseKeySelectCols + " FROM muse_license_keys"
	var args []any
	if status == "unredeemed" || status == "unbound" {
		q += " WHERE status = 'active' AND TRIM(COALESCE(bound_invite_code, '')) = ''"
	} else if status != "" && status != "all" {
		q += " WHERE status = ?"
		args = append(args, status)
	}
	q += " ORDER BY id DESC"
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LicenseKeyRecord{}
	for rows.Next() {
		if k, err := scanLicenseKeyRow(rows.Scan); err == nil {
			out = append(out, k)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetLicenseKeyByCode(keyStr string) (*LicenseKeyRecord, error) {
	keyStr = strings.ToUpper(strings.TrimSpace(keyStr))
	if keyStr == "" {
		return nil, fmt.Errorf("商业 Key 为空")
	}
	k, err := scanLicenseKeyRow(s.DB.QueryRow("SELECT "+licenseKeySelectCols+" FROM muse_license_keys WHERE license_key = ? LIMIT 1", keyStr).Scan)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func (s *Store) GetLicenseKeyByID(id int64) (*LicenseKeyRecord, error) {
	if id <= 0 {
		return nil, fmt.Errorf("商业 Key ID 无效")
	}
	k, err := scanLicenseKeyRow(s.DB.QueryRow("SELECT "+licenseKeySelectCols+" FROM muse_license_keys WHERE id = ? LIMIT 1", id).Scan)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// BindLicenseKeyInvite binds a commercial license key to an invite code and places the invite code into muse_invite_codes.
// Existing binding to the same invite code is idempotent so customers/admins can re-query or trigger additional accounts.
func (s *Store) BindLicenseKeyInvite(keyStr, inviteCode string) (*LicenseKeyRecord, *InviteCodeRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	normKey := strings.ToUpper(strings.TrimSpace(keyStr))
	normCode := strings.ToUpper(strings.TrimSpace(inviteCode))
	if normKey == "" {
		return nil, nil, false, fmt.Errorf("请输入商业授权 Key")
	}
	if normCode == "" {
		return nil, nil, false, fmt.Errorf("请输入要激活的邀请码")
	}
	if !validInviteCodeRe.MatchString(normCode) {
		return nil, nil, false, fmt.Errorf("邀请码格式无效（仅允许 2-64 位字母、数字、短横线或下划线）")
	}

	tx, err := s.DB.Begin()
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	k, err := scanLicenseKeyRow(tx.QueryRow("SELECT "+licenseKeySelectCols+" FROM muse_license_keys WHERE license_key = ? LIMIT 1", normKey).Scan)
	if err != nil {
		return nil, nil, false, fmt.Errorf("未找到商业授权 Key: %s", normKey)
	}
	if k.Status == "paused" {
		return &k, nil, false, fmt.Errorf("该商业授权 Key 已被暂停使用")
	}
	if k.Status == "exhausted" || k.Remaining <= 0 {
		return &k, nil, false, fmt.Errorf("该商业授权 Key 次数已耗尽 (%d/%d)", k.UsedCount, k.MaxUses)
	}
	if k.BoundInviteCode != "" && !strings.EqualFold(k.BoundInviteCode, normCode) {
		return &k, nil, false, fmt.Errorf("该 Key 已绑定邀请码 %s，单 Key 仅限绑定 1 个邀请码", k.BoundInviteCode)
	}

	newlyBound := k.BoundInviteCode == ""
	now := s.nowStr()

	// Check if invite code already exists in muse_invite_codes
	existInv, invErr := scanInviteCodeRow(tx.QueryRow(`SELECT id, code, source, owner_account_id, owner_email, max_uses, used_count, status, note, COALESCE(license_key,''), COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_invite_codes WHERE code = ? LIMIT 1`, normCode))
	if invErr == nil && existInv != nil {
		if existInv.LicenseKey != "" && !strings.EqualFold(existInv.LicenseKey, normKey) {
			return &k, nil, false, fmt.Errorf("邀请码 %s 已绑定其他商业 Key (%s)", normCode, existInv.LicenseKey)
		}
		targetMax := existInv.UsedCount + k.Remaining
		if targetMax > 30 {
			targetMax = 30
		}
		if targetMax < existInv.MaxUses {
			targetMax = existInv.MaxUses
		}
		nextStatus := "active"
		if existInv.UsedCount >= targetMax {
			nextStatus = "exhausted"
		}
		note := existInv.Note
		if note == "" {
			note = "商业Key:" + normKey
		}
		_, err = tx.Exec(`UPDATE muse_invite_codes
			SET license_key = ?, max_uses = ?, status = ?, note = ?, updated_at = ?
			WHERE id = ?`, normKey, targetMax, nextStatus, truncateRunes(note, 250), now, existInv.ID)
		if err != nil {
			return &k, nil, false, err
		}
	} else {
		maxUses := k.Remaining
		if maxUses > 30 {
			maxUses = 30
		}
		note := "商业Key:" + normKey
		if k.Note != "" {
			note += " (" + k.Note + ")"
		}
		_, err = tx.Exec(`INSERT INTO muse_invite_codes
			(code, source, owner_account_id, owner_email, max_uses, used_count, status, note, license_key, created_at, updated_at)
			VALUES (?, 'license_key', 0, '', ?, 0, 'active', ?, ?, ?, ?)`,
			normCode, maxUses, truncateRunes(note, 250), normKey, now, now,
		)
		if err != nil {
			return &k, nil, false, err
		}
	}

	inv, err := scanInviteCodeRow(tx.QueryRow(`SELECT id, code, source, owner_account_id, owner_email, max_uses, used_count, status, note, COALESCE(license_key,''), COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_invite_codes WHERE code = ? LIMIT 1`, normCode))
	if err != nil {
		return &k, nil, false, err
	}
	actAt := k.ActivatedAt
	if actAt == "" {
		actAt = now
	}
	_, err = tx.Exec(`UPDATE muse_license_keys
		SET bound_invite_code = ?, bound_invite_id = ?, activated_at = ?, updated_at = ?
		WHERE id = ?`, normCode, inv.ID, actAt, now, k.ID)
	if err != nil {
		return &k, inv, false, err
	}

	if newlyBound {
		if _, err := tx.Exec(`INSERT INTO muse_license_key_logs
			(license_key_id, license_key, invite_code, redeemed_account_id, redeemed_email, delta, remaining_after, result, detail, created_at)
			VALUES (?, ?, ?, 0, '', 0, ?, 'bound', ?, ?)`,
			k.ID, normKey, normCode, k.Remaining, fmt.Sprintf("激活绑定邀请码 %s 并加入邀请码池", normCode), now,
		); err != nil {
			return &k, inv, false, err
		}
	}

	updatedKey, err := scanLicenseKeyRow(tx.QueryRow("SELECT "+licenseKeySelectCols+" FROM muse_license_keys WHERE id = ? LIMIT 1", k.ID).Scan)
	if err != nil {
		return &k, inv, false, err
	}
	if err := tx.Commit(); err != nil {
		return &k, inv, false, err
	}
	s.InvalidateSummaryCache()
	return &updatedKey, inv, newlyBound, nil
}

func (s *Store) ToggleLicenseKeyStatus(id int64, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.GetLicenseKeyByID(id)
	if err != nil {
		return err
	}
	next := strings.TrimSpace(status)
	if next == "" {
		if cur.Status == "paused" {
			if cur.UsedCount >= cur.MaxUses {
				next = "exhausted"
			} else {
				next = "active"
			}
		} else {
			next = "paused"
		}
	}
	now := s.nowStr()
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("UPDATE muse_license_keys SET status = ?, updated_at = ? WHERE id = ?", next, now, id); err != nil {
		return err
	}
	if strings.TrimSpace(cur.BoundInviteCode) != "" {
		if next == "paused" {
			_, _ = tx.Exec("UPDATE muse_invite_codes SET status = 'paused', updated_at = ? WHERE code = ? AND license_key = ? AND status = 'active'",
				now, cur.BoundInviteCode, cur.LicenseKey)
		} else if next == "active" {
			_, _ = tx.Exec("UPDATE muse_invite_codes SET status = CASE WHEN used_count >= max_uses THEN 'exhausted' ELSE 'active' END, updated_at = ? WHERE code = ? AND license_key = ? AND status = 'paused'",
				now, cur.BoundInviteCode, cur.LicenseKey)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.InvalidateSummaryCache()
	return nil
}

func (s *Store) DeleteLicenseKey(id int64) error {
	_, err := s.DB.Exec("DELETE FROM muse_license_keys WHERE id = ?", id)
	return err
}

func (s *Store) BatchDeleteLicenseKeys(ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}
	}
	if len(placeholders) == 0 {
		return 0, nil
	}
	res, err := s.DB.Exec("DELETE FROM muse_license_keys WHERE id IN ("+strings.Join(placeholders, ",")+")", args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) ListLicenseKeyLogs(keyStr string, limit int) ([]LicenseKeyLogRecord, error) {
	if limit <= 0 {
		limit = 200
	}
	q := `SELECT id, license_key_id, license_key, invite_code, redeemed_account_id, COALESCE(redeemed_email,''), delta, remaining_after, result, detail, COALESCE(created_at,'')
		FROM muse_license_key_logs`
	var args []any
	if k := strings.ToUpper(strings.TrimSpace(keyStr)); k != "" {
		q += " WHERE license_key = ?"
		args = append(args, k)
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LicenseKeyLogRecord{}
	for rows.Next() {
		var l LicenseKeyLogRecord
		if rows.Scan(&l.ID, &l.LicenseKeyID, &l.LicenseKey, &l.InviteCode, &l.RedeemedAccountID, &l.RedeemedEmail, &l.Delta, &l.RemainingAfter, &l.Result, &l.Detail, &l.CreatedAt) == nil {
			out = append(out, l)
		}
	}
	return out, nil
}

func (s *Store) LicenseKeySummary() map[string]int {
	res := map[string]int{"total": 0, "active": 0, "exhausted": 0, "paused": 0, "remaining_uses": 0, "used_uses": 0}
	if rows, err := s.DB.Query("SELECT status, COUNT(1), COALESCE(SUM(max_uses - used_count),0), COALESCE(SUM(used_count),0) FROM muse_license_keys GROUP BY status"); err == nil {
		for rows.Next() {
			var st string
			var cnt, rem, used int
			if rows.Scan(&st, &cnt, &rem, &used) == nil {
				res[st] = cnt
				res["total"] += cnt
				if rem > 0 && st == "active" {
					res["remaining_uses"] += rem
				}
				res["used_uses"] += used
			}
		}
		rows.Close()
	}
	return res
}

// ---------- Tasks & Webhook Logs ----------

func (s *Store) InvalidateSummaryCache() {
	s.summaryMu.Lock()
	s.summaryCache = nil
	s.summaryCacheAt = time.Time{}
	s.summaryMu.Unlock()

	s.metricsMu.Lock()
	s.metricsCacheAt = time.Time{}
	s.metricsMu.Unlock()

	s.InvalidateIPSetCache()
}

func (s *Store) CreateTask(taskType string, total int, summary string) (int64, error) {
	now := s.nowStr()
	res, err := s.DB.Exec(`INSERT INTO muse_tasks (task_type, status, total, done, success, failed, summary, log_text, created_at, updated_at)
		VALUES (?, 'running', ?, 0, 0, 0, ?, '', ?, ?)`, taskType, total, summary, now, now)
	if err != nil {
		return 0, err
	}
	s.InvalidateSummaryCache()
	return res.LastInsertId()
}

func (s *Store) UpdateTask(id int64, status string, done, success, failed int, summary, logText string) {
	_, _ = s.DB.Exec(`UPDATE muse_tasks SET status=?, done=?, success=?, failed=?, summary=?, log_text=?, updated_at=? WHERE id=?`,
		status, done, success, failed, summary, logText, s.nowStr(), id)
	s.InvalidateSummaryCache()
}

// RecoverStaleRunningTasks marks leftover running tasks from a previous process lifecycle as interrupted.
func (s *Store) RecoverStaleRunningTasks() (int64, error) {
	now := s.nowStr()
	var (
		res sql.Result
		err error
	)
	if s.Driver == "mysql" {
		res, err = s.DB.Exec(`UPDATE muse_tasks
			SET status = 'interrupted',
			    summary = CASE WHEN summary = '' THEN '服务重启，历史运行中任务已自动归档' ELSE CONCAT(LEFT(summary, 495), ' [重启中断]') END,
			    updated_at = ?
			WHERE status = 'running'`, now)
	} else {
		res, err = s.DB.Exec(`UPDATE muse_tasks
			SET status = 'interrupted',
			    summary = CASE WHEN summary = '' THEN '服务重启，历史运行中任务已自动归档' ELSE substr(summary, 1, 495) || ' [重启中断]' END,
			    updated_at = ?
			WHERE status = 'running'`, now)
	}
	if err != nil {
		return 0, err
	}
	s.InvalidateSummaryCache()
	n, _ := res.RowsAffected()
	return n, nil
}

// ClearTasks deletes task history rows. By default (includeRunning=false), actively running tasks are preserved.
func (s *Store) ClearTasks(includeRunning bool) (int64, error) {
	var res sql.Result
	var err error
	if includeRunning {
		res, err = s.DB.Exec("DELETE FROM muse_tasks")
	} else {
		res, err = s.DB.Exec("DELETE FROM muse_tasks WHERE status <> 'running'")
	}
	if err != nil {
		return 0, err
	}
	s.InvalidateSummaryCache()
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) GetTaskByID(id int64) (*TaskRecord, error) {
	if id <= 0 {
		return nil, fmt.Errorf("invalid task id")
	}
	var t TaskRecord
	err := s.DB.QueryRow(`SELECT id, task_type, status, total, done, success, failed, summary, log_text, COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_tasks WHERE id = ? LIMIT 1`, id).Scan(
		&t.ID, &t.TaskType, &t.Status, &t.Total, &t.Done, &t.Success, &t.Failed, &t.Summary, &t.LogText, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListTaskSummaries lists recent tasks omitting full log_text blobs for fast dashboard rendering.
func (s *Store) ListTaskSummaries(limit int) ([]TaskRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.DB.Query(`SELECT id, task_type, status, total, done, success, failed, summary, '', COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_tasks ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskRecord{}
	for rows.Next() {
		var t TaskRecord
		if rows.Scan(&t.ID, &t.TaskType, &t.Status, &t.Total, &t.Done, &t.Success, &t.Failed, &t.Summary, &t.LogText, &t.CreatedAt, &t.UpdatedAt) == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (s *Store) ListTasks(limit int) ([]TaskRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.DB.Query(`SELECT id, task_type, status, total, done, success, failed, summary, log_text, COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_tasks ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskRecord{}
	for rows.Next() {
		var t TaskRecord
		if rows.Scan(&t.ID, &t.TaskType, &t.Status, &t.Total, &t.Done, &t.Success, &t.Failed, &t.Summary, &t.LogText, &t.CreatedAt, &t.UpdatedAt) == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (s *Store) AddWebhookLog(l WebhookLogRecord) {
	_, _ = s.DB.Exec(`INSERT INTO muse_webhook_logs (source_ip, batch_id, received_count, inserted_count, updated_count, dedup_skipped, status, detail, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.SourceIP, l.BatchID, l.ReceivedCount, l.InsertedCount, l.UpdatedCount, l.DedupSkipped, l.Status, l.Detail, s.nowStr(),
	)
}

func (s *Store) ClearWebhookLogs() (int64, error) {
	res, err := s.DB.Exec("DELETE FROM muse_webhook_logs")
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) ListWebhookLogs(limit int) ([]WebhookLogRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.DB.Query(`SELECT id, source_ip, batch_id, received_count, inserted_count, updated_count, dedup_skipped, status, detail, COALESCE(created_at,'')
		FROM muse_webhook_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WebhookLogRecord{}
	for rows.Next() {
		var l WebhookLogRecord
		if rows.Scan(&l.ID, &l.SourceIP, &l.BatchID, &l.ReceivedCount, &l.InsertedCount, &l.UpdatedCount, &l.DedupSkipped, &l.Status, &l.Detail, &l.CreatedAt) == nil {
			out = append(out, l)
		}
	}
	return out, nil
}

// ---------- Dealer Accounts / Whitelist API Credentials ----------

func randomDealerKeyToken() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	seg := func(n int) (string, error) {
		b := make([]byte, n)
		for i := range b {
			num, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
			if err != nil {
				return "", err
			}
			b[i] = alphabet[num.Int64()]
		}
		return string(b), nil
	}
	s1, err := seg(4)
	if err != nil {
		return "", err
	}
	s2, err := seg(4)
	if err != nil {
		return "", err
	}
	s3, err := seg(4)
	if err != nil {
		return "", err
	}
	return "DLR-" + s1 + "-" + s2 + "-" + s3, nil
}

func (s *Store) CreateDealer(name, customKey, note string) (*DealerRecord, error) {
	name = truncateRunes(strings.TrimSpace(name), 120)
	if name == "" {
		name = "经销商"
	}
	dk := strings.TrimSpace(customKey)
	if dk == "" {
		var err error
		dk, err = randomDealerKeyToken()
		if err != nil {
			return nil, err
		}
	} else if !validInviteCodeRe.MatchString(dk) {
		return nil, fmt.Errorf("经销商凭证仅限 2-64 位字母、数字、短横线或下划线")
	}
	now := s.nowStr()
	res, err := s.DB.Exec(`INSERT INTO muse_dealers (name, dealer_key, status, note, used_calls, created_at, updated_at)
		VALUES (?, ?, 'active', ?, 0, ?, ?)`, name, dk, strings.TrimSpace(note), now, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &DealerRecord{
		ID:        id,
		Name:      name,
		DealerKey: dk,
		Status:    "active",
		Note:      strings.TrimSpace(note),
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

func (s *Store) ListDealers() ([]DealerRecord, error) {
	rows, err := s.DB.Query(`SELECT id, name, dealer_key, status, note, used_calls, COALESCE(last_used_at,''), COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_dealers ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DealerRecord{}
	for rows.Next() {
		var d DealerRecord
		if rows.Scan(&d.ID, &d.Name, &d.DealerKey, &d.Status, &d.Note, &d.UsedCalls, &d.LastUsedAt, &d.CreatedAt, &d.UpdatedAt) == nil {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *Store) ToggleDealerStatus(id int64, status string) error {
	var cur string
	if err := s.DB.QueryRow("SELECT status FROM muse_dealers WHERE id = ? LIMIT 1", id).Scan(&cur); err != nil {
		return err
	}
	next := strings.TrimSpace(status)
	if next == "" {
		if cur == "paused" {
			next = "active"
		} else {
			next = "paused"
		}
	}
	_, err := s.DB.Exec("UPDATE muse_dealers SET status = ?, updated_at = ? WHERE id = ?", next, s.nowStr(), id)
	return err
}

func (s *Store) DeleteDealer(id int64) error {
	_, err := s.DB.Exec("DELETE FROM muse_dealers WHERE id = ?", id)
	return err
}

// VerifyDealerKey checks whether token corresponds to an active dealer account.
// When recordUsage is true, increments used_calls and updates last_used_at.
func (s *Store) VerifyDealerKey(token string, recordUsage bool) (*DealerRecord, bool) {
	tk := strings.TrimSpace(token)
	if tk == "" {
		return nil, false
	}
	var d DealerRecord
	err := s.DB.QueryRow(`SELECT id, name, dealer_key, status, note, used_calls, COALESCE(last_used_at,''), COALESCE(created_at,''), COALESCE(updated_at,'')
		FROM muse_dealers WHERE dealer_key = ? AND status = 'active' LIMIT 1`, tk).Scan(
		&d.ID, &d.Name, &d.DealerKey, &d.Status, &d.Note, &d.UsedCalls, &d.LastUsedAt, &d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return nil, false
	}
	if recordUsage {
		now := s.nowStr()
		_, _ = s.DB.Exec("UPDATE muse_dealers SET used_calls = used_calls + 1, last_used_at = ?, updated_at = ? WHERE id = ?", now, now, d.ID)
		d.UsedCalls++
		d.LastUsedAt = now
	}
	return &d, true
}

// RedeemLiveMetrics returns real-time redemption queue, unredeemed live accounts, and cumulative redeemed success counts
// using lightweight COUNT(1) SQL queries without reading multi-KB cookie/session blobs (with 3-second TTL micro-cache).
func (s *Store) RedeemLiveMetrics() (pendingQueue, unredeemedLive, redeemedSuccess int) {
	s.metricsMu.Lock()
	if !s.metricsCacheAt.IsZero() && time.Since(s.metricsCacheAt) < 3*time.Second {
		p, u, r := s.metricsPending, s.metricsUnred, s.metricsRedeemed
		s.metricsMu.Unlock()
		return p, u, r
	}
	s.metricsMu.Unlock()

	_ = s.DB.QueryRow(`SELECT COALESCE(SUM(CASE WHEN total > done THEN total - done ELSE 0 END), 0)
		FROM muse_tasks WHERE status = 'running' AND task_type IN ('batch_redeem_invite', 'key_auto_redeem')`).Scan(&pendingQueue)
	_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_accounts WHERE " + unredeemedLiveSQL + " AND " + autoEligibleAccountSQL).Scan(&unredeemedLive)
	_ = s.DB.QueryRow(`SELECT COUNT(1) FROM muse_accounts WHERE COALESCE(TRIM(redeemed_invite_code),'') <> ''`).Scan(&redeemedSuccess)

	s.metricsMu.Lock()
	s.metricsPending = pendingQueue
	s.metricsUnred = unredeemedLive
	s.metricsRedeemed = redeemedSuccess
	s.metricsCacheAt = time.Now()
	s.metricsMu.Unlock()
	return
}

// SummaryStats returns dashboard counters (with a 2-second TTL micro-cache to keep polling & initial open snappy).
func (s *Store) SummaryStats() map[string]any {
	s.summaryMu.Lock()
	if s.summaryCache != nil && time.Since(s.summaryCacheAt) < 2*time.Second {
		cached := s.summaryCache
		s.summaryMu.Unlock()
		return cached
	}
	s.summaryMu.Unlock()

	proxyCounts := map[string]int{
		"total": 0, TierCandidate: 0, TierUnusable: 0, TierWaitlistOnly: 0, TierActivationOnly: 0, TierBlacklisted: 0, TierAgeVerification: 0, TierRegSuccess: 0,
	}
	if rows, err := s.DB.Query("SELECT tier, COUNT(1) FROM muse_proxies GROUP BY tier"); err == nil {
		for rows.Next() {
			var k string
			var c int
			if rows.Scan(&k, &c) == nil {
				proxyCounts[k] = c
				proxyCounts["total"] += c
			}
		}
		rows.Close()
	}
	var regSuccessCnt int
	_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_proxies WHERE reg_success_count > 0").Scan(&regSuccessCnt)
	proxyCounts[TierRegSuccess] = regSuccessCnt

	accCounts := map[string]int{
		"total": 0, "live": 0, "waitlist": 0, "pending_activation": 0, "dead_checkpoint": 0, "dead_age_verification": 0,
	}
	if rows, err := s.DB.Query("SELECT status, COUNT(1) FROM muse_accounts GROUP BY status"); err == nil {
		for rows.Next() {
			var k string
			var c int
			if rows.Scan(&k, &c) == nil {
				accCounts[k] = c
				accCounts["total"] += c
			}
		}
		rows.Close()
	}

	invActive, invTotalUsesLeft := 0, 0
	_ = s.DB.QueryRow("SELECT COUNT(1), COALESCE(SUM(max_uses - used_count), 0) FROM muse_invite_codes WHERE status = 'active' AND used_count < max_uses").Scan(&invActive, &invTotalUsesLeft)
	pendingQueue, unredeemedLive, redeemedSuccess := s.RedeemLiveMetrics()

	out := map[string]any{
		"proxies":                 proxyCounts,
		"accounts":                accCounts,
		"active_invite_codes":     invActive,
		"invite_remaining_quota":  invTotalUsesLeft,
		"license_keys":            s.LicenseKeySummary(),
		"pending_redeem_queue":    pendingQueue,
		"unredeemed_live_count":   unredeemedLive,
		"redeemed_success_count":  redeemedSuccess,
	}
	s.summaryMu.Lock()
	s.summaryCache = out
	s.summaryCacheAt = time.Now()
	s.summaryMu.Unlock()
	return out
}
