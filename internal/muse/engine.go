package muse

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	mcrypto "muse-go/internal/crypto"
	mmail "muse-go/internal/mail"
	mproxy "muse-go/internal/proxy"
	"muse-go/internal/store"
)

type Engine struct {
	Store *store.Store

	otpSendMu   sync.Mutex
	lastOTPSend time.Time

	actRotMu         sync.Mutex
	actUseCount         map[int64]int
	actDailyUsed        map[string]int
	actDailyUsedByIP    map[string]int
	actLastFirstID      int64
	actCooldownUntil    map[int64]time.Time
	actExitCooldown     map[string]time.Time
	actEndpointCooldown map[string]time.Time
	actLastReservedAt   map[int64]time.Time
	actLastReservedExit map[string]time.Time
	actFailStreak       map[int64]int
	actLastFailAt       map[int64]time.Time
	actInFlight         map[int64]int
	actRRCursor         uint64

	kaCrossWarnMu     sync.Mutex
	kaCrossWarnLastAt time.Time

	kaInFlightMu sync.Mutex
	kaInFlight   map[int64]chan struct{}
}

func NewEngine(st *store.Store) *Engine {
	return &Engine{
		Store:            st,
		actUseCount:         map[int64]int{},
		actDailyUsed:        map[string]int{},
		actDailyUsedByIP:    map[string]int{},
		actCooldownUntil:    map[int64]time.Time{},
		actExitCooldown:     map[string]time.Time{},
		actEndpointCooldown: map[string]time.Time{},
		actLastReservedAt:   map[int64]time.Time{},
		actLastReservedExit: map[string]time.Time{},
		actFailStreak:       map[int64]int{},
		actLastFailAt:       map[int64]time.Time{},
		actInFlight:         map[int64]int{},
	}
}

// waitOTPSendSlot spaces concurrent SendOTP bursts slightly (~250ms) so 30-50 threads do not trigger 163 SMTP catch-all throttling.
func (e *Engine) waitOTPSendSlot(ctx context.Context) error {
	e.otpSendMu.Lock()
	now := time.Now()
	wait := 250*time.Millisecond - now.Sub(e.lastOTPSend)
	if wait > 0 {
		e.lastOTPSend = now.Add(wait)
		e.otpSendMu.Unlock()
		return sleepWithContext(ctx, wait)
	}
	e.lastOTPSend = now
	e.otpSendMu.Unlock()
	return nil
}

func (e *Engine) ensureActivationMapsLocked() {
	if e.actUseCount == nil {
		e.actUseCount = map[int64]int{}
	}
	if e.actDailyUsed == nil {
		e.actDailyUsed = map[string]int{}
	}
	if e.actDailyUsedByIP == nil {
		e.actDailyUsedByIP = map[string]int{}
	}
	if e.actLastReservedAt == nil {
		e.actLastReservedAt = map[int64]time.Time{}
	}
	if e.actLastReservedExit == nil {
		e.actLastReservedExit = map[string]time.Time{}
	}
	if e.actCooldownUntil == nil {
		e.actCooldownUntil = map[int64]time.Time{}
	}
	if e.actExitCooldown == nil {
		e.actExitCooldown = map[string]time.Time{}
	}
	if e.actEndpointCooldown == nil {
		e.actEndpointCooldown = map[string]time.Time{}
	}
	if e.actFailStreak == nil {
		e.actFailStreak = map[int64]int{}
	}
	if e.actLastFailAt == nil {
		e.actLastFailAt = map[int64]time.Time{}
	}
	if e.actInFlight == nil {
		e.actInFlight = map[int64]int{}
	}
}

func (e *Engine) acquireActivationProxy(proxyID int64) func() {
	if proxyID <= 0 {
		return func() {}
	}
	e.actRotMu.Lock()
	e.ensureActivationMapsLocked()
	e.actInFlight[proxyID]++
	e.actRotMu.Unlock()
	return func() {
		e.actRotMu.Lock()
		if cur := e.actInFlight[proxyID]; cur <= 1 {
			delete(e.actInFlight, proxyID)
		} else {
			e.actInFlight[proxyID] = cur - 1
		}
		e.actRotMu.Unlock()
	}
}

func actProxyFailBucket(failCount int) int {
	switch {
	case failCount <= 0:
		return 0
	case failCount <= 2:
		return 1
	case failCount <= 5:
		return 2
	case failCount <= 15:
		return 3
	default:
		return 4
	}
}

func (e *Engine) recordActivationDialFailure(proxyID int64, exitIP, reason string, logFn func(string)) {
	e.recordActivationDialFailureWithURI(proxyID, exitIP, "", reason, logFn)
}

func (e *Engine) recordActivationDialFailureWithURI(proxyID int64, exitIP, uri, reason string, logFn func(string)) {
	if proxyID <= 0 {
		return
	}
	now := time.Now()
	e.actRotMu.Lock()
	e.ensureActivationMapsLocked()
	// Coalesce concurrent dial failures within 45s (e.g. recheck + register overlapping)
	// so one dead moment doesn't double-escalate cooldown streak.
	if last, ok := e.actLastFailAt[proxyID]; ok && now.Sub(last) < 45*time.Second {
		e.actRotMu.Unlock()
		return
	}
	e.actLastFailAt[proxyID] = now
	e.actFailStreak[proxyID]++
	streak := e.actFailStreak[proxyID]
	cool := 5 * time.Minute
	if streak == 2 {
		cool = 15 * time.Minute
	} else if streak >= 3 {
		cool = 30 * time.Minute
	}
	e.actCooldownUntil[proxyID] = now.Add(cool)
	if ip := strings.TrimSpace(exitIP); ip != "" {
		e.actExitCooldown[ip] = now.Add(cool)
	}
	if ep := ProxyEndpointKey(uri); ep != "" {
		e.actEndpointCooldown[ep] = now.Add(cool)
	}
	e.actRotMu.Unlock()
	if e.Store != nil {
		e.Store.RecordProxyRuntimeFailure(proxyID, reason)
	}
	if logFn != nil {
		e.log(logFn, "[激活代理冷却] 代理 #%d (%s) 连接/探活失败 (连续 %d 次)，冷却 %s: %s", proxyID, exitIP, streak, cool, reason)
	}
}

func (e *Engine) clearActivationDialFailure(proxyID int64) {
	if proxyID <= 0 {
		return
	}
	e.actRotMu.Lock()
	if e.actFailStreak != nil {
		delete(e.actFailStreak, proxyID)
	}
	if e.actCooldownUntil != nil {
		delete(e.actCooldownUntil, proxyID)
	}
	e.actRotMu.Unlock()
}

func (e *Engine) isActivationCooling(proxyID int64) bool {
	if proxyID <= 0 {
		return false
	}
	e.actRotMu.Lock()
	defer e.actRotMu.Unlock()
	if e.actCooldownUntil == nil {
		return false
	}
	until, ok := e.actCooldownUntil[proxyID]
	return ok && until.After(time.Now())
}

func (e *Engine) isActivationExitCooling(exitIP string) bool {
	ip := strings.TrimSpace(exitIP)
	if ip == "" {
		return false
	}
	e.actRotMu.Lock()
	defer e.actRotMu.Unlock()
	if e.actExitCooldown == nil {
		return false
	}
	until, ok := e.actExitCooldown[ip]
	return ok && until.After(time.Now())
}

func (e *Engine) isActivationEndpointCooling(uri string) bool {
	ep := ProxyEndpointKey(uri)
	if ep == "" {
		return false
	}
	e.actRotMu.Lock()
	defer e.actRotMu.Unlock()
	if e.actEndpointCooldown == nil {
		return false
	}
	until, ok := e.actEndpointCooldown[ep]
	return ok && until.After(time.Now())
}

func (e *Engine) clearActivationExitFailure(exitIP string) {
	ip := strings.TrimSpace(exitIP)
	if ip == "" {
		return
	}
	e.actRotMu.Lock()
	if e.actExitCooldown != nil {
		delete(e.actExitCooldown, ip)
	}
	e.actRotMu.Unlock()
}

// OrderActivationProxies sorts healthy activation_only proxies by fewest uses/failures first,
// rotates across consecutive calls so concurrent workers spread out, and pushes cooling-down
// dial-failed proxies to the tail.
func (e *Engine) OrderActivationProxies(list []store.ProxyRecord) []store.ProxyRecord {
	if len(list) == 0 {
		return nil
	}
	now := time.Now()
	e.actRotMu.Lock()
	defer e.actRotMu.Unlock()
	e.ensureActivationMapsLocked()

	healthy := make([]store.ProxyRecord, 0, len(list))
	cooling := make([]store.ProxyRecord, 0)
	for _, p := range list {
		if until, ok := e.actCooldownUntil[p.ID]; ok && until.After(now) {
			cooling = append(cooling, p)
			continue
		}
		if ip := strings.TrimSpace(p.ExitIP); ip != "" {
			if until, ok := e.actExitCooldown[ip]; ok && until.After(now) {
				cooling = append(cooling, p)
				continue
			}
		}
		if ep := ProxyEndpointKey(p.URI); ep != "" {
			if until, ok := e.actEndpointCooldown[ep]; ok && until.After(now) {
				cooling = append(cooling, p)
				continue
			}
		}
		healthy = append(healthy, p)
	}

	hasErrRank := func(p store.ProxyRecord) int {
		if strings.TrimSpace(p.LastError) != "" {
			return 1
		}
		return 0
	}
	scoreOf := func(p store.ProxyRecord) int {
		return e.actUseCount[p.ID] + p.WaitlistSuccessCount + p.RegSuccessCount
	}
	latencyOf := func(p store.ProxyRecord) int {
		if p.LatencyMS <= 0 {
			return 999999
		}
		return p.LatencyMS
	}
	sort.SliceStable(healthy, func(i, j int) bool {
		// Prefer activation proxies not currently held in-flight by another task/worker.
		bi, bj := 0, 0
		if e.actInFlight[healthy[i].ID] > 0 {
			bi = 1
		}
		if e.actInFlight[healthy[j].ID] > 0 {
			bj = 1
		}
		if bi != bj {
			return bi < bj
		}
		// Health-first bucket prevents high-fail zombies from ranking above working nodes.
		fi, fj := actProxyFailBucket(healthy[i].FailCount), actProxyFailBucket(healthy[j].FailCount)
		if fi != fj {
			return fi < fj
		}
		ei, ej := hasErrRank(healthy[i]), hasErrRank(healthy[j])
		if ei != ej {
			return ei < ej
		}
		si, sj := scoreOf(healthy[i]), scoreOf(healthy[j])
		if si != sj {
			return si < sj
		}
		if healthy[i].FailCount != healthy[j].FailCount {
			return healthy[i].FailCount < healthy[j].FailCount
		}
		li, lj := latencyOf(healthy[i]), latencyOf(healthy[j])
		if li != lj {
			return li < lj
		}
		return healthy[i].ID < healthy[j].ID
	})
	sort.SliceStable(cooling, func(i, j int) bool {
		ui, uj := e.actCooldownUntil[cooling[i].ID], e.actCooldownUntil[cooling[j].ID]
		if ui.IsZero() {
			ui = e.actExitCooldown[strings.TrimSpace(cooling[i].ExitIP)]
		}
		if ui.IsZero() {
			ui = e.actEndpointCooldown[ProxyEndpointKey(cooling[i].URI)]
		}
		if uj.IsZero() {
			uj = e.actExitCooldown[strings.TrimSpace(cooling[j].ExitIP)]
		}
		if uj.IsZero() {
			uj = e.actEndpointCooldown[ProxyEndpointKey(cooling[j].URI)]
		}
		if !ui.Equal(uj) {
			return ui.Before(uj)
		}
		return cooling[i].ID < cooling[j].ID
	})

	tieEnd := 1
	if len(healthy) > 1 {
		baseBucket := actProxyFailBucket(healthy[0].FailCount)
		baseErr := hasErrRank(healthy[0])
		baseScore := scoreOf(healthy[0])
		for tieEnd < len(healthy) && actProxyFailBucket(healthy[tieEnd].FailCount) == baseBucket && hasErrRank(healthy[tieEnd]) == baseErr && scoreOf(healthy[tieEnd]) == baseScore && healthy[tieEnd].FailCount == healthy[0].FailCount {
			tieEnd++
		}
		if tieEnd > 1 {
			offset := int(e.actRRCursor % uint64(tieEnd))
			if offset > 0 {
				rotated := make([]store.ProxyRecord, tieEnd)
				copy(rotated, healthy[offset:tieEnd])
				copy(rotated[tieEnd-offset:], healthy[:offset])
				copy(healthy[:tieEnd], rotated)
			}
			e.actRRCursor++
		}
		if healthy[0].ID > 0 && healthy[0].ID == e.actLastFirstID {
			if tieEnd > 1 {
				first := healthy[0]
				copy(healthy[:tieEnd], healthy[1:tieEnd])
				healthy[tieEnd-1] = first
			} else {
				first := healthy[0]
				copy(healthy, healthy[1:])
				healthy[len(healthy)-1] = first
			}
		}
	}
	if len(healthy) > 0 && healthy[0].ID > 0 {
		e.actLastFirstID = healthy[0].ID
		e.actUseCount[healthy[0].ID]++
	}
	out := make([]store.ProxyRecord, 0, len(healthy)+len(cooling))
	out = append(out, healthy...)
	out = append(out, cooling...)
	return out
}

var appStartDataGETUnsupported atomic.Bool

func (e *Engine) allowDirtyProxy() bool {
	if e == nil || e.Store == nil {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(e.Store.GetSettingDefault("allow_dirty_proxy", "false")))
	return v == "true" || v == "1" || v == "yes"
}

func (e *Engine) activationPolicySettings() (sameCountryOnly bool, maxDailyAct int) {
	sameCountryOnly = true
	maxDailyAct = 3
	if e == nil || e.Store == nil {
		return sameCountryOnly, maxDailyAct
	}
	sameCountryOnly = e.Store.GetSettingDefault("activation_same_country_only", "true") == "true"
	raw := strings.TrimSpace(e.Store.GetSettingDefault("activation_daily_ip_limit", "3"))
	if raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n <= 0 {
				maxDailyAct = 0
			} else {
				maxDailyAct = n
			}
		}
	}
	return sameCountryOnly, maxDailyAct
}

func (e *Engine) ipCyclePolicySettings() (cooldownMin int, shareActivation bool, maxRegBlockedStreak int) {
	cooldownMin = 31
	shareActivation = true
	maxRegBlockedStreak = 3
	if e == nil || e.Store == nil {
		return cooldownMin, shareActivation, maxRegBlockedStreak
	}
	if raw := strings.TrimSpace(e.Store.GetSettingDefault("ip_cycle_cooldown_min", "31")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n <= 0 {
				cooldownMin = 0
			} else {
				cooldownMin = n
			}
		}
	}
	shareActivation = e.Store.GetSettingDefault("ip_cycle_share_activation", "true") == "true"
	if raw := strings.TrimSpace(e.Store.GetSettingDefault("reg_blocked_max_streak", "3")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n <= 0 {
				maxRegBlockedStreak = 0
			} else {
				maxRegBlockedStreak = n
			}
		}
	}
	return cooldownMin, shareActivation, maxRegBlockedStreak
}

func (e *Engine) isActivationCycleReadyLocked(p store.ProxyRecord, actualExitIP string, cycleMin int, now time.Time) bool {
	if cycleMin <= 0 {
		return true
	}
	if ready, _ := store.ProxyCycleReady(p, cycleMin, now); !ready {
		return false
	}
	cool := time.Duration(cycleMin) * time.Minute
	if p.ID > 0 && e.actLastReservedAt != nil {
		if ts, ok := e.actLastReservedAt[p.ID]; ok && now.Sub(ts) < cool {
			return false
		}
	}
	for _, rawIP := range []string{p.ExitIP, actualExitIP} {
		ip := strings.ToLower(strings.TrimSpace(rawIP))
		if ip == "" || e.actLastReservedExit == nil {
			continue
		}
		if ts, ok := e.actLastReservedExit[ip]; ok && now.Sub(ts) < cool {
			return false
		}
	}
	return true
}

func (e *Engine) isActivationCycleReady(p store.ProxyRecord, cycleMin int, now time.Time) bool {
	if cycleMin <= 0 {
		return true
	}
	e.actRotMu.Lock()
	defer e.actRotMu.Unlock()
	return e.isActivationCycleReadyLocked(p, "", cycleMin, now)
}

func (e *Engine) hasNonCoolingActivationProxy(list []store.ProxyRecord) bool {
	if len(list) == 0 {
		return false
	}
	now := time.Now()
	e.actRotMu.Lock()
	defer e.actRotMu.Unlock()
	for _, p := range list {
		if e.actCooldownUntil != nil {
			if until, ok := e.actCooldownUntil[p.ID]; ok && until.After(now) {
				continue
			}
		}
		if ip := strings.TrimSpace(p.ExitIP); ip != "" && e.actExitCooldown != nil {
			if until, ok := e.actExitCooldown[ip]; ok && until.After(now) {
				continue
			}
		}
		if ep := ProxyEndpointKey(p.URI); ep != "" && e.actEndpointCooldown != nil {
			if until, ok := e.actEndpointCooldown[ep]; ok && until.After(now) {
				continue
			}
		}
		return true
	}
	return false
}

func (e *Engine) effectiveProxyDailyActRem(p store.ProxyRecord, maxDailyAct int, today string) int {
	if maxDailyAct <= 0 {
		return 999999
	}
	if today == "" {
		today = time.Now().Format("2006-01-02")
	}
	dbRem := store.ProxyRemainingDailyActQuota(p, maxDailyAct, today)
	e.actRotMu.Lock()
	memUsed := 0
	if e.actDailyUsed != nil && p.ID > 0 {
		memUsed = e.actDailyUsed[today+"#"+strconv.FormatInt(p.ID, 10)]
	}
	if e.actDailyUsedByIP != nil {
		if ip := strings.ToLower(strings.TrimSpace(p.ExitIP)); ip != "" {
			if ipUsed := e.actDailyUsedByIP[today+"#"+ip]; ipUsed > memUsed {
				memUsed = ipUsed
			}
		}
	}
	e.actRotMu.Unlock()
	dbUsed := 0
	if strings.TrimSpace(p.DailyActDate) == today {
		dbUsed = p.DailyActCount
	}
	effectiveUsed := dbUsed
	if memUsed > effectiveUsed {
		effectiveUsed = memUsed
	}
	rem := maxDailyAct - effectiveUsed
	if rem < dbRem {
		if rem < 0 {
			return 0
		}
		return rem
	}
	return dbRem
}

// FilterActivationProxies filters activation_only candidates by same-country policy and daily activation quota,
// then applies OrderActivationProxies load-balanced rotation.
func (e *Engine) FilterActivationProxies(list []store.ProxyRecord, targetCountry string, sameCountryOnly bool, maxDailyAct int, today string) (ordered []store.ProxyRecord, skippedCrossCountry int, skippedQuota int) {
	if len(list) == 0 {
		return nil, 0, 0
	}
	if today == "" {
		today = time.Now().Format("2006-01-02")
	}
	cycleMin, _, _ := e.ipCyclePolicySettings()
	now := time.Now()
	target := strings.ToUpper(strings.TrimSpace(targetCountry))
	quotaOK := make([]store.ProxyRecord, 0, len(list))
	for _, p := range list {
		if store.IsBlockedTier(p.Tier) || p.Tier == store.TierUnusable {
			continue
		}
		if cycleMin > 0 {
			if !e.isActivationCycleReady(p, cycleMin, now) {
				skippedQuota++
				continue
			}
		}
		if maxDailyAct > 0 && e.effectiveProxyDailyActRem(p, maxDailyAct, today) <= 0 {
			skippedQuota++
			continue
		}
		quotaOK = append(quotaOK, p)
	}
	if target == "" {
		return e.OrderActivationProxies(quotaOK), 0, skippedQuota
	}
	sameCC := make([]store.ProxyRecord, 0, len(quotaOK))
	otherCC := make([]store.ProxyRecord, 0)
	for _, p := range quotaOK {
		if strings.EqualFold(strings.TrimSpace(p.CountryCode), target) {
			sameCC = append(sameCC, p)
		} else {
			otherCC = append(otherCC, p)
		}
	}
	if sameCountryOnly {
		return e.OrderActivationProxies(sameCC), len(otherCC), skippedQuota
	}
	orderedSame := e.OrderActivationProxies(sameCC)
	orderedOther := e.OrderActivationProxies(otherCC)
	out := make([]store.ProxyRecord, 0, len(orderedSame)+len(orderedOther))
	out = append(out, orderedSame...)
	out = append(out, orderedOther...)
	return out, 0, skippedQuota
}

func (e *Engine) activationCountryFallbackEnabled() bool {
	if e == nil || e.Store == nil {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(e.Store.GetSettingDefault("activation_country_fallback", "true")))
	return v != "false" && v != "0" && v != "no"
}

// FilterActivationProxiesWithFallback tries same-country activation_only proxies first,
// then falls back to Japan (JP), then to other countries when allowFallback is true.
// All tiers respect cycle cooldown, daily cap, blacklist, and unusable filters.
func (e *Engine) FilterActivationProxiesWithFallback(list []store.ProxyRecord, targetCountry string, sameCountryOnly bool, allowFallback bool, maxDailyAct int, today string) (ordered []store.ProxyRecord, tierLabel string, skippedCrossCountry int, skippedQuota int) {
	ordered, skipCC, skipQ := e.FilterActivationProxies(list, targetCountry, sameCountryOnly, maxDailyAct, today)
	if len(ordered) > 0 && (!sameCountryOnly || !allowFallback || e.hasNonCoolingActivationProxy(ordered)) {
		return ordered, "same", skipCC, skipQ
	}
	if !sameCountryOnly || !allowFallback {
		return ordered, "same", skipCC, skipQ
	}
	if today == "" {
		today = time.Now().Format("2006-01-02")
	}
	cycleMin, _, _ := e.ipCyclePolicySettings()
	now := time.Now()
	target := strings.ToUpper(strings.TrimSpace(targetCountry))
	var jpList, otherList []store.ProxyRecord
	for _, p := range list {
		if store.IsBlockedTier(p.Tier) || p.Tier == store.TierUnusable {
			continue
		}
		if cycleMin > 0 {
			if !e.isActivationCycleReady(p, cycleMin, now) {
				continue
			}
		}
		if maxDailyAct > 0 && e.effectiveProxyDailyActRem(p, maxDailyAct, today) <= 0 {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(p.CountryCode))
		if target != "" && cc == target {
			continue
		}
		if cc == "JP" && target != "JP" {
			jpList = append(jpList, p)
		} else {
			otherList = append(otherList, p)
		}
	}
	jpOrdered := e.OrderActivationProxies(jpList)
	otherOrdered := e.OrderActivationProxies(otherList)
	if len(jpOrdered) > 0 && e.hasNonCoolingActivationProxy(jpOrdered) {
		return jpOrdered, "fallback_jp", 0, skipQ
	}
	if len(otherOrdered) > 0 && e.hasNonCoolingActivationProxy(otherOrdered) {
		return otherOrdered, "fallback_other", 0, skipQ
	}
	if len(ordered) > 0 {
		return ordered, "same", skipCC, skipQ
	}
	if len(jpOrdered) > 0 {
		return jpOrdered, "fallback_jp", 0, skipQ
	}
	if len(otherOrdered) > 0 {
		return otherOrdered, "fallback_other", 0, skipQ
	}
	return nil, "none", skipCC, skipQ
}

// AccountTargetCountry resolves the effective country code of an account, preferring its real locked device_region
// (while ignoring legacy US/en-US placeholders when explicit country fields specify another region).
func AccountTargetCountry(acc *store.AccountRecord, st *store.Store) string {
	if acc == nil {
		return ""
	}
	rc := strings.ToUpper(strings.TrimSpace(acc.RegisterCountry))
	ac := strings.ToUpper(strings.TrimSpace(acc.ActivationCountry))
	dr, dl := store.ParseDeviceRegionAndLangJSON(acc.DeviceInfoJSON)
	dr = strings.ToUpper(strings.TrimSpace(dr))
	dl = strings.TrimSpace(dl)
	if dr != "" {
		isLegacyPlaceholderUS := dr == "US" && (dl == "" || dl == "en-US") && ((rc != "" && rc != "US") || (ac != "" && ac != "US"))
		if !isLegacyPlaceholderUS {
			return dr
		}
	}
	if ac != "" {
		return ac
	}
	if rc != "" {
		return rc
	}
	if st != nil {
		if acc.ActivationIP != "" {
			if c := st.LookupCachedIPCountry(acc.ActivationIP); c != "" {
				return c
			}
		}
		if acc.RegisterIP != "" {
			if c := st.LookupCachedIPCountry(acc.RegisterIP); c != "" {
				return c
			}
		}
	}
	return ""
}

func (e *Engine) markActivationProxyTried(proxyID int64, exitIP string, activated bool) {
	if activated {
		e.markActivationProxyOutcome(proxyID, exitIP, StatusLive, nil)
		return
	}
	e.markActivationProxyOutcome(proxyID, exitIP, StatusWaitlist, nil)
}

func (e *Engine) acquireAccountKeepaliveSlot(ctx context.Context, accID int64) (func(), error) {
	if e == nil || accID <= 0 {
		return func() {}, nil
	}
	for {
		e.kaInFlightMu.Lock()
		if e.kaInFlight == nil {
			e.kaInFlight = map[int64]chan struct{}{}
		}
		waitCh, busy := e.kaInFlight[accID]
		if !busy {
			doneCh := make(chan struct{})
			e.kaInFlight[accID] = doneCh
			e.kaInFlightMu.Unlock()
			return func() {
				e.kaInFlightMu.Lock()
				if cur, ok := e.kaInFlight[accID]; ok && cur == doneCh {
					delete(e.kaInFlight, accID)
				}
				e.kaInFlightMu.Unlock()
				close(doneCh)
			}, nil
		}
		e.kaInFlightMu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (e *Engine) markActivationProxyOutcome(proxyID int64, exitIP, accountStatus string, logFn func(string)) bool {
	if proxyID > 0 || strings.TrimSpace(exitIP) != "" {
		now := time.Now()
		today := now.Format("2006-01-02")
		prefix := today + "#"
		e.actRotMu.Lock()
		e.ensureActivationMapsLocked()
		for k := range e.actDailyUsed {
			if !strings.HasPrefix(k, prefix) {
				delete(e.actDailyUsed, k)
			}
		}
		for k := range e.actDailyUsedByIP {
			if !strings.HasPrefix(k, prefix) {
				delete(e.actDailyUsedByIP, k)
			}
		}
		if proxyID > 0 {
			e.actUseCount[proxyID]++
			e.actLastFirstID = proxyID
			e.actDailyUsed[prefix+strconv.FormatInt(proxyID, 10)]++
			e.actLastReservedAt[proxyID] = now
		}
		if ip := strings.ToLower(strings.TrimSpace(exitIP)); ip != "" {
			e.actDailyUsedByIP[prefix+ip]++
			e.actLastReservedExit[ip] = now
		}
		e.actRotMu.Unlock()
	}
	if e.Store == nil {
		return false
	}
	if proxyID > 0 || strings.TrimSpace(exitIP) != "" {
		_, _ = e.Store.IncrementProxyDailyAct(proxyID, exitIP, time.Now().Format("2006-01-02"))
	}
	blacklisted, streak := e.Store.RecordActivationOutcome(proxyID, exitIP, accountStatus)
	if accountStatus == StatusDeadCheckpoint || accountStatus == StatusDeadAgeVerification {
		if blacklisted {
			e.log(logFn, "[激活专用IP自动拉黑] 代理 #%d (出口IP=%s) 连续 %d 次激活死号，已自动解锁并移入⛔黑名单死号IP", proxyID, exitIP, streak)
		} else {
			e.log(logFn, "[激活专用IP预警] 代理 #%d (出口IP=%s) 本次激活死号 (%s)，累计连续死号 %d/2 次", proxyID, exitIP, accountStatus, streak)
		}
	}
	return blacklisted
}

func (e *Engine) defaultWebTLSProfile(clientMode string) string {
	fp := strings.TrimSpace(e.Store.GetSettingDefault("default_impersonate", "safari260_ios"))
	if fp == "" {
		fp = "safari260_ios"
	}
	low := strings.ToLower(fp)
	mode := NormalizeClientMode(clientMode)
	if mode == ClientModeIOSSafari {
		if !strings.Contains(low, "safari") || !strings.Contains(low, "ios") {
			return "safari260_ios"
		}
		return fp
	}
	if mode == ClientModeWeb {
		if strings.Contains(low, "ios") || strings.Contains(low, "android") {
			return "chrome131"
		}
		return fp
	}
	return fp
}

func (e *Engine) resolveMobileSessionAndDevice(acc *store.AccountRecord) (*MobileSession, bool) {
	if acc == nil {
		return nil, false
	}
	hasRawCookies := strings.TrimSpace(acc.Cookies) != ""
	mobSess, mobErr := ParseMobileSession(acc.MobileSession)
	if mobErr != nil && hasRawCookies {
		mobSess, mobErr = ParseMobileSession(acc.Cookies)
	}
	if mobErr != nil || mobSess == nil {
		return nil, false
	}
	if dp, dErr := ParseDeviceProfile(acc.DeviceInfoJSON); dErr == nil && dp != nil {
		if mobSess.Device == nil {
			mobSess.Device = dp
		}
	} else if mobSess.Device == nil {
		seed := strings.TrimSpace(mobSess.DeviceID)
		if seed == "" {
			seed = strings.TrimSpace(acc.Email)
		}
		accCC := strings.ToUpper(strings.TrimSpace(acc.RegisterCountry))
		if accCC == "" {
			accCC = strings.ToUpper(strings.TrimSpace(acc.ActivationCountry))
		}
		if accCC == "" && e != nil && e.Store != nil {
			if strings.TrimSpace(acc.RegisterIP) != "" {
				accCC = e.Store.LookupCachedIPCountry(acc.RegisterIP)
			}
			if accCC == "" && strings.TrimSpace(acc.ActivationIP) != "" {
				accCC = e.Store.LookupCachedIPCountry(acc.ActivationIP)
			}
		}
		defLang := LangFromCountry(accCC, "en-US")
		dp := DeterministicDeviceProfile(seed, mobSess.Platform, e.Store.GetSettingDefault("default_impersonate", "safari260_ios"), defLang)
		if accCC != "" {
			dp.Region = accCC
		}
		if mobSess.DeviceID != "" {
			dp.DeviceID = mobSess.DeviceID
		}
		if mobSess.FamilyDeviceID != "" {
			dp.FamilyDeviceID = mobSess.FamilyDeviceID
		}
		if mobSess.ADID != "" {
			dp.ADID = mobSess.ADID
		}
		if mobSess.IDForAYMH != "" {
			dp.IDForAYMH = mobSess.IDForAYMH
		}
		mobSess.Device = &dp
		acc.DeviceInfoJSON = MarshalDeviceProfile(dp)
	} else if acc.DeviceInfoJSON == "" {
		acc.DeviceInfoJSON = MarshalDeviceProfile(*mobSess.Device)
	}
	return mobSess, true
}

func (e *Engine) syncMobileClientToAccount(acc *store.AccountRecord, mc *StefiMobileClient) {
	if acc == nil || mc == nil {
		return
	}
	sess := mc.ExportSession()
	// Ensure existing persisted node_id is never wiped across keepalive/recheck/redeem syncs.
	preservedNodeID := strings.TrimSpace(mc.NodeID)
	if preservedNodeID == "" && strings.TrimSpace(acc.DeviceInfoJSON) != "" {
		if prevDP, pErr := ParseDeviceProfile(acc.DeviceInfoJSON); pErr == nil && prevDP != nil {
			preservedNodeID = strings.TrimSpace(prevDP.NodeID)
		}
	}
	if preservedNodeID == "" && strings.TrimSpace(acc.MobileSession) != "" {
		if prevMS, mErr := ParseMobileSession(acc.MobileSession); mErr == nil && prevMS != nil {
			preservedNodeID = strings.TrimSpace(prevMS.NodeID)
			if preservedNodeID == "" && prevMS.Device != nil {
				preservedNodeID = strings.TrimSpace(prevMS.Device.NodeID)
			}
		}
	}
	dp := mc.ExportDeviceProfile()
	if preservedNodeID != "" {
		mc.NodeID = preservedNodeID
		sess.NodeID = preservedNodeID
		dp.NodeID = preservedNodeID
		if sess.Device != nil {
			sess.Device.NodeID = preservedNodeID
		} else {
			dpCopy := dp
			sess.Device = &dpCopy
		}
	}
	if ms := MarshalMobileSession(sess); ms != "" {
		acc.MobileSession = ms
	}
	if dpJSON := MarshalDeviceProfile(dp); dpJSON != "" {
		acc.DeviceInfoJSON = dpJSON
	}
	if acc.AccountIDMeta == "" && mc.AccountID != "" {
		acc.AccountIDMeta = mc.AccountID
	}
}

func (e *Engine) getIMAPConfig() (mmail.IMAPConfig, error) {
	email := strings.TrimSpace(e.Store.GetSettingDefault("imap_email", ""))
	auth := strings.TrimSpace(e.Store.GetSettingDefault("imap_auth_code", ""))
	if email == "" || auth == "" {
		return mmail.IMAPConfig{}, fmt.Errorf("未配置 163 邮箱 IMAP 账号或授权码")
	}
	port, _ := strconv.Atoi(e.Store.GetSettingDefault("imap_port", "993"))
	if port <= 0 {
		port = 993
	}
	return mmail.IMAPConfig{
		Host:     e.Store.GetSettingDefault("imap_host", "imap.163.com"),
		Port:     port,
		Email:    email,
		AuthCode: auth,
		Folder:   e.Store.GetSettingDefault("imap_folder", "INBOX"),
	}, nil
}

var (
	jaPrefixes = []string{"sato", "suzuki", "takahashi", "tanaka", "watanabe", "ito", "yamamoto", "nakamura", "kobayashi", "kato", "yoshida", "yamada", "kenji", "yuto", "haruto", "ren", "sakura", "yui", "aoi", "hina"}
	enPrefixes = []string{"liam", "noah", "ethan", "lucas", "mason", "olivia", "emma", "sophia", "hannah", "grace", "alex", "ryan", "chloe", "mia", "daniel", "james", "henry"}
	dePrefixes = []string{"lukas", "leon", "finn", "jonas", "felix", "paul", "hannah", "mia", "anna", "lena", "max", "ben", "tim", "marie", "sofia"}
)

func pickMailDomain(raw string) string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	domains := make([]string, 0, len(fields))
	for _, f := range fields {
		d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(f), "@")))
		if d != "" {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return ""
	}
	if len(domains) == 1 {
		return domains[0]
	}
	return domains[rand.Intn(len(domains))]
}

func (e *Engine) GenerateRandomEmail(domain, lang string) string {
	dom := pickMailDomain(domain)
	if dom == "" {
		dom = strings.TrimSpace(strings.TrimPrefix(domain, "@"))
	}
	pool := enPrefixes
	low := strings.ToLower(lang)
	if strings.HasPrefix(low, "ja") {
		pool = jaPrefixes
	} else if strings.HasPrefix(low, "de") {
		pool = dePrefixes
	}
	for i := 0; i < 30; i++ {
		p := pool[rand.Intn(len(pool))]
		num := 1000 + rand.Intn(900000)
		addr := fmt.Sprintf("%s%d@%s", p, num, dom)
		if e.Store == nil || !e.Store.AccountExists(addr) {
			return addr
		}
	}
	return fmt.Sprintf("u%d@%s", time.Now().UnixNano()%100000000, dom)
}

// GenerateEmailFromName generates an email local-part from the account name's pinyin/romaji plus varied separators and digits,
// rotating across comma-separated mail domains when configured.
func (e *Engine) GenerateEmailFromName(domain, lang, firstPinyin, lastPinyin string) string {
	dom := pickMailDomain(domain)
	if dom == "" {
		return e.GenerateRandomEmail(domain, lang)
	}
	fp := NormalizePinyinASCII(firstPinyin)
	lp := NormalizePinyinASCII(lastPinyin)
	low := strings.ToLower(lang)
	var base string
	if strings.HasPrefix(low, "ja") || strings.HasPrefix(low, "zh") || strings.HasPrefix(low, "ko") || strings.HasPrefix(low, "vi") {
		base = lp + fp
	} else {
		base = fp + lp
	}
	if base == "" {
		return e.GenerateRandomEmail(dom, lang)
	}
	for i := 0; i < 30; i++ {
		num := 100 + rand.Intn(99900)
		addr := fmt.Sprintf("%s%d@%s", base, num, dom)
		if e.Store == nil || !e.Store.AccountExists(addr) {
			return addr
		}
	}
	return fmt.Sprintf("%s%d@%s", base, time.Now().UnixNano()%1000000, dom)
}

type ProbeResult struct {
	ProxyID     int64  `json:"proxy_id"`
	URI         string `json:"uri"`
	ExitIP      string `json:"exit_ip"`
	CountryCode string `json:"country_code"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	PTR         string `json:"ptr"`
	FraudScore  int    `json:"fraud_score"`
	FraudRisk   string `json:"fraud_risk"`
	LatencyMS   int    `json:"latency_ms"`
	MuseOK      bool   `json:"muse_ok"`
	Tier        string `json:"tier"`
	Error       string `json:"error"`
}

func (e *Engine) tryReserveActivationSlot(p store.ProxyRecord, maxDailyAct int) bool {
	return e.tryReserveActivationSlotWithExit(p, "", maxDailyAct)
}

func (e *Engine) tryReserveActivationSlotWithExit(p store.ProxyRecord, actualExitIP string, maxDailyAct int) bool {
	if p.ID <= 0 && strings.TrimSpace(p.ExitIP) == "" && strings.TrimSpace(actualExitIP) == "" {
		return true
	}
	now := time.Now()
	today := now.Format("2006-01-02")
	prefix := today + "#"
	e.actRotMu.Lock()
	defer e.actRotMu.Unlock()
	e.ensureActivationMapsLocked()
	for k := range e.actDailyUsed {
		if !strings.HasPrefix(k, prefix) {
			delete(e.actDailyUsed, k)
		}
	}
	for k := range e.actDailyUsedByIP {
		if !strings.HasPrefix(k, prefix) {
			delete(e.actDailyUsedByIP, k)
		}
	}
	cycleMin, _, _ := e.ipCyclePolicySettings()
	if cycleMin > 0 && !e.isActivationCycleReadyLocked(p, actualExitIP, cycleMin, now) {
		return false
	}
	idKey := prefix + strconv.FormatInt(p.ID, 10)
	ipKeySet := map[string]bool{}
	for _, rawIP := range []string{p.ExitIP, actualExitIP} {
		if ip := strings.ToLower(strings.TrimSpace(rawIP)); ip != "" {
			ipKeySet[ip] = true
		}
	}
	if maxDailyAct > 0 {
		dbUsed := 0
		if strings.TrimSpace(p.DailyActDate) == today {
			dbUsed = p.DailyActCount
		}
		memUsed := 0
		if p.ID > 0 {
			memUsed = e.actDailyUsed[idKey]
		}
		for ip := range ipKeySet {
			if ipUsed := e.actDailyUsedByIP[prefix+ip]; ipUsed > memUsed {
				memUsed = ipUsed
			}
		}
		if dbUsed > memUsed {
			memUsed = dbUsed
		}
		if memUsed >= maxDailyAct {
			return false
		}
		if p.ID > 0 {
			e.actDailyUsed[idKey] = memUsed + 1
		}
		for ip := range ipKeySet {
			e.actDailyUsedByIP[prefix+ip] = memUsed + 1
		}
	}
	if p.ID > 0 {
		e.actUseCount[p.ID]++
		e.actLastReservedAt[p.ID] = now
	}
	for ip := range ipKeySet {
		e.actLastReservedExit[ip] = now
	}
	return true
}

func (e *Engine) releaseReservedActivationSlot(proxyID int64, maxDailyAct int) {
	e.releaseReservedActivationSlotWithExit(proxyID, "", maxDailyAct, false)
}

func (e *Engine) releaseReservedActivationSlotWithExit(proxyID int64, exitIP string, maxDailyAct int, clearCycle bool) {
	if proxyID <= 0 && strings.TrimSpace(exitIP) == "" {
		return
	}
	prefix := time.Now().Format("2006-01-02") + "#"
	ip := strings.ToLower(strings.TrimSpace(exitIP))
	e.actRotMu.Lock()
	if maxDailyAct > 0 {
		if proxyID > 0 {
			k := prefix + strconv.FormatInt(proxyID, 10)
			if cur := e.actDailyUsed[k]; cur > 0 {
				e.actDailyUsed[k] = cur - 1
			}
		}
		if ip != "" {
			ik := prefix + ip
			if cur := e.actDailyUsedByIP[ik]; cur > 0 {
				e.actDailyUsedByIP[ik] = cur - 1
			}
		}
	}
	if clearCycle {
		if proxyID > 0 && e.actLastReservedAt != nil {
			delete(e.actLastReservedAt, proxyID)
		}
		if ip != "" && e.actLastReservedExit != nil {
			delete(e.actLastReservedExit, ip)
		}
	}
	e.actRotMu.Unlock()
}

// ProbeProxy tests a single proxy for exit IP, cleanliness, Scamalytics, and muse.ai open_home + consent + restart.
func (e *Engine) ProbeProxy(ctx context.Context, p store.ProxyRecord, maxFraudScore int, allowHosting bool, targetTierOnPass string) ProbeResult {
	res := ProbeResult{
		ProxyID:    p.ID,
		URI:        p.URI,
		FraudScore: -1,
		Tier:       store.TierUnusable,
	}
	if maxFraudScore <= 0 {
		maxFraudScore = 25
	}
	if targetTierOnPass == "" {
		targetTierOnPass = store.TierWaitlistOnly
	}
	saveProbe := func(tier, errMsg string, museOK bool) {
		if ctx.Err() != nil {
			return
		}
		_ = e.Store.UpdateProxyProbeResult(p.ID, res.ExitIP, res.CountryCode, res.City, res.ISP, res.PTR, res.FraudScore, res.FraudRisk, res.LatencyMS, tier, errMsg, museOK)
	}
	if ctx.Err() != nil {
		res.Error = ctx.Err().Error()
		return res
	}
	t0 := time.Now()
	profile := e.defaultWebTLSProfile(ClientModeIOSSafari)
	c, err := NewClient(ctx, p.URI, profile, "auto", 30)
	if err != nil {
		res.Error = err.Error()
		res.LatencyMS = int(time.Since(t0).Milliseconds())
		saveProbe(store.TierUnusable, res.Error, false)
		return res
	}
	defer c.Close()

	ipInfo, err := c.InspectExitIP()
	if err != nil {
		res.Error = "出口IP探测失败: " + err.Error()
		res.LatencyMS = int(time.Since(t0).Milliseconds())
		saveProbe(store.TierUnusable, res.Error, false)
		return res
	}
	res.ExitIP = ipInfo.IP
	res.CountryCode = ipInfo.CountryCode
	res.City = ipInfo.City
	res.ISP = ipInfo.ISP
	res.PTR = ipInfo.PTR
	if ipInfo.CountryCode != "" {
		c.SetLangWithRegion(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
	}

	if (!e.allowDirtyProxy() && ipInfo.Proxy) || (!allowHosting && ipInfo.Hosting) {
		res.Error = fmt.Sprintf("脏IP标记 (proxy=%v, hosting=%v)", ipInfo.Proxy, ipInfo.Hosting)
		res.LatencyMS = int(time.Since(t0).Milliseconds())
		saveProbe(store.TierUnusable, res.Error, false)
		return res
	}

	if sc, err := c.CheckScamalytics(ipInfo.IP); err == nil {
		if sc.HasScore {
			res.FraudScore = sc.Score
		}
		res.FraudRisk = sc.Risk
		if sc.AnonVPN || sc.PublicProx {
			res.Error = fmt.Sprintf("Scamalytics 标记匿名VPN/公开代理 (vpn=%v, proxy=%v)", sc.AnonVPN, sc.PublicProx)
			res.LatencyMS = int(time.Since(t0).Milliseconds())
			saveProbe(store.TierUnusable, res.Error, false)
			return res
		}
		if sc.HasScore && sc.Score > maxFraudScore {
			res.Error = fmt.Sprintf("Scamalytics 欺诈分过高 (%d > %d)", sc.Score, maxFraudScore)
			res.LatencyMS = int(time.Since(t0).Milliseconds())
			saveProbe(store.TierUnusable, res.Error, false)
			return res
		}
	}

	home, err := c.OpenHome()
	if err != nil && isTransientProbeNetErr(err) {
		if sleepWithContext(ctx, 1500*time.Millisecond) == nil {
			home, err = c.OpenHome()
		}
	}
	if err != nil || home.StatusCode != 200 {
		if err != nil {
			res.Error = "muse.ai 首页失败: " + sanitizeProbeErr(err.Error())
		} else {
			res.Error = fmt.Sprintf("muse.ai 首页 HTTP %d", home.StatusCode)
		}
		res.LatencyMS = int(time.Since(t0).Milliseconds())
		saveProbe(store.TierUnusable, res.Error, false)
		return res
	}
	if _, err := c.ConsentStatus(); err != nil {
		res.Error = "consent/status 失败: " + err.Error()
		res.LatencyMS = int(time.Since(t0).Milliseconds())
		saveProbe(store.TierUnusable, res.Error, false)
		return res
	}
	csrf, err := c.Restart()
	if err != nil || csrf == "" {
		if err != nil {
			res.Error = "native/restart 失败: " + err.Error()
		} else {
			res.Error = "native/restart 未返回 csrf"
		}
		res.LatencyMS = int(time.Since(t0).Milliseconds())
		saveProbe(store.TierUnusable, res.Error, false)
		return res
	}

	res.MuseOK = true
	res.LatencyMS = int(time.Since(t0).Milliseconds())
	if p.Tier == store.TierActivationOnly || p.LockedActivation || store.IsBlockedTier(p.Tier) {
		res.Tier = p.Tier
		if p.LockedActivation && res.Tier == "" {
			res.Tier = store.TierActivationOnly
		}
	} else {
		res.Tier = targetTierOnPass
	}
	saveProbe(res.Tier, "", true)
	return res
}

type RegisterOptions struct {
	ClientMode        string              `json:"client_mode"`         // ios (default) | android | web | ios_safari
	Email             string              `json:"email"`               // optional; auto-generated if empty
	MailDomain        string              `json:"mail_domain"`         // fallback to setting
	ProxyID           int64               `json:"proxy_id"`            // optional explicit proxy ID
	FallbackProxies   []store.ProxyRecord `json:"-"`                   // runtime pool snapshot for waitlist switch-IP retry
	WaitlistRetryMax  int                 `json:"waitlist_retry_max"`  // max fallback proxies on waitlist join failure (default 5)
	AllowActivationIP bool                `json:"allow_activation_ip"` // default false! Hard guard against misusing activation_only IPs
	InviteCode        string              `json:"invite_code"`         // optional explicit code; otherwise pick from DB pool
	InviteExhausted   *atomic.Bool        `json:"-"`                   // shared circuit breaker when manual invite code returns used_up/invalid
	AutoAddOwnInvite  bool                `json:"auto_add_own_invite"`
	Enable2FA         bool                `json:"enable_2fa"`
	SetPassword       bool                `json:"set_password"`
	LogFn             func(string)
}

func (e *Engine) log(fn func(string), format string, args ...any) {
	if fn != nil {
		fn(fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...)))
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var transientSomethingWentWrongTexts = []string{
	"something went wrong. please try again later.",
	"문제가 발생했습니다. 나중에 다시 시도해주세요.",
	"문제가 발생했습니다. 나중에 다시 시도해 주세요.",
	"エラーが発生しました。しばらくしてからもう一度お試しください。",
	"出现错误，请稍后重试。",
	"出了点问题，请稍后再试。",
	"发生错误，请稍后再试。",
	"發生錯誤，請稍後再試。",
	"出現錯誤，請稍後再試。",
	"發生了錯誤，請稍後再試。",
	"etwas ist schiefgelaufen. bitte versuchen sie es später erneut.",
	"es ist ein fehler aufgetreten. bitte versuchen sie es später erneut.",
	"une erreur s'est produite. veuillez réessayer plus tard.",
	"un problème est survenu. veuillez réessayer plus tard.",
	"algo salió mal. por favor, inténtalo de nuevo más tarde.",
	"algo salió mal. inténtalo de nuevo más tarde.",
	"si è verificato un errore. riprova più tardi.",
	"qualcosa è andato storto. riprova più tardi.",
	"er is iets misgegaan. probeer het later opnieuw.",
	"algo deu errado. tente novamente mais tarde.",
	"เกิดข้อผิดพลาด โปรดลองอีกครั้งในภายหลัง",
	"đã xảy ra lỗi. vui lòng thử lại sau.",
	"terjadi kesalahan. silakan coba lagi nanti.",
	"noget gik galt. prøv igen senere.",
	"ceva nu a mers bine. te rugăm să încerci din nou mai târziu.",
}

func isTransientSomethingWentWrong403(err error) bool {
	me, ok := err.(*MuseError)
	if !ok || me == nil || me.StatusCode != 403 {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(me.ErrorType), "registrationblocked") ||
		strings.Contains(strings.ToLower(me.Message), "registrationblocked") {
		return false
	}
	for _, k := range []string{"error_type", "type"} {
		if v, ok := me.Payload[k].(string); ok && strings.EqualFold(strings.TrimSpace(v), "registrationblocked") {
			return false
		}
	}
	candidates := []string{me.Message}
	for _, k := range []string{"display_detail", "detail", "message", "error"} {
		if v, ok := me.Payload[k].(string); ok && v != "" {
			candidates = append(candidates, v)
		}
	}
	for _, txt := range candidates {
		low := strings.ToLower(txt)
		for _, pat := range transientSomethingWentWrongTexts {
			if strings.Contains(low, pat) {
				return true
			}
		}
	}
	return false
}

func isInvalidNameError(err error) bool {
	me, ok := err.(*MuseError)
	if !ok || me == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(me.ErrorType), "invalidName") {
		return true
	}
	low := strings.ToLower(me.Message)
	return strings.Contains(low, "invalidname") || strings.Contains(low, "name isn't allowed")
}

func (e *Engine) recordExitIPGeo(ipInfo *ExitIPInfo) {
	if e == nil || e.Store == nil || ipInfo == nil {
		return
	}
	ip := strings.TrimSpace(ipInfo.IP)
	cc := strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
	if ip != "" && cc != "" {
		_ = e.Store.BackfillProxyGeoByExitIP(ip, cc, ipInfo.City, ipInfo.ISP)
	}
}

func (e *Engine) promoteLiveActivationProxy(exitIP, proxyURI string, logFn func(string)) {
	e.Store.RecordLiveProxySuccess(exitIP, proxyURI)
	if e.Store.GetSettingDefault("auto_record_activation_ips", "true") != "true" {
		return
	}
	promoted, err := e.Store.PromoteActivationProxy(exitIP, proxyURI, "auto_activation_promote")
	if err == nil && promoted {
		e.log(logFn, "[激活专用IP晋升] 出口 IP %s 可直接激活，已自动晋升并锁定为 activation_only", exitIP)
	}
}

// RegisterOnce executes the full muse.ai registration flow with:
//   - Hard anti-misuse guard blocking activation_only IPs during ordinary registration
//   - Instant 5-state classification (live / waitlist / pending_activation / dead_checkpoint / dead_age_verification)
//   - Dead account instant short-circuit
//   - Atomic 30-use invite code pool redemption & strict owner account binding for auto-added codes
func (e *Engine) RegisterOnce(ctx context.Context, opt RegisterOptions) (*store.AccountRecord, error) {
	imapCfg, err := e.getIMAPConfig()
	if err != nil {
		return nil, err
	}

	// Pick proxy with strict activation-only IP guard + dead/blacklisted IP guard
	var proxyRec *store.ProxyRecord
	activationGuard := e.Store.GetActivationOnlyIPSet()
	blacklistGuard := e.Store.GetBlacklistedIPSet()

	if opt.ProxyID > 0 {
		p, err := e.Store.GetProxyByID(opt.ProxyID)
		if err != nil {
			return nil, fmt.Errorf("未找到指定代理 #%d", opt.ProxyID)
		}
		if !opt.AllowActivationIP && (p.Tier == store.TierActivationOnly || p.LockedActivation || activationGuard[p.ExitIP]) {
			return nil, fmt.Errorf("激活专用 IP 防误用拦截：代理 #%d (%s) 已锁定为激活专用，禁止用于普通注册", p.ID, p.ExitIP)
		}
		if p.Tier == store.TierAgeVerification {
			return nil, fmt.Errorf("触发年龄验证 IP 拦截：代理 #%d (%s) 已移入【触发年龄验证】分组，后续不再使用", p.ID, p.ExitIP)
		}
		if p.Tier == store.TierBlacklisted || blacklistGuard[p.ExitIP] {
			return nil, fmt.Errorf("黑名单 IP 拦截：代理 #%d (%s) 曾触发死号/风控或年龄验证已隔离，禁止用于注册", p.ID, p.ExitIP)
		}
		proxyRec = p
	} else {
		list, err := e.Store.ListProxies(store.TierWaitlistOnly)
		if err != nil || len(list) == 0 {
			return nil, fmt.Errorf("等待名单可用代理池为空，请先筛选或导入 waitlist_only 代理")
		}
		for i := range list {
			p := list[i]
			if !opt.AllowActivationIP && (p.LockedActivation || activationGuard[p.ExitIP]) {
				continue
			}
			if blacklistGuard[p.ExitIP] {
				continue
			}
			proxyRec = &p
			break
		}
		if proxyRec == nil {
			return nil, fmt.Errorf("未找到未受激活专用/黑名单拦截保护的可用代理")
		}
	}

	modeRaw := strings.TrimSpace(opt.ClientMode)
	if modeRaw == "" {
		modeRaw = e.Store.GetSettingDefault("default_client_mode", ClientModeIOS)
	}
	clientMode := NormalizeClientMode(modeRaw)
	if clientMode == ClientModeAndroid || clientMode == ClientModeIOS || clientMode == ClientModeWindows {
		return e.registerMobileOnce(ctx, opt, clientMode, proxyRec, imapCfg, activationGuard, blacklistGuard)
	}

	profile := e.defaultWebTLSProfile(clientMode)
	e.log(opt.LogFn, "开始注册 [%s]，使用代理 #%d (%s / %s)", ClientModeLabel(clientMode), proxyRec.ID, proxyRec.ExitIP, mproxy.MaskProxyDisplay(proxyRec.URI))

	c, err := NewClient(ctx, proxyRec.URI, profile, "auto", 45)
	if err != nil {
		return nil, fmt.Errorf("初始化代理会话失败: %w", err)
	}
	defer c.Close()

	// Real-time exit IP check + runtime activation-only IP guard!
	ipInfo, err := c.InspectExitIP()
	if err != nil {
		return nil, fmt.Errorf("探测出口 IP 失败: %w", err)
	}
	e.recordExitIPGeo(ipInfo)
	exitIP := ipInfo.IP
	if !opt.AllowActivationIP && activationGuard[exitIP] {
		return nil, fmt.Errorf("激活专用 IP 运行时防误用拦截：当前出口 IP %s 属于激活专用名单，已中止普通注册", exitIP)
	}
	if blacklistGuard[exitIP] {
		return nil, fmt.Errorf("黑名单/触发年龄验证 IP 运行时拦截：当前出口 IP %s 曾触发死号或年龄验证，已中止注册", exitIP)
	}
	if ipInfo.Proxy {
		if !e.allowDirtyProxy() {
			return nil, fmt.Errorf("脏代理预检拦截：当前出口 IP %s (%s, %s) 被标记为 proxy=true，已中止注册", exitIP, ipInfo.CountryCode, ipInfo.ISP)
		}
		e.log(opt.LogFn, "[注意] allow_dirty_proxy=true，已放行 proxy=true 出口 IP %s (%s, %s)", exitIP, ipInfo.CountryCode, ipInfo.ISP)
	}
	if ipInfo.CountryCode != "" {
		c.SetLangWithRegion(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
	}
	regCountry := strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
	e.log(opt.LogFn, "出口 IP=%s (%s, %s) lang=%s wd=%s", exitIP, ipInfo.CountryCode, ipInfo.ISP, c.Lang, c.ViewportWD)

	firstName, lastName, firstPinyin, lastPinyin := RandomNameWithPinyin(c.Lang)
	email := strings.TrimSpace(opt.Email)
	if email == "" {
		dom := opt.MailDomain
		if dom == "" {
			dom = e.Store.GetSettingDefault("mail_domain", "")
		}
		if dom == "" {
			return nil, fmt.Errorf("未提供邮箱且未配置随机邮箱域名 (mail_domain)")
		}
		email = e.GenerateEmailFromName(dom, c.Lang, firstPinyin, lastPinyin)
	}
	dob := RandomDOB()
	e.log(opt.LogFn, "目标邮箱=%s 姓名=%s %s (%s %s) 生日=%s", email, lastName, firstName, lastPinyin, firstPinyin, dob)

	// Step 1: Open home + consent + restart
	if _, err := c.OpenHome(); err != nil {
		return nil, err
	}
	_, _ = c.ConsentStatus()
	if _, err := c.Restart(); err != nil {
		return nil, err
	}

	funnel := &CAAFunnel{Client: c}
	funnel.PageShown()
	time.Sleep(time.Duration(1400+rand.Intn(1300)) * time.Millisecond)
	funnel.Focus()
	time.Sleep(time.Duration(350+rand.Intn(700)) * time.Millisecond)
	funnel.ContinueClicked()
	funnel.RegistrationStart()

	// Record IMAP UID baseline before sending OTP
	minUID, err := mmail.GetLatestUID(ctx, imapCfg)
	if err != nil {
		e.log(opt.LogFn, "警告: 读取 IMAP 基线 UID 失败 (%v)，将使用全量扫描", err)
	} else {
		e.log(opt.LogFn, "IMAP 基线 UID=%d，发送验证码...", minUID)
	}

	if err := e.waitOTPSendSlot(ctx); err != nil {
		return nil, err
	}
	if _, err := c.SendOTP(email); err != nil {
		return nil, err
	}

	otp, err := mmail.PollMetaOTP(ctx, imapCfg, email, minUID, 90*time.Second, 3*time.Second, 6)
	if err != nil {
		e.log(opt.LogFn, "首次等待邮箱验证码超时 (%v)，重发一次 SendOTP 重试...", err)
		minUID2, _ := mmail.GetLatestUID(ctx, imapCfg)
		if minUID2 > minUID {
			minUID = minUID2
		}
		if sErr := e.waitOTPSendSlot(ctx); sErr == nil {
			if _, rErr := c.SendOTP(email); rErr == nil {
				otp, err = mmail.PollMetaOTP(ctx, imapCfg, email, minUID, 75*time.Second, 3*time.Second, 6)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("获取邮箱验证码失败: %w", err)
		}
	}
	e.log(opt.LogFn, "收到 6 位验证码=%s，提交 confirm-otp", otp)
	funnel.OTPTyped()

	confirmData, err := c.ConfirmOTP(otp)
	if err != nil {
		return nil, err
	}
	regState, _ := confirmData["registration_state"].(string)
	if regState == "account_selection_required" {
		if accs, ok := confirmData["accounts"].([]any); ok && len(accs) > 0 {
			if firstAcc, ok := accs[0].(map[string]any); ok {
				if aid, _ := firstAcc["account_id"].(string); aid != "" {
					e.log(opt.LogFn, "confirm-otp 返回多账户选择，选择 account_id=%s", aid)
					if selData, sErr := c.SelectAccount(aid); sErr == nil {
						confirmData = selData
						regState, _ = confirmData["registration_state"].(string)
					} else {
						return nil, sErr
					}
				}
			}
		}
	}
	funnel.OTPSuccess()

	usedPassword := ""
	needsCompletion := regState == "completion_required" || (regState == "" && c.FRLAccessToken == "")
	if needsCompletion {
		funnel.BirthdayStart()
		time.Sleep(time.Duration(2200+rand.Intn(1900)) * time.Millisecond)
		funnel.BirthdayNext()
		reqName, _ := confirmData["requires_name"].(bool)
		fn, ln := "", ""
		if reqName {
			fn, ln = firstName, lastName
		}
		compRetries := 3 + rand.Intn(2)
		comp403Used := 0
		nameRetriesUsed := 0
		for {
			_, err = c.RegisterCompletion(dob, fn, ln, "")
			if err == nil {
				break
			}
			if me, ok := err.(*MuseError); ok && me.ErrorType == "passwordRequired" {
				candPwd := mcrypto.GenerateStrongPassword(14)
				e.log(opt.LogFn, "服务端要求设置密码 (passwordRequired)，自动加密密码重试 register-completion")
				if _, err2 := c.RegisterCompletion(dob, fn, ln, candPwd); err2 == nil {
					usedPassword = candPwd
					err = nil
					break
				} else {
					err = err2
				}
			}
			if isInvalidNameError(err) && nameRetriesUsed < 2 {
				nameRetriesUsed++
				fbLang := c.Lang
				if nameRetriesUsed >= 2 {
					fbLang = "en-US"
				}
				firstName, lastName, _, _ = RandomNameWithPinyin(fbLang)
				fn, ln = firstName, lastName
				e.log(opt.LogFn, "register-completion 命中 invalidName，更换随机姓名重试 (%d/2) -> %s %s", nameRetriesUsed, ln, fn)
				_ = sleepWithContext(ctx, time.Duration(1000+rand.Intn(1500))*time.Millisecond)
				continue
			}
			if isTransientSomethingWentWrong403(err) && comp403Used < compRetries {
				comp403Used++
				e.log(opt.LogFn, "register-completion 命中瞬时 403 (Something went wrong)，刷新重试 (%d/%d)...", comp403Used, compRetries)
				_ = sleepWithContext(ctx, time.Duration(2000+rand.Intn(3000))*time.Millisecond)
				continue
			}
			break
		}
		if err != nil {
			if me, ok := err.(*MuseError); ok && (me.ErrorType == "registrationBlocked" || strings.Contains(strings.ToLower(me.Message), "registrationblocked")) && !isTransientSomethingWentWrong403(err) {
				cycleMin, _, maxStreak := e.ipCyclePolicySettings()
				bl, streak, _ := e.Store.RecordRegBlockedStrike(proxyRec.ID, exitIP, proxyRec.URI, maxStreak)
				if bl {
					e.log(opt.LogFn, "[自动拉黑] 出口 IP %s 连续 %d 次触发 registrationBlocked，已自动移入黑名单池", exitIP, streak)
				} else if cycleMin > 0 {
					e.log(opt.LogFn, "[冷却防误杀] 出口 IP %s 触发 registrationBlocked (%d/%d)，已进入 %d 分钟冷却而非直接拉黑", exitIP, streak, maxStreak, cycleMin)
				} else {
					e.log(opt.LogFn, "[激活专用IP保护] 出口 IP %s 属于激活专用名单，触发 registrationBlocked 但受保护跳过拉黑", exitIP)
				}
			}
			return nil, err
		}
		funnel.CreateSuccess(c.AccountID)
	}
	funnel.LoginSuccess(c.AccountID)

	// Bootstrap auth.meta.com + save-account + auth/check
	bootURL := ""
	if c.FRLAccessToken != "" {
		bootURL, _ = c.BootstrapAuthMeta(c.FRLAccessToken)
		_, _ = c.SaveAccount(bootURL)
	}
	chkCode, chkData, _ := c.AuthCheck()
	chkType, _ := chkData["type"].(string)
	chkReason, _ := chkData["reason"].(string)
	e.log(opt.LogFn, "auth/check HTTP %d type=%s reason=%s boot=%s", chkCode, chkType, chkReason, bootURL)

	c.SendFalco(uuid.NewString(), []map[string]any{
		FalcoPerf("https://muse.ai/", "navigate"),
		FalcoInteraction("https://muse.ai/", "page_load", "main_app", "page_load", c.Lang),
	}, "loggedIn")

	live := false
	ageRequired := strings.Contains(bootURL, "/access/verification")
	isCheckpointDead := chkType == "checkpointRequired"
	var wlInfo *WaitlistInfo
	wlJoined := false
	wlStatus := ""

	if isCheckpointDead {
		e.log(opt.LogFn, "[即时定性] 命中风控检查点 checkpointRequired（死号），立即跳过无效激活与等待名单重试")
		if avCode, avData, err := c.AgeVerificationStatus(); err == nil && avCode == 200 {
			if st, _ := avData["state"].(string); st == "REQUIRED" {
				ageRequired = true
			}
		}
	} else {
		for i := 0; i < 2; i++ {
			_, _ = c.AcceptTOS("")
			if c.IsLive() {
				live = true
				break
			}
			time.Sleep(1200 * time.Millisecond)
		}
		if !live && !ageRequired {
			if avCode, avData, err := c.AgeVerificationStatus(); err == nil && avCode == 200 {
				if st, _ := avData["state"].(string); st == "REQUIRED" {
					ageRequired = true
				}
			}
		}
	}

	var waitlistClient *Client
	defer func() {
		if waitlistClient != nil {
			waitlistClient.Close()
		}
	}()

	regExitIP := exitIP
	regProxyURI := proxyRec.URI
	actCountry := regCountry

	if !live && !ageRequired && !isCheckpointDead {
		var wlErr error
		wlInfo, wlErr = c.CheckWaitlistStatus()
		shouldRetryWL := false
		if wlErr != nil {
			shouldRetryWL = true
			e.log(opt.LogFn, "check_waitlist_status 异常 (%v)，准备切备用 IP 重试...", wlErr)
		} else if wlInfo != nil && wlInfo.NeedsWaitlist {
			if wlInfo.AlreadyJoined {
				wlJoined = true
				wlStatus = wlInfo.State
			} else {
				ok, st, _, _ := c.JoinWaitlist(wlInfo.Source)
				e.log(opt.LogFn, "join_waitlist ok=%v status=%s", ok, st)
				if ok && (st == "admitted" || st == "activated") {
					_, _ = c.AcceptTOS("")
					live = c.IsLive()
					wlStatus = st
					if !live {
						wlJoined = true
					}
				} else if ok && st == "waitlisted" {
					wlJoined = true
					wlStatus = "waitlisted"
				} else {
					shouldRetryWL = true
				}
			}
		}

		if shouldRetryWL && len(opt.FallbackProxies) > 0 {
			maxRetries := opt.WaitlistRetryMax
			if maxRetries <= 0 {
				maxRetries = 5
			}
			sw := e.retryWaitlistWithProxySwitch(ctx, c, proxyRec.URI, opt.FallbackProxies, maxRetries, opt.AllowActivationIP, opt.LogFn)
			if sw.ok {
				waitlistClient = sw.client
				if sw.exitIP != "" {
					exitIP = sw.exitIP
				}
				if sw.proxyURI != "" {
					proxyRec.URI = sw.proxyURI
				}
				if sw.countryCode != "" {
					actCountry = strings.ToUpper(strings.TrimSpace(sw.countryCode))
				}
				if sw.alreadyLive {
					live = true
					wlStatus = "activated"
				} else if sw.status == "admitted" || sw.status == "activated" {
					_, _ = waitlistClient.AcceptTOS("")
					live = waitlistClient.IsLive()
					wlStatus = sw.status
					if !live {
						wlJoined = true
					}
				} else {
					wlJoined = true
					wlStatus = sw.status
				}
			}
		}
	}

	actExitIP := regExitIP
	if strings.TrimSpace(exitIP) != "" {
		actExitIP = exitIP
	}
	actProxyURI := regProxyURI
	if strings.TrimSpace(proxyRec.URI) != "" {
		actProxyURI = proxyRec.URI
	}

	runner := c
	if waitlistClient != nil {
		runner = waitlistClient
	}

	wlReason := ""
	if wlInfo != nil {
		wlReason = wlInfo.Reason
	}
	cls := ClassifyRegisteredAccount(live, wlJoined, wlStatus, chkType, chkReason, ageRequired, wlReason, bootURL)
	e.log(opt.LogFn, "[账号定性] %s -> %s", cls.Status, cls.Label)

	ckHdr, ckExps := runner.ExportCookiesWithExpiry()
	webDP := DeterministicDeviceProfile(email, clientMode, profile, c.Lang)
	if regCountry != "" {
		webDP.Region = regCountry
	}
	acc := &store.AccountRecord{
		Email:          email,
		Password:       usedPassword,
		FirstName:      firstName,
		LastName:       lastName,
		DateOfBirth:    dob,
		Status:          cls.Status,
		StatusDetail:    cls.Label,
		StatusTag:       cls.Tag,
		RegisterIP:      regExitIP,
		RegisterProxy:   regProxyURI,
		RegisterCountry: regCountry,
		AccountIDMeta:   runner.AccountID,
		Cookies:         ckHdr,
		CookiesExpJSON:  ExportCookiesExpJSON(ckExps),
		DeviceInfoJSON:  MarshalDeviceProfile(webDP),
	}

	// Persist account first so acc.ID is populated for invite redemption logs!
	if live {
		acc.ActivationIP = actExitIP
		acc.ActivationProxy = actProxyURI
		acc.ActivationCountry = actCountry
	}
	accID, err := e.Store.UpsertAccount(acc)
	if err != nil {
		return acc, err
	}
	acc.ID = accID

	// If live, promote IP & complete VM wake, invite redemption (max 30 uses), scratch own code, password & 2FA!
	if live {
		e.promoteLiveActivationProxy(actExitIP, actProxyURI, opt.LogFn)
		if regExitIP != "" && regExitIP != actExitIP {
			e.Store.RecordWaitlistIP(regExitIP, regProxyURI)
		}
		e.completeLiveAccount(ctx, runner, acc, opt)
		if _, err2 := e.Store.UpsertAccount(acc); err2 != nil {
			return acc, err2
		}
	} else if cls.Status == StatusDeadAgeVerification {
		if isolated, _ := e.Store.RecordAgeVerificationIP(actExitIP, actProxyURI, cls.Status); isolated {
			e.log(opt.LogFn, "[年龄验证自动隔离] 出口 IP %s 触发年龄验证，已移入【触发年龄验证】分组且后续不再使用（激活专用 IP 受保护）", actExitIP)
		} else {
			e.log(opt.LogFn, "[激活专用IP保护] 出口 IP %s 属于激活专用名单，产生 %s 但受保护跳过隔离", actExitIP, cls.Status)
		}
	} else if cls.Status == StatusDeadCheckpoint {
		if bl, _ := e.Store.RecordDeadIP(actExitIP, actProxyURI, cls.Status); bl {
			e.log(opt.LogFn, "[死号自动拉黑] 出口 IP %s 产生 %s，已自动归入黑名单池（激活专用 IP 受保护不拉黑）", actExitIP, cls.Status)
		} else {
			e.log(opt.LogFn, "[激活专用IP保护] 出口 IP %s 属于激活专用名单，产生 %s 但受保护跳过拉黑", actExitIP, cls.Status)
		}
	} else if cls.Status == StatusWaitlist || cls.Status == StatusPendingActivation {
		e.Store.RecordWaitlistIP(regExitIP, regProxyURI)
		e.log(opt.LogFn, "[等候名单IP记录] 出口 IP %s 已记录为等候名单可用 IP", regExitIP)
	}

	// If live and scratched own invite code -> auto-add strictly bound to this account!
	if live && acc.OwnInviteCode != "" && opt.AutoAddOwnInvite {
		if addErr := e.Store.AddInviteCode(acc.OwnInviteCode, "auto", acc.ID, acc.Email, store.DefaultOwnInviteMaxUses, "活号自动刮取入池"); addErr != nil {
			e.log(opt.LogFn, "自动入池邀请码失败: %v", addErr)
		} else {
			e.log(opt.LogFn, "已将本号专属邀请码 %s 自动入池（最大 %d 次，绑定账号 #%d %s）", acc.OwnInviteCode, store.DefaultOwnInviteMaxUses, acc.ID, acc.Email)
		}
	}

	return acc, nil
}

// recoverExistingRegistrationViaOTP recovers a freshly created account when register_completion
// returned a transient 5xx (actually committing server-side) and the subsequent retry hits
// 409 emailAlreadyInUse. It re-runs Start -> SendOTP -> PollMetaOTP -> ConfirmOTP on the same
// client/device/IP session.
func (e *Engine) recoverExistingRegistrationViaOTP(
	ctx context.Context,
	c *StefiMobileClient,
	imapCfg mmail.IMAPConfig,
	email, modeTag string,
	logFn func(string),
) error {
	c.CompletionHandle = ""
	c.AuthState = ""
	c.SelectionState = ""
	if _, err := c.Start(""); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	minUID, _ := mmail.GetLatestUID(ctx, imapCfg)
	if err := e.waitOTPSendSlot(ctx); err != nil {
		return err
	}
	if _, err := c.SendOTP(email, ""); err != nil {
		return fmt.Errorf("send_otp: %w", err)
	}
	e.log(logFn, "[%s] [5xx找回] 已重发登录验证码 (基线 UID=%d)，等待收信...", modeTag, minUID)
	otp, err := mmail.PollMetaOTP(ctx, imapCfg, email, minUID, 90*time.Second, 3*time.Second, 6)
	if err != nil {
		return fmt.Errorf("poll_otp: %w", err)
	}
	conf, err := c.ConfirmOTP(otp)
	if err != nil {
		return fmt.Errorf("confirm_otp: %w", err)
	}
	if regState, _ := conf["registration_state"].(string); regState == "account_selection_required" {
		if accs, ok := conf["accounts"].([]any); ok && len(accs) > 0 {
			if firstAcc, ok := accs[0].(map[string]any); ok {
				ref, _ := firstAcc["account_ref"].(string)
				if ref == "" {
					ref, _ = firstAcc["account_id"].(string)
				}
				if ref != "" {
					if _, sErr := c.SelectAccount(ref); sErr != nil {
						return fmt.Errorf("select_account: %w", sErr)
					}
				}
			}
		}
	}
	if c.AbraAccessToken == "" && c.FRLAccessToken == "" {
		return fmt.Errorf("confirm_otp 未返回有效访问令牌")
	}
	return nil
}

func (e *Engine) iosRegJitterDelay(minKey, maxKey string, defMin, defMax, floorMin, ceilMax int) time.Duration {
	minVal, maxVal := defMin, defMax
	if e != nil && e.Store != nil {
		if raw := strings.TrimSpace(e.Store.GetSettingDefault(minKey, "")); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil {
				minVal = v
			}
		}
		if raw := strings.TrimSpace(e.Store.GetSettingDefault(maxKey, "")); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil {
				maxVal = v
			}
		}
	}
	if minVal < floorMin {
		minVal = floorMin
	}
	if minVal > ceilMax {
		minVal = ceilMax
	}
	if maxVal < minVal {
		maxVal = minVal
	}
	if maxVal > ceilMax {
		maxVal = ceilMax
	}
	span := maxVal - minVal
	if span <= 0 {
		return time.Duration(minVal) * time.Millisecond
	}
	return time.Duration(minVal+rand.Intn(span+1)) * time.Millisecond
}

func (e *Engine) registerMobileOnce(
	ctx context.Context,
	opt RegisterOptions,
	mode string,
	proxyRec *store.ProxyRecord,
	imapCfg mmail.IMAPConfig,
	activationGuard map[string]bool,
	blacklistGuard map[string]bool,
) (*store.AccountRecord, error) {
	modeTag := strings.ToUpper(mode)
	e.log(opt.LogFn, "[%s] 开始注册 [%s]，使用代理 #%d (%s / %s)", modeTag, ClientModeLabel(mode), proxyRec.ID, proxyRec.ExitIP, mproxy.MaskProxyDisplay(proxyRec.URI))

	tlsFP := ""
	if mode == ClientModeIOS {
		candFP := strings.TrimSpace(e.Store.GetSettingDefault("default_impersonate", "safari260_ios"))
		if strings.Contains(strings.ToLower(candFP), "safari") && strings.Contains(strings.ToLower(candFP), "ios") {
			tlsFP = candFP
		} else {
			tlsFP = "safari260_ios"
		}
	}
	c, err := NewStefiMobileClient(ctx, mode, proxyRec.URI, tlsFP, "auto", 60, "")
	if err != nil {
		return nil, fmt.Errorf("初始化 %s Stefi 会话失败: %w", modeTag, err)
	}
	defer c.Close()
	if mode == ClientModeIOS && e.Store != nil {
		if e.Store.GetSettingDefault("ios_send_timezone_header", "true") == "false" {
			c.OmitIOSTimezoneHeader = true
		}
	}

	ipInfo, err := c.InspectExitIP(ctx)
	if err != nil {
		return nil, fmt.Errorf("探测出口 IP 失败: %w", err)
	}
	e.recordExitIPGeo(ipInfo)
	exitIP := ipInfo.IP
	regCountry := strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
	if !opt.AllowActivationIP && activationGuard[exitIP] {
		return nil, fmt.Errorf("激活专用 IP 运行时防误用拦截：当前出口 IP %s 属于激活专用名单，已中止普通注册", exitIP)
	}
	if blacklistGuard[exitIP] {
		return nil, fmt.Errorf("黑名单/触发年龄验证 IP 运行时拦截：当前出口 IP %s 曾触发死号或年龄验证，已中止注册", exitIP)
	}
	if ipInfo.Proxy {
		if !e.allowDirtyProxy() {
			return nil, fmt.Errorf("脏代理预检拦截：当前出口 IP %s (%s, %s) 被标记为 proxy=true，已中止注册", exitIP, ipInfo.CountryCode, ipInfo.ISP)
		}
		e.log(opt.LogFn, "[注意] allow_dirty_proxy=true，已放行 proxy=true 出口 IP %s (%s, %s)", exitIP, ipInfo.CountryCode, ipInfo.ISP)
	}
	if ipInfo.CountryCode != "" {
		c.SetLang(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
	}
	// Lock this virtual device permanently so every downstream request keeps identical device specs.
	c.DeviceLocked = true
	tzHdrState := "on"
	if mode == ClientModeIOS && c.OmitIOSTimezoneHeader {
		tzHdrState = "off"
	}
	e.log(opt.LogFn, "[%s] 出口 IP=%s (%s, %s) lang=%s tz=%s tz_hdr=%s fp=%s", modeTag, exitIP, ipInfo.CountryCode, ipInfo.ISP, c.Lang, c.effectiveTimezone(), tzHdrState, c.Profile)

	firstName, lastName, firstPinyin, lastPinyin := RandomNameWithPinyin(c.Lang)
	email := strings.TrimSpace(opt.Email)
	if email == "" {
		dom := opt.MailDomain
		if dom == "" {
			dom = e.Store.GetSettingDefault("mail_domain", "")
		}
		if dom == "" {
			return nil, fmt.Errorf("未提供邮箱且未配置随机邮箱域名 (mail_domain)")
		}
		email = e.GenerateEmailFromName(dom, c.Lang, firstPinyin, lastPinyin)
	}
	dob := RandomDOB()
	e.log(opt.LogFn, "[%s] 目标邮箱=%s 姓名=%s %s (%s %s) 生日=%s", modeTag, email, lastName, firstName, lastPinyin, firstPinyin, dob)

	// Step 1: Start Stefi session (+ Windows #22 sessionless metaconfig / consent / saved_accounts / iOS onboarding prefetch & warmup)
	if mode == ClientModeWindows {
		sessionlessTok := DefaultWindowsSessionlessClientToken
		if e.Store != nil {
			if custom := strings.TrimSpace(e.Store.GetSettingDefault("windows_sessionless_client_token", "")); custom != "" {
				sessionlessTok = custom
			}
		}
		if slRes := FetchMetaConfigSessionless(ctx, c, sessionlessTok, ""); slRes != nil && !slRes.OK {
			e.log(opt.LogFn, "[%s] [MetaConfig-Sessionless] 跳过/失败 (%s, %dms)", modeTag, slRes.ErrorDetail, slRes.DurationMs)
		}
		_, _ = c.CookieConsentStatus()
	}
	if _, err := c.Start(""); err != nil {
		return nil, err
	}
	if mode == ClientModeWindows {
		_, _ = c.SavedAccounts()
	}
	if mode == ClientModeIOS {
		if (e.Store == nil || e.Store.GetSettingDefault("ios_app_start_prefetch", "true") != "false") && !appStartDataGETUnsupported.Load() {
			if _, aErr := c.NativeAuthAppStartData(); aErr != nil {
				if strings.Contains(aErr.Error(), "405") && strings.Contains(strings.ToLower(aErr.Error()), "no path defined") {
					appStartDataGETUnsupported.Store(true)
					e.log(opt.LogFn, "[%s] [app-start-data] 服务端不支持 GET (405)，已在本进程自动跳过后续预热", modeTag)
				} else {
					e.log(opt.LogFn, "[%s] [app-start-data] 预热跳过: %v", modeTag, aErr)
				}
			} else {
				e.log(opt.LogFn, "[%s] [app-start-data] 原生启动预热完成", modeTag)
			}
		}
		_, _ = c.OnboardingAssets()
		if sErr := sleepWithContext(ctx, e.iosRegJitterDelay("ios_reg_step1_min_ms", "ios_reg_step1_max_ms", 3000, 6000, 500, 15000)); sErr != nil {
			return nil, sErr
		}
	}

	// Step 2: IMAP baseline + SendOTP + Poll OTP
	minUID, err := mmail.GetLatestUID(ctx, imapCfg)
	if err != nil {
		e.log(opt.LogFn, "[%s] 警告: 读取 IMAP 基线 UID 失败 (%v)，将使用全量扫描", modeTag, err)
	} else {
		e.log(opt.LogFn, "[%s] IMAP 基线 UID=%d，发送验证码...", modeTag, minUID)
	}
	if err := e.waitOTPSendSlot(ctx); err != nil {
		return nil, err
	}
	if _, err := c.SendOTP(email, ""); err != nil {
		return nil, err
	}
	otp, err := mmail.PollMetaOTP(ctx, imapCfg, email, minUID, 90*time.Second, 3*time.Second, 6)
	if err != nil {
		e.log(opt.LogFn, "[%s] 首次等待邮箱验证码超时 (%v)，重发一次 send_otp 重试...", modeTag, err)
		minUID2, _ := mmail.GetLatestUID(ctx, imapCfg)
		if minUID2 > minUID {
			minUID = minUID2
		}
		if sErr := e.waitOTPSendSlot(ctx); sErr == nil {
			if _, rErr := c.SendOTP(email, ""); rErr == nil {
				otp, err = mmail.PollMetaOTP(ctx, imapCfg, email, minUID, 75*time.Second, 3*time.Second, 6)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("获取邮箱验证码失败: %w", err)
		}
	}
	e.log(opt.LogFn, "[%s] 收到 6 位验证码=%s，提交 confirm_otp", modeTag, otp)

	// Step 3: Confirm OTP
	conf, err := c.ConfirmOTP(otp)
	if err != nil {
		return nil, err
	}
	if regState, _ := conf["registration_state"].(string); regState == "account_selection_required" {
		if accs, ok := conf["accounts"].([]any); ok && len(accs) > 0 {
			if firstAcc, ok := accs[0].(map[string]any); ok {
				if ref, _ := firstAcc["account_ref"].(string); ref == "" {
					ref, _ = firstAcc["account_id"].(string)
					if ref != "" {
						if sel, sErr := c.SelectAccount(ref); sErr == nil {
							conf = sel
						} else {
							return nil, sErr
						}
					}
				} else {
					if sel, sErr := c.SelectAccount(ref); sErr == nil {
						conf = sel
					} else {
						return nil, sErr
					}
				}
			}
		}
	}

	// Step 4: Pre-completion human jitter + Register completion (with invalidName & 403 retries)
	usedPassword := ""
	if c.CompletionHandle != "" {
		if mode == ClientModeIOS {
			if sErr := sleepWithContext(ctx, e.iosRegJitterDelay("ios_reg_step4_min_ms", "ios_reg_step4_max_ms", 8000, 14000, 1000, 30000)); sErr != nil {
				return nil, sErr
			}
		} else {
			if sErr := sleepWithContext(ctx, time.Duration(5000+rand.Intn(4000))*time.Millisecond); sErr != nil {
				return nil, sErr
			}
		}
		reqName, _ := conf["requires_name"].(bool)
		fn, ln := "", ""
		if reqName {
			fn, ln = firstName, lastName
		}
		compRetries := 3 + rand.Intn(2)
		comp403Used := 0
		comp5xxUsed := 0
		sawComp5xx := false
		recoveryAttempted := false
		tosRetriesUsed := 0
		nameRetriesUsed := 0
		for {
			_, err = c.RegisterCompletion(dob, fn, ln, "", "", "")
			if err == nil {
				break
			}
			if isEmailAlreadyInUseErr(err) && sawComp5xx && !recoveryAttempted {
				recoveryAttempted = true
				e.log(opt.LogFn, "[%s] register_completion 曾命中 5xx 后返回 409 emailAlreadyInUse，尝试通过 OTP 自动登录找回已建账号...", modeTag)
				if recErr := e.recoverExistingRegistrationViaOTP(ctx, c, imapCfg, email, modeTag, opt.LogFn); recErr == nil {
					e.log(opt.LogFn, "[%s] 5xx 建号找回成功，已通过 OTP 恢复完整会话，继续后续流程", modeTag)
					err = nil
					break
				} else {
					e.log(opt.LogFn, "[%s] 5xx 建号 OTP 找回失败: %v", modeTag, recErr)
				}
			}
			if me, ok := err.(*MuseError); ok && (me.ErrorType == "passwordRequired" || strings.Contains(strings.ToLower(me.Message), "passwordrequired")) {
				candPwd := mcrypto.GenerateStrongPassword(14)
				e.log(opt.LogFn, "[%s] 服务端要求设置密码 (passwordRequired)，自动加密密码重试 register_completion", modeTag)
				if _, err2 := c.RegisterCompletion(dob, fn, ln, "", candPwd, ""); err2 == nil {
					usedPassword = candPwd
					err = nil
					break
				} else {
					err = err2
				}
			}
			if isTOSVersionMismatchErr(err) && tosRetriesUsed < 2 {
				tosRetriesUsed++
				prevTOS := c.TOSVersion
				nextTOS := ""
				if me, ok := err.(*MuseError); ok {
					nextTOS = extractTOSContentVersion(me.Payload)
				}
				if nextTOS == "" || nextTOS == prevTOS {
					if refreshed, rErr := c.RefreshTOSVersionFromStart(); rErr == nil && strings.TrimSpace(refreshed) != "" {
						nextTOS = strings.TrimSpace(refreshed)
					}
				}
				if nextTOS != "" && nextTOS != prevTOS {
					c.TOSVersion = nextTOS
				}
				e.log(opt.LogFn, "[%s] register_completion 命中 409 (tosContentVersionMismatch)，sent=%s -> next=%s 重试 (%d/2)...", modeTag, prevTOS, c.TOSVersion, tosRetriesUsed)
				_ = sleepWithContext(ctx, time.Duration(1000+rand.Intn(1200))*time.Millisecond)
				continue
			}
			if isInvalidNameError(err) && nameRetriesUsed < 2 {
				nameRetriesUsed++
				fbLang := c.Lang
				if nameRetriesUsed >= 2 {
					fbLang = "en-US"
				}
				firstName, lastName, _, _ = RandomNameWithPinyin(fbLang)
				fn, ln = firstName, lastName
				e.log(opt.LogFn, "[%s] 命中 invalidName，更换随机姓名重试 (%d/2) -> %s %s", modeTag, nameRetriesUsed, ln, fn)
				_ = sleepWithContext(ctx, time.Duration(1000+rand.Intn(1500))*time.Millisecond)
				continue
			}
			if me, ok := err.(*MuseError); ok && me.StatusCode >= 500 && me.StatusCode <= 504 {
				sawComp5xx = true
				if comp5xxUsed < 2 {
					comp5xxUsed++
					e.log(opt.LogFn, "[%s] register_completion 命中瞬时 %d，退避重试 (%d/2)...", modeTag, me.StatusCode, comp5xxUsed)
					_ = sleepWithContext(ctx, time.Duration(1500+rand.Intn(1500))*time.Millisecond)
					continue
				}
			}
			if isTransientSomethingWentWrong403(err) && comp403Used < compRetries {
				comp403Used++
				e.log(opt.LogFn, "[%s] register_completion 命中瞬时 403 (Something went wrong)，刷新重试 (%d/%d)...", modeTag, comp403Used, compRetries)
				_ = sleepWithContext(ctx, time.Duration(2000+rand.Intn(3000))*time.Millisecond)
				continue
			}
			break
		}
		if err != nil {
			if isTOSVersionMismatchErr(err) && proxyRec.ID > 0 {
				e.Store.RecordProxyRuntimeFailure(proxyRec.ID, "tosContentVersionMismatch")
				e.log(opt.LogFn, "[TOS版本冷却] 代理 #%d (%s) 连续命中 409 tosContentVersionMismatch，已记录失败计数以便后续降权", proxyRec.ID, exitIP)
			}
			if me, ok := err.(*MuseError); ok && (me.ErrorType == "registrationBlocked" || strings.Contains(strings.ToLower(me.Message), "registrationblocked")) && !isTransientSomethingWentWrong403(err) {
				cycleMin, _, maxStreak := e.ipCyclePolicySettings()
				bl, streak, _ := e.Store.RecordRegBlockedStrike(proxyRec.ID, exitIP, proxyRec.URI, maxStreak)
				if bl {
					e.log(opt.LogFn, "[自动拉黑] 出口 IP %s 连续 %d 次触发 registrationBlocked，已自动移入黑名单池", exitIP, streak)
				} else if cycleMin > 0 {
					e.log(opt.LogFn, "[冷却防误杀] 出口 IP %s 触发 registrationBlocked (%d/%d)，已进入 %d 分钟冷却而非直接拉黑", exitIP, streak, maxStreak, cycleMin)
				} else {
					e.log(opt.LogFn, "[激活专用IP保护] 出口 IP %s 属于激活专用名单，触发 registrationBlocked 但受保护跳过拉黑", exitIP)
				}
			}
			return nil, err
		}
	}

	// Step 5: Native post-registration sequence
	if mode == ClientModeWindows {
		_, _ = c.OnboardingStatuses(localeUnderscore(c.Lang))
		if e.Store == nil || e.Store.GetSettingDefault("keepalive_metaconfig_enabled", "true") != "false" {
			if liteRes := FetchMetaConfigLite(ctx, c, ""); liteRes != nil && !liteRes.OK {
				e.log(opt.LogFn, "[%s] [MetaConfig-Lite] 跳过/失败 (%s, %dms)", modeTag, liteRes.ErrorDetail, liteRes.DurationMs)
			}
			if mcRes := FetchMetaConfig(ctx, c, ""); mcRes != nil && !mcRes.OK {
				e.log(opt.LogFn, "[%s] [MetaConfig] 跳过/失败 (%s, %dms)", modeTag, mcRes.ErrorDetail, mcRes.DurationMs)
			}
		}
		_, _ = c.SaveAccount()
		if strings.TrimSpace(c.DBLAccountCUID) == "" || strings.TrimSpace(c.DBLNonce) == "" {
			_, _ = c.DBLProvision()
		}
		if cp, cpErr := c.CheckpointStatus(); cpErr == nil && len(cp) > 0 {
			if cpRaw, _ := json.Marshal(cp); len(cpRaw) > 2 && len(cpRaw) < 200 {
				e.log(opt.LogFn, "[%s] [checkpoint/status] %s", modeTag, string(cpRaw))
			}
		}
	} else {
		_, _ = c.ViewerProfile()
		_, _ = c.SaveAccount()
		_, _ = c.DBLProvision()
		_, _ = c.SSOAccountInfo()
		_, _ = c.SharingRecipients()
		if cp, cpErr := c.CheckpointStatus(); cpErr == nil && len(cp) > 0 {
			if cpRaw, _ := json.Marshal(cp); len(cpRaw) > 2 && len(cpRaw) < 200 {
				e.log(opt.LogFn, "[%s] [checkpoint/status] %s", modeTag, string(cpRaw))
			}
		}
		if comp, err := c.AttributionComplianceAction(); err == nil {
			if act, _ := comp["action"].(string); strings.EqualFold(act, "report") {
				_, _ = c.ReportAttributionEvents("REGISTRATION", "FIRST_APP_LAUNCH")
			}
		}
	}

	// Step 6: Activate / TOS / Waitlist / Dead-signal check (+ proxy-switch fallback if waitlisted)
	regExitIP := exitIP
	regProxyURI := proxyRec.URI
	ev := e.evaluateMobileActivationAndWaitlist(ctx, c, regExitIP, regProxyURI, opt.FallbackProxies, opt.WaitlistRetryMax, opt.AllowActivationIP, opt.LogFn, modeTag)
	if ev.SwitchedClient != nil {
		defer ev.SwitchedClient.Close()
	}
	activeMobile := c
	if ev.SwitchedClient != nil {
		activeMobile = ev.SwitchedClient
	}
	actExitIP := regExitIP
	if ev.ExitIP != "" {
		actExitIP = ev.ExitIP
	}
	actProxyURI := regProxyURI
	if ev.ProxyURI != "" {
		actProxyURI = ev.ProxyURI
	}
	actCountry := regCountry
	if ev.CountryCode != "" {
		actCountry = strings.ToUpper(strings.TrimSpace(ev.CountryCode))
	}

	cls := ClassifyRegisteredAccount(ev.Live, ev.WLJoined, ev.WLStatus, ev.ChkType, ev.ChkReason, ev.AgeRequired, ev.WLReason, "")
	labelWithMode := fmt.Sprintf("[%s] %s", modeTag, cls.Label)
	e.log(opt.LogFn, "[%s] [账号定性] %s -> %s", modeTag, cls.Status, labelWithMode)

	acc := &store.AccountRecord{
		Email:           email,
		Password:        usedPassword,
		FirstName:       firstName,
		LastName:        lastName,
		DateOfBirth:     dob,
		Status:          cls.Status,
		StatusDetail:    labelWithMode,
		StatusTag:       cls.Tag,
		RegisterIP:      regExitIP,
		RegisterProxy:   regProxyURI,
		RegisterCountry: regCountry,
		AccountIDMeta:   activeMobile.AccountID,
		MobileSession:   MarshalMobileSession(activeMobile.ExportSession()),
		DeviceInfoJSON:  MarshalDeviceProfile(activeMobile.ExportDeviceProfile()),
	}
	if ev.Live {
		acc.ActivationIP = actExitIP
		acc.ActivationProxy = actProxyURI
		acc.ActivationCountry = actCountry
	}
	accID, err := e.Store.UpsertAccount(acc)
	if err != nil {
		return acc, err
	}
	acc.ID = accID

	if ev.Live {
		e.promoteLiveActivationProxy(actExitIP, actProxyURI, opt.LogFn)
		if regExitIP != "" && regExitIP != actExitIP {
			e.Store.RecordWaitlistIP(regExitIP, regProxyURI)
		}
		e.completeLiveMobileAccount(ctx, activeMobile, acc, opt, modeTag)
		e.syncMobileClientToAccount(acc, activeMobile)
		if _, err2 := e.Store.UpsertAccount(acc); err2 != nil {
			return acc, err2
		}
		if acc.OwnInviteCode != "" && opt.AutoAddOwnInvite {
			if addErr := e.Store.AddInviteCode(acc.OwnInviteCode, "auto", acc.ID, acc.Email, store.DefaultOwnInviteMaxUses, fmt.Sprintf("%s活号自动刮取入池", modeTag)); addErr != nil {
				e.log(opt.LogFn, "[%s] 自动入池邀请码失败: %v", modeTag, addErr)
			} else {
				e.log(opt.LogFn, "[%s] 已将本号专属邀请码 %s 自动入池（最大 %d 次，绑定账号 #%d %s）", modeTag, acc.OwnInviteCode, store.DefaultOwnInviteMaxUses, acc.ID, acc.Email)
			}
		}
	} else if cls.Status == StatusDeadAgeVerification {
		if ev.DeadOnActivationProxy {
			e.log(opt.LogFn, "[%s] [激活代理死号] 出口 IP %s 触发年龄验证（已交由激活代理风控计数）", modeTag, actExitIP)
		} else if isolated, _ := e.Store.RecordAgeVerificationIP(actExitIP, actProxyURI, cls.Status); isolated {
			e.log(opt.LogFn, "[%s] [年龄验证自动隔离] 出口 IP %s 触发年龄验证，已移入【触发年龄验证】分组且后续不再使用", modeTag, actExitIP)
		} else {
			unblocked, streak := e.Store.RecordActivationOutcome(0, actExitIP, cls.Status)
			if unblocked {
				e.log(opt.LogFn, "[%s] [激活专用IP退池] 出口 IP %s 累计 %d 次死号(%s)，已自动解锁并移入【触发年龄验证】", modeTag, actExitIP, streak, cls.Status)
			} else {
				e.log(opt.LogFn, "[%s] [激活专用IP保护] 出口 IP %s 属于激活专用名单，跳过隔离（已累计死号 %d/2）", modeTag, actExitIP, streak)
			}
		}
	} else if cls.Status == StatusDeadCheckpoint {
		if ev.DeadOnActivationProxy {
			e.log(opt.LogFn, "[%s] [激活代理死号] 出口 IP %s 产生 %s（已交由激活代理风控计数）", modeTag, actExitIP, cls.Status)
		} else if bl, _ := e.Store.RecordDeadIP(actExitIP, actProxyURI, cls.Status); bl {
			e.log(opt.LogFn, "[%s] [死号自动拉黑] 出口 IP %s 产生 %s，已自动归入黑名单池", modeTag, actExitIP, cls.Status)
		} else {
			unblocked, streak := e.Store.RecordActivationOutcome(0, actExitIP, cls.Status)
			if unblocked {
				e.log(opt.LogFn, "[%s] [激活专用IP退池] 出口 IP %s 累计 %d 次死号(%s)，已自动解锁并移入黑名单", modeTag, actExitIP, streak, cls.Status)
			} else {
				e.log(opt.LogFn, "[%s] [激活专用IP保护] 出口 IP %s 属于激活专用名单，跳过拉黑（已累计死号 %d/2）", modeTag, actExitIP, streak)
			}
		}
	} else if cls.Status == StatusWaitlist || cls.Status == StatusPendingActivation {
		e.Store.ResetProxyRegBlockedStreak(proxyRec.ID, regExitIP)
		e.Store.RecordWaitlistIP(regExitIP, regProxyURI)
		e.log(opt.LogFn, "[等候名单IP记录] 出口 IP %s 已记录为等候名单可用 IP（已保存原生 MobileSession）", regExitIP)
	}

	return acc, nil
}

type mobileActivationEval struct {
	Live                  bool
	WLJoined              bool
	WLStatus              string
	WLReason              string
	ChkType               string
	ChkReason             string
	AgeRequired           bool
	DeadOnActivationProxy bool
	SwitchedClient        *StefiMobileClient
	ExitIP                string
	ProxyURI              string
	CountryCode           string
}

func detectMobileDeadSignals(actMap map[string]any, tosResp *rawResp, wlData map[string]any) (chkType, chkReason string, ageRequired bool) {
	inspectMap := func(m map[string]any, checkRaw bool) {
		if len(m) == 0 {
			return
		}
		if ccv, _ := m["ccv_status"].(string); strings.EqualFold(strings.TrimSpace(ccv), "ccv_required") {
			ageRequired = true
			if chkReason == "" {
				chkReason = "ccv_required"
			}
		}
		if t, _ := m["type"].(string); t == "checkpointRequired" {
			chkType = "checkpointRequired"
		}
		if r, _ := m["reason"].(string); r != "" && chkReason == "" {
			chkReason = r
		}
		if d, _ := m["error_code"].(string); d != "" && chkReason == "" {
			chkReason = d
		}
		for _, k := range []string{"type", "reason", "error", "error_code", "detail", "url", "redirect_url"} {
			if s, _ := m[k].(string); s != "" {
				lowVal := strings.ToLower(s)
				if strings.Contains(lowVal, "checkpointrequired") {
					chkType = "checkpointRequired"
				}
				if strings.Contains(lowVal, "age_verification") || strings.Contains(lowVal, "access/verification") {
					ageRequired = true
				}
			}
		}
		if checkRaw {
			raw, _ := json.Marshal(m)
			low := strings.ToLower(string(raw))
			if strings.Contains(low, "age_verification") || strings.Contains(low, "access/verification") {
				ageRequired = true
			}
			if strings.Contains(low, "checkpointrequired") {
				chkType = "checkpointRequired"
			}
		}
	}
	inspectMap(actMap, false)
	if tosResp != nil && len(tosResp.Body) > 0 {
		inspectMap(parseJSONMap(tosResp.Body), true)
	}
	inspectMap(wlData, true)
	return chkType, chkReason, ageRequired
}

func (e *Engine) evaluateMobileActivationAndWaitlist(
	ctx context.Context,
	c *StefiMobileClient,
	exitIP, proxyURI string,
	fallbacks []store.ProxyRecord,
	maxRetries int,
	allowActivationIP bool,
	logFn func(string),
	modeTag string,
) mobileActivationEval {
	ev := mobileActivationEval{ExitIP: exitIP, ProxyURI: proxyURI}
	sameCountryOnly, maxDailyAct := e.activationPolicySettings()
	allowFallback := e.activationCountryFallbackEnabled()
	strictSameCountry := sameCountryOnly && !allowFallback
	targetCountry := ""
	if c != nil {
		targetCountry = strings.ToUpper(strings.TrimSpace(c.Region))
	}
	if targetCountry == "" && e != nil && e.Store != nil && exitIP != "" {
		targetCountry = e.Store.LookupCachedIPCountry(exitIP)
	}
	// Run ActivateAndRedeem without inviteCode first so pre-wake VM on has_hatch_access=false runs automatically.
	actRes := c.ActivateAndRedeem("")
	if actRes.PreWakeAttempted {
		vmDisp := actRes.VMID
		if vmDisp == "" {
			vmDisp = "未分配"
		}
		e.log(logFn, "[%s] [原IP-VM唤醒] has_hatch_access=False，已尝试 wake_vm() (vm_id=%s)", modeTag, vmDisp)
	}
	actMap := actRes.ActivationStatuses
	ev.Live = actRes.Live
	if actRes.ErrorType == "ageConfirmationRequired" {
		ev.AgeRequired = true
		ev.ChkReason = "ccv_required"
	} else if actRes.ErrorType == "checkpointRequired" || actRes.ErrorType == "session_invalid" {
		ev.ChkType = actRes.ErrorType
	}

	var wlData map[string]any
	if !ev.Live {
		chkT, chkR, ageR := detectMobileDeadSignals(actMap, nil, nil)
		if chkT != "" {
			ev.ChkType = chkT
		}
		if chkR != "" {
			ev.ChkReason = chkR
		}
		if ageR {
			ev.AgeRequired = true
		}
		if !ev.AgeRequired && ev.ChkType == "" {
			actWLStatus := ""
			if s, _ := actMap["waitlist_status"].(string); s != "" {
				actWLStatus = strings.ToLower(strings.TrimSpace(s))
			}
			wlSource := "hatch_mobile"
			if geo, _ := actMap["is_in_geoblocked_region"].(bool); geo {
				wlSource = "geogated_mobile"
			}
			wlAvail, _ := actMap["waitlist_available"].(bool)

			var wlErr error
			if actWLStatus == "waitlisted" || actWLStatus == "pending" || actWLStatus == "pending_waitlist" {
				ev.WLJoined = true
				ev.WLStatus = actWLStatus
				e.log(logFn, "[%s] activation_statuses 已处于等待名单 (%s)", modeTag, actWLStatus)
				if wlAvail {
					okWL, stWL, wlMap, jErr := c.JoinWaitlist(wlSource)
					wlData = wlMap
					e.log(logFn, "[%s] waitlist/join(%s) ok=%v status=%s", modeTag, wlSource, okWL, stWL)
					if okWL && stWL != "" {
						ev.WLStatus = stWL
					}
					if jErr != nil {
						wlErr = jErr
					}
				}
			} else {
				okWL, stWL, wlMap, jErr := c.JoinWaitlist(wlSource)
				wlData = wlMap
				wlErr = jErr
				e.log(logFn, "[%s] waitlist/join(%s) ok=%v status=%s", modeTag, wlSource, okWL, stWL)
				chkT2, chkR2, ageR2 := detectMobileDeadSignals(actMap, nil, wlData)
				if chkT2 != "" {
					ev.ChkType = chkT2
				}
				if chkR2 != "" {
					ev.ChkReason = chkR2
				}
				if ageR2 {
					ev.AgeRequired = true
				}
				if r, _ := wlData["reason"].(string); r != "" {
					ev.WLReason = r
				}
				if !ev.AgeRequired && ev.ChkType == "" {
					if okWL {
						ev.WLStatus = stWL
						if stWL == "admitted" || stWL == "activated" {
							_, _ = c.AcceptTOS("", "")
							ev.Live = c.IsLive()
							if !ev.Live {
								ev.WLJoined = true
							}
						} else {
							ev.WLJoined = true
						}
					} else if (wlErr != nil || !okWL) && len(fallbacks) > 0 {
						retries := maxRetries
						if retries <= 0 {
							retries = 5
						}
						sw := e.retryMobileWaitlistWithProxySwitch(ctx, c, proxyURI, fallbacks, retries, allowActivationIP, targetCountry, strictSameCountry, logFn, modeTag)
						if sw.ok {
							ev.SwitchedClient = sw.client
							if sw.exitIP != "" {
								ev.ExitIP = sw.exitIP
							}
							if sw.proxyURI != "" {
								ev.ProxyURI = sw.proxyURI
							}
							if sw.countryCode != "" {
								ev.CountryCode = strings.ToUpper(strings.TrimSpace(sw.countryCode))
							}
							if sw.alreadyLive {
								ev.Live = true
								ev.WLStatus = "activated"
							} else if sw.status == "admitted" || sw.status == "activated" {
								_, _ = sw.client.AcceptTOS("", "")
								ev.Live = sw.client.IsLive()
								ev.WLStatus = sw.status
								if !ev.Live {
									ev.WLJoined = true
								}
							} else {
								ev.WLJoined = true
								ev.WLStatus = sw.status
							}
						}
					}
				}
			}
		}
	}
	if !ev.Live && !ev.AgeRequired && ev.ChkType == "" && e.Store.GetSettingDefault("auto_refresh_waitlist_activation_ip", "true") == "true" {
		if rawActProxies, err := e.Store.ListProxies(store.TierActivationOnly); err == nil && len(rawActProxies) > 0 {
			actProxies, fbTier, skipCC, skipQ := e.FilterActivationProxiesWithFallback(rawActProxies, targetCountry, sameCountryOnly, allowFallback, maxDailyAct, time.Now().Format("2006-01-02"))
			if len(actProxies) == 0 {
				e.log(logFn, "[%s] [激活IP刷新] 无符合条件的激活节点 (目标国家=%s, 仅同国=%v, 回退=%v, 日上限=%d, 跳过跨国=%d, 跳过满额=%d)，保持等待名单防止超载封号",
					modeTag, targetCountry, sameCountryOnly, allowFallback, maxDailyAct, skipCC, skipQ)
				return ev
			}
			if fbTier == "fallback_jp" {
				e.log(logFn, "[%s] [激活IP刷新][跨国回退] 目标国家=%s 无可用节点，优先回退日本(JP)节点 (%d 个)", modeTag, targetCountry, len(actProxies))
			} else if fbTier == "fallback_other" {
				e.log(logFn, "[%s] [激活IP刷新][跨国回退] 目标国家=%s 与日本(JP)均无可用节点，回退其他国家节点 (%d 个)", modeTag, targetCountry, len(actProxies))
			}
			rotateAll := e.Store.GetSettingDefault("rotate_activation_proxies", "true") == "true"
			blGuard := e.Store.GetBlacklistedIPSet()
			baseClient := c
			if ev.SwitchedClient != nil {
				baseClient = ev.SwitchedClient
			}
			sess := baseClient.ExportSession()
			tried := map[string]bool{strings.TrimSpace(ev.ProxyURI): true}
			triedEndpoint := map[string]bool{}
			if ep := ProxyEndpointKey(ev.ProxyURI); ep != "" {
				triedEndpoint[ep] = true
			}
			const maxActivationDialFails = 8
			dialFails := 0
			for idx, ap := range actProxies {
				if idx > 0 && !rotateAll {
					break
				}
				u := strings.TrimSpace(ap.URI)
				if u == "" || tried[u] {
					continue
				}
				ep := ProxyEndpointKey(u)
				if ep != "" && (triedEndpoint[ep] || e.isActivationEndpointCooling(u)) {
					continue
				}
				if e.isActivationCooling(ap.ID) || e.isActivationExitCooling(ap.ExitIP) {
					continue
				}
				tried[u] = true
				if ep != "" {
					triedEndpoint[ep] = true
				}
				alt, err := NewStefiMobileClientFromSession(ctx, sess, u, baseClient.Profile, baseClient.Lang, 35)
				if err != nil {
					e.recordActivationDialFailureWithURI(ap.ID, ap.ExitIP, u, err.Error(), logFn)
					dialFails++
					if dialFails >= maxActivationDialFails {
						e.log(logFn, "[%s] [激活IP刷新] 连续 %d 个激活节点连接失败，提前结束本轮尝试", modeTag, dialFails)
						break
					}
					continue
				}
				ipInfo, ipErr := alt.InspectExitIP(ctx)
				if ipErr != nil || ipInfo.IP == "" {
					alt.Close()
					msg := "empty exit ip"
					if ipErr != nil {
						msg = ipErr.Error()
					}
					e.recordActivationDialFailureWithURI(ap.ID, ap.ExitIP, u, msg, logFn)
					dialFails++
					if dialFails >= maxActivationDialFails {
						e.log(logFn, "[%s] [激活IP刷新] 连续 %d 个激活节点探活失败，提前结束本轮尝试", modeTag, dialFails)
						break
					}
					continue
				}
				e.recordExitIPGeo(ipInfo)
				if blGuard[ipInfo.IP] || (ipInfo.Proxy && !e.allowDirtyProxy()) {
					alt.Close()
					continue
				}
				if strictSameCountry && targetCountry != "" && ipInfo.CountryCode != "" && !strings.EqualFold(ipInfo.CountryCode, targetCountry) {
					e.log(logFn, "[%s] [激活IP刷新] 代理 #%d 实际出口国家=%s 与账号注册国家=%s 不一致，跳过防止跨国封号", modeTag, ap.ID, ipInfo.CountryCode, targetCountry)
					alt.Close()
					continue
				}
				if targetCountry != "" && ipInfo.CountryCode != "" && !strings.EqualFold(ipInfo.CountryCode, targetCountry) {
					e.log(logFn, "[%s] [激活IP刷新][跨国回退] 代理 #%d 实际出口国家=%s (原注册国家=%s)", modeTag, ap.ID, ipInfo.CountryCode, targetCountry)
				}
				e.clearActivationDialFailure(ap.ID)
				if !e.tryReserveActivationSlotWithExit(ap, ipInfo.IP, maxDailyAct) {
					e.log(logFn, "[%s] [激活限额跳过] 代理 #%d 今日激活名额已满或冷却中，跳过本轮复用", modeTag, ap.ID)
					alt.Close()
					continue
				}
				if ipInfo.CountryCode != "" {
					alt.SetLang(LangFromCountry(ipInfo.CountryCode, alt.Lang), ipInfo.CountryCode)
				}
				actRes2 := alt.ActivateAndRedeem("")
				if actRes2.Live {
					e.releaseReservedActivationSlotWithExit(ap.ID, ipInfo.IP, maxDailyAct, false)
					e.markActivationProxyOutcome(ap.ID, ipInfo.IP, StatusLive, logFn)
					e.log(logFn, "[%s] [等待名单-激活IP刷新] 切换至激活IP %s (代理#%d) 后账号已直接激活！", modeTag, ipInfo.IP, ap.ID)
					if ev.SwitchedClient != nil {
						ev.SwitchedClient.Close()
					}
					ev.SwitchedClient = alt
					ev.Live = true
					ev.ExitIP = ipInfo.IP
					ev.ProxyURI = u
					ev.CountryCode = strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
					ev.WLStatus = "activated"
					break
				}
				e.releaseReservedActivationSlotWithExit(ap.ID, ipInfo.IP, maxDailyAct, false)
				if actRes2.ErrorType == "ageConfirmationRequired" {
					e.markActivationProxyOutcome(ap.ID, ipInfo.IP, StatusDeadAgeVerification, logFn)
					ev.AgeRequired = true
					ev.DeadOnActivationProxy = true
					ev.ChkReason = "ccv_required"
					alt.Close()
					break
				}
				if actRes2.ErrorType == "checkpointRequired" || actRes2.ErrorType == "session_invalid" {
					e.markActivationProxyOutcome(ap.ID, ipInfo.IP, StatusDeadCheckpoint, logFn)
					ev.ChkType = actRes2.ErrorType
					ev.DeadOnActivationProxy = true
					alt.Close()
					break
				}
				e.markActivationProxyOutcome(ap.ID, ipInfo.IP, StatusWaitlist, logFn)
				alt.Close()
			}
		}
	}
	return ev
}

type mobileWaitlistSwitchResult struct {
	ok          bool
	status      string
	alreadyLive bool
	client      *StefiMobileClient
	exitIP      string
	proxyURI    string
	countryCode string
}

func (e *Engine) retryMobileWaitlistWithProxySwitch(
	ctx context.Context,
	base *StefiMobileClient,
	curProxyURI string,
	fallbacks []store.ProxyRecord,
	maxRetries int,
	allowActivationIP bool,
	targetCountry string,
	sameCountryOnly bool,
	logFn func(string),
	modeTag string,
) mobileWaitlistSwitchResult {
	var out mobileWaitlistSwitchResult
	if maxRetries <= 0 || len(fallbacks) == 0 || strings.TrimSpace(base.AbraAccessToken) == "" {
		return out
	}
	actGuard := e.Store.GetActivationOnlyIPSet()
	blGuard := e.Store.GetBlacklistedIPSet()
	tried := map[string]bool{curProxyURI: true}
	attempts := 0
	sess := base.ExportSession()

	for _, fb := range fallbacks {
		if attempts >= maxRetries {
			break
		}
		if fb.URI == "" || tried[fb.URI] {
			continue
		}
		tried[fb.URI] = true
		if !allowActivationIP && (fb.LockedActivation || actGuard[fb.ExitIP]) {
			continue
		}
		if store.IsBlockedTier(fb.Tier) || blGuard[fb.ExitIP] {
			continue
		}
		if sameCountryOnly && targetCountry != "" && fb.CountryCode != "" && !strings.EqualFold(fb.CountryCode, targetCountry) {
			continue
		}
		attempts++
		e.log(logFn, "[%s] [等待名单-切IP重试 %d/%d] 切换备用代理 #%d (%s)", modeTag, attempts, maxRetries, fb.ID, mproxy.MaskProxyDisplay(fb.URI))
		alt, err := NewStefiMobileClientFromSession(ctx, sess, fb.URI, base.Profile, base.Lang, 35)
		if err != nil {
			continue
		}
		ipInfo, err := alt.InspectExitIP(ctx)
		if err != nil || ipInfo.IP == "" {
			alt.Close()
			continue
		}
		e.recordExitIPGeo(ipInfo)
		if !allowActivationIP && actGuard[ipInfo.IP] {
			alt.Close()
			continue
		}
		if blGuard[ipInfo.IP] || (ipInfo.Proxy && !e.allowDirtyProxy()) {
			alt.Close()
			continue
		}
		if sameCountryOnly && targetCountry != "" && ipInfo.CountryCode != "" && !strings.EqualFold(ipInfo.CountryCode, targetCountry) {
			e.log(logFn, "[%s] [等待名单-切IP重试] 备用代理 #%d 实际出口国家=%s 与原国家=%s 不一致，跳过", modeTag, fb.ID, ipInfo.CountryCode, targetCountry)
			alt.Close()
			continue
		}
		if ipInfo.CountryCode != "" {
			alt.SetLang(LangFromCountry(ipInfo.CountryCode, alt.Lang), ipInfo.CountryCode)
		}
		_, _ = alt.AcceptTOS("", "")
		if alt.IsLive() {
			e.log(logFn, "[%s] [等待名单-切IP重试] 切换至 %s 后检测到账号已激活！", modeTag, ipInfo.IP)
			return mobileWaitlistSwitchResult{ok: true, status: "activated", alreadyLive: true, client: alt, exitIP: ipInfo.IP, proxyURI: fb.URI, countryCode: ipInfo.CountryCode}
		}
		ok2, st2, _, _ := alt.JoinWaitlist("")
		e.log(logFn, "[%s] [等待名单-切IP重试] waitlist/join -> ok=%v status=%s (IP=%s)", modeTag, ok2, st2, ipInfo.IP)
		if ok2 {
			return mobileWaitlistSwitchResult{ok: true, status: st2, client: alt, exitIP: ipInfo.IP, proxyURI: fb.URI, countryCode: ipInfo.CountryCode}
		}
		alt.Close()
	}
	return out
}

func (e *Engine) completeLiveMobileAccount(ctx context.Context, c *StefiMobileClient, acc *store.AccountRecord, opt RegisterOptions, modeTag string) {
	saveProgress := func() {
		if acc == nil || strings.TrimSpace(acc.Email) == "" {
			return
		}
		e.syncMobileClientToAccount(acc, c)
		_, _ = e.Store.UpsertAccount(acc)
	}

	if vmID, err := c.WakeVM(""); err == nil && vmID != "" {
		acc.VMID = vmID
		e.log(opt.LogFn, "[%s] 唤醒 VM 成功: %s", modeTag, vmID)
		saveProgress()
	}

	// Invite redemption: ONLY redeem when caller explicitly specifies opt.InviteCode.
	// When left blank, keep the live account unredeemed for batch pool / commercial license key runs.
	pendingManualCode := ""
	if rawCode := strings.ToUpper(strings.TrimSpace(opt.InviteCode)); rawCode != "" {
		if opt.InviteExhausted != nil && opt.InviteExhausted.Load() {
			e.log(opt.LogFn, "[%s] 手动邀请码 %s 已耗尽/无效，跳过兑换", modeTag, rawCode)
		} else {
			var codeID int64
			if inv, err := e.Store.GetInviteCodeByCode(rawCode); err == nil && inv != nil {
				codeID = inv.ID
			}
			ok, reason, _ := c.Redeem(rawCode)
			e.log(opt.LogFn, "[%s] 手动邀请码兑换 %s -> ok=%v reason=%s", modeTag, rawCode, ok, reason)
			if ok {
				acc.RedeemedInviteCode = rawCode
				_ = e.Store.RecordInviteRedemption(codeID, rawCode, acc.ID, acc.Email, "ok", reason)
				saveProgress()
			} else if reason == "used_up" || reason == "invalid" {
				if opt.InviteExhausted != nil {
					opt.InviteExhausted.Store(true)
				}
				_ = e.Store.RecordInviteRedemption(codeID, rawCode, acc.ID, acc.Email, reason, "manual invite exhausted/invalid")
			} else if reason == "already_redeemed" || reason == "pending" {
				_ = e.Store.RecordInviteRedemption(codeID, rawCode, acc.ID, acc.Email, reason, "manual mobile register redeem")
			} else if strings.HasPrefix(reason, "http-") {
				pendingManualCode = rawCode
			} else {
				_ = e.Store.RecordInviteRedemption(codeID, rawCode, acc.ID, acc.Email, reason, "manual mobile register redeem failed")
			}
		}
	} else {
		e.log(opt.LogFn, "[%s] 未手动指定邀请码，跳过兑换（活号留待邀码池 / 商业Key批量刷次数）", modeTag)
	}

	if ownCode, err := c.ScratchCode(); err != nil {
		e.log(opt.LogFn, "[%s] 移动接口刮码未成功 (%v)，后续尝试 Web 兜底", modeTag, err)
	} else if ownCode != "" {
		acc.OwnInviteCode = strings.ToUpper(strings.TrimSpace(ownCode))
		e.log(opt.LogFn, "[%s] 刮出本号专属邀请码: %s", modeTag, acc.OwnInviteCode)
		saveProgress()
		if opt.AutoAddOwnInvite && acc.ID > 0 {
			_ = e.Store.AddInviteCode(acc.OwnInviteCode, "auto", acc.ID, acc.Email, store.DefaultOwnInviteMaxUses, fmt.Sprintf("%s活号自动刮取入池", modeTag))
		}
	}

	urlTpl := e.Store.GetSettingDefault("totp_url_template", mcrypto.Default2FAURLTemplate)
	keyName := e.Store.GetSettingDefault("totp_key_name", "Authenticator")

	// 1) Bind 2FA natively first via get_accounts_center_cookie -> AccountCenterClient (must precede password creation)
	if opt.Enable2FA && strings.TrimSpace(acc.TOTPSecret) == "" && strings.TrimSpace(c.FRLAccessToken) != "" {
		res, tErr := c.SetupTOTP2FA(ctx, keyName, urlTpl, 2)
		if tErr != nil {
			low := strings.ToLower(tErr.Error())
			if strings.Contains(low, "reauth") || strings.Contains(low, "2136001") {
				e.log(opt.LogFn, "[%s] [2FA] 首次绑定触发重认证，将在建密后重认证补绑", modeTag)
			} else {
				e.log(opt.LogFn, "[%s] [2FA] 绑定跳过/异常: %v", modeTag, tErr)
			}
		} else if res != nil {
			acc.TOTPSecret = res.Secret
			acc.TOTPURL = res.TOTPURL
			e.log(opt.LogFn, "[%s] [2FA] 绑定成功: %s", modeTag, res.TOTPURL)
			saveProgress()
		}
	}

	// 2) Set login password: prefer native Account Center passwordless GraphQL (retry once on OTP/short-code error),
	// then fallback to Web recovery (also retrying once on OTP timeout/transient errors).
	pwdSetViaAccountCenter := false
	needWebFallback := acc.VMID == "" || acc.OwnInviteCode == "" || (strings.TrimSpace(acc.RedeemedInviteCode) == "" && pendingManualCode != "")
	var wc *Client
	var recClient *Client
	defer func() {
		if recClient != nil {
			recClient.Close()
		}
		if wc != nil {
			wc.Close()
		}
	}()

	if opt.SetPassword && strings.TrimSpace(acc.Password) == "" {
		if imapCfg, iErr := e.getIMAPConfig(); iErr != nil {
			e.log(opt.LogFn, "[%s] 补设密码跳过: %v", modeTag, iErr)
		} else {
			if strings.TrimSpace(c.FRLAccessToken) != "" {
				for acAttempt := 1; acAttempt <= 2; acAttempt++ {
					targetPwd := mcrypto.GenerateStrongPassword(14)
					recMinUID, _ := mmail.GetLatestUID(ctx, imapCfg)
					_, acPwdErr := c.SetPasswordViaAccountCenter(ctx, targetPwd, func() (string, error) {
						return mmail.PollMetaOTPWithOptions(ctx, imapCfg, acc.Email, recMinUID, 90*time.Second, time.Second, true, 8, 6)
					})
					if acPwdErr == nil {
						acc.Password = targetPwd
						pwdSetViaAccountCenter = true
						e.log(opt.LogFn, "[%s] [改密] 账户中心原生建密成功", modeTag)
						saveProgress()
						break
					}
					if acAttempt == 1 && isPasswordRetryableErr(acPwdErr) {
						e.log(opt.LogFn, "[%s] [改密] 账户中心原生建密异常 (%v)，重试一次...", modeTag, acPwdErr)
						_ = sleepWithContext(ctx, 2*time.Second)
						continue
					}
					e.log(opt.LogFn, "[%s] [改密] 账户中心原生建密未完成 (%v)，尝试 Web recovery 兜底...", modeTag, acPwdErr)
					break
				}
			}
			if !pwdSetViaAccountCenter {
				var wcErr error
				wc, wcErr = c.CompanionWebClient(ctx)
				if wcErr != nil {
					e.log(opt.LogFn, "[%s] 初始化辅助 Web 会话失败: %v", modeTag, wcErr)
				} else {
					if HasWebSessionCookies(acc.Cookies) {
						wc.LoadCookiesHeader(acc.Cookies)
					}
					pwd, rc, pwdErr := e.setPasswordViaRecoveryWithRetry(ctx, wc, acc.Email, acc.TOTPSecret, imapCfg, opt.LogFn, modeTag)
					if pwdErr != nil {
						e.log(opt.LogFn, "[%s] 激活后补设密码跳过/异常: %v", modeTag, pwdErr)
					} else if pwd != "" {
						acc.Password = pwd
						if rc != nil {
							recClient = rc
							if rc.FRLAccessToken != "" {
								c.FRLAccessToken = rc.FRLAccessToken
							}
						}
						e.log(opt.LogFn, "[%s] 激活后补设密码成功，已同步导出 hatch_sess Cookie", modeTag)
						saveProgress()
					}
				}
			}
		}
	}

	if needWebFallback && wc == nil && recClient == nil {
		if tmpWC, wcErr := c.CompanionWebClient(ctx); wcErr == nil {
			wc = tmpWC
			if HasWebSessionCookies(acc.Cookies) {
				wc.LoadCookiesHeader(acc.Cookies)
			}
		}
	}

	activeClient := recClient
	if activeClient == nil {
		activeClient = wc
	}

	hasWebSess := activeClient != nil && HasWebSessionCookies(activeClient.ExportCookiesHeader())

	if hasWebSess {
		if acc.VMID == "" {
			if vmID, vErr := activeClient.WakeVM(); vErr == nil && vmID != "" {
				acc.VMID = vmID
				e.log(opt.LogFn, "[%s] [Web兜底] 唤醒 VM 成功: %s", modeTag, vmID)
			}
			_ = activeClient.StatefulSharing()
		}
		if strings.TrimSpace(acc.RedeemedInviteCode) == "" && pendingManualCode != "" {
			if opt.InviteExhausted != nil && opt.InviteExhausted.Load() {
				e.log(opt.LogFn, "[%s] [Web兜底] 手动邀请码 %s 已耗尽/无效，跳过兑换", modeTag, pendingManualCode)
			} else {
				var codeID int64
				if inv, err := e.Store.GetInviteCodeByCode(pendingManualCode); err == nil && inv != nil {
					codeID = inv.ID
				}
				ok, reason, _ := activeClient.Redeem(pendingManualCode)
				e.log(opt.LogFn, "[%s] [Web兜底] 手动邀请码兑换 %s -> ok=%v reason=%s", modeTag, pendingManualCode, ok, reason)
				if ok {
					acc.RedeemedInviteCode = pendingManualCode
					_ = e.Store.RecordInviteRedemption(codeID, pendingManualCode, acc.ID, acc.Email, "ok", reason)
				} else if reason == "used_up" || reason == "invalid" {
					if opt.InviteExhausted != nil {
						opt.InviteExhausted.Store(true)
					}
					_ = e.Store.RecordInviteRedemption(codeID, pendingManualCode, acc.ID, acc.Email, reason, "web fallback manual invite exhausted/invalid")
				} else {
					_ = e.Store.RecordInviteRedemption(codeID, pendingManualCode, acc.ID, acc.Email, reason, "web fallback manual redeem failed")
				}
			}
		}
		if acc.OwnInviteCode == "" {
			if ownCode, sErr := activeClient.ScratchCode(); sErr == nil && ownCode != "" {
				acc.OwnInviteCode = strings.ToUpper(strings.TrimSpace(ownCode))
				e.log(opt.LogFn, "[%s] [Web兜底] 刮出本号专属邀请码: %s", modeTag, acc.OwnInviteCode)
				if opt.AutoAddOwnInvite && acc.ID > 0 {
					_ = e.Store.AddInviteCode(acc.OwnInviteCode, "auto", acc.ID, acc.Email, 30, fmt.Sprintf("%s活号自动刮取入池", modeTag))
				}
			}
		}
	}

	// 3) If 2FA was not bound earlier (e.g., blocked by reauth), bind via native SetupTOTP2FA when mobile token is present,
	// or AccountCenter on authenticated Web session (never try AccountCenter on unauthenticated BootstrapAuthMeta!).
	if opt.Enable2FA && strings.TrimSpace(acc.TOTPSecret) == "" {
		if strings.TrimSpace(c.FRLAccessToken) != "" && recClient == nil {
			if pwdSetViaAccountCenter && strings.TrimSpace(acc.Password) != "" {
				_, _ = c.ReauthWithPassword(acc.Email, acc.Password, c.Region)
			}
			if res, tErr := c.SetupTOTP2FA(ctx, keyName, urlTpl, 2); tErr != nil {
				e.log(opt.LogFn, "[%s] [2FA] 原生补绑失败/跳过: %v", modeTag, tErr)
			} else if res != nil {
				acc.TOTPSecret = res.Secret
				acc.TOTPURL = res.TOTPURL
				e.log(opt.LogFn, "[%s] [2FA] 原生补绑成功: %s", modeTag, res.TOTPURL)
				saveProgress()
			}
		} else if activeClient != nil && (activeClient.FRLAccessToken != "" || hasWebSess) {
			ac := NewAccountCenterClient(activeClient)
			if ac.AccountID == "" && acc.AccountIDMeta != "" {
				ac.AccountID = acc.AccountIDMeta
			}
			if res, tErr := ac.EnableTOTPSetup(keyName, urlTpl); tErr != nil {
				e.log(opt.LogFn, "[%s] 2FA 绑定跳过/异常: %v", modeTag, tErr)
			} else if res != nil {
				acc.TOTPSecret = res.Secret
				acc.TOTPURL = res.TOTPURL
				e.log(opt.LogFn, "[%s] 2FA 绑定成功: %s", modeTag, res.TOTPURL)
				saveProgress()
			}
		}
	}

	if activeClient != nil {
		if locale := e.Store.GetSettingDefault("default_ui_locale", "zh_CN"); locale != "" && hasWebSess {
			activeClient.SetUILocale(locale)
		}
		if hdr, exps := activeClient.ExportCookiesWithExpiry(); HasWebSessionCookies(hdr) {
			acc.Cookies = hdr
			if expRaw := ExportCookiesExpJSON(exps); expRaw != "" {
				acc.CookiesExpJSON = expRaw
			}
		}
	}
	// Auto-exchange pure mobile frl_access_token -> hatch_sess via passwordless OIDC PKCE bridge
	deferOIDC := e.Store != nil &&
		e.Store.GetSettingDefault("register_defer_oidc_to_warmup", "false") == "true" &&
		e.Store.GetSettingDefault("warmup_enabled", "true") == "true"
	if !HasWebSessionCookies(acc.Cookies) && strings.TrimSpace(c.FRLAccessToken) != "" {
		if deferOIDC {
			e.log(opt.LogFn, "[%s] [OIDC] 已启用注册后异步换取 hatch_sess，将交由一次性热启动保活补齐", modeTag)
		} else {
			if wc == nil && recClient == nil {
				if tmpWC, wcErr := c.CompanionWebClient(ctx); wcErr == nil {
					wc = tmpWC
				}
			}
			oidcClient := recClient
			if oidcClient == nil {
				oidcClient = wc
			}
			if oidcClient != nil {
				oidcHdr, oidcExps, authErr, oErr := oidcClient.ExchangeHatchSessViaOIDC(ctx, c.FRLAccessToken)
				if oErr != nil && authErr {
					if ref, _, rErr := c.EnsureFreshMobileSession(nil); ref && rErr == nil && strings.TrimSpace(c.FRLAccessToken) != "" {
						oidcHdr, oidcExps, _, oErr = oidcClient.ExchangeHatchSessViaOIDC(ctx, c.FRLAccessToken)
					}
				}
				if oErr == nil && HasWebSessionCookies(oidcHdr) {
					acc.Cookies = oidcHdr
					if expRaw := ExportCookiesExpJSON(oidcExps); expRaw != "" {
						acc.CookiesExpJSON = expRaw
					}
					if locale := e.Store.GetSettingDefault("default_ui_locale", "zh_CN"); locale != "" {
						oidcClient.SetUILocale(locale)
					}
					e.log(opt.LogFn, "[%s] [OIDC] 注册成功后已自动免密换取 hatch_sess Cookie", modeTag)
				} else if oErr != nil {
					e.log(opt.LogFn, "[%s] [OIDC] 注册后自动免密换取 hatch_sess 跳过/失败: %v", modeTag, oErr)
				}
			}
		}
	}
	if c.Platform == ClientModeWindows && strings.TrimSpace(c.AccessToken) != "" {
		e.runWindowsPostRegisterHandshake(ctx, c, activeClient, acc, opt.LogFn, modeTag)
	}
	saveProgress()
}

func (e *Engine) runWindowsPostRegisterHandshake(ctx context.Context, mc *StefiMobileClient, existingWC *Client, acc *store.AccountRecord, logFn func(string), modeTag string) {
	e.runWindowsPostRegisterHandshakeWithOpts(ctx, mc, existingWC, acc, nil, logFn, modeTag)
}

func (e *Engine) runWindowsPostRegisterHandshakeWithOpts(
	ctx context.Context,
	mc *StefiMobileClient,
	existingWC *Client,
	acc *store.AccountRecord,
	nodeOptsOverride *NodeSessionOptions,
	logFn func(string),
	modeTag string,
) {
	if mc == nil || acc == nil || strings.TrimSpace(mc.AccessToken) == "" {
		return
	}
	hCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	nodeID := ResolveOrCreateNodeID(acc, mc)
	embedSessionID := uuid.NewString()
	embedPageLoadMs := time.Now().UnixMilli()

	wc := existingWC
	createdWC := false
	hasWeb := HasWebSessionCookies(acc.Cookies)
	if hasWeb {
		if wc == nil {
			if tmpWC, err := mc.CompanionWebClient(hCtx); err == nil {
				wc = tmpWC
				createdWC = true
			}
		}
		if wc != nil {
			wc.LoadCookiesHeader(acc.Cookies)
		}
	}
	if createdWC && wc != nil {
		defer wc.Close()
	}

	preAuthCheckDone := false
	preAuthCheckStatus := 0
	webAccessTok := ""
	if wc != nil && hasWeb {
		if acSt, acMap, acErr := wc.AuthCheck(); acErr == nil {
			preAuthCheckDone = true
			preAuthCheckStatus = acSt
			if t, _ := acMap["access_token"].(string); strings.TrimSpace(t) != "" {
				webAccessTok = strings.TrimSpace(t)
			}
		}
	}
	if webAccessTok == "" {
		webAccessTok = strings.TrimSpace(mc.AccessToken)
	}
	_, _ = mc.VerifyOAuthToken(webAccessTok)
	_, _ = mc.OnboardingStatusesBare()
	chandraOK := false
	if _, cErr := mc.SendChandraEvent("hatch_page_load", "app_root", "page_load", "app_load", WindowsWebViewUA, embedSessionID, parseUIDInt64(mc)); cErr == nil {
		chandraOK = true
	}
	_, _ = mc.OnboardingStatusesLocaleOnly(localeUnderscore(mc.Lang))

	nodeOpts := NodeSessionOptions{
		DwellDuration:    1500 * time.Millisecond,
		Platform:         ClientModeWindows,
		AppVersion:       WindowsBuildVersion,
		DisplayName:      "Windows PC",
		SendRuntimeState: true,
		WarmEmbedSession: true,
		SkipMetaConfig:   true,
		LogFn:            logFn,
	}
	if nodeOptsOverride != nil {
		nodeOpts = *nodeOptsOverride
	}
	nodeRes := ConnectAndRunWindowsNodeSession(hCtx, mc, acc, mc.ProxyURI, nodeOpts)
	if nodeRes != nil && nodeRes.VMID != "" && acc.VMID == "" {
		acc.VMID = nodeRes.VMID
	}

	falcoOK := false
	if wc != nil && hasWeb {
		var embedMetrics []EmbedRPCMetric
		if nodeRes != nil {
			embedMetrics = nodeRes.EmbedRPCMetrics
		}
		bootRes := wc.RunWindowsEmbedBootstrapWithOptions(embedSessionID, acc.VMID, embedPageLoadMs, embedMetrics, preAuthCheckDone)
		if bootRes != nil {
			if preAuthCheckDone && bootRes.AuthCheckStatus == 0 {
				bootRes.AuthCheckStatus = preAuthCheckStatus
			}
			if acc.VMID == "" && bootRes.VMID != "" {
				acc.VMID = bootRes.VMID
			}
			falcoOK = bootRes.FalcoPostedOK
			if freshHdr, freshExps := wc.ExportCookiesWithExpiry(); HasWebSessionCookies(freshHdr) {
				acc.Cookies = freshHdr
				existingExps := ParseCookiesExpJSON(acc.CookiesExpJSON)
				merged := mergeCookieExpiryMaps(existingExps, freshExps)
				if ej := ExportCookiesExpJSON(merged); ej != "" {
					acc.CookiesExpJSON = ej
				}
			}
		}
	}

	wsOK, regOK, embedWSOK := false, false, false
	if nodeRes != nil {
		wsOK = nodeRes.WSOK
		regOK = nodeRes.Registered
		embedWSOK = nodeRes.EmbedNoiseOK
	}
	e.log(logFn, "[%s] [首次上线握手] node=%s ws=%v reg=%v embed_ws=%v chandra=%v falco=%v", modeTag, nodeID, wsOK, regOK, embedWSOK, chandraOK, falcoOK)
}

func (e *Engine) completeLiveAccount(ctx context.Context, c *Client, acc *store.AccountRecord, opt RegisterOptions) {
	if vmID, err := c.WakeVM(); err == nil && vmID != "" {
		acc.VMID = vmID
		e.log(opt.LogFn, "唤醒 VM 成功: %s", vmID)
	}
	_ = c.StatefulSharing()

	// Only redeem invite code when explicitly provided; leaving it blank reserves the account for pool/key batch runs.
	if rawCode := strings.ToUpper(strings.TrimSpace(opt.InviteCode)); rawCode != "" {
		if opt.InviteExhausted != nil && opt.InviteExhausted.Load() {
			e.log(opt.LogFn, "手动邀请码 %s 已耗尽/无效，跳过兑换", rawCode)
		} else {
			var codeID int64
			if inv, err := e.Store.GetInviteCodeByCode(rawCode); err == nil && inv != nil {
				codeID = inv.ID
			}
			ok, reason, _ := c.Redeem(rawCode)
			e.log(opt.LogFn, "手动邀请码兑换 %s -> ok=%v reason=%s", rawCode, ok, reason)
			if ok {
				acc.RedeemedInviteCode = rawCode
				_ = e.Store.RecordInviteRedemption(codeID, rawCode, acc.ID, acc.Email, "ok", reason)
			} else {
				if (reason == "used_up" || reason == "invalid") && opt.InviteExhausted != nil {
					opt.InviteExhausted.Store(true)
				}
				_ = e.Store.RecordInviteRedemption(codeID, rawCode, acc.ID, acc.Email, reason, "manual register redeem failed")
			}
		}
	} else {
		e.log(opt.LogFn, "未手动指定邀请码，跳过兑换（活号留待邀码池 / 商业Key批量刷次数）")
	}

	if ownCode, err := c.ScratchCode(); err == nil && ownCode != "" {
		acc.OwnInviteCode = strings.ToUpper(ownCode)
		e.log(opt.LogFn, "刮出本号专属邀请码: %s", acc.OwnInviteCode)
	}

	activeClient := c
	var recClient *Client
	defer func() {
		if recClient != nil {
			recClient.Close()
		}
	}()

	// 1) Set password FIRST via native recovery flow (so 2FA is not yet enabled and session stays clean)
	if opt.SetPassword && strings.TrimSpace(acc.Password) == "" {
		if imapCfg, err := e.getIMAPConfig(); err == nil {
			pwd, rc, err := e.setPasswordViaRecoveryWithRetry(ctx, c, acc.Email, acc.TOTPSecret, imapCfg, opt.LogFn, "WEB")
			if err == nil && pwd != "" {
				acc.Password = pwd
				e.log(opt.LogFn, "激活后补设登录密码成功")
				if rc != nil && strings.Contains(rc.ExportCookiesHeader(), "hatch_sess=") {
					recClient = rc
					activeClient = rc
					if acc.AccountIDMeta == "" && rc.AccountID != "" {
						acc.AccountIDMeta = rc.AccountID
					}
				} else if rc != nil {
					rc.Close()
				}
			} else if err != nil {
				e.log(opt.LogFn, "补设密码跳过/失败: %v", err)
			}
		} else {
			e.log(opt.LogFn, "补设密码跳过: %v", err)
		}
	}

	// 2) Bind Meta Accounts Center 2FA SECOND
	if opt.Enable2FA && strings.TrimSpace(acc.TOTPSecret) == "" {
		ac := NewAccountCenterClient(activeClient)
		if ac.AccountID == "" && acc.AccountIDMeta != "" {
			ac.AccountID = acc.AccountIDMeta
		}
		tpl := e.Store.GetSettingDefault("totp_url_template", mcrypto.Default2FAURLTemplate)
		keyName := e.Store.GetSettingDefault("totp_key_name", "Authenticator")
		if res, err := ac.EnableTOTPSetup(keyName, tpl); err == nil {
			acc.TOTPSecret = res.Secret
			acc.TOTPURL = res.TOTPURL
			e.log(opt.LogFn, "2FA 绑定成功: %s", res.TOTPURL)
		} else {
			e.log(opt.LogFn, "2FA 绑定跳过/失败: %v", err)
		}
	}

	// 3) Apply UI locale LAST (avoids country/language mismatch before account actions finish)
	uiLocale := e.Store.GetSettingDefault("default_ui_locale", "zh_CN")
	if uiLocale != "" {
		activeClient.SetUILocale(uiLocale)
	}

	if hdr := activeClient.ExportCookiesHeader(); hdr != "" {
		acc.Cookies = hdr
	}
}

func isPasswordRetryableErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, pat := range []string{
		"timeout waiting for meta otp",
		"获取邮箱验证码失败",
		"获取账户中心建密邮箱验证码失败",
		"too short",
		"코드가 너무 짧",
		"短すぎ",
		"nonce",
		"i/o timeout",
		"unexpected eof",
		"connection reset",
		"broken pipe",
	} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func runRecoveryPasswordWithOneRetry(ctx context.Context, attemptFn func() (string, *Client, error), logFn func(string), modeTag string, logWrite func(func(string), string, ...any)) (string, *Client, error) {
	pwd, rc, err := attemptFn()
	if err != nil && isPasswordRetryableErr(err) && ctx.Err() == nil {
		if logWrite != nil {
			logWrite(logFn, "[%s] 激活后补设密码触发 OTP/瞬时异常 (%v)，自动重试一次...", modeTag, err)
		}
		if sleepErr := sleepWithContext(ctx, 2*time.Second); sleepErr != nil {
			return "", nil, sleepErr
		}
		return attemptFn()
	}
	return pwd, rc, err
}

func (e *Engine) setPasswordViaRecoveryWithRetry(ctx context.Context, baseClient *Client, email, totpSecret string, imapCfg mmail.IMAPConfig, logFn func(string), modeTag string) (string, *Client, error) {
	return runRecoveryPasswordWithOneRetry(ctx, func() (string, *Client, error) {
		return e.setPasswordViaRecovery(ctx, baseClient, email, totpSecret, imapCfg)
	}, logFn, modeTag, e.log)
}

func (e *Engine) setPasswordViaRecovery(ctx context.Context, baseClient *Client, email, totpSecret string, imapCfg mmail.IMAPConfig) (string, *Client, error) {
	rc, err := NewClient(ctx, baseClient.Bundle.Proxy, baseClient.Profile, baseClient.Lang, 45)
	if err != nil {
		return "", nil, err
	}
	rc.ViewportWD = baseClient.ViewportWD
	rc.ViewportDPR = baseClient.ViewportDPR
	rc.InheritCookiesFrom(baseClient, map[string]bool{"datr": true, "ig_did": true, "wd": true, "dpr": true})

	closeOnErr := true
	defer func() {
		if closeOnErr {
			rc.Close()
		}
	}()

	if _, err := rc.OpenHome(); err != nil {
		return "", nil, err
	}
	_, _ = rc.ConsentStatus()
	if _, err := rc.Restart(); err != nil {
		return "", nil, err
	}
	rs, err := rc.RecoveryStart(email)
	if err != nil {
		return "", nil, err
	}
	opts, ok := rs["recovery_options"].([]any)
	if !ok || len(opts) == 0 {
		opts, _ = rs["options"].([]any)
	}
	optionID := ""
	for _, item := range opts {
		if m, ok := item.(map[string]any); ok {
			if id, _ := m["option_id"].(string); id != "" {
				optionID = id
				break
			}
			if id, _ := m["id"].(string); id != "" {
				optionID = id
				break
			}
		}
	}
	if optionID == "" && len(opts) > 0 {
		return "", nil, fmt.Errorf("recovery-start 未返回 option_id")
	}

	minUID, _ := mmail.GetLatestUID(ctx, imapCfg)
	if optionID != "" {
		if _, err := rc.RecoverySendCode(optionID); err != nil {
			return "", nil, err
		}
	}
	code, err := mmail.PollMetaOTP(ctx, imapCfg, email, minUID, 90*time.Second, 3*time.Second, 8, 6)
	if err != nil {
		return "", nil, err
	}
	conf, err := rc.RecoveryConfirmCode(code)
	if err != nil {
		return "", nil, err
	}
	nextStep, _ := conf["next_step"].(string)
	if accs, ok := conf["accounts"].([]any); ok && len(accs) > 0 && (nextStep == "select_account" || nextStep == "") {
		if m, ok := accs[0].(map[string]any); ok {
			if aid, _ := m["account_id"].(string); aid != "" {
				_, _ = rc.RecoverySelectAccount(aid)
			}
		}
	}
	pwd := mcrypto.GenerateStrongPassword(14)
	comp, err := rc.RecoveryComplete(pwd)
	if err != nil {
		return "", nil, err
	}
	if regState, _ := comp["registration_state"].(string); regState == "two_factor_required" && strings.TrimSpace(totpSecret) != "" {
		if methods, ok := comp["two_factor_methods"].([]any); ok && len(methods) > 0 {
			if mm, ok := methods[0].(map[string]any); ok {
				if mid, _ := mm["method_id"].(string); mid != "" {
					if totpCode, tErr := mcrypto.ComputeTOTPSafe(totpSecret, 0); tErr == nil {
						if _, vErr := rc.TwoFactorVerify(mid, totpCode); vErr != nil {
							return "", nil, vErr
						}
					}
				}
			}
		}
	}
	if rc.FRLAccessToken != "" {
		bootURL, _ := rc.BootstrapAuthMeta(rc.FRLAccessToken)
		_, _ = rc.SaveAccount(bootURL)
	}
	closeOnErr = false
	return pwd, rc, nil
}

func (e *Engine) isAgeVerificationRequired(c *Client, logFn func(string)) bool {
	avCode, avData, avErr := c.AgeVerificationStatus()
	st := ""
	if avErr == nil && avCode == 200 {
		st, _ = avData["state"].(string)
	}
	if avErr != nil {
		e.log(logFn, "age-verification/status 异常: %v", avErr)
	} else {
		e.log(logFn, "age-verification/status HTTP %d state=%s", avCode, st)
	}
	return st == "REQUIRED"
}

// RecheckOptions controls proxy selection, protocol selection, and logging for waitlist/pending account rechecks.
type RecheckOptions struct {
	ClientMode           string
	ExplicitProxyID      int64
	UseOriginalIP        bool
	UpgradeMobileSession bool
	SkipProxyURIs        *sync.Map
	LogFn                func(string)
}

// ResolveRecheckProxies selects the proxy candidates for rechecking an account according to RecheckOptions.
func (e *Engine) ResolveRecheckProxies(acc *store.AccountRecord, opts RecheckOptions) ([]store.ProxyRecord, error) {
	if opts.ExplicitProxyID > 0 {
		p, err := e.Store.GetProxyByID(opts.ExplicitProxyID)
		if err != nil {
			return nil, err
		}
		return []store.ProxyRecord{*p}, nil
	}
	if opts.UseOriginalIP {
		matched, _ := e.Store.FindProxiesByExitIP(acc.RegisterIP)
		byURI := make(map[string]store.ProxyRecord, len(matched))
		for _, mp := range matched {
			u := strings.TrimSpace(mp.URI)
			if u != "" {
				if _, exists := byURI[u]; !exists {
					byURI[u] = mp
				}
			}
		}
		var candidates []store.ProxyRecord
		seen := map[string]bool{}
		addCandidate := func(rec store.ProxyRecord) {
			u := strings.TrimSpace(rec.URI)
			if u == "" || seen[u] {
				return
			}
			seen[u] = true
			candidates = append(candidates, rec)
		}
		if regURI := strings.TrimSpace(acc.RegisterProxy); regURI != "" {
			if rec, ok := byURI[regURI]; ok {
				addCandidate(rec)
			} else {
				addCandidate(store.ProxyRecord{
					URI:    regURI,
					ExitIP: strings.TrimSpace(acc.RegisterIP),
				})
			}
		}
		for _, mp := range matched {
			addCandidate(mp)
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("账号 %s 未记录原注册代理/IP，无法使用原IP复核", acc.Email)
		}
		return candidates, nil
	}
	list, err := e.Store.ListProxies(store.TierActivationOnly)
	if err != nil || len(list) == 0 {
		return nil, fmt.Errorf("激活专用代理池 (activation_only) 为空，请先将确认可激活的 IP 归类到激活专用池")
	}
	sameCountryOnly, maxDailyAct := e.activationPolicySettings()
	allowFallback := e.activationCountryFallbackEnabled()
	targetCountry := AccountTargetCountry(acc, e.Store)
	ordered, fbTier, skipCC, skipQ := e.FilterActivationProxiesWithFallback(list, targetCountry, sameCountryOnly, allowFallback, maxDailyAct, time.Now().Format("2006-01-02"))
	if len(ordered) == 0 {
		cycleMin, _, _ := e.ipCyclePolicySettings()
		skipLabel := fmt.Sprintf("跳过今日满额=%d", skipQ)
		if cycleMin > 0 {
			skipLabel = fmt.Sprintf("跳过冷却中(<%dm)=%d", cycleMin, skipQ)
		}
		return nil, fmt.Errorf("无符合条件的激活专用代理 (目标国家=%s, 仅同国=%v, 回退JP/其他=%v, 日上限=%d, 跳过跨国=%d, %s)",
			targetCountry, sameCountryOnly, allowFallback, maxDailyAct, skipCC, skipLabel)
	}
	if opts.LogFn != nil {
		if fbTier == "fallback_jp" {
			e.log(opts.LogFn, "[跨国回退] 目标国家=%s 无可用同国激活节点，优先回退日本(JP)激活专用节点 (%d 个)", targetCountry, len(ordered))
		} else if fbTier == "fallback_other" {
			e.log(opts.LogFn, "[跨国回退] 目标国家=%s 与日本(JP)均无可用激活节点，回退其他国家激活专用节点 (%d 个)", targetCountry, len(ordered))
		}
	}
	return ordered, nil
}

// RecheckWaitlistAccount uses ONLY activation_only proxies to recheck and activate a waitlist/pending account.
func (e *Engine) RecheckWaitlistAccount(ctx context.Context, accID int64, explicitProxyID int64, logFn func(string)) (*store.AccountRecord, error) {
	return e.RecheckWaitlistAccountWithOptions(ctx, accID, RecheckOptions{
		ExplicitProxyID: explicitProxyID,
		LogFn:           logFn,
	})
}

// RecheckWaitlistAccountWithOptions rechecks and activates a waitlist/pending account.
// Activation protocol defaults to ios (default_client_mode), supporting ios/android Stefi (with MobileSession)
// and seamlessly falling back to iOS Safari/Web when an account only carries Web cookies.
func (e *Engine) RecheckWaitlistAccountWithOptions(ctx context.Context, accID int64, opts RecheckOptions) (*store.AccountRecord, error) {
	logFn := opts.LogFn
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, err
	}
	if acc.Status == StatusDeadCheckpoint || acc.Status == StatusDeadAgeVerification {
		return nil, fmt.Errorf("账号 %s 已定性为死号 (%s)，自动拦截不消耗激活专用 IP", acc.Email, acc.Status)
	}
	hasWebCookies := HasWebSessionCookies(acc.Cookies)
	mobSess, hasMobile := e.resolveMobileSessionAndDevice(acc)
	if !hasWebCookies && !hasMobile {
		return nil, fmt.Errorf("账号 %s 缺少 Web hatch_sess Cookies 与原生 MobileSession，无法复核", acc.Email)
	}

	modeRaw := strings.TrimSpace(opts.ClientMode)
	if modeRaw == "" {
		modeRaw = e.Store.GetSettingDefault("default_client_mode", ClientModeIOS)
	}
	reqMode := NormalizeClientMode(modeRaw)
	effMode := reqMode
	if (reqMode == ClientModeAndroid || reqMode == ClientModeIOS || reqMode == ClientModeWindows) && !hasMobile {
		if opts.UpgradeMobileSession {
			effMode = reqMode
		} else {
			if reqMode == ClientModeIOS {
				effMode = ClientModeIOSSafari
			} else {
				effMode = ClientModeWeb
			}
			e.log(logFn, "[复核兼容] 账号 %s 仅含 Web Cookie（无原生 MobileSession），自动兼容切换为 %s 复核", acc.Email, ClientModeLabel(effMode))
		}
	} else if (reqMode == ClientModeWeb || reqMode == ClientModeIOSSafari) && !hasWebCookies && hasMobile {
		effMode = mobSess.Platform
		e.log(logFn, "[复核兼容] 账号 %s 仅有原生 MobileSession（无 Web Cookie），自动兼容切换为 %s 复核", acc.Email, ClientModeLabel(effMode))
	}

	proxies, err := e.ResolveRecheckProxies(acc, opts)
	if err != nil {
		return nil, err
	}
	targetCountry := AccountTargetCountry(acc, e.Store)
	sameCountryOnly, maxDailyAct := e.activationPolicySettings()
	strictSameCountry := sameCountryOnly && !e.activationCountryFallbackEnabled()

	enable2FA := e.Store.GetSettingDefault("enable_2fa", "false") == "true"
	setPwd := e.Store.GetSettingDefault("set_password_after_activation", "false") == "true"
	autoAdd := e.Store.GetSettingDefault("auto_add_scratched_invite", "false") == "true"

	const maxRecheckDialFails = 8
	if effMode == ClientModeAndroid || effMode == ClientModeIOS || effMode == ClientModeWindows {
		modeTag := strings.ToUpper(effMode)
		attempted := false
		skippedDead := 0
		dialFails := 0
		triedEndpoint := map[string]bool{}
		var lastUpgradeErr error
		for _, p := range proxies {
			pURI := strings.TrimSpace(p.URI)
			if opts.SkipProxyURIs != nil && pURI != "" {
				if _, dead := opts.SkipProxyURIs.Load(pURI); dead {
					skippedDead++
					continue
				}
			}
			ep := ProxyEndpointKey(pURI)
			if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 {
				if (ep != "" && (triedEndpoint[ep] || e.isActivationEndpointCooling(pURI))) || e.isActivationCooling(p.ID) || e.isActivationExitCooling(p.ExitIP) {
					continue
				}
				if ep != "" {
					triedEndpoint[ep] = true
				}
			}
			if opts.UseOriginalIP && opts.ExplicitProxyID == 0 {
				e.log(logFn, "[%s] 【原IP复核】账号 %s，使用原代理 %s (原IP=%s)", modeTag, acc.Email, mproxy.MaskProxyDisplay(p.URI), acc.RegisterIP)
			} else {
				e.log(logFn, "[%s] 复核账号 %s，使用代理 #%d (%s)", modeTag, acc.Email, p.ID, p.ExitIP)
			}
			releaseAct := func() {}
			if p.Tier == store.TierActivationOnly && p.ID > 0 {
				releaseAct = e.acquireActivationProxy(p.ID)
			}
			var (
				mc  *StefiMobileClient
				err error
			)
			if hasMobile {
				sessToUse := *mobSess
				if sessToUse.Platform == "" {
					sessToUse.Platform = effMode
				}
				mc, err = NewStefiMobileClientFromSession(ctx, sessToUse, p.URI, "", "auto", 45)
			} else if dp, dpErr := ParseDeviceProfile(acc.DeviceInfoJSON); dpErr == nil && dp != nil {
				dpCopy := *dp
				dpCopy.Platform = effMode
				seedSess := MobileSession{
					Platform:       effMode,
					DeviceID:       dpCopy.DeviceID,
					FamilyDeviceID: dpCopy.FamilyDeviceID,
					ADID:           dpCopy.ADID,
					IDForAYMH:      dpCopy.IDForAYMH,
					Device:         &dpCopy,
				}
				mc, err = NewStefiMobileClientFromSession(ctx, seedSess, p.URI, "", "auto", 45)
			} else {
				mc, err = NewStefiMobileClient(ctx, effMode, p.URI, e.Store.GetSettingDefault("default_impersonate", "safari260_ios"), "auto", 45, "")
			}
			if err != nil {
				releaseAct()
				if opts.SkipProxyURIs != nil && pURI != "" {
					opts.SkipProxyURIs.Store(pURI, true)
				}
				if p.Tier == store.TierActivationOnly && p.ID > 0 {
					e.recordActivationDialFailureWithURI(p.ID, p.ExitIP, pURI, err.Error(), logFn)
				}
				e.log(logFn, "[%s] 代理 %s 连接失败: %v", modeTag, mproxy.MaskProxyDisplay(p.URI), err)
				if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 {
					dialFails++
					if dialFails >= maxRecheckDialFails {
						e.log(logFn, "[%s] 连续拨号/探活失败已达上限 %d，终止本号候选切换", modeTag, maxRecheckDialFails)
						break
					}
				}
				continue
			}
			ipInfo, err := mc.InspectExitIP(ctx)
			if err != nil {
				mc.Close()
				releaseAct()
				if opts.SkipProxyURIs != nil && pURI != "" {
					opts.SkipProxyURIs.Store(pURI, true)
				}
				if p.Tier == store.TierActivationOnly && p.ID > 0 {
					e.recordActivationDialFailureWithURI(p.ID, p.ExitIP, pURI, err.Error(), logFn)
				}
				e.log(logFn, "[%s] 代理 %s 探活失败: %v", modeTag, mproxy.MaskProxyDisplay(p.URI), err)
				if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 {
					dialFails++
					if dialFails >= maxRecheckDialFails {
						e.log(logFn, "[%s] 连续拨号/探活失败已达上限 %d，终止本号候选切换", modeTag, maxRecheckDialFails)
						break
					}
				}
				continue
			}
			releaseAct()
			if p.Tier == store.TierActivationOnly && p.ID > 0 {
				e.clearActivationDialFailure(p.ID)
			}
			e.recordExitIPGeo(ipInfo)
			if opts.UseOriginalIP && opts.ExplicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
				mc.Close()
				e.log(logFn, "[%s] [原IP漂移拦截] 原代理 %s 当前出口IP=%s 与原IP (%s) 不一致，拒绝切IP复核", modeTag, mproxy.MaskProxyDisplay(p.URI), ipInfo.IP, expectedAccountOriginalIP(acc))
				continue
			}
			if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 && strictSameCountry && targetCountry != "" && ipInfo.CountryCode != "" && !strings.EqualFold(ipInfo.CountryCode, targetCountry) {
				mc.Close()
				e.log(logFn, "[%s] [同国激活拦截] 代理 #%d 出口国家=%s 与账号目标国家=%s 不一致，跳过防止跨国封号", modeTag, p.ID, ipInfo.CountryCode, targetCountry)
				continue
			}
			if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 && targetCountry != "" && ipInfo.CountryCode != "" && !strings.EqualFold(ipInfo.CountryCode, targetCountry) {
				e.log(logFn, "[%s] [跨国回退激活] 代理 #%d 出口国家=%s (原国家=%s)", modeTag, p.ID, ipInfo.CountryCode, targetCountry)
			}
			slotReserved := false
			slotCommitted := false
			if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 && p.Tier == store.TierActivationOnly {
				if !e.tryReserveActivationSlotWithExit(p, ipInfo.IP, maxDailyAct) {
					mc.Close()
					e.log(logFn, "[%s] [激活限额跳过] 代理 #%d (%s) 今日激活名额已满或冷却中，跳过", modeTag, p.ID, ipInfo.IP)
					continue
				}
				slotReserved = true
			}
			attempted = true
			if !mc.DeviceLocked && ipInfo.CountryCode != "" {
				mc.SetLang(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
			}
			if !hasMobile {
				mc.DeviceLocked = true
				e.syncMobileClientToAccount(acc, mc)
			}

			if !hasMobile {
				e.log(logFn, "[%s] [升迁 MobileSession] 账号 %s 无原生会话，出口IP=%s (%s) lang=%s，通过原生登录换取...", modeTag, acc.Email, ipInfo.IP, ipInfo.CountryCode, mc.Lang)
				imapCfg, imapErr := e.getIMAPConfig()
				var minUID int
				if imapErr == nil {
					minUID, _ = mmail.GetLatestUID(ctx, imapCfg)
				}
				upgradedSess, upErr := mc.LoginForMobileSession(acc.Email, acc.Password, func() (string, error) {
					if imapErr != nil {
						return "", imapErr
					}
					return mmail.PollMetaOTP(ctx, imapCfg, acc.Email, minUID, 90*time.Second, 3*time.Second, 6)
				}, acc.TOTPSecret)
				if upErr != nil {
					if slotReserved && !slotCommitted {
						e.releaseReservedActivationSlotWithExit(p.ID, ipInfo.IP, maxDailyAct, true)
					}
					mc.Close()
					lastUpgradeErr = upErr
					e.log(logFn, "[%s] [升迁失败] %v", modeTag, upErr)
					continue
				}
				_, _ = mc.DBLProvision()
				e.syncMobileClientToAccount(acc, mc)
				mobSess = &upgradedSess
				hasMobile = true
				_, _ = e.Store.UpsertAccount(acc)
				e.log(logFn, "[%s] [升迁成功] 已获取并保存原生 MobileSession (frl_account_id=%s)", modeTag, mc.FRLAccountID)
			} else {
				e.log(logFn, "[%s] 已恢复原生 MobileSession, 出口IP=%s (%s) lang=%s", modeTag, ipInfo.IP, ipInfo.CountryCode, mc.Lang)
			}

			actMap, actErr := mc.ActivationStatuses()
			if actErr != nil {
				if me, ok := actErr.(*MuseError); ok && (me.StatusCode == 401 || strings.EqualFold(me.ErrorType, "session_invalid")) {
					okRef, _, refErr := mc.EnsureFreshMobileSession(logFn)
					e.syncMobileClientToAccount(acc, mc)
					if okRef {
						actMap, actErr = mc.ActivationStatuses()
					}
					if actErr != nil {
						if me2, ok2 := actErr.(*MuseError); ok2 && (me2.StatusCode == 401 || strings.EqualFold(me2.ErrorType, "session_invalid")) {
							if refErr != nil {
								lowRef := strings.ToLower(refErr.Error())
								if strings.Contains(lowRef, "invalid or expired frl access token") ||
									strings.Contains(lowRef, "dbl_login 401") ||
									strings.Contains(lowRef, "authentication error") {
									msg := refErr.Error()
									if len([]rune(msg)) > 180 {
										msg = string([]rune(msg)[:180])
									}
									acc.StatusTag = "DEAD:session_revoked:" + time.Now().Format("2006-01-02")
									acc.StatusDetail = fmt.Sprintf("[%s] Token 已永久失效，后续自动复核将跳过: %s", modeTag, msg)
									e.log(logFn, "[%s] [永久401打标] 账号 %s 已标记 %s，后续全量复核自动跳过以免白耗激活节点", modeTag, acc.Email, acc.StatusTag)
								}
							}
							_, _ = e.Store.UpsertAccount(acc)
							if slotReserved && !slotCommitted {
								e.releaseReservedActivationSlotWithExit(p.ID, ipInfo.IP, maxDailyAct, true)
							}
							mc.Close()
							return nil, fmt.Errorf("账号 %s 原生 Token 会话已失效且无感续签失败: %v", acc.Email, refErr)
						}
					}
				}
			}
			_, _ = mc.TOSStatus()
			tosResp, _ := mc.AcceptTOS("", "")
			invResp, _ := mc.Invite()
			invCode := 0
			if invResp != nil {
				invCode = invResp.StatusCode
			}
			e.log(logFn, "[%s] [激活状态] err=%v hatch_access=%v cleared_acq=%v completed_act=%v wl=%v ccv=%v geoblocked=%v invite_http=%d",
				modeTag, actErr, actMap["has_hatch_access"], actMap["has_cleared_acquisition"], actMap["has_completed_hatch_activation"],
				actMap["waitlist_status"], actMap["ccv_status"], actMap["is_in_geoblocked_region"], invCode)
			live := actErr == nil && len(actMap) > 0 && isMobileActivationLive(actMap, invResp)
			if !live && len(actMap) > 0 {
				ccvSt, _ := actMap["ccv_status"].(string)
				if !strings.EqualFold(strings.TrimSpace(ccvSt), "ccv_required") {
					ha, haOK := actMap["has_hatch_access"].(bool)
					hca, _ := actMap["has_cleared_acquisition"].(bool)
					if (haOK && !ha) || (invResp != nil && invResp.StatusCode == 200 && ha && hca) {
						if vmID, wErr := mc.WakeVM(""); wErr == nil && vmID != "" {
							e.log(logFn, "[%s] [VM唤醒] 尝试 wake_vm() -> vm_id=%s", modeTag, vmID)
							if actAfter, aErr := mc.ActivationStatuses(); aErr == nil && len(actAfter) > 0 {
								actMap = actAfter
								live = isMobileActivationLive(actAfter, invResp)
								e.log(logFn, "[%s] [VM唤醒后状态] live=%v hatch_access=%v completed_act=%v wl=%v ccv=%v",
									modeTag, live, actAfter["has_hatch_access"], actAfter["has_completed_hatch_activation"],
									actAfter["waitlist_status"], actAfter["ccv_status"])
							}
						}
					}
				}
			}
			var wlData map[string]any
			wlJoined := false
			wlStatus := ""
			wlReason := ""
			chkType, chkReason, ageRequired := detectMobileDeadSignals(actMap, tosResp, nil)
			if !live && !ageRequired && chkType == "" {
				wlSrc := "hatch_mobile"
				if geo, _ := actMap["is_in_geoblocked_region"].(bool); geo {
					wlSrc = "geogated_mobile"
				}
				okWL, stWL, wlMap, _ := mc.JoinWaitlist(wlSrc)
				wlData = wlMap
				e.log(logFn, "[%s] waitlist/join(%s) ok=%v status=%s", modeTag, wlSrc, okWL, stWL)
				chkType, chkReason, ageRequired = detectMobileDeadSignals(actMap, tosResp, wlData)
				if r, _ := wlData["reason"].(string); r != "" {
					wlReason = r
				}
				if okWL {
					wlStatus = stWL
					if stWL == "admitted" || stWL == "activated" {
						_, _ = mc.AcceptTOS("", "")
						live = mc.IsLive()
						if !live {
							wlJoined = true
						}
					} else {
						wlJoined = true
					}
				}
			}

			cls := ClassifyRegisteredAccount(live, wlJoined, wlStatus, chkType, chkReason, ageRequired, wlReason, "")
			if slotReserved {
				e.releaseReservedActivationSlotWithExit(p.ID, ipInfo.IP, maxDailyAct, false)
				slotCommitted = true
			}
			if !opts.UseOriginalIP && p.ID > 0 {
				e.markActivationProxyOutcome(p.ID, ipInfo.IP, cls.Status, logFn)
			}
			acc.Status = cls.Status
			acc.StatusDetail = fmt.Sprintf("[%s] %s", modeTag, cls.Label)
			acc.StatusTag = cls.Tag
			e.syncMobileClientToAccount(acc, mc)

			if live {
				e.promoteLiveActivationProxy(ipInfo.IP, p.URI, logFn)
				acc.ActivationIP = ipInfo.IP
				acc.ActivationProxy = p.URI
				if cc := strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode)); cc != "" {
					acc.ActivationCountry = cc
					if acc.RegisterCountry == "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) {
						acc.RegisterCountry = cc
					}
				}
				e.completeLiveMobileAccount(ctx, mc, acc, RegisterOptions{
					ClientMode:       effMode,
					AutoAddOwnInvite: autoAdd,
					Enable2FA:        enable2FA,
					SetPassword:      setPwd,
					LogFn:            logFn,
				}, modeTag)
				e.syncMobileClientToAccount(acc, mc)
				_, _ = e.Store.UpsertAccount(acc)
				if acc.OwnInviteCode != "" && autoAdd {
					if addErr := e.Store.AddInviteCode(acc.OwnInviteCode, "auto", acc.ID, acc.Email, 30, fmt.Sprintf("%s等待名单激活后自动刮取入池", modeTag)); addErr != nil {
						e.log(logFn, "[%s] 自动入池邀请码失败: %v", modeTag, addErr)
					} else {
						e.log(logFn, "[%s] 已将本号专属邀请码 %s 自动入池（最大 30 次，绑定账号 #%d %s）", modeTag, acc.OwnInviteCode, acc.ID, acc.Email)
					}
				}
				mc.Close()
				return acc, nil
			}
			_, _ = e.Store.UpsertAccount(acc)
			mc.Close()
			// Stop after the first reachable proxy returns a definitive state (waitlist/pending/dead)
			// so a single account recheck does not burn the entire activation proxy pool into cooldown.
			if cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification || cls.Status == StatusWaitlist || cls.Status == StatusPendingActivation {
				return acc, nil
			}
		}
		if skippedDead > 0 {
			e.log(logFn, "[%s] 已跳过本批已知失效/漂移代理 %d 个", modeTag, skippedDead)
		}
		if !attempted {
			if opts.UseOriginalIP {
				return acc, fmt.Errorf("原IP代理均连接/探活失败（原IP=%s），未切换其他IP", acc.RegisterIP)
			}
			return acc, fmt.Errorf("所有候选复核代理均连接/探活失败（共 %d 个）", len(proxies))
		}
		if lastUpgradeErr != nil && !hasMobile {
			return acc, lastUpgradeErr
		}
		return acc, nil
	}

	profile := e.defaultWebTLSProfile(effMode)

	attempted := false
	skippedDeadWeb := 0
	dialFailsWeb := 0
	triedEndpointWeb := map[string]bool{}
	for _, p := range proxies {
		pURI := strings.TrimSpace(p.URI)
		if opts.SkipProxyURIs != nil && pURI != "" {
			if _, dead := opts.SkipProxyURIs.Load(pURI); dead {
				skippedDeadWeb++
				continue
			}
		}
		ep := ProxyEndpointKey(pURI)
		if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 {
			if (ep != "" && (triedEndpointWeb[ep] || e.isActivationEndpointCooling(pURI))) || e.isActivationCooling(p.ID) || e.isActivationExitCooling(p.ExitIP) {
				continue
			}
			if ep != "" {
				triedEndpointWeb[ep] = true
			}
		}
		if opts.UseOriginalIP && opts.ExplicitProxyID == 0 {
			e.log(logFn, "【原IP复核】账号 %s，使用原代理 %s (原IP=%s)", acc.Email, mproxy.MaskProxyDisplay(p.URI), acc.RegisterIP)
		} else {
			e.log(logFn, "复核账号 %s，使用激活专用代理 #%d (%s)", acc.Email, p.ID, p.ExitIP)
		}
		c, err := NewClient(ctx, p.URI, profile, "auto", 45)
		if err != nil {
			if opts.SkipProxyURIs != nil && pURI != "" {
				opts.SkipProxyURIs.Store(pURI, true)
			}
			if p.Tier == store.TierActivationOnly && p.ID > 0 {
				e.recordActivationDialFailureWithURI(p.ID, p.ExitIP, pURI, err.Error(), logFn)
			}
			e.log(logFn, "代理 %s 连接失败: %v", mproxy.MaskProxyDisplay(p.URI), err)
			if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 {
				dialFailsWeb++
				if dialFailsWeb >= maxRecheckDialFails {
					e.log(logFn, "连续拨号/探活失败已达上限 %d，终止本号候选切换", maxRecheckDialFails)
					break
				}
			}
			continue
		}
		ipInfo, err := c.InspectExitIP()
		if err != nil {
			c.Close()
			if opts.SkipProxyURIs != nil && pURI != "" {
				opts.SkipProxyURIs.Store(pURI, true)
			}
			if p.Tier == store.TierActivationOnly && p.ID > 0 {
				e.recordActivationDialFailureWithURI(p.ID, p.ExitIP, pURI, err.Error(), logFn)
			}
			e.log(logFn, "代理 %s 探活失败: %v", mproxy.MaskProxyDisplay(p.URI), err)
			if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 {
				dialFailsWeb++
				if dialFailsWeb >= maxRecheckDialFails {
					e.log(logFn, "连续拨号/探活失败已达上限 %d，终止本号候选切换", maxRecheckDialFails)
					break
				}
			}
			continue
		}
		if p.Tier == store.TierActivationOnly && p.ID > 0 {
			e.clearActivationDialFailure(p.ID)
		}
		e.recordExitIPGeo(ipInfo)
		if opts.UseOriginalIP && opts.ExplicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
			c.Close()
			e.log(logFn, "[原IP漂移拦截] 原代理 %s 当前出口IP=%s 与原IP (%s) 不一致，拒绝切IP复核", mproxy.MaskProxyDisplay(p.URI), ipInfo.IP, expectedAccountOriginalIP(acc))
			continue
		}
		if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 && strictSameCountry && targetCountry != "" && ipInfo.CountryCode != "" && !strings.EqualFold(ipInfo.CountryCode, targetCountry) {
			c.Close()
			e.log(logFn, "[同国激活拦截] 代理 #%d 出口国家=%s 与账号目标国家=%s 不一致，跳过防止跨国封号", p.ID, ipInfo.CountryCode, targetCountry)
			continue
		}
		if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 && targetCountry != "" && ipInfo.CountryCode != "" && !strings.EqualFold(ipInfo.CountryCode, targetCountry) {
			e.log(logFn, "[跨国回退激活] 代理 #%d 出口国家=%s (原国家=%s)", p.ID, ipInfo.CountryCode, targetCountry)
		}
		slotReservedWeb := false
		if !opts.UseOriginalIP && opts.ExplicitProxyID == 0 && p.Tier == store.TierActivationOnly {
			if !e.tryReserveActivationSlotWithExit(p, ipInfo.IP, maxDailyAct) {
				c.Close()
				e.log(logFn, "[激活限额跳过] 代理 #%d (%s) 今日激活名额已满或冷却中，跳过", p.ID, ipInfo.IP)
				continue
			}
			slotReservedWeb = true
		}
		attempted = true
		if ipInfo.CountryCode != "" {
			c.SetLangWithRegion(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
		}
		loaded := c.LoadCookiesHeader(acc.Cookies)
		e.log(logFn, "已加载 Cookie %d 项, 出口IP=%s (%s) lang=%s", loaded, ipInfo.IP, ipInfo.CountryCode, c.Lang)

		// 1) Check admission status first (aligns with recheck_waitlist.py)
		authCode, chkData, authErr := c.AuthCheck()
		chkType, _ := chkData["type"].(string)
		chkReason, _ := chkData["reason"].(string)
		if authErr != nil {
			e.log(logFn, "auth/check 异常: %v", authErr)
		} else {
			e.log(logFn, "auth/check HTTP %d type=%s reason=%s", authCode, chkType, chkReason)
		}
		if authCode == 401 {
			if slotReservedWeb {
				e.releaseReservedActivationSlotWithExit(p.ID, ipInfo.IP, maxDailyAct, true)
			}
			e.log(logFn, "[会话失效] auth/check 401，Cookie 已过期")
			c.Close()
			return nil, fmt.Errorf("账号 %s Cookie 会话已失效 (auth/check 401)", acc.Email)
		}

		// 2) Check whether account is already live
		live := c.IsLive()
		ageRequired := false
		var wlInfo *WaitlistInfo
		wlJoined := false
		wlState := ""
		wlReason := ""

		if !live {
			if chkType == "checkpointRequired" {
				ageRequired = e.isAgeVerificationRequired(c, logFn)
			} else {
				var wlErr error
				wlInfo, wlErr = c.CheckWaitlistStatus()
				if wlErr != nil {
					e.log(logFn, "check_waitlist_status 异常: %v", wlErr)
				} else if wlInfo != nil {
					wlReason = wlInfo.Reason
					wlState = wlInfo.State
					e.log(logFn, "check_waitlist_status needs=%v joined=%v state=%s reason=%s",
						wlInfo.NeedsWaitlist, wlInfo.AlreadyJoined, wlInfo.State, wlInfo.Reason)
				}

				if wlInfo != nil && wlInfo.Reason == "checkpoint_or_verification" {
					ageRequired = e.isAgeVerificationRequired(c, logFn)
				} else if wlInfo != nil && wlInfo.NeedsWaitlist {
					if !wlInfo.AlreadyJoined {
						ok, st, _, _ := c.JoinWaitlist(wlInfo.Source)
						e.log(logFn, "join_waitlist ok=%v status=%s", ok, st)
						if st != "" {
							wlState = st
						}
						if ok {
							wlJoined = true
							if st == "admitted" || st == "activated" {
								if tr, _ := c.AcceptTOS(""); tr != nil && tr.StatusCode != 200 && tr.StatusCode != 201 {
									e.log(logFn, "accept-tos HTTP %d", tr.StatusCode)
								}
								live = c.IsLive()
							}
						}
					} else {
						wlJoined = true
						if tr, _ := c.AcceptTOS(""); tr != nil && tr.StatusCode != 200 && tr.StatusCode != 201 {
							e.log(logFn, "accept-tos HTTP %d", tr.StatusCode)
						}
						live = c.IsLive()
					}
				} else {
					for i := 0; i < 2; i++ {
						if tr, _ := c.AcceptTOS(""); tr != nil && tr.StatusCode != 200 && tr.StatusCode != 201 {
							e.log(logFn, "accept-tos HTTP %d", tr.StatusCode)
						}
						if c.IsLive() {
							live = true
							break
						}
						time.Sleep(800 * time.Millisecond)
					}
					if !live {
						ageRequired = e.isAgeVerificationRequired(c, logFn)
					}
				}
			}
		}

		cls := ClassifyRegisteredAccount(live, wlJoined, wlState, chkType, chkReason, ageRequired, wlReason, "")
		if slotReservedWeb {
			e.releaseReservedActivationSlotWithExit(p.ID, ipInfo.IP, maxDailyAct, false)
		}
		if !opts.UseOriginalIP && p.ID > 0 {
			e.markActivationProxyOutcome(p.ID, ipInfo.IP, cls.Status, logFn)
		}
		acc.Status = cls.Status
		acc.StatusDetail = cls.Label
		acc.StatusTag = cls.Tag
		if hdr, exps := c.ExportCookiesWithExpiry(); hdr != "" {
			acc.Cookies = hdr
			if ej := ExportCookiesExpJSON(exps); ej != "" {
				acc.CookiesExpJSON = ej
			}
		}

		if live {
			e.promoteLiveActivationProxy(ipInfo.IP, p.URI, logFn)
			acc.ActivationIP = ipInfo.IP
			acc.ActivationProxy = p.URI
			if cc := strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode)); cc != "" {
				acc.ActivationCountry = cc
				if acc.RegisterCountry == "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) {
					acc.RegisterCountry = cc
				}
			}
			e.completeLiveAccount(ctx, c, acc, RegisterOptions{
				AutoAddOwnInvite: autoAdd,
				Enable2FA:        enable2FA,
				SetPassword:      setPwd,
				LogFn:            logFn,
			})
			_, _ = e.Store.UpsertAccount(acc)
			if acc.OwnInviteCode != "" && autoAdd {
				if addErr := e.Store.AddInviteCode(acc.OwnInviteCode, "auto", acc.ID, acc.Email, 30, "等待名单激活后自动刮取入池"); addErr != nil {
					e.log(logFn, "自动入池邀请码失败: %v", addErr)
				} else {
					e.log(logFn, "已将本号专属邀请码 %s 自动入池（最大 30 次，绑定账号 #%d %s）", acc.OwnInviteCode, acc.ID, acc.Email)
				}
			}
			c.Close()
			return acc, nil
		}
		_, _ = e.Store.UpsertAccount(acc)
		c.Close()
		// Stop after the first reachable proxy returns a definitive state (waitlist/pending/dead)
		// so a single account recheck does not burn the entire activation proxy pool into cooldown.
		if cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification || cls.Status == StatusWaitlist || cls.Status == StatusPendingActivation {
			return acc, nil
		}
	}
	if skippedDeadWeb > 0 {
		e.log(logFn, "已跳过本批已知失效/漂移代理 %d 个", skippedDeadWeb)
	}
	if !attempted {
		if opts.UseOriginalIP {
			return acc, fmt.Errorf("原IP代理均连接/探活失败（原IP=%s），未切换其他IP", acc.RegisterIP)
		}
		return acc, fmt.Errorf("所有候选复核代理均连接/探活失败（共 %d 个）", len(proxies))
	}
	return acc, nil
}
type RedeemResult struct {
	OK            bool   `json:"ok"`
	InviteCode    string `json:"invite_code"`
	Reason        string `json:"reason"`
	Detail        string `json:"detail,omitempty"`
	ExitIP        string `json:"exit_ip"`
	ProxyURI      string `json:"proxy_uri"`
	Dead          bool   `json:"dead,omitempty"`
	AccountStatus string `json:"account_status,omitempty"`
}

// CheckAccountOptions controls proxy selection and protocol mode when probing an account's live/dead status.
type CheckAccountOptions struct {
	ClientMode      string
	ExplicitProxyID int64
	UseOriginalIP   bool
	SkipProxyURIs   *sync.Map
	LogFn           func(string)
}

// AccountStatusCheckResult reports the result of probing and reclassifying a single account.
type AccountStatusCheckResult struct {
	Account        *store.AccountRecord `json:"account"`
	PreviousStatus string               `json:"previous_status"`
	Status         string               `json:"status"`
	Label          string               `json:"label"`
	Live           bool                 `json:"live"`
	Dead           bool                 `json:"dead"`
	ExitIP         string               `json:"exit_ip"`
	ProxyURI       string               `json:"proxy_uri"`
	Changed        bool                 `json:"changed"`
}

func (e *Engine) resolveAccountProxyCandidates(acc *store.AccountRecord, explicitProxyID int64, useOriginalIP, includeFallbackTiers bool) ([]string, error) {
	var candidates []string
	seen := map[string]bool{}
	addCandidate := func(u string) {
		u = strings.TrimSpace(u)
		if u != "" && !seen[u] {
			seen[u] = true
			candidates = append(candidates, u)
		}
	}
	if explicitProxyID > 0 {
		p, err := e.Store.GetProxyByID(explicitProxyID)
		if err != nil {
			return nil, fmt.Errorf("未找到指定代理 #%d", explicitProxyID)
		}
		addCandidate(p.URI)
		return candidates, nil
	}
	if useOriginalIP {
		// Align with ResolveStrictOriginalProxy: prefer healthy non-blocked DB rows for ActivationIP / RegisterIP before potentially stale stored URIs.
		var fallbackURIs []string
		addFallback := func(u string) {
			u = strings.TrimSpace(u)
			if u != "" && !seen[u] {
				fallbackURIs = append(fallbackURIs, u)
			}
		}
		if e != nil && e.Store != nil && strings.TrimSpace(acc.ActivationIP) != "" {
			if list, err := e.Store.FindProxiesByExitIP(acc.ActivationIP); err == nil {
				for _, p := range list {
					if !store.IsBlockedTier(p.Tier) && p.Tier != store.TierUnusable {
						addCandidate(p.URI)
					} else {
						addFallback(p.URI)
					}
				}
			}
		}
		addCandidate(acc.ActivationProxy)
		if e != nil && e.Store != nil && strings.TrimSpace(acc.RegisterIP) != "" {
			if list, err := e.Store.FindProxiesByExitIP(acc.RegisterIP); err == nil {
				for _, p := range list {
					if !store.IsBlockedTier(p.Tier) && p.Tier != store.TierUnusable {
						addCandidate(p.URI)
					} else {
						addFallback(p.URI)
					}
				}
			}
		}
		addCandidate(acc.RegisterProxy)
		for _, u := range fallbackURIs {
			addCandidate(u)
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("账号 %s 未记录原代理/IP，无法使用原IP探测", acc.Email)
		}
		return candidates, nil
	}
	addCandidate(acc.ActivationProxy)
	addCandidate(acc.RegisterProxy)
	if list, err := e.Store.FindProxiesByExitIP(acc.ActivationIP); err == nil {
		for _, p := range list {
			addCandidate(p.URI)
		}
	}
	if list, err := e.Store.FindProxiesByExitIP(acc.RegisterIP); err == nil {
		for _, p := range list {
			addCandidate(p.URI)
		}
	}
	if list, err := e.Store.ListProxies(store.TierActivationOnly); err == nil {
		for _, p := range e.OrderActivationProxies(list) {
			addCandidate(p.URI)
		}
	}
	if includeFallbackTiers {
		for _, tier := range []string{store.TierWaitlistOnly, store.TierCandidate} {
			if list, err := e.Store.ListProxies(tier); err == nil {
				for _, p := range list {
					addCandidate(p.URI)
				}
			}
		}
	}
	return candidates, nil
}

func isTransientCheckHTTPError(err error) bool {
	if err == nil {
		return false
	}
	me, ok := err.(*MuseError)
	if !ok {
		return true
	}
	return me.StatusCode == 0 || me.StatusCode == 429 || me.StatusCode >= 500
}

// checkMobileCheckpointOnly mirrors the official Windows client's lightweight periodic
// checkpoint/status probe (nextCheckSeconds=300.0) without calling activation_statuses or invite.
// Falls back to 401 self-healing refresh when allowRefresh is true.
func (e *Engine) checkMobileCheckpointOnly(mc *StefiMobileClient, logFn func(string), modeTag string, allowRefresh bool) (cls Classification, networkRetry bool, refreshed bool) {
	tryHeal := func(reason string) (healed bool, retry bool, fatalCls *Classification) {
		if !allowRefresh || refreshed {
			return false, false, nil
		}
		refreshed = true
		e.log(logFn, "[%s] [自愈探测] 遇到 %s，尝试 Refresh -> FRL -> DBL 无感续签...", modeTag, reason)
		okRef, revoked, refErr := mc.EnsureFreshMobileSession(logFn)
		if okRef {
			return true, false, nil
		}
		if revoked {
			e.log(logFn, "[%s] [自愈确认失效] 凭据已被明确吊销 (revoked): %v", modeTag, refErr)
			c := ClassifyRegisteredAccount(false, false, "", "session_revoked", fmt.Sprintf("%s (%v)", reason, refErr), false, "", "")
			return false, false, &c
		}
		if refErr != nil && isTransientCheckHTTPError(refErr) {
			e.log(logFn, "[%s] [自愈临时异常] 续签遇网络/临时错误，保留原状态: %v", modeTag, refErr)
			return false, true, nil
		}
		return false, false, nil
	}

probeLoop:
	cpMap, cpErr := mc.CheckpointStatus()
	if cpErr != nil {
		if isTransientCheckHTTPError(cpErr) {
			e.log(logFn, "[%s] [轻检] checkpoint/status 临时异常: %v", modeTag, cpErr)
			return Classification{}, true, refreshed
		}
		if me, ok := cpErr.(*MuseError); ok {
			if IsDeadAgeError(me.ErrorType) || IsDeadAgeError(me.Message) {
				return ClassifyRegisteredAccount(false, false, "", "", me.ErrorType, true, "", ""), false, refreshed
			}
			if me.StatusCode == 401 || strings.EqualFold(me.ErrorType, "session_invalid") {
				healed, retry, fatalCls := tryHeal(fmt.Sprintf("checkpoint/status %d", me.StatusCode))
				if retry {
					return Classification{}, true, refreshed
				}
				if healed {
					goto probeLoop
				}
				if fatalCls != nil {
					return *fatalCls, false, refreshed
				}
				return ClassifyRegisteredAccount(false, false, "", "session_invalid", me.Message, false, "", ""), false, refreshed
			}
			if me.StatusCode == 403 || IsDeadCheckpointError(me.ErrorType) || IsDeadCheckpointError(me.Message) {
				return ClassifyRegisteredAccount(false, false, "", "checkpointRequired", me.Message, false, "", ""), false, refreshed
			}
		}
		return Classification{}, true, refreshed
	}
	if len(cpMap) > 0 {
		if cpHit, cpNote := IsCheckpointed(cpMap); cpHit {
			return ClassifyRegisteredAccount(false, false, "", "checkpointRequired", cpNote, false, "", ""), false, refreshed
		}
		chk, rsn, ageReq := detectMobileDeadSignals(cpMap, nil, nil)
		if ageReq || chk != "" {
			return ClassifyRegisteredAccount(false, false, "", chk, rsn, ageReq, "", ""), false, refreshed
		}
	}
	return ClassifyRegisteredAccount(true, false, "", "", "", false, "", ""), false, refreshed
}

func (e *Engine) checkMobileSessionStatus(mc *StefiMobileClient, logFn func(string), modeTag string, allowRefresh bool) (cls Classification, networkRetry bool, refreshed bool) {
	tryHeal := func(reason string) (healed bool, retry bool, fatalCls *Classification) {
		if !allowRefresh || refreshed {
			return false, false, nil
		}
		refreshed = true
		e.log(logFn, "[%s] [自愈探测] 遇到 %s，按 iOS 流程尝试 Refresh -> FRL -> DBL 无感续签...", modeTag, reason)
		okRef, revoked, refErr := mc.EnsureFreshMobileSession(logFn)
		if okRef {
			return true, false, nil
		}
		if revoked {
			e.log(logFn, "[%s] [自愈确认失效] 凭据已被明确吊销 (revoked): %v", modeTag, refErr)
			c := ClassifyRegisteredAccount(false, false, "", "session_revoked", fmt.Sprintf("%s (%v)", reason, refErr), false, "", "")
			return false, false, &c
		}
		if refErr != nil && isTransientCheckHTTPError(refErr) {
			e.log(logFn, "[%s] [自愈临时异常] 续签遇网络/临时错误，保留原状态: %v", modeTag, refErr)
			return false, true, nil
		}
		e.log(logFn, "[%s] [自愈未恢复] %v", modeTag, refErr)
		return false, false, nil
	}

probeLoop:
	actMap, actErr := mc.ActivationStatuses()
	if actErr != nil {
		if isTransientCheckHTTPError(actErr) {
			e.log(logFn, "[%s] [测号] activation_statuses 临时异常: %v", modeTag, actErr)
			return Classification{}, true, refreshed
		}
		me, _ := actErr.(*MuseError)
		if me != nil {
			if IsDeadAgeError(me.ErrorType) || IsDeadAgeError(me.Message) {
				e.log(logFn, "[%s] [测号] activation_statuses 命中年龄验证死号: %v", modeTag, actErr)
				return ClassifyRegisteredAccount(false, false, "", "", me.ErrorType, true, "", ""), false, refreshed
			}
			if me.StatusCode == 401 || strings.EqualFold(me.ErrorType, "session_invalid") {
				healed, retry, fatalCls := tryHeal(fmt.Sprintf("activation_statuses %d", me.StatusCode))
				if retry {
					return Classification{}, true, refreshed
				}
				if healed {
					goto probeLoop
				}
				if fatalCls != nil {
					return *fatalCls, false, refreshed
				}
				e.log(logFn, "[%s] [测号] activation_statuses 返回 401/session_invalid 且未能自愈，定性会话失效: %v", modeTag, actErr)
				return ClassifyRegisteredAccount(false, false, "", "session_invalid", me.Message, false, "", ""), false, refreshed
			}
			if me.StatusCode == 403 || IsDeadCheckpointError(me.ErrorType) || IsDeadCheckpointError(me.Message) {
				e.log(logFn, "[%s] [测号] activation_statuses 返回风控检查点 (%d/%s): %v", modeTag, me.StatusCode, me.ErrorType, actErr)
				return ClassifyRegisteredAccount(false, false, "", "checkpointRequired", me.Message, false, "", ""), false, refreshed
			}
		}
	}

	invResp, invErr := mc.Invite()
	if invErr != nil && isTransientCheckHTTPError(invErr) {
		e.log(logFn, "[%s] [测号] invite 接口临时异常: %v", modeTag, invErr)
		return Classification{}, true, refreshed
	}

	chkType, chkReason, ageRequired := detectMobileDeadSignals(actMap, nil, nil)
	var invMap map[string]any
	if invResp != nil {
		if invResp.StatusCode == 401 {
			healed, retry, fatalCls := tryHeal("invite 401")
			if retry {
				return Classification{}, true, refreshed
			}
			if healed {
				goto probeLoop
			}
			if fatalCls != nil {
				return *fatalCls, false, refreshed
			}
			if chkType == "" {
				chkType = "session_invalid"
			}
		}
		if len(invResp.Body) > 0 {
			invMap = parseJSONMap(invResp.Body)
			chk2, r2, age2 := detectMobileDeadSignals(invMap, nil, nil)
			if chkType == "" && chk2 != "" {
				chkType = chk2
			}
			if chkReason == "" && r2 != "" {
				chkReason = r2
			}
			if age2 {
				ageRequired = true
			}
		}
	}

	// Always probe /checkpoint/status to catch silent checkpoints not surfaced on /activation_statuses.
	cpMap, cpErr := mc.CheckpointStatus()
	if cpErr != nil {
		if isTransientCheckHTTPError(cpErr) {
			e.log(logFn, "[%s] [测号] checkpoint/status 临时异常: %v", modeTag, cpErr)
			return Classification{}, true, refreshed
		}
		if me, ok := cpErr.(*MuseError); ok {
			if IsDeadAgeError(me.ErrorType) || IsDeadAgeError(me.Message) {
				ageRequired = true
			} else if me.StatusCode == 401 || strings.EqualFold(me.ErrorType, "session_invalid") {
				healed, retry, fatalCls := tryHeal("checkpoint/status 401")
				if retry {
					return Classification{}, true, refreshed
				}
				if healed {
					goto probeLoop
				}
				if fatalCls != nil {
					return *fatalCls, false, refreshed
				}
				if chkType == "" {
					chkType = "session_invalid"
				}
			} else if chkType == "" && (me.StatusCode == 403 || IsDeadCheckpointError(me.ErrorType) || IsDeadCheckpointError(me.Message)) {
				chkType = "checkpointRequired"
			}
		}
	} else if len(cpMap) > 0 {
		if cpHit, cpNote := IsCheckpointed(cpMap); cpHit && chkType == "" {
			chkType = "checkpointRequired"
			if chkReason == "" {
				chkReason = cpNote
			}
		}
		chk3, r3, age3 := detectMobileDeadSignals(cpMap, nil, nil)
		if chkType == "" && chk3 != "" {
			chkType = chk3
		}
		if chkReason == "" && r3 != "" {
			chkReason = r3
		}
		if age3 {
			ageRequired = true
		}
	}

	live := !ageRequired && chkType == "" && isMobileActivationLive(actMap, invResp)
	wlJoined := false
	wlStatus := ""
	wlReason := ""
	if !live && !ageRequired && chkType == "" {
		wlSt, _ := actMap["waitlist_status"].(string)
		wlStLow := strings.ToLower(strings.TrimSpace(wlSt))
		if wlStLow == "waitlisted" || wlStLow == "pending" || wlStLow == "pending_waitlist" || wlStLow == "joined" {
			wlJoined = true
			wlStatus = wlStLow
		} else if ha, ok := actMap["has_hatch_access"].(bool); ok && !ha {
			if wa, _ := actMap["waitlist_available"].(bool); wa {
				wlReason = "waitlist_available"
			} else {
				wlReason = "no_hatch_access"
			}
		} else if invResp != nil && invResp.StatusCode != 200 {
			wlReason = fmt.Sprintf("invite_http_%d", invResp.StatusCode)
		}
	}
	return ClassifyRegisteredAccount(live, wlJoined, wlStatus, chkType, chkReason, ageRequired, wlReason, ""), false, refreshed
}

func (e *Engine) checkWebSessionStatus(c *Client, logFn func(string)) (cls Classification, networkRetry bool) {
	authCode, chkData, authErr := c.AuthCheck()
	if authErr != nil {
		e.log(logFn, "[WEB] [测号] auth/check 网络异常: %v", authErr)
		return Classification{}, true
	}
	if authCode == 429 || authCode >= 500 {
		e.log(logFn, "[WEB] [测号] auth/check 临时状态 HTTP %d", authCode)
		return Classification{}, true
	}
	chkType, _ := chkData["type"].(string)
	chkReason, _ := chkData["reason"].(string)
	e.log(logFn, "[WEB] [测号] auth/check HTTP %d type=%s reason=%s", authCode, chkType, chkReason)

	if authCode == 401 {
		return ClassifyRegisteredAccount(false, false, "", "session_invalid", "auth/check 401", false, "", ""), false
	}
	if chkType == "checkpointRequired" || IsDeadCheckpointError(chkType) {
		ageReq := e.isAgeVerificationRequired(c, logFn)
		return ClassifyRegisteredAccount(false, false, "", "checkpointRequired", chkReason, ageReq, "", ""), false
	}
	if authCode == 403 {
		ageReq := e.isAgeVerificationRequired(c, logFn)
		return ClassifyRegisteredAccount(false, false, "", "checkpointRequired", fmt.Sprintf("auth/check 403 (%s)", chkReason), ageReq, "", ""), false
	}

	if c.IsLive() {
		return ClassifyRegisteredAccount(true, false, "", "", "", false, "", ""), false
	}

	wlJoined := false
	wlState := ""
	wlReason := ""
	wlInfo, wlErr := c.CheckWaitlistStatus()
	if wlErr == nil && wlInfo != nil {
		wlReason = wlInfo.Reason
		wlState = wlInfo.State
		if wlInfo.Reason == "checkpoint_or_verification" {
			ageReq := e.isAgeVerificationRequired(c, logFn)
			return ClassifyRegisteredAccount(false, false, "", "checkpointRequired", wlReason, ageReq, wlReason, ""), false
		}
		if wlInfo.NeedsWaitlist && wlInfo.AlreadyJoined {
			wlJoined = true
		}
	}
	ageReq := e.isAgeVerificationRequired(c, logFn)
	return ClassifyRegisteredAccount(false, wlJoined, wlState, chkType, chkReason, ageReq, wlReason, ""), false
}

// CheckAccountStatus probes an account's real live/dead status without redeeming or joining waitlists,
// immediately reclassifying dead/risk accounts as dead_checkpoint or dead_age_verification in the store.
func (e *Engine) CheckAccountStatus(ctx context.Context, accID int64, opts CheckAccountOptions) (*AccountStatusCheckResult, error) {
	logFn := opts.LogFn
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, err
	}
	prevStatus := acc.Status
	hasWebCookies := HasWebSessionCookies(acc.Cookies)
	mobSess, hasMobile := e.resolveMobileSessionAndDevice(acc)
	if !hasWebCookies && !hasMobile {
		return nil, fmt.Errorf("账号 %s 缺少 Web hatch_sess Cookies 与原生 MobileSession，无法测号定性", acc.Email)
	}

	modeRaw := strings.TrimSpace(opts.ClientMode)
	if modeRaw == "" {
		modeRaw = e.Store.GetSettingDefault("default_client_mode", ClientModeIOS)
	}
	reqMode := NormalizeClientMode(modeRaw)
	useMobile := (reqMode == ClientModeAndroid || reqMode == ClientModeIOS) && hasMobile
	if !useMobile && !hasWebCookies && hasMobile {
		useMobile = true
	}

	candidates, err := e.resolveAccountProxyCandidates(acc, opts.ExplicitProxyID, opts.UseOriginalIP, true)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("未找到可用代理节点执行测号定性")
	}

	profile := e.defaultWebTLSProfile(reqMode)

	for _, uri := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if opts.SkipProxyURIs != nil {
			if _, bad := opts.SkipProxyURIs.Load(uri); bad {
				e.log(logFn, "[跳过本轮已失效代理] %s", mproxy.MaskProxyDisplay(uri))
				continue
			}
		}
		if useMobile {
			sess := *mobSess
			if sess.Platform == "" && (reqMode == ClientModeIOS || reqMode == ClientModeAndroid) {
				sess.Platform = reqMode
			}
			modeTag := strings.ToUpper(sess.Platform)
			mc, err := NewStefiMobileClientFromSession(ctx, sess, uri, "", "auto", 35)
			if err != nil {
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, err.Error())
				}
				e.log(logFn, "[%s] [测号] 代理连接失败 (%s): %v", modeTag, mproxy.MaskProxyDisplay(uri), err)
				continue
			}
			ipInfo, err := mc.InspectExitIP(ctx)
			if err != nil {
				mc.Close()
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, err.Error())
				}
				e.log(logFn, "[%s] [测号] 代理探活失败 (%s): %v", modeTag, mproxy.MaskProxyDisplay(uri), err)
				continue
			}
			e.recordExitIPGeo(ipInfo)
			if opts.UseOriginalIP && opts.ExplicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
				mc.Close()
				e.log(logFn, "[%s] [原IP漂移拦截] 原代理 %s 当前出口 IP=%s 与账号原IP (注=%s / 活=%s) 不一致，跳过测号",
					modeTag, mproxy.MaskProxyDisplay(uri), ipInfo.IP, acc.RegisterIP, acc.ActivationIP)
				continue
			}
			if !mc.DeviceLocked && ipInfo.CountryCode != "" {
				mc.SetLang(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
			}
			cls, netRetry, _ := e.checkMobileSessionStatus(mc, logFn, modeTag, true)
			e.syncMobileClientToAccount(acc, mc)
			mc.Close()
			if netRetry {
				continue
			}
			if cc := strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode)); cc != "" {
				if acc.ActivationCountry == "" && acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) {
					acc.ActivationCountry = cc
				}
				if acc.RegisterCountry == "" && acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) {
					acc.RegisterCountry = cc
				}
			}
			if opts.UseOriginalIP {
				if acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) && uri != strings.TrimSpace(acc.ActivationProxy) {
					acc.ActivationProxy = uri
				} else if acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) && uri != strings.TrimSpace(acc.RegisterProxy) {
					acc.RegisterProxy = uri
				}
			}
			acc.Status = cls.Status
			acc.StatusDetail = fmt.Sprintf("[%s-测号] %s", modeTag, cls.Label)
			acc.StatusTag = cls.Tag
			isDead := cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification
			if isDead {
				acc.KeepaliveEnabled = false
				acc.KeepaliveStatus = "stopped_dead"
				acc.KeepaliveNote = fmt.Sprintf("测号确认死号 (%s)，已停止保活", cls.Label)
			}
			_, _ = e.Store.UpsertAccount(acc)
			e.log(logFn, "[%s] [测号定性] #%d %s: %s -> %s (%s) IP=%s", modeTag, acc.ID, acc.Email, prevStatus, cls.Status, cls.Label, ipInfo.IP)
			return &AccountStatusCheckResult{
				Account:        acc,
				PreviousStatus: prevStatus,
				Status:         cls.Status,
				Label:          cls.Label,
				Live:           cls.Status == StatusLive,
				Dead:           isDead,
				ExitIP:         ipInfo.IP,
				ProxyURI:       mproxy.MaskProxyDisplay(uri),
				Changed:        prevStatus != cls.Status,
			}, nil
		}

		c, err := NewClient(ctx, uri, profile, "auto", 35)
		if err != nil {
			if opts.SkipProxyURIs != nil {
				opts.SkipProxyURIs.Store(uri, err.Error())
			}
			e.log(logFn, "[WEB] [测号] 代理连接失败 (%s): %v", mproxy.MaskProxyDisplay(uri), err)
			continue
		}
		ipInfo, err := c.InspectExitIP()
		if err != nil {
			c.Close()
			if opts.SkipProxyURIs != nil {
				opts.SkipProxyURIs.Store(uri, err.Error())
			}
			e.log(logFn, "[WEB] [测号] 代理探活失败 (%s): %v", mproxy.MaskProxyDisplay(uri), err)
			continue
		}
		e.recordExitIPGeo(ipInfo)
		if opts.UseOriginalIP && !matchesAccountOriginalIP(acc, ipInfo.IP) {
			c.Close()
			e.log(logFn, "[WEB] [原IP漂移拦截] 原代理 %s 当前出口 IP=%s 与账号原IP (注=%s / 活=%s) 不一致，跳过测号",
				mproxy.MaskProxyDisplay(uri), ipInfo.IP, acc.RegisterIP, acc.ActivationIP)
			continue
		}
		if ipInfo.CountryCode != "" {
			c.SetLangWithRegion(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
		}
		c.LoadCookiesHeader(acc.Cookies)
		cls, netRetry := e.checkWebSessionStatus(c, logFn)
		if hdr, exps := c.ExportCookiesWithExpiry(); hdr != "" {
			acc.Cookies = hdr
			if ej := ExportCookiesExpJSON(exps); ej != "" {
				acc.CookiesExpJSON = ej
			}
		}
		c.Close()
		if netRetry {
			continue
		}
		if cc := strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode)); cc != "" {
			if acc.ActivationCountry == "" && acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) {
				acc.ActivationCountry = cc
			}
			if acc.RegisterCountry == "" && acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) {
				acc.RegisterCountry = cc
			}
		}
		if opts.UseOriginalIP {
			if acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) && uri != strings.TrimSpace(acc.ActivationProxy) {
				acc.ActivationProxy = uri
			} else if acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) && uri != strings.TrimSpace(acc.RegisterProxy) {
				acc.RegisterProxy = uri
			}
		}
		acc.Status = cls.Status
		acc.StatusDetail = fmt.Sprintf("[WEB-测号] %s", cls.Label)
		acc.StatusTag = cls.Tag
		isDead := cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification
		if isDead {
			acc.KeepaliveEnabled = false
			acc.KeepaliveStatus = "stopped_dead"
			acc.KeepaliveNote = fmt.Sprintf("测号确认死号 (%s)，已停止保活", cls.Label)
		}
		_, _ = e.Store.UpsertAccount(acc)
		e.log(logFn, "[WEB] [测号定性] #%d %s: %s -> %s (%s) IP=%s", acc.ID, acc.Email, prevStatus, cls.Status, cls.Label, ipInfo.IP)
		return &AccountStatusCheckResult{
			Account:        acc,
			PreviousStatus: prevStatus,
			Status:         cls.Status,
			Label:          cls.Label,
			Live:           cls.Status == StatusLive,
			Dead:           isDead,
			ExitIP:         ipInfo.IP,
			ProxyURI:       mproxy.MaskProxyDisplay(uri),
			Changed:        prevStatus != cls.Status,
		}, nil
	}
	return nil, fmt.Errorf("所有候选代理均连接/探活失败，未能完成测号定性")
}

// RedeemAccountInvite uses an existing account's default protocol session (Android Stefi or Web Cookies) to redeem an invite code.
func (e *Engine) RedeemAccountInvite(ctx context.Context, accID int64, inviteCode string, explicitProxyID int64, logFn func(string)) (*RedeemResult, error) {
	return e.RedeemAccountInviteWithMode(ctx, accID, inviteCode, explicitProxyID, "", logFn)
}

// RedeemOptions configures invite code redemption proxy strictness and protocol mode.
type RedeemOptions struct {
	ClientMode         string
	ExplicitProxyID    int64
	AllowFallbackProxy bool
	SkipProxyURIs      *sync.Map
	LogFn              func(string)
}

// RedeemAccountInviteWithMode uses strict original proxy by default (unless ExplicitProxyID > 0) to redeem an invite code.
func (e *Engine) RedeemAccountInviteWithMode(ctx context.Context, accID int64, inviteCode string, explicitProxyID int64, clientMode string, logFn func(string)) (*RedeemResult, error) {
	return e.RedeemAccountInviteWithOptions(ctx, accID, inviteCode, RedeemOptions{
		ClientMode:         clientMode,
		ExplicitProxyID:    explicitProxyID,
		AllowFallbackProxy: false,
		LogFn:              logFn,
	})
}

// RedeemAccountInviteWithOptions probes & redeems an invite code via locked device identity and configurable proxy policy.
func (e *Engine) RedeemAccountInviteWithOptions(ctx context.Context, accID int64, inviteCode string, opts RedeemOptions) (*RedeemResult, error) {
	logFn := opts.LogFn
	explicitProxyID := opts.ExplicitProxyID
	clientMode := opts.ClientMode
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, err
	}
	if acc.Status == StatusDeadCheckpoint || acc.Status == StatusDeadAgeVerification {
		return &RedeemResult{
			OK:            false,
			InviteCode:    strings.ToUpper(strings.TrimSpace(inviteCode)),
			Reason:        "account_dead:" + acc.Status,
			Dead:          true,
			AccountStatus: acc.Status,
		}, nil
	}
	if prev := strings.TrimSpace(acc.RedeemedInviteCode); prev != "" {
		return nil, fmt.Errorf("账号 %s 已兑换过邀请码 (%s)，禁止重复兑换", acc.Email, prev)
	}
	hasWebCookies := HasWebSessionCookies(acc.Cookies)
	mobSess, hasMobile := e.resolveMobileSessionAndDevice(acc)
	if !hasWebCookies && !hasMobile {
		return nil, fmt.Errorf("账号 %s 缺少 Web hatch_sess Cookies 与原生 MobileSession，无法兑码", acc.Email)
	}

	modeRaw := strings.TrimSpace(clientMode)
	if modeRaw == "" {
		modeRaw = e.Store.GetSettingDefault("default_client_mode", ClientModeIOS)
	}
	reqMode := NormalizeClientMode(modeRaw)
	useMobile := (reqMode == ClientModeAndroid || reqMode == ClientModeIOS) && hasMobile
	if !useMobile && !hasWebCookies && hasMobile {
		useMobile = true
	}

	code := strings.ToUpper(strings.TrimSpace(inviteCode))
	var codeID int64
	var inv *store.InviteCodeRecord
	if code == "" {
		inv, err = e.Store.PickActiveInviteCodeExcluding(acc.ID, acc.Email, acc.OwnInviteCode)
		if err != nil || inv == nil {
			return nil, fmt.Errorf("邀请码池暂无可用码（已跳过本号自有码）")
		}
		code = inv.Code
		codeID = inv.ID
	} else if got, err := e.Store.GetInviteCodeByCode(code); err == nil && got != nil {
		inv = got
		codeID = got.ID
	}
	if (inv != nil && (inv.OwnerAccountID == acc.ID || (inv.OwnerEmail != "" && strings.EqualFold(inv.OwnerEmail, acc.Email)))) ||
		(acc.OwnInviteCode != "" && strings.EqualFold(acc.OwnInviteCode, code)) {
		return nil, fmt.Errorf("账号 %s 是邀请码 %s 的归属号，跳过自兑", acc.Email, code)
	}

	candidates, err := e.resolveAccountProxyCandidates(acc, explicitProxyID, !opts.AllowFallbackProxy, false)
	if err != nil {
		return nil, err
	}
	if explicitProxyID == 0 && !opts.AllowFallbackProxy &&
		strings.TrimSpace(acc.ActivationIP) != "" &&
		!strings.EqualFold(strings.TrimSpace(acc.ActivationIP), strings.TrimSpace(acc.RegisterIP)) {
		actAllowed := map[string]bool{}
		if p := strings.TrimSpace(acc.ActivationProxy); p != "" {
			actAllowed[p] = true
		}
		if e.Store != nil {
			if list, fErr := e.Store.FindProxiesByExitIP(acc.ActivationIP); fErr == nil {
				for _, p := range list {
					if u := strings.TrimSpace(p.URI); u != "" {
						actAllowed[u] = true
					}
				}
			}
		}
		var actOnly []string
		for _, u := range candidates {
			if actAllowed[strings.TrimSpace(u)] {
				actOnly = append(actOnly, u)
			}
		}
		if len(actOnly) == 0 {
			return nil, fmt.Errorf("账号 %s 的激活IP %s 暂无可用代理，已跳过以防降级到注册IP(%s)触发 pending/limited 白耗名额", acc.Email, acc.ActivationIP, acc.RegisterIP)
		}
		candidates = actOnly
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("未找到可用代理节点执行兑码")
	}

	profile := e.defaultWebTLSProfile(reqMode)
	var lockedWebDP *DeviceProfile
	if parsedDP, dpErr := ParseDeviceProfile(acc.DeviceInfoJSON); dpErr == nil && parsedDP != nil {
		lockedWebDP = parsedDP
	} else if mobSess != nil && mobSess.Device != nil {
		lockedWebDP = mobSess.Device
	}
	if lockedWebDP != nil && (reqMode == ClientModeIOS || reqMode == ClientModeIOSSafari) && strings.Contains(strings.ToLower(lockedWebDP.TLSProfile), "ios") {
		profile = lockedWebDP.TLSProfile
	}
	markDeadAccount := func(status, detail, tag, notePrefix string) {
		acc.Status = status
		acc.StatusDetail = detail
		acc.StatusTag = tag
		if status == StatusDeadCheckpoint || status == StatusDeadAgeVerification {
			acc.KeepaliveEnabled = false
			acc.KeepaliveStatus = "stopped_dead"
			acc.KeepaliveNote = fmt.Sprintf("%s (%s)，已停止保活", notePrefix, detail)
		}
	}
	for _, uri := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if opts.SkipProxyURIs != nil {
			if _, bad := opts.SkipProxyURIs.Load(uri); bad {
				e.log(logFn, "[跳过本轮已失效代理] %s", mproxy.MaskProxyDisplay(uri))
				continue
			}
		}
		e.log(logFn, "账号 %s 准备兑换邀请码 %s，尝试代理 %s", acc.Email, code, mproxy.MaskProxyDisplay(uri))
		if useMobile {
			sess := *mobSess
			if sess.Platform == "" && (reqMode == ClientModeIOS || reqMode == ClientModeAndroid) {
				sess.Platform = reqMode
			}
			modeTag := strings.ToUpper(sess.Platform)
			mc, err := NewStefiMobileClientFromSession(ctx, sess, uri, "", "auto", 45)
			if err != nil {
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, err.Error())
				}
				e.log(logFn, "[%s] 代理连接失败 (%s): %v", modeTag, mproxy.MaskProxyDisplay(uri), err)
				continue
			}
			ipInfo, err := mc.InspectExitIP(ctx)
			if err != nil {
				mc.Close()
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, err.Error())
				}
				e.log(logFn, "[%s] 代理探活失败 (%s): %v", modeTag, mproxy.MaskProxyDisplay(uri), err)
				continue
			}
			e.recordExitIPGeo(ipInfo)
			if !opts.AllowFallbackProxy && explicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
				mc.Close()
				e.log(logFn, "[%s] [原IP漂移拦截] 原代理 %s 当前出口 IP=%s 与账号原IP (注=%s / 活=%s) 不一致，拒绝发请求",
					modeTag, mproxy.MaskProxyDisplay(uri), ipInfo.IP, acc.RegisterIP, acc.ActivationIP)
				continue
			}
			if !opts.AllowFallbackProxy && explicitProxyID == 0 && strings.TrimSpace(acc.ActivationIP) != "" &&
				!strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) {
				mc.Close()
				e.log(logFn, "[%s] [防废码拦截] 原激活IP %s 当前不可用，拒绝降级经由注册IP %s 发兑码请求（避免触发 pending/limited 白耗名额），跳过本号",
					modeTag, acc.ActivationIP, ipInfo.IP)
				continue
			}
			if !mc.DeviceLocked && ipInfo.CountryCode != "" {
				mc.SetLang(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
			}
			e.log(logFn, "[%s] 已恢复原生会话, 出口IP=%s (%s) lang=%s", modeTag, ipInfo.IP, ipInfo.CountryCode, mc.Lang)

			// Pre-redeem liveness & risk-death check with self-healing probe.
			cls, netRetry, _ := e.checkMobileSessionStatus(mc, logFn, modeTag, true)
			e.syncMobileClientToAccount(acc, mc)
			if netRetry {
				mc.Close()
				continue
			}
			if cls.Status != StatusLive {
				mc.Close()
				markDeadAccount(cls.Status, fmt.Sprintf("[%s-兑前测号] %s", modeTag, cls.Label), cls.Tag, "兑码前测号确认死号")
				_, _ = e.Store.UpsertAccount(acc)
				isDead := cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification
				e.log(logFn, "[%s] [兑前测号] 账号 #%d %s 已更新为 %s (%s)，跳过刷码", modeTag, acc.ID, acc.Email, cls.Status, cls.Label)
				reason := "account_not_live:" + cls.Status
				if isDead {
					reason = "account_dead:" + cls.Status
				}
				return &RedeemResult{
					OK:            false,
					InviteCode:    code,
					Reason:        reason,
					ExitIP:        ipInfo.IP,
					ProxyURI:      mproxy.MaskProxyDisplay(uri),
					Dead:          isDead,
					AccountStatus: cls.Status,
				}, nil
			}
			vmReady := strings.TrimSpace(acc.VMID) != ""
			if !vmReady {
				if vmID, vErr := mc.WakeVM(""); vErr == nil && vmID != "" {
					acc.VMID = vmID
					vmReady = true
				}
			}
			ok, reason, rawDetail, rErr := mc.RedeemWithDetail(code)
			if rErr == nil && !ok && strings.HasPrefix(reason, "http-401:") {
				if okRef, _, _ := mc.EnsureFreshMobileSession(logFn); okRef {
					e.syncMobileClientToAccount(acc, mc)
					ok, reason, rawDetail, rErr = mc.RedeemWithDetail(code)
				}
			}
			if rErr != nil {
				mc.Close()
				if isTransientCheckHTTPError(rErr) {
					e.log(logFn, "[%s] 兑码网络异常，切换下一代理: %v", modeTag, rErr)
					continue
				}
				return nil, rErr
			}
			auditDetail := fmt.Sprintf("vm_ready=%v %s", vmReady, rawDetail)
			e.log(logFn, "[%s] 兑换邀请码 %s -> ok=%v reason=%s %s", modeTag, code, ok, reason, auditDetail)
			e.syncMobileClientToAccount(acc, mc)
			mc.Close()
			if !ok && strings.HasPrefix(reason, "http-") && hasWebCookies &&
				reason != "used_up" && reason != "invalid" && reason != "already_redeemed" && reason != "pending" {
				if deadSt, _ := ClassifyRedeemFailureDead(reason); deadSt == "" {
					e.log(logFn, "[%s] [Web兜底] 移动兑码返回 %s，改用真实 Web Cookies 复试...", modeTag, reason)
					useMobile = false
					goto webRedeemTry
				}
			}
			if ok {
				acc.RedeemedInviteCode = code
				_, _ = e.Store.UpsertAccount(acc)
				_ = e.Store.RecordInviteRedemption(codeID, code, acc.ID, acc.Email, "ok", auditDetail)
				return &RedeemResult{
					OK:            true,
					InviteCode:    code,
					Reason:        reason,
					Detail:        auditDetail,
					ExitIP:        ipInfo.IP,
					ProxyURI:      mproxy.MaskProxyDisplay(uri),
					AccountStatus: acc.Status,
				}, nil
			}
			if deadSt, deadLbl := ClassifyRedeemFailureDead(reason); deadSt != "" {
				markDeadAccount(deadSt, fmt.Sprintf("[%s-兑码定性] %s", modeTag, deadLbl), "DEAD:"+deadSt+":"+time.Now().Format("2006-01-02"), "兑码风控确认死号")
				_, _ = e.Store.UpsertAccount(acc)
				e.log(logFn, "[%s] [兑码定性] 账号 #%d %s 触发风控/死号 (%s)，已改为 %s", modeTag, acc.ID, acc.Email, reason, deadSt)
				return &RedeemResult{
					OK:            false,
					InviteCode:    code,
					Reason:        reason,
					Detail:        auditDetail,
					ExitIP:        ipInfo.IP,
					ProxyURI:      mproxy.MaskProxyDisplay(uri),
					Dead:          true,
					AccountStatus: deadSt,
				}, nil
			}
		if reason == "already_redeemed" && strings.TrimSpace(acc.RedeemedInviteCode) == "" {
			acc.RedeemedInviteCode = "ALREADY_REDEEMED"
		} else if reason == "pending" && strings.TrimSpace(acc.RedeemedInviteCode) == "" {
			// Meta locks the invite slot when returning pending/limited; mark account to prevent reuse.
			acc.RedeemedInviteCode = "PENDING:" + code
		}
		_, _ = e.Store.UpsertAccount(acc)
		_ = e.Store.RecordInviteRedemption(codeID, code, acc.ID, acc.Email, reason, auditDetail)
			return &RedeemResult{
				OK:            false,
				InviteCode:    code,
				Reason:        reason,
				Detail:        auditDetail,
				ExitIP:        ipInfo.IP,
				ProxyURI:      mproxy.MaskProxyDisplay(uri),
				Dead:          false,
				AccountStatus: acc.Status,
			}, nil
		}
	webRedeemTry:
		if useMobile {
			continue
		}

		c, err := NewClient(ctx, uri, profile, "auto", 45)
		if err != nil {
			if opts.SkipProxyURIs != nil {
				opts.SkipProxyURIs.Store(uri, err.Error())
			}
			e.log(logFn, "代理连接失败 (%s): %v", mproxy.MaskProxyDisplay(uri), err)
			continue
		}
		ipInfo, err := c.InspectExitIP()
		if err != nil {
			c.Close()
			if opts.SkipProxyURIs != nil {
				opts.SkipProxyURIs.Store(uri, err.Error())
			}
			e.log(logFn, "代理探活失败 (%s): %v", mproxy.MaskProxyDisplay(uri), err)
			continue
		}
		e.recordExitIPGeo(ipInfo)
		if !opts.AllowFallbackProxy && explicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
			c.Close()
			e.log(logFn, "[WEB] [原IP漂移拦截] 原代理 %s 当前出口 IP=%s 与账号原IP (注=%s / 活=%s) 不一致，拒绝发请求",
				mproxy.MaskProxyDisplay(uri), ipInfo.IP, acc.RegisterIP, acc.ActivationIP)
			continue
		}
		if !opts.AllowFallbackProxy && explicitProxyID == 0 && strings.TrimSpace(acc.ActivationIP) != "" &&
			!strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) {
			c.Close()
			e.log(logFn, "[WEB] [防废码拦截] 原激活IP %s 当前不可用，拒绝降级经由注册IP %s 发兑码请求（避免触发 pending/limited 白耗名额），跳过本号",
				acc.ActivationIP, ipInfo.IP)
			continue
		}
		if lockedWebDP != nil && strings.TrimSpace(lockedWebDP.Lang) != "" {
			reg := strings.TrimSpace(lockedWebDP.Region)
			if reg == "" {
				reg = ipInfo.CountryCode
			}
			c.SetLangWithRegion(lockedWebDP.Lang, reg)
		} else if ipInfo.CountryCode != "" {
			c.SetLangWithRegion(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
		}
		loaded := c.LoadCookiesHeader(acc.Cookies)
		e.log(logFn, "已加载 Cookie %d 项, 出口IP=%s (%s) lang=%s", loaded, ipInfo.IP, ipInfo.CountryCode, c.Lang)

		cls, netRetry := e.checkWebSessionStatus(c, logFn)
		if hdr, exps := c.ExportCookiesWithExpiry(); hdr != "" {
			acc.Cookies = hdr
			if ej := ExportCookiesExpJSON(exps); ej != "" {
				acc.CookiesExpJSON = ej
			}
		}
		if netRetry {
			c.Close()
			continue
		}
		if cls.Status != StatusLive {
			c.Close()
			markDeadAccount(cls.Status, fmt.Sprintf("[WEB-兑前测号] %s", cls.Label), cls.Tag, "兑码前测号确认死号")
			_, _ = e.Store.UpsertAccount(acc)
			isDead := cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification
			e.log(logFn, "[WEB] [兑前测号] 账号 #%d %s 已更新为 %s (%s)，跳过刷码", acc.ID, acc.Email, cls.Status, cls.Label)
			reason := "account_not_live:" + cls.Status
			if isDead {
				reason = "account_dead:" + cls.Status
			}
			return &RedeemResult{
				OK:            false,
				InviteCode:    code,
				Reason:        reason,
				ExitIP:        ipInfo.IP,
				ProxyURI:      mproxy.MaskProxyDisplay(uri),
				Dead:          isDead,
				AccountStatus: cls.Status,
			}, nil
		}

		ok, reason, rawDetail, rErr := c.RedeemWithDetail(code)
		if rErr != nil {
			c.Close()
			e.log(logFn, "[WEB] 兑码网络异常，切换下一代理: %v", rErr)
			continue
		}
		e.log(logFn, "兑换邀请码 %s -> ok=%v reason=%s %s", code, ok, reason, rawDetail)

		if hdr, exps := c.ExportCookiesWithExpiry(); hdr != "" {
			acc.Cookies = hdr
			if ej := ExportCookiesExpJSON(exps); ej != "" {
				acc.CookiesExpJSON = ej
			}
		}
		c.Close()
		if ok {
			acc.RedeemedInviteCode = code
			_, _ = e.Store.UpsertAccount(acc)
			_ = e.Store.RecordInviteRedemption(codeID, code, acc.ID, acc.Email, "ok", rawDetail)
			return &RedeemResult{
				OK:            true,
				InviteCode:    code,
				Reason:        reason,
				Detail:        rawDetail,
				ExitIP:        ipInfo.IP,
				ProxyURI:      mproxy.MaskProxyDisplay(uri),
				AccountStatus: acc.Status,
			}, nil
		}
		if deadSt, deadLbl := ClassifyRedeemFailureDead(reason); deadSt != "" {
			markDeadAccount(deadSt, fmt.Sprintf("[WEB-兑码定性] %s", deadLbl), "DEAD:"+deadSt+":"+time.Now().Format("2006-01-02"), "兑码风控确认死号")
			_, _ = e.Store.UpsertAccount(acc)
			e.log(logFn, "[WEB] [兑码定性] 账号 #%d %s 触发风控/死号 (%s)，已改为 %s", acc.ID, acc.Email, reason, deadSt)
			return &RedeemResult{
				OK:            false,
				InviteCode:    code,
				Reason:        reason,
				Detail:        rawDetail,
				ExitIP:        ipInfo.IP,
				ProxyURI:      mproxy.MaskProxyDisplay(uri),
				Dead:          true,
				AccountStatus: deadSt,
			}, nil
		}
		if reason == "already_redeemed" && strings.TrimSpace(acc.RedeemedInviteCode) == "" {
			acc.RedeemedInviteCode = "ALREADY_REDEEMED"
		} else if reason == "pending" && strings.TrimSpace(acc.RedeemedInviteCode) == "" {
			acc.RedeemedInviteCode = "PENDING:" + code
		}
		_, _ = e.Store.UpsertAccount(acc)
		_ = e.Store.RecordInviteRedemption(codeID, code, acc.ID, acc.Email, reason, rawDetail)
		return &RedeemResult{
			OK:            false,
			InviteCode:    code,
			Reason:        reason,
			Detail:        rawDetail,
			ExitIP:        ipInfo.IP,
			ProxyURI:      mproxy.MaskProxyDisplay(uri),
			AccountStatus: acc.Status,
		}, nil
	}
	return nil, fmt.Errorf("所有候选代理均连接/探活失败，未能执行兑码")
}

// ScreenProxiesConcurrent probes a batch of proxies with bounded concurrency (Serv00 RAM-safe).
func (e *Engine) ScreenProxiesConcurrent(ctx context.Context, proxies []store.ProxyRecord, workers, maxFraud int, allowHosting bool, targetTier string, onEach func(ProbeResult)) []ProbeResult {
	if workers <= 0 {
		workers = 2
	}
	if workers > 5 {
		workers = 5
	}
	results := make([]ProbeResult, len(proxies))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i, p := range proxies {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, rec store.ProxyRecord) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			r := e.ProbeProxy(ctx, rec, maxFraud, allowHosting, targetTier)
			if ctx.Err() != nil {
				return
			}
			mu.Lock()
			results[idx] = r
			mu.Unlock()
			if onEach != nil {
				onEach(r)
			}
		}(i, p)
	}
	wg.Wait()
	return results
}

type waitlistSwitchResult struct {
	ok          bool
	status      string
	alreadyLive bool
	client      *Client
	exitIP      string
	proxyURI    string
	countryCode string
}

func (e *Engine) retryWaitlistWithProxySwitch(
	ctx context.Context,
	base *Client,
	curProxyURI string,
	fallbacks []store.ProxyRecord,
	maxRetries int,
	allowActivationIP bool,
	logFn func(string),
) waitlistSwitchResult {
	var out waitlistSwitchResult
	if maxRetries <= 0 || len(fallbacks) == 0 {
		return out
	}
	actGuard := e.Store.GetActivationOnlyIPSet()
	blGuard := e.Store.GetBlacklistedIPSet()
	tried := map[string]bool{curProxyURI: true}
	attempts := 0

	for _, fb := range fallbacks {
		if attempts >= maxRetries {
			break
		}
		if fb.URI == "" || tried[fb.URI] {
			continue
		}
		tried[fb.URI] = true
		if !allowActivationIP && (fb.LockedActivation || actGuard[fb.ExitIP]) {
			continue
		}
		if store.IsBlockedTier(fb.Tier) || blGuard[fb.ExitIP] {
			continue
		}
		attempts++
		e.log(logFn, "[等待名单-切IP重试 %d/%d] 切换备用代理 #%d (%s)", attempts, maxRetries, fb.ID, mproxy.MaskProxyDisplay(fb.URI))
		alt, err := NewClient(ctx, fb.URI, base.Profile, base.Lang, 35)
		if err != nil {
			continue
		}
		alt.ViewportWD = base.ViewportWD
		alt.ViewportDPR = base.ViewportDPR
		alt.AccountID = base.AccountID
		alt.FRLAccessToken = base.FRLAccessToken
		alt.InheritCookiesFrom(base, nil)

		ipInfo, err := alt.InspectExitIP()
		if err != nil || ipInfo.IP == "" {
			alt.Close()
			continue
		}
		e.recordExitIPGeo(ipInfo)
		if !allowActivationIP && actGuard[ipInfo.IP] {
			e.log(logFn, "[等待名单-切IP重试] 出口 %s 属于激活专用 IP，跳过", ipInfo.IP)
			alt.Close()
			continue
		}
		if blGuard[ipInfo.IP] || (ipInfo.Proxy && !e.allowDirtyProxy()) {
			e.log(logFn, "[等待名单-切IP重试] 出口 %s 为黑名单/年龄验证隔离或脏代理，跳过", ipInfo.IP)
			alt.Close()
			continue
		}
		if ipInfo.CountryCode != "" {
			alt.SetLangWithRegion(LangFromCountry(ipInfo.CountryCode, alt.Lang), ipInfo.CountryCode)
		}
		if alt.IsLive() {
			e.log(logFn, "[等待名单-切IP重试] 切换至 %s 后检测到账号已激活！", ipInfo.IP)
			return waitlistSwitchResult{ok: true, status: "activated", alreadyLive: true, client: alt, exitIP: ipInfo.IP, proxyURI: fb.URI, countryCode: ipInfo.CountryCode}
		}
		wlInfo, err := alt.CheckWaitlistStatus()
		if err == nil && wlInfo != nil && wlInfo.NeedsWaitlist {
			if wlInfo.AlreadyJoined {
				return waitlistSwitchResult{ok: true, status: wlInfo.State, client: alt, exitIP: ipInfo.IP, proxyURI: fb.URI, countryCode: ipInfo.CountryCode}
			}
			ok2, st2, _, _ := alt.JoinWaitlist(wlInfo.Source)
			e.log(logFn, "[等待名单-切IP重试] join_waitlist -> ok=%v status=%s (IP=%s)", ok2, st2, ipInfo.IP)
			if ok2 {
				return waitlistSwitchResult{ok: true, status: st2, client: alt, exitIP: ipInfo.IP, proxyURI: fb.URI, countryCode: ipInfo.CountryCode}
			}
		}
		alt.Close()
	}
	return out
}

// SyncWebOptions configures proxy strictness, renewal mode, and batch dead-proxy skipping when exchanging Web Cookies.
type SyncWebOptions struct {
	ExplicitProxyID int64
	UseOriginalIP   bool
	SilentOnly      bool
	OIDCOnly        bool
	SkipProxyURIs   *sync.Map
	LogFn           func(string)
}

// SyncWebCookies exchanges an iOS/Android mobile_session or email credentials into Web hatch_sess cookies via CompanionWebClient.
// Proxy fallback only advances on proxy dial/IP-probe/network failures; on the first healthy proxy it renews One-Tap
// (when __Host-hatch_one_tap exists) or performs genuine Web muse.ai login + harvests /api/session.
func (e *Engine) SyncWebCookies(ctx context.Context, accID, explicitProxyID int64, logFn func(string)) (*store.AccountRecord, error) {
	return e.SyncWebCookiesWithOptions(ctx, accID, SyncWebOptions{
		ExplicitProxyID: explicitProxyID,
		UseOriginalIP:   false,
		LogFn:           logFn,
	})
}

// SyncWebCookiesWithOptions renews Web cookies silently (One-Tap / existing session) or executes full Web re-login.
func (e *Engine) SyncWebCookiesWithOptions(ctx context.Context, accID int64, opts SyncWebOptions) (*store.AccountRecord, error) {
	logFn := opts.LogFn
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(acc.Email) == "" {
		return nil, fmt.Errorf("账号 #%d 缺少邮箱，无法换取 Web-Cookies", accID)
	}
	hasExistingWeb := HasWebSessionCookies(acc.Cookies) || HasOneTapCookie(acc.Cookies)
	if opts.SilentOnly && !hasExistingWeb {
		return nil, fmt.Errorf("账号 %s 仅有 iOS-Key 或裸辅助Cookie（无 hatch_sess / __Host-hatch_one_tap），无法免登续签；纯 iOS 账号无法协议转换 Web CK，建议直接使用 iOS-Key 或显式选择「Web重登取CK」", acc.Email)
	}
	mobSess, hasMob := e.resolveMobileSessionAndDevice(acc)
	lockedDP, dpErr := ParseDeviceProfile(acc.DeviceInfoJSON)

	candidates, cErr := e.resolveAccountProxyCandidates(acc, opts.ExplicitProxyID, opts.UseOriginalIP, false)
	if cErr != nil {
		return nil, cErr
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("未找到可用代理节点换取 Web-Cookies")
	}

	var lastErr error
	for _, uri := range candidates {
		if ctx.Err() != nil {
			break
		}
		if opts.SkipProxyURIs != nil {
			if _, bad := opts.SkipProxyURIs.Load(uri); bad {
				lastErr = fmt.Errorf("跳过本轮已失效代理 %s", mproxy.MaskProxyDisplay(uri))
				continue
			}
		}
		var (
			mc     *StefiMobileClient
			wc     *Client
			ipInfo *ExitIPInfo
		)
		if hasMob && mobSess != nil {
			var mErr2 error
			mc, mErr2 = NewStefiMobileClientFromSession(ctx, *mobSess, uri, "", "auto", 45)
			if mErr2 != nil {
				lastErr = mErr2
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, mErr2.Error())
				}
				continue
			}
			ipInfo, mErr2 = mc.InspectExitIP(ctx)
			if mErr2 != nil {
				lastErr = mErr2
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, mErr2.Error())
				}
				mc.Close()
				continue
			}
			e.recordExitIPGeo(ipInfo)
			if opts.UseOriginalIP && opts.ExplicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
				lastErr = fmt.Errorf("原代理 %s 出口IP已漂移 (%s -> %s)，拒绝换取 Web-Cookies", mproxy.MaskProxyDisplay(uri), expectedAccountOriginalIP(acc), ipInfo.IP)
				e.log(logFn, "[Web-Cookies] [原IP漂移拦截] #%d %s (%s -> %s)", acc.ID, mproxy.MaskProxyDisplay(uri), expectedAccountOriginalIP(acc), ipInfo.IP)
				mc.Close()
				continue
			}
			if !mc.DeviceLocked && ipInfo.CountryCode != "" {
				mc.SetLang(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
			}
			var wcErr error
			wc, wcErr = mc.CompanionWebClient(ctx)
			if wcErr != nil {
				lastErr = wcErr
				mc.Close()
				continue
			}
		} else {
			fp := e.defaultWebTLSProfile(ClientModeWeb)
			if dpErr == nil && lockedDP != nil && strings.TrimSpace(lockedDP.TLSProfile) != "" {
				fp = lockedDP.TLSProfile
			}
			var wErr error
			wc, wErr = NewClient(ctx, uri, fp, "auto", 45)
			if wErr != nil {
				lastErr = wErr
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, wErr.Error())
				}
				continue
			}
			if dpErr == nil && lockedDP != nil {
				if lockedDP.ViewportWD != "" {
					wc.ViewportWD = lockedDP.ViewportWD
				}
				if lockedDP.ViewportDPR != "" {
					wc.ViewportDPR = lockedDP.ViewportDPR
				}
				if lockedDP.AcceptLanguage != "" {
					wc.AcceptLanguage = lockedDP.AcceptLanguage
				}
				if lockedDP.Region != "" {
					wc.Region = lockedDP.Region
				}
			}
			ipInfo, wErr = wc.InspectExitIP()
			if wErr != nil {
				lastErr = wErr
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, wErr.Error())
				}
				wc.Close()
				continue
			}
			e.recordExitIPGeo(ipInfo)
			if opts.UseOriginalIP && opts.ExplicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
				lastErr = fmt.Errorf("原代理 %s 出口IP已漂移 (%s -> %s)，拒绝换取 Web-Cookies", mproxy.MaskProxyDisplay(uri), expectedAccountOriginalIP(acc), ipInfo.IP)
				e.log(logFn, "[Web-Cookies] [原IP漂移拦截] #%d %s (%s -> %s)", acc.ID, mproxy.MaskProxyDisplay(uri), expectedAccountOriginalIP(acc), ipInfo.IP)
				wc.Close()
				continue
			}
			if (dpErr != nil || lockedDP == nil || lockedDP.Lang == "") && ipInfo.CountryCode != "" {
				wc.SetLangWithRegion(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
			}
		}

		// 1) Try existing Web session (/api/session) and __Host-hatch_one_tap passwordless renewal first.
		// (AuthMeta BootstrapAuthMeta never issues muse.ai hatch_sess for pure iOS tokens, so do not call it standalone.)
		var hdr string
		exps := ParseCookiesExpJSON(acc.CookiesExpJSON)
		if hasExistingWeb {
			wc.LoadCookiesHeader(acc.Cookies)
			sc, sm, sErr := wc.SessionStatus()
			if acc.VMID == "" && sm != nil {
				if vid := extractVMID(sm); vid != "" {
					acc.VMID = vid
				}
			}
			var freshExps map[string]int64
			hdr, freshExps = wc.ExportCookiesWithExpiry()
			exps = mergeCookieExpiryMaps(exps, freshExps)
			if sErr != nil || sc != 200 {
				hdr = ""
			}
			nowUnix := time.Now().Unix()
			sessExp := exps["hatch_sess"]
			needOneTap := HasOneTapCookie(acc.Cookies) && (!HasWebSessionCookies(hdr) || sErr != nil || sc != 200 || sessExp == 0 || sessExp-nowUnix < webSessRenewWindowSec)
			if needOneTap {
				if otHdr, otExps, otErr := wc.RenewOneTap(acc.Cookies, exps); otErr == nil && HasWebSessionCookies(otHdr) {
					hdr = otHdr
					exps = mergeCookieExpiryMaps(exps, otExps)
					e.log(logFn, "[Web-Cookies] 账号 %s 已通过 __Host-hatch_one_tap 免密续签获取 hatch_sess", acc.Email)
				}
			}
		}

		if opts.OIDCOnly && !HasWebSessionCookies(hdr) {
			if mc == nil || strings.TrimSpace(mc.FRLAccessToken) == "" {
				wc.Close()
				if mc != nil {
					mc.Close()
				}
				return nil, fmt.Errorf("账号 %s 缺少 frl_access_token，无法免密 OIDC 换取 hatch_sess", acc.Email)
			}
			oidcHdr, oidcExps, authErr, oErr := wc.ExchangeHatchSessViaOIDC(ctx, mc.FRLAccessToken)
			if oErr != nil && authErr {
				if ref, _, hErr := mc.EnsureFreshMobileSession(nil); ref && hErr == nil && strings.TrimSpace(mc.FRLAccessToken) != "" {
					oidcHdr, oidcExps, _, oErr = wc.ExchangeHatchSessViaOIDC(ctx, mc.FRLAccessToken)
				}
			}
			if oErr == nil && HasWebSessionCookies(oidcHdr) {
				exps = mergeCookieExpiryMaps(exps, oidcExps)
				verifiedHdr, verifiedExps, vErr := e.verifyWebCookiesAfterSync(wc, acc, mc, exps, oidcHdr, logFn)
				wc.Close()
				mc.Close()
				if vErr != nil {
					return nil, vErr
				}
				acc.Cookies = verifiedHdr
				if ej := ExportCookiesExpJSON(verifiedExps); ej != "" {
					acc.CookiesExpJSON = ej
				}
				if acc.AccountIDMeta == "" && wc.AccountID != "" {
					acc.AccountIDMeta = wc.AccountID
				}
				e.syncMobileClientToAccount(acc, mc)
				_, _ = e.Store.UpsertAccount(acc)
				e.log(logFn, "[Web-Cookies] [批量OIDC免密] 账号 %s 已通过 frl_access_token 免密换取 hatch_sess (IP=%s, 长度=%dB)", acc.Email, ipInfo.IP, len(verifiedHdr))
				return acc, nil
			}
			wc.Close()
			e.syncMobileClientToAccount(acc, mc)
			mc.Close()
			if oErr == nil {
				oErr = fmt.Errorf("OIDC 流程未返回 hatch_sess Cookie")
			}
			return nil, fmt.Errorf("账号 %s 免密 OIDC 换取 hatch_sess 失败: %w", acc.Email, oErr)
		}

		if opts.OIDCOnly && HasWebSessionCookies(hdr) {
			verifiedHdr, verifiedExps, vErr := e.verifyWebCookiesAfterSync(wc, acc, mc, exps, hdr, logFn)
			wc.Close()
			if mc != nil {
				mc.Close()
			}
			if vErr != nil {
				return nil, vErr
			}
			if mc != nil {
				e.syncMobileClientToAccount(acc, mc)
			}
			acc.Cookies = verifiedHdr
			if ej := ExportCookiesExpJSON(verifiedExps); ej != "" {
				acc.CookiesExpJSON = ej
			}
			if acc.AccountIDMeta == "" && wc.AccountID != "" {
				acc.AccountIDMeta = wc.AccountID
			}
			_, _ = e.Store.UpsertAccount(acc)
			e.log(logFn, "[Web-Cookies] [批量OIDC免密] 账号 %s 已有可用 hatch_sess (IP=%s, 长度=%dB)", acc.Email, ipInfo.IP, len(verifiedHdr))
			return acc, nil
		}

		if opts.SilentOnly {
			if HasWebSessionCookies(hdr) {
				verifiedHdr, verifiedExps, vErr := e.verifyWebCookiesAfterSync(wc, acc, mc, exps, hdr, logFn)
				wc.Close()
				if mc != nil {
					mc.Close()
				}
				if vErr != nil {
					return nil, vErr
				}
				if mc != nil {
					e.syncMobileClientToAccount(acc, mc)
				}
				acc.Cookies = verifiedHdr
				if ej := ExportCookiesExpJSON(verifiedExps); ej != "" {
					acc.CookiesExpJSON = ej
				}
				if acc.AccountIDMeta == "" && wc.AccountID != "" {
					acc.AccountIDMeta = wc.AccountID
				}
				_, _ = e.Store.UpsertAccount(acc)
				e.log(logFn, "[Web-Cookies] [免登续签] 账号 %s 成功刷新 hatch_sess (IP=%s, 长度=%dB)", acc.Email, ipInfo.IP, len(verifiedHdr))
				return acc, nil
			}
			wc.Close()
			if mc != nil {
				e.syncMobileClientToAccount(acc, mc)
				mc.Close()
			}
			return nil, fmt.Errorf("账号 %s Web 会话与 One-Tap 均已失效，免登续签未拿到 hatch_sess，需使用「Web重登取CK」重新登录", acc.Email)
		}

		// 2) Full Web auth flow on muse.ai when existing session / One-Tap didn't emit hatch_sess=
		if !HasWebSessionCookies(hdr) {
			if _, hErr := wc.OpenHome(); hErr != nil {
				lastErr = fmt.Errorf("Web 首页初始化失败: %w", hErr)
				wc.Close()
				if mc != nil {
					mc.Close()
				}
				continue
			}
			// 1.5) Try passwordless Windows desktop OIDC PKCE bridge (frl_access_token -> hatch_sess)
			// before falling back to OTP / password + 2FA Web re-login.
			if mc != nil && strings.TrimSpace(mc.FRLAccessToken) != "" {
				oidcHdr, oidcExps, authErr, oErr := wc.ExchangeHatchSessViaOIDC(ctx, mc.FRLAccessToken)
				if oErr != nil && authErr {
					if ref, _, hErr := mc.EnsureFreshMobileSession(nil); ref && hErr == nil && strings.TrimSpace(mc.FRLAccessToken) != "" {
						oidcHdr, oidcExps, _, oErr = wc.ExchangeHatchSessViaOIDC(ctx, mc.FRLAccessToken)
					}
				}
				if oErr == nil && HasWebSessionCookies(oidcHdr) {
					exps = mergeCookieExpiryMaps(exps, oidcExps)
					verifiedHdr, verifiedExps, vErr := e.verifyWebCookiesAfterSync(wc, acc, mc, exps, oidcHdr, logFn)
					wc.Close()
					mc.Close()
					if vErr != nil {
						return nil, vErr
					}
					acc.Cookies = verifiedHdr
					if ej := ExportCookiesExpJSON(verifiedExps); ej != "" {
						acc.CookiesExpJSON = ej
					}
					if acc.AccountIDMeta == "" && wc.AccountID != "" {
						acc.AccountIDMeta = wc.AccountID
					}
					e.syncMobileClientToAccount(acc, mc)
					_, _ = e.Store.UpsertAccount(acc)
					e.log(logFn, "[Web-Cookies] [OIDC免密换CK] 账号 %s 已通过 frl_access_token 免密换取 hatch_sess (IP=%s, 长度=%dB)", acc.Email, ipInfo.IP, len(verifiedHdr))
					return acc, nil
				}
				if oErr != nil {
					e.log(logFn, "[Web-Cookies] [OIDC免密换CK] 账号 %s 跳过回退传统登录: %v", acc.Email, oErr)
				}
			}
			_, _ = wc.ConsentStatus()
			if _, rErr := wc.Restart(); rErr != nil {
				lastErr = fmt.Errorf("Web 认证会话启动失败: %w", rErr)
				wc.Close()
				if mc != nil {
					mc.Close()
				}
				continue
			}
			imapCfg, imapErr := e.getIMAPConfig()
			var minUID int
			if imapErr == nil {
				minUID, _ = mmail.GetLatestUID(ctx, imapCfg)
			}
			if err := e.waitOTPSendSlot(ctx); err != nil {
				wc.Close()
				if mc != nil {
					mc.Close()
				}
				return nil, err
			}
			sendResp, sErr := wc.SendOTP(acc.Email)
			if sErr != nil {
				lastErr = fmt.Errorf("Web 发送登录验证失败: %w", sErr)
				wc.Close()
				if mc != nil {
					mc.Close()
				}
				break
			}

			var conf map[string]any
			var loginErr error
			pwdAvail, _ := sendResp["password_login_available"].(bool)
			if pwdAvail {
				if strings.TrimSpace(acc.Password) == "" {
					lastErr = fmt.Errorf("Web 登录要求密码 (password_login_available=true)，但账号未保存密码")
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
				conf, loginErr = wc.ConfirmPassword(acc.Password)
				if loginErr != nil {
					lastErr = fmt.Errorf("Web 密码登录失败: %w", loginErr)
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
			} else {
				if imapErr != nil {
					lastErr = fmt.Errorf("未配置 163 IMAP 读取验证码: %v", imapErr)
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
				otp, oErr := mmail.PollMetaOTP(ctx, imapCfg, acc.Email, minUID, 65*time.Second, 2*time.Second, 6)
				if oErr != nil {
					e.log(logFn, "[Web-Cookies] 等待首封验证码超时，重发一次 OTP 再轮询...")
					if err2 := e.waitOTPSendSlot(ctx); err2 == nil {
						if _, sErr2 := wc.SendOTP(acc.Email); sErr2 == nil {
							otp, oErr = mmail.PollMetaOTP(ctx, imapCfg, acc.Email, minUID, 45*time.Second, 2*time.Second, 6)
						}
					}
				}
				if oErr != nil {
					lastErr = fmt.Errorf("等待 Web 登录邮箱验证码超时: %w", oErr)
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
				conf, loginErr = wc.ConfirmOTP(otp)
				if loginErr != nil {
					lastErr = fmt.Errorf("Web 校验登录验证码失败: %w", loginErr)
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
			}
			if regState, _ := conf["registration_state"].(string); regState == "account_selection_required" {
				if accs, ok := conf["accounts"].([]any); ok && len(accs) > 0 {
					if first, ok := accs[0].(map[string]any); ok {
						if aid, _ := first["account_id"].(string); aid != "" {
							if sel, sErr2 := wc.SelectAccount(aid); sErr2 == nil {
								conf = sel
							}
						}
					}
				}
			}
			if regState, _ := conf["registration_state"].(string); regState == "two_factor_required" {
				if strings.TrimSpace(acc.TOTPSecret) == "" {
					lastErr = fmt.Errorf("账号开启了 2FA 但未保存 2FA 密钥")
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
				methods, _ := conf["two_factor_methods"].([]any)
				mid := ""
				if len(methods) > 0 {
					if m0, ok := methods[0].(map[string]any); ok {
						mid, _ = m0["method_id"].(string)
					}
				}
				if mid == "" {
					lastErr = fmt.Errorf("Web 登录需要 2FA 但未返回 method_id")
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
				totpCode, tErr := mcrypto.ComputeTOTPSafe(acc.TOTPSecret, 0)
				if tErr != nil {
					lastErr = fmt.Errorf("生成 2FA 验证码失败: %w", tErr)
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
				if _, tfErr := wc.TwoFactorVerify(mid, totpCode); tfErr != nil {
					lastErr = fmt.Errorf("Web 2FA 校验失败: %w", tfErr)
					wc.Close()
					if mc != nil {
						mc.Close()
					}
					break
				}
			}
			if wc.FRLAccessToken != "" {
				bootURL, bErr := wc.BootstrapAuthMeta(wc.FRLAccessToken)
				if bErr == nil {
					_, _ = wc.SaveAccount(bootURL)
				}
			} else {
				_, _ = wc.SaveAccount("")
			}
		}

		// 3) Validate /api/session == 200 + auth/check (checkWebSessionStatus) before persisting cookies
		hdr, freshExps := wc.ExportCookiesWithExpiry()
		exps = mergeCookieExpiryMaps(exps, freshExps)
		if HasWebSessionCookies(hdr) {
			verifiedHdr, verifiedExps, vErr := e.verifyWebCookiesAfterSync(wc, acc, mc, exps, hdr, logFn)
			wc.Close()
			if mc != nil {
				mc.Close()
			}
			if vErr != nil {
				return nil, vErr
			}
			if mc != nil {
				e.syncMobileClientToAccount(acc, mc)
			}
			acc.Cookies = verifiedHdr
			if ej := ExportCookiesExpJSON(verifiedExps); ej != "" {
				acc.CookiesExpJSON = ej
			}
			if acc.AccountIDMeta == "" && wc.AccountID != "" {
				acc.AccountIDMeta = wc.AccountID
			}
			_, _ = e.Store.UpsertAccount(acc)
			e.log(logFn, "[Web-Cookies] 账号 %s 已成功同步导出 hatch_sess (IP=%s, 长度=%dB)", acc.Email, ipInfo.IP, len(verifiedHdr))
			return acc, nil
		}
		wc.Close()
		if mc != nil {
			e.syncMobileClientToAccount(acc, mc)
			mc.Close()
		}
		lastErr = fmt.Errorf("Web 登录后仍未下发 hatch_sess Cookie (出口IP=%s)", ipInfo.IP)
		break
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("换取 Web-Cookies 未拿到 hatch_sess，请检查代理节点状态")
}

// verifyWebCookiesAfterSync validates a freshly acquired or reused hatch_sess cookie against both
// /api/session (requiring HTTP 200) and checkWebSessionStatus (/api/auth/check).
// Hits on checkpointRequired / HTTP 401 / HTTP 403 fail the sync and mark the account dead_checkpoint
// (or dead_age_verification when applicable) without persisting the invalid cookies.
func (e *Engine) verifyWebCookiesAfterSync(wc *Client, acc *store.AccountRecord, mc *StefiMobileClient, exps map[string]int64, hdr string, logFn func(string)) (string, map[string]int64, error) {
	sc, sm, sErr := wc.SessionStatus()
	if sErr != nil {
		return "", exps, fmt.Errorf("账号 %s 换取到 hatch_sess (%dB) 但 /api/session 复检网络异常: %w", acc.Email, len(hdr), sErr)
	}
	if sc == 401 || sc == 403 {
		cls := ClassifyRegisteredAccount(false, false, "", "checkpointRequired", fmt.Sprintf("/api/session HTTP %d", sc), false, "", "")
		if sc == 401 {
			cls = ClassifyRegisteredAccount(false, false, "", "session_invalid", "/api/session HTTP 401", false, "", "")
		}
		acc.Status = cls.Status
		acc.StatusDetail = fmt.Sprintf("[WEB-换CK复检] %s", cls.Label)
		acc.StatusTag = cls.Tag
		acc.KeepaliveEnabled = false
		acc.KeepaliveStatus = "stopped_dead"
		acc.KeepaliveNote = fmt.Sprintf("换取CK后复检命中 /api/session HTTP %d (%s)，已停止保活", sc, cls.Label)
		e.syncMobileClientToAccount(acc, mc)
		_, _ = e.Store.UpsertAccount(acc)
		e.log(logFn, "[Web-Cookies] [换后复检拦截] #%d %s /api/session HTTP %d -> %s (%s)", acc.ID, acc.Email, sc, cls.Status, cls.Label)
		return "", exps, fmt.Errorf("账号 %s 换取到 hatch_sess (%dB) 但 /api/session 返回 HTTP %d，已更新为 %s", acc.Email, len(hdr), sc, cls.Status)
	}
	if sc != 200 {
		return "", exps, fmt.Errorf("账号 %s 换取到 hatch_sess (%dB) 但 /api/session 返回非 200 状态 (HTTP %d)，未确认有效", acc.Email, len(hdr), sc)
	}
	if acc.VMID == "" && sm != nil {
		if vid := extractVMID(sm); vid != "" {
			acc.VMID = vid
		}
	}
	if freshHdr, freshExps := wc.ExportCookiesWithExpiry(); HasWebSessionCookies(freshHdr) {
		hdr = freshHdr
		exps = mergeCookieExpiryMaps(exps, freshExps)
	}
	cls, netRetry := e.checkWebSessionStatus(wc, logFn)
	if netRetry {
		return "", exps, fmt.Errorf("账号 %s 换取到 hatch_sess (%dB) 但 auth/check 复检临时异常，未确认有效", acc.Email, len(hdr))
	}
	if cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification {
		acc.Status = cls.Status
		acc.StatusDetail = fmt.Sprintf("[WEB-换CK复检] %s", cls.Label)
		acc.StatusTag = cls.Tag
		acc.KeepaliveEnabled = false
		acc.KeepaliveStatus = "stopped_dead"
		acc.KeepaliveNote = fmt.Sprintf("换取CK后复检确认死号 (%s)，已停止保活", cls.Label)
		e.syncMobileClientToAccount(acc, mc)
		_, _ = e.Store.UpsertAccount(acc)
		e.log(logFn, "[Web-Cookies] [换后复检拦截] #%d %s auth/check -> %s (%s)", acc.ID, acc.Email, cls.Status, cls.Label)
		return "", exps, fmt.Errorf("账号 %s 换取到 hatch_sess (%dB) 但复检失败 (%s)，已更新为 %s", acc.Email, len(hdr), cls.Label, cls.Status)
	}
	return hdr, exps, nil
}

// SyncMobileOptions configures proxy strictness for SyncMobileSession.
type SyncMobileOptions struct {
	ExplicitProxyID int64
	UseOriginalIP   bool
	LogFn           func(string)
}

// SyncMobileSession renews an existing iOS/Android MobileSession or upgrades a Web/email account into a full
// device-locked iOS MobileSession (iOS-Key), enforcing strict original IP by default unless ExplicitProxyID is set.
func (e *Engine) SyncMobileSession(ctx context.Context, accID, explicitProxyID int64, logFn func(string)) (*store.AccountRecord, error) {
	return e.SyncMobileSessionWithOptions(ctx, accID, SyncMobileOptions{
		ExplicitProxyID: explicitProxyID,
		UseOriginalIP:   explicitProxyID == 0,
		LogFn:           logFn,
	})
}

// SyncMobileSessionWithOptions renews or exchanges an iOS-Key with configurable original-IP enforcement.
func (e *Engine) SyncMobileSessionWithOptions(ctx context.Context, accID int64, opts SyncMobileOptions) (*store.AccountRecord, error) {
	logFn := opts.LogFn
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, err
	}
	mobSess, hasMob := e.resolveMobileSessionAndDevice(acc)
	if !hasMob && strings.TrimSpace(acc.Email) == "" {
		return nil, fmt.Errorf("账号 #%d 缺少邮箱且无原生 MobileSession，无法换取 iOS-Key", accID)
	}

	candidates, cErr := e.resolveAccountProxyCandidates(acc, opts.ExplicitProxyID, opts.UseOriginalIP, false)
	if cErr != nil {
		return nil, cErr
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("未找到可用代理节点换取 iOS-Key")
	}

	var lastErr error
	for _, uri := range candidates {
		if ctx.Err() != nil {
			break
		}
		var (
			mc     *StefiMobileClient
			ipInfo *ExitIPInfo
		)
		if hasMob && mobSess != nil {
			sess := *mobSess
			if sess.Platform == "" {
				sess.Platform = ClientModeIOS
			}
			mc, err = NewStefiMobileClientFromSession(ctx, sess, uri, "", "auto", 45)
			if err != nil {
				lastErr = err
				continue
			}
			ipInfo, err = mc.InspectExitIP(ctx)
			if err != nil {
				lastErr = err
				mc.Close()
				continue
			}
			e.recordExitIPGeo(ipInfo)
			if opts.UseOriginalIP && opts.ExplicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
				lastErr = fmt.Errorf("原代理 %s 出口IP已漂移 (%s -> %s)，拒绝续签 iOS-Key", mproxy.MaskProxyDisplay(uri), expectedAccountOriginalIP(acc), ipInfo.IP)
				e.log(logFn, "[iOS-Key] [原IP漂移拦截] #%d %s (%s -> %s)", acc.ID, mproxy.MaskProxyDisplay(uri), expectedAccountOriginalIP(acc), ipInfo.IP)
				mc.Close()
				continue
			}
			_, actErr := mc.ActivationStatuses()
			needRelogin := false
			if actErr != nil {
				if isTransientCheckHTTPError(actErr) {
					lastErr = actErr
					mc.Close()
					continue
				}
				okRef, _, refErr := mc.EnsureFreshMobileSession(logFn)
				if !okRef {
					lastErr = refErr
					needRelogin = strings.TrimSpace(acc.Email) != ""
				} else {
					if _, actErr2 := mc.ActivationStatuses(); actErr2 != nil {
						needRelogin = strings.TrimSpace(acc.Email) != ""
						lastErr = actErr2
					}
				}
			}
			if !needRelogin {
				if strings.TrimSpace(mc.DBLAccountCUID) == "" || strings.TrimSpace(mc.DBLNonce) == "" {
					_, _ = mc.DBLProvision()
				}
				e.syncMobileClientToAccount(acc, mc)
				mc.Close()
				_, _ = e.Store.UpsertAccount(acc)
				e.log(logFn, "[iOS-Key] 账号 %s 原生 iOS 会话续签/验证成功 (IP=%s)", acc.Email, ipInfo.IP)
				return acc, nil
			}
			mc.Close()
		}

		if strings.TrimSpace(acc.Email) == "" {
			continue
		}
		fp := e.Store.GetSettingDefault("default_impersonate", "safari260_ios")
		var dp DeviceProfile
		if existingDP, dErr := ParseDeviceProfile(acc.DeviceInfoJSON); dErr == nil && existingDP != nil {
			dp = *existingDP
			if dp.Platform == "" {
				dp.Platform = ClientModeIOS
			}
		} else {
			accCC := strings.ToUpper(strings.TrimSpace(acc.RegisterCountry))
			if accCC == "" {
				accCC = strings.ToUpper(strings.TrimSpace(acc.ActivationCountry))
			}
			if accCC == "" && e != nil && e.Store != nil {
				if strings.TrimSpace(acc.RegisterIP) != "" {
					accCC = e.Store.LookupCachedIPCountry(acc.RegisterIP)
				}
				if accCC == "" && strings.TrimSpace(acc.ActivationIP) != "" {
					accCC = e.Store.LookupCachedIPCountry(acc.ActivationIP)
				}
			}
			defLang := LangFromCountry(accCC, "en-US")
			dp = DeterministicDeviceProfile(acc.Email, ClientModeIOS, fp, defLang)
			if accCC != "" {
				dp.Region = accCC
			}
		}
		seedSess := MobileSession{
			Platform:       dp.Platform,
			DeviceID:       dp.DeviceID,
			FamilyDeviceID: dp.FamilyDeviceID,
			ADID:           dp.ADID,
			IDForAYMH:      dp.IDForAYMH,
			Device:         &dp,
		}
		mc, err = NewStefiMobileClientFromSession(ctx, seedSess, uri, "", "auto", 45)
		if err != nil {
			lastErr = err
			continue
		}
		if acc.DeviceInfoJSON == "" {
			mc.DeviceLocked = false
		}
		ipInfo, err = mc.InspectExitIP(ctx)
		if err != nil {
			lastErr = err
			mc.Close()
			continue
		}
		e.recordExitIPGeo(ipInfo)
		if opts.UseOriginalIP && opts.ExplicitProxyID == 0 && !matchesAccountOriginalIP(acc, ipInfo.IP) {
			lastErr = fmt.Errorf("原代理 %s 出口IP已漂移 (%s -> %s)，拒绝换取 iOS-Key", mproxy.MaskProxyDisplay(uri), expectedAccountOriginalIP(acc), ipInfo.IP)
			e.log(logFn, "[iOS-Key] [原IP漂移拦截] #%d %s (%s -> %s)", acc.ID, mproxy.MaskProxyDisplay(uri), expectedAccountOriginalIP(acc), ipInfo.IP)
			mc.Close()
			continue
		}
		if acc.DeviceInfoJSON == "" && !mc.DeviceLocked && ipInfo.CountryCode != "" {
			mc.SetLang(LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
			mc.DeviceLocked = true
		}

		imapCfg, imapErr := e.getIMAPConfig()
		var minUID int
		if imapErr == nil {
			minUID, _ = mmail.GetLatestUID(ctx, imapCfg)
		}
		if err := e.waitOTPSendSlot(ctx); err != nil {
			mc.Close()
			return nil, err
		}
		_, upErr := mc.LoginForMobileSession(acc.Email, acc.Password, func() (string, error) {
			if imapErr != nil {
				return "", imapErr
			}
			return mmail.PollMetaOTP(ctx, imapCfg, acc.Email, minUID, 90*time.Second, 3*time.Second, 6)
		}, acc.TOTPSecret)
		if upErr != nil {
			lastErr = upErr
			mc.Close()
			if isTransientCheckHTTPError(upErr) {
				continue
			}
			break
		}
		_, _ = mc.DBLProvision()
		e.syncMobileClientToAccount(acc, mc)
		mc.Close()
		_, _ = e.Store.UpsertAccount(acc)
		e.log(logFn, "[iOS-Key] 账号 %s 已成功换取并锁定 iOS MobileSession (IP=%s, device=%s)", acc.Email, ipInfo.IP, store.SummarizeDeviceInfoJSON(acc.DeviceInfoJSON))
		return acc, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("换取 iOS-Key 失败: %w", lastErr)
	}
	return nil, fmt.Errorf("换取 iOS-Key 失败，请检查代理与账号凭据")
}

func isTransientProbeNetErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "eof") ||
		strings.Contains(low, "connection reset") ||
		strings.Contains(low, "broken pipe") ||
		strings.Contains(low, "timeout") ||
		strings.Contains(low, "tls handshake")
}

func sanitizeProbeErr(msg string) string {
	s := strings.TrimSpace(msg)
	for _, marker := range []string{"&rcs=", "?rcs="} {
		if idx := strings.Index(s, marker); idx >= 0 {
			rest := s[idx+len(marker):]
			endQuote := strings.IndexAny(rest, `" `)
			if endQuote >= 0 {
				s = s[:idx] + "&rcs=<trimmed>" + rest[endQuote:]
			} else {
				s = s[:idx] + "&rcs=<trimmed>"
			}
		}
	}
	return s
}
