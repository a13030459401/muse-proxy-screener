package store

import (
	"database/sql"
	"fmt"
	"strings"
)

func initSchema(db *sql.DB, driver string) error {
	isMySQL := driver == "mysql"
	autoInc := "INTEGER PRIMARY KEY AUTOINCREMENT"
	textType := "TEXT"
	longText := "TEXT"
	boolType := "INTEGER"
	tsDefault := "DATETIME DEFAULT CURRENT_TIMESTAMP"
	if isMySQL {
		autoInc = "BIGINT PRIMARY KEY AUTO_INCREMENT"
		textType = "VARCHAR(255)"
		longText = "LONGTEXT"
		boolType = "TINYINT(1)"
		tsDefault = "DATETIME DEFAULT CURRENT_TIMESTAMP"
	}

	stmts := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_settings (
			k VARCHAR(128) PRIMARY KEY,
			v %s NOT NULL,
			updated_at %s
		)`, longText, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_proxies (
			id %s,
			dedup_key VARCHAR(191) NOT NULL UNIQUE,
			uri %s NOT NULL,
			protocol VARCHAR(32) NOT NULL DEFAULT 'http',
			exit_ip VARCHAR(64) NOT NULL DEFAULT '',
			country_code VARCHAR(16) NOT NULL DEFAULT '',
			city VARCHAR(128) NOT NULL DEFAULT '',
			isp VARCHAR(255) NOT NULL DEFAULT '',
			ptr VARCHAR(255) NOT NULL DEFAULT '',
			fraud_score INT NOT NULL DEFAULT -1,
			fraud_risk VARCHAR(64) NOT NULL DEFAULT '',
			latency_ms INT NOT NULL DEFAULT 0,
			tier VARCHAR(32) NOT NULL DEFAULT 'candidate',
			source VARCHAR(64) NOT NULL DEFAULT 'manual',
			locked_activation %s NOT NULL DEFAULT 0,
			remark VARCHAR(255) NOT NULL DEFAULT '',
			last_error VARCHAR(255) NOT NULL DEFAULT '',
			success_count INT NOT NULL DEFAULT 0,
			fail_count INT NOT NULL DEFAULT 0,
			reg_success_count INT NOT NULL DEFAULT 0,
			waitlist_success_count INT NOT NULL DEFAULT 0,
			activation_dead_streak INT NOT NULL DEFAULT 0,
			daily_reg_count INT NOT NULL DEFAULT 0,
			daily_reg_date VARCHAR(16) NOT NULL DEFAULT '',
			daily_act_count INT NOT NULL DEFAULT 0,
			daily_act_date VARCHAR(16) NOT NULL DEFAULT '',
			last_reg_at VARCHAR(32) NOT NULL DEFAULT '',
			last_act_at VARCHAR(32) NOT NULL DEFAULT '',
			reg_blocked_streak INT NOT NULL DEFAULT 0,
			last_checked_at DATETIME NULL,
			created_at %s,
			updated_at %s
		)`, autoInc, longText, boolType, tsDefault, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_accounts (
			id %s,
			email VARCHAR(191) NOT NULL UNIQUE,
			password VARCHAR(255) NOT NULL DEFAULT '',
			totp_secret VARCHAR(128) NOT NULL DEFAULT '',
			totp_url VARCHAR(512) NOT NULL DEFAULT '',
			cookies %s NOT NULL,
			first_name VARCHAR(128) NOT NULL DEFAULT '',
			last_name VARCHAR(128) NOT NULL DEFAULT '',
			date_of_birth VARCHAR(32) NOT NULL DEFAULT '',
			status VARCHAR(48) NOT NULL DEFAULT 'pending_activation',
			status_detail VARCHAR(512) NOT NULL DEFAULT '',
			status_tag VARCHAR(128) NOT NULL DEFAULT '',
			register_ip VARCHAR(64) NOT NULL DEFAULT '',
			register_proxy %s,
			activation_ip VARCHAR(64) NOT NULL DEFAULT '',
			activation_proxy %s,
			register_country VARCHAR(16) NOT NULL DEFAULT '',
			activation_country VARCHAR(16) NOT NULL DEFAULT '',
			vm_id VARCHAR(64) NOT NULL DEFAULT '',
			redeemed_invite_code VARCHAR(64) NOT NULL DEFAULT '',
			own_invite_code VARCHAR(64) NOT NULL DEFAULT '',
			account_id_meta VARCHAR(64) NOT NULL DEFAULT '',
			mobile_session %s,
			device_info_json %s,
			cookies_exp_json %s,
			keepalive_enabled %s NOT NULL DEFAULT 0,
			keepalive_count INT NOT NULL DEFAULT 0,
			last_keepalive_at VARCHAR(32) NOT NULL DEFAULT '',
			last_vm_wake_at VARCHAR(32) NOT NULL DEFAULT '',
			keepalive_status VARCHAR(32) NOT NULL DEFAULT '',
			keepalive_note VARCHAR(512) NOT NULL DEFAULT '',
			keepalive_fail_streak INT NOT NULL DEFAULT 0,
			is_sold %s NOT NULL DEFAULT 0,
			sold_at VARCHAR(32) NOT NULL DEFAULT '',
			remark VARCHAR(512) NOT NULL DEFAULT '',
			peer_connected %s NOT NULL DEFAULT 0,
			peer_role VARCHAR(24) NOT NULL DEFAULT '',
			peer_target_account_id BIGINT NOT NULL DEFAULT 0,
			peer_target_email VARCHAR(191) NOT NULL DEFAULT '',
			peer_target_name VARCHAR(191) NOT NULL DEFAULT '',
			peer_target_muse_id VARCHAR(64) NOT NULL DEFAULT '',
			peer_connected_at VARCHAR(32) NOT NULL DEFAULT '',
			peer_count INT NOT NULL DEFAULT 0,
			peer_max_limit INT NOT NULL DEFAULT 100,
			peer_note VARCHAR(255) NOT NULL DEFAULT '',
			created_at %s,
			updated_at %s
		)`, autoInc, longText, longText, longText, longText, longText, longText, boolType, boolType, boolType, tsDefault, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_peer_links (
			id %s,
			controller_account_id BIGINT NOT NULL DEFAULT 0,
			controlled_account_id BIGINT NOT NULL DEFAULT 0,
			controller_email VARCHAR(191) NOT NULL DEFAULT '',
			controller_name VARCHAR(191) NOT NULL DEFAULT '',
			controlled_email VARCHAR(191) NOT NULL DEFAULT '',
			controlled_name VARCHAR(191) NOT NULL DEFAULT '',
			peer_muse_id VARCHAR(64) NOT NULL DEFAULT '',
			invite_fragment VARCHAR(255) NOT NULL DEFAULT '',
			mode VARCHAR(32) NOT NULL DEFAULT 'controlled',
			status VARCHAR(32) NOT NULL DEFAULT 'verified',
			created_at %s
		)`, autoInc, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_invite_codes (
			id %s,
			code VARCHAR(64) NOT NULL UNIQUE,
			source VARCHAR(32) NOT NULL DEFAULT 'manual',
			owner_account_id BIGINT NOT NULL DEFAULT 0,
			owner_email VARCHAR(191) NOT NULL DEFAULT '',
			max_uses INT NOT NULL DEFAULT 30,
			used_count INT NOT NULL DEFAULT 0,
			status VARCHAR(32) NOT NULL DEFAULT 'active',
			note VARCHAR(255) NOT NULL DEFAULT '',
			license_key VARCHAR(64) NOT NULL DEFAULT '',
			created_at %s,
			updated_at %s
		)`, autoInc, tsDefault, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_invite_logs (
			id %s,
			invite_code_id BIGINT NOT NULL DEFAULT 0,
			invite_code VARCHAR(64) NOT NULL DEFAULT '',
			redeemed_account_id BIGINT NOT NULL DEFAULT 0,
			redeemed_email VARCHAR(191) NOT NULL DEFAULT '',
			result VARCHAR(64) NOT NULL DEFAULT '',
			detail VARCHAR(512) NOT NULL DEFAULT '',
			created_at %s
		)`, autoInc, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_license_keys (
			id %s,
			license_key VARCHAR(64) NOT NULL UNIQUE,
			max_uses INT NOT NULL DEFAULT 30,
			used_count INT NOT NULL DEFAULT 0,
			status VARCHAR(32) NOT NULL DEFAULT 'active',
			bound_invite_code VARCHAR(64) NOT NULL DEFAULT '',
			bound_invite_id BIGINT NOT NULL DEFAULT 0,
			note VARCHAR(255) NOT NULL DEFAULT '',
			activated_at DATETIME NULL,
			created_at %s,
			updated_at %s
		)`, autoInc, tsDefault, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_license_key_logs (
			id %s,
			license_key_id BIGINT NOT NULL DEFAULT 0,
			license_key VARCHAR(64) NOT NULL DEFAULT '',
			invite_code VARCHAR(64) NOT NULL DEFAULT '',
			redeemed_account_id BIGINT NOT NULL DEFAULT 0,
			redeemed_email VARCHAR(191) NOT NULL DEFAULT '',
			delta INT NOT NULL DEFAULT 0,
			remaining_after INT NOT NULL DEFAULT 0,
			result VARCHAR(64) NOT NULL DEFAULT '',
			detail VARCHAR(512) NOT NULL DEFAULT '',
			created_at %s
		)`, autoInc, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_tasks (
			id %s,
			task_type VARCHAR(64) NOT NULL,
			status VARCHAR(32) NOT NULL DEFAULT 'running',
			total INT NOT NULL DEFAULT 0,
			done INT NOT NULL DEFAULT 0,
			success INT NOT NULL DEFAULT 0,
			failed INT NOT NULL DEFAULT 0,
			summary VARCHAR(512) NOT NULL DEFAULT '',
			log_text %s NOT NULL,
			created_at %s,
			updated_at %s
		)`, autoInc, longText, tsDefault, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_webhook_logs (
			id %s,
			source_ip VARCHAR(64) NOT NULL DEFAULT '',
			batch_id VARCHAR(64) NOT NULL DEFAULT '',
			received_count INT NOT NULL DEFAULT 0,
			inserted_count INT NOT NULL DEFAULT 0,
			updated_count INT NOT NULL DEFAULT 0,
			dedup_skipped INT NOT NULL DEFAULT 0,
			status VARCHAR(32) NOT NULL DEFAULT 'ok',
			detail VARCHAR(512) NOT NULL DEFAULT '',
			created_at %s
		)`, autoInc, tsDefault),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS muse_dealers (
			id %s,
			name VARCHAR(128) NOT NULL DEFAULT '',
			dealer_key VARCHAR(96) NOT NULL UNIQUE,
			status VARCHAR(32) NOT NULL DEFAULT 'active',
			note VARCHAR(255) NOT NULL DEFAULT '',
			used_calls BIGINT NOT NULL DEFAULT 0,
			last_used_at DATETIME NULL,
			created_at %s,
			updated_at %s
		)`, autoInc, tsDefault, tsDefault),
	}

	for _, stmt := range stmts {
		if isMySQL {
			stmt += " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
		}
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("init schema failed (%s): %w", strings.Split(stmt, "\n")[0], err)
		}
	}

	_ = textType

	// Safe column migrations for existing databases (ignore already-exists errors)
	if _, err := db.Exec("SELECT mobile_session FROM muse_accounts LIMIT 1"); err != nil {
		colStmt := "ALTER TABLE muse_accounts ADD COLUMN mobile_session TEXT"
		if isMySQL {
			colStmt = "ALTER TABLE muse_accounts ADD COLUMN mobile_session LONGTEXT"
		}
		_, _ = db.Exec(colStmt)
	}
	if _, err := db.Exec("SELECT reg_success_count FROM muse_proxies LIMIT 1"); err != nil {
		_, _ = db.Exec("ALTER TABLE muse_proxies ADD COLUMN reg_success_count INT NOT NULL DEFAULT 0")
	}
	if _, err := db.Exec("SELECT waitlist_success_count FROM muse_proxies LIMIT 1"); err != nil {
		_, _ = db.Exec("ALTER TABLE muse_proxies ADD COLUMN waitlist_success_count INT NOT NULL DEFAULT 0")
	}
	if _, err := db.Exec("SELECT license_key FROM muse_invite_codes LIMIT 1"); err != nil {
		_, _ = db.Exec("ALTER TABLE muse_invite_codes ADD COLUMN license_key VARCHAR(64) NOT NULL DEFAULT ''")
	}

	// v1.6.0+ columns: one-device lock, iOS keepalive tracking, activation dead streak, daily IP limit
	ensureCol := func(table, col, sqliteDef, mysqlDef string) {
		if _, err := db.Exec(fmt.Sprintf("SELECT %s FROM %s LIMIT 1", col, table)); err == nil {
			return
		}
		def := sqliteDef
		if isMySQL {
			def = mysqlDef
		}
		_, _ = db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, col, def))
	}
	ensureCol("muse_proxies", "activation_dead_streak", "INT NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0")
	ensureCol("muse_proxies", "daily_reg_count", "INT NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0")
	ensureCol("muse_proxies", "daily_reg_date", "VARCHAR(16) NOT NULL DEFAULT ''", "VARCHAR(16) NOT NULL DEFAULT ''")
	ensureCol("muse_proxies", "daily_act_count", "INT NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0")
	ensureCol("muse_proxies", "daily_act_date", "VARCHAR(16) NOT NULL DEFAULT ''", "VARCHAR(16) NOT NULL DEFAULT ''")
	ensureCol("muse_proxies", "last_reg_at", "VARCHAR(32) NOT NULL DEFAULT ''", "VARCHAR(32) NOT NULL DEFAULT ''")
	ensureCol("muse_proxies", "last_act_at", "VARCHAR(32) NOT NULL DEFAULT ''", "VARCHAR(32) NOT NULL DEFAULT ''")
	ensureCol("muse_proxies", "reg_blocked_streak", "INT NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0")

	ensureCol("muse_accounts", "device_info_json", "TEXT", "LONGTEXT")
	ensureCol("muse_accounts", "cookies_exp_json", "TEXT", "LONGTEXT")
	ensureCol("muse_accounts", "keepalive_enabled", "INTEGER NOT NULL DEFAULT 0", "TINYINT(1) NOT NULL DEFAULT 0")
	ensureCol("muse_accounts", "keepalive_count", "INT NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0")
	ensureCol("muse_accounts", "last_keepalive_at", "VARCHAR(32) NOT NULL DEFAULT ''", "VARCHAR(32) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "last_vm_wake_at", "VARCHAR(32) NOT NULL DEFAULT ''", "VARCHAR(32) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "keepalive_status", "VARCHAR(32) NOT NULL DEFAULT ''", "VARCHAR(32) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "keepalive_note", "VARCHAR(512) NOT NULL DEFAULT ''", "VARCHAR(512) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "keepalive_fail_streak", "INT NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0")
	ensureCol("muse_accounts", "register_country", "VARCHAR(16) NOT NULL DEFAULT ''", "VARCHAR(16) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "activation_country", "VARCHAR(16) NOT NULL DEFAULT ''", "VARCHAR(16) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "is_sold", "INTEGER NOT NULL DEFAULT 0", "TINYINT(1) NOT NULL DEFAULT 0")
	ensureCol("muse_accounts", "sold_at", "VARCHAR(32) NOT NULL DEFAULT ''", "VARCHAR(32) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "remark", "VARCHAR(512) NOT NULL DEFAULT ''", "VARCHAR(512) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "peer_connected", "INTEGER NOT NULL DEFAULT 0", "TINYINT(1) NOT NULL DEFAULT 0")
	ensureCol("muse_accounts", "peer_role", "VARCHAR(24) NOT NULL DEFAULT ''", "VARCHAR(24) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "peer_target_account_id", "BIGINT NOT NULL DEFAULT 0", "BIGINT NOT NULL DEFAULT 0")
	ensureCol("muse_accounts", "peer_target_email", "VARCHAR(191) NOT NULL DEFAULT ''", "VARCHAR(191) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "peer_target_name", "VARCHAR(191) NOT NULL DEFAULT ''", "VARCHAR(191) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "peer_target_muse_id", "VARCHAR(64) NOT NULL DEFAULT ''", "VARCHAR(64) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "peer_connected_at", "VARCHAR(32) NOT NULL DEFAULT ''", "VARCHAR(32) NOT NULL DEFAULT ''")
	ensureCol("muse_accounts", "peer_count", "INT NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0")
	ensureCol("muse_accounts", "peer_max_limit", "INT NOT NULL DEFAULT 100", "INT NOT NULL DEFAULT 100")
	ensureCol("muse_accounts", "peer_note", "VARCHAR(255) NOT NULL DEFAULT ''", "VARCHAR(255) NOT NULL DEFAULT ''")

	// Widen narrow VARCHAR columns on existing MySQL tables (device_info_json, cookies_exp_json, register_proxy, activation_proxy)
	if isMySQL {
		for _, col := range []string{"device_info_json", "cookies_exp_json", "register_proxy", "activation_proxy"} {
			var dt string
			if db.QueryRow(`SELECT LOWER(DATA_TYPE) FROM INFORMATION_SCHEMA.COLUMNS
				WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'muse_accounts' AND COLUMN_NAME = ? LIMIT 1`, col).Scan(&dt) == nil {
				if dt == "varchar" || dt == "text" {
					_, _ = db.Exec(fmt.Sprintf("ALTER TABLE muse_accounts MODIFY COLUMN %s LONGTEXT", col))
				}
			}
		}
	}

	// Safe indexes (run after column migrations; ignore already-exists errors on MySQL)
	indexes := []string{
		"CREATE INDEX idx_proxies_tier ON muse_proxies(tier)",
		"CREATE INDEX idx_proxies_tier_id ON muse_proxies(tier, id)",
		"CREATE INDEX idx_proxies_exit_ip ON muse_proxies(exit_ip)",
		"CREATE INDEX idx_proxies_reg_success ON muse_proxies(reg_success_count)",
		"CREATE INDEX idx_accounts_status ON muse_accounts(status)",
		"CREATE INDEX idx_accounts_status_id ON muse_accounts(status, id)",
		"CREATE INDEX idx_accounts_keepalive ON muse_accounts(status, keepalive_enabled)",
		"CREATE INDEX idx_accounts_ka_status ON muse_accounts(keepalive_status)",
		"CREATE INDEX idx_accounts_peer_connected ON muse_accounts(peer_connected)",
		"CREATE INDEX idx_accounts_peer_role ON muse_accounts(peer_role)",
		"CREATE INDEX idx_peer_links_controller ON muse_peer_links(controller_account_id)",
		"CREATE INDEX idx_peer_links_controlled ON muse_peer_links(controlled_account_id)",
		"CREATE INDEX idx_accounts_redeemed ON muse_accounts(redeemed_invite_code)",
		"CREATE INDEX idx_accounts_own_invite ON muse_accounts(own_invite_code)",
		"CREATE INDEX idx_invites_status ON muse_invite_codes(status)",
		"CREATE INDEX idx_invites_owner ON muse_invite_codes(owner_account_id)",
		"CREATE INDEX idx_invite_logs_code_acc ON muse_invite_logs(invite_code_id, redeemed_account_id)",
		"CREATE INDEX idx_license_keys_status ON muse_license_keys(status)",
		"CREATE INDEX idx_license_keys_invite ON muse_license_keys(bound_invite_code)",
		"CREATE INDEX idx_license_key_logs_key ON muse_license_key_logs(license_key_id)",
		"CREATE INDEX idx_license_key_logs_keystr ON muse_license_key_logs(license_key, id)",
		"CREATE INDEX idx_tasks_status ON muse_tasks(status)",
		"CREATE INDEX idx_dealers_status ON muse_dealers(status)",
	}
	for _, idx := range indexes {
		_, _ = db.Exec(idx)
	}
	return nil
}
