<?php
/**
 * Activity log repository.
 *
 * Provides read and write access to the login activity log table.
 * All database interaction for activity records is centralised here.
 *
 * @package PenalisLogin\Database
 */

declare(strict_types=1);

namespace PenalisLogin\Database;

/**
 * Class ActivityRepository
 *
 * Handles inserting and querying login activity records.
 */
final class ActivityRepository {

	// -------------------------------------------------------------------------
	// Event type constants
	// -------------------------------------------------------------------------

	/** A successful login. */
	public const EVENT_LOGIN_SUCCESS = 'login_success';

	/** A failed login attempt. */
	public const EVENT_LOGIN_FAILED = 'login_failed';

	/** A login blocked by the rate limiter. */
	public const EVENT_LOGIN_BLOCKED = 'login_blocked';

	/** A login blocked by the IP blocklist. */
	public const EVENT_IP_BLOCKED = 'ip_blocked';

	// -------------------------------------------------------------------------
	// Write
	// -------------------------------------------------------------------------

	/**
	 * Inserts a new activity record.
	 *
	 * @param  string $event_type  One of the EVENT_* constants.
	 * @param  string $username    The username that was used (may be empty).
	 * @param  string $ip_address  The visitor's IP address.
	 * @param  string $user_agent  The visitor's User-Agent string.
	 * @param  string $http_method The HTTP method (GET, POST, etc.).
	 * @param  string $referrer    The HTTP Referer header value (empty = direct).
	 * @param  string $login_source Server-side authentication entry point.
	 * @param  string $failure_reason Recognized failure reason, when available.
	 * @return void
	 */
	public function insert(
		string $event_type,
		string $username,
		string $ip_address,
		string $user_agent,
		string $http_method = '',
		string $referrer = '',
		string $login_source = 'unknown',
		string $failure_reason = ''
	): void {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			Schema::activityTable(),
			[
				'login_source' => $login_source,
				'failure_reason' => $failure_reason,
				'event_type'  => substr( $event_type, 0, 20 ),
				'username'    => substr( $username, 0, 60 ),
				'ip_address'  => substr( $ip_address, 0, 45 ),
				'http_method' => substr( strtoupper( $http_method ), 0, 10 ),
				'referrer'    => substr( $referrer, 0, 255 ),
				'user_agent'  => substr( $user_agent, 0, 255 ),
				'occurred_at' => current_time( 'mysql', true ),
			],
			[ '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
		);
	}

	// -------------------------------------------------------------------------
	// Read
	// -------------------------------------------------------------------------

	/**
	 * Returns a paginated list of activity records, newest first.
	 *
	 * @param  int $per_page Number of records per page.
	 * @param  int $page     1-based page number.
	 * @return array<int, object> Array of row objects.
	 */
	public function getPaginated( int $per_page = 50, int $page = 1, array $events = [], string $source = '' ): array {
		global $wpdb;

		$offset = ( max( 1, $page ) - 1 ) * $per_page;
		$table  = Schema::activityTable();

		$conditions = [];
		$params = [];
		if ( '' !== $source ) {
			$conditions[] = 'login_source = %s';
			$params[] = $source;
		}
		if ( $events ) {
			$conditions[] = 'event_type IN (' . implode( ', ', array_fill( 0, count( $events ), '%s' ) ) . ')';
			$params = array_merge( $params, $events );
		}
		$where = $conditions ? ' WHERE ' . implode( ' AND ', $conditions ) : '';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$results = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT occurred_at, username, event_type, failure_reason, login_source, ip_address FROM {$table}{$where} ORDER BY occurred_at DESC, id DESC LIMIT %d OFFSET %d",
				array_merge( $params, [ $per_page, $offset ] )
			)
		);

		return is_array( $results ) ? $results : [];
	}

	/** Return event totals for the selected source, including every page. */
	public function getEventCounts( string $source ): array {
		global $wpdb;

		$table = Schema::activityTable();
		$where = '' === $source ? '' : $wpdb->prepare( ' WHERE login_source = %s', $source );
		$rows = $wpdb->get_results( "SELECT event_type, COUNT(*) AS total FROM {$table}{$where} GROUP BY event_type" );
		return array_map( 'intval', wp_list_pluck( $rows, 'total', 'event_type' ) );
	}

	/**
	 * Returns the total number of activity records.
	 *
	 * @return int
	 */
	public function getTotal(): int {
		global $wpdb;

		$table = Schema::activityTable();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$count = $wpdb->get_var(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			"SELECT COUNT(*) FROM {$table}"
		);

		return (int) $count;
	}

	/**
	 * Returns grouped event counts over the last N days.
	 *
	 * @param  int $days Number of days to look back.
	 * @return array{login_success:int,login_failed:int,blocked:int}
	 */
	public function getSummarySince( int $days = 7 ): array {
		global $wpdb;

		$table = Schema::activityTable();
		$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, $days ) * DAY_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT event_type, COUNT(*) AS cnt FROM {$table} WHERE occurred_at >= %s GROUP BY event_type",
				$since
			),
			ARRAY_A
		);

		$counts = [
			'login_success' => 0,
			'login_failed'  => 0,
			'blocked'       => 0,
		];

		foreach ( is_array( $rows ) ? $rows : [] as $row ) {
			$type = (string) ( $row['event_type'] ?? '' );
			$cnt  = (int) ( $row['cnt'] ?? 0 );
			if ( self::EVENT_LOGIN_SUCCESS === $type ) {
				$counts['login_success'] += $cnt;
			} elseif ( self::EVENT_LOGIN_FAILED === $type ) {
				$counts['login_failed'] += $cnt;
			} elseif ( self::EVENT_LOGIN_BLOCKED === $type || self::EVENT_IP_BLOCKED === $type ) {
				$counts['blocked'] += $cnt;
			}
		}

		return $counts;
	}

	/**
	 * Returns the most recent failed or blocked login events.
	 *
	 * @param  int $limit Max rows to return.
	 * @return array<int, object>
	 */
	public function getRecentAlerts( int $limit = 4 ): array {
		global $wpdb;

		$table = Schema::activityTable();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT * FROM {$table}
				 WHERE event_type IN (%s, %s, %s)
				 ORDER BY occurred_at DESC
				 LIMIT %d",
				self::EVENT_LOGIN_FAILED,
				self::EVENT_LOGIN_BLOCKED,
				self::EVENT_IP_BLOCKED,
				max( 1, $limit )
			)
		);

		return is_array( $rows ) ? $rows : [];
	}

	/**
	 * Returns the number of failed login attempts from a given IP address
	 * within the last N seconds.
	 *
	 * Used by the rate limiter to decide whether to block a request.
	 *
	 * @param  string $ip_address  The IP address to check.
	 * @param  int    $window_secs Look-back window in seconds.
	 * @return int
	 */
	public function countRecentFailures( string $ip_address, int $window_secs ): int {
		global $wpdb;

		$table = Schema::activityTable();
		$since = gmdate( 'Y-m-d H:i:s', time() - $window_secs );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$count = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$table}
				 WHERE ip_address = %s
				   AND event_type = %s
				   AND occurred_at >= %s",
				$ip_address,
				self::EVENT_LOGIN_FAILED,
				$since
			)
		);

		return (int) $count;
	}

	/**
	 * Returns the number of failed login attempts for a given username
	 * within the last N seconds.
	 *
	 * @param  string $username    The username to check.
	 * @param  int    $window_secs Look-back window in seconds.
	 * @return int
	 */
	public function countRecentFailuresByUsername( string $username, int $window_secs ): int {
		global $wpdb;

		$table = Schema::activityTable();
		$since = gmdate( 'Y-m-d H:i:s', time() - $window_secs );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$count = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$table}
				 WHERE username = %s
				   AND event_type = %s
				   AND occurred_at >= %s",
				$username,
				self::EVENT_LOGIN_FAILED,
				$since
			)
		);

		return (int) $count;
	}

	// -------------------------------------------------------------------------
	// Maintenance
	// -------------------------------------------------------------------------

	/**
	 * Deletes activity records older than the given number of days.
	 *
	 * @param  int $days Records older than this many days will be deleted.
	 * @return int       Number of rows deleted.
	 */
	public function pruneOlderThan( int $days ): int {
		global $wpdb;

		$table  = Schema::activityTable();
		$cutoff = gmdate( 'Y-m-d H:i:s', strtotime( "-{$days} days" ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$deleted = $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"DELETE FROM {$table} WHERE occurred_at < %s",
				$cutoff
			)
		);

		return (int) $deleted;
	}

	/**
	 * Deletes all activity records.
	 *
	 * @return void
	 */
	public function truncate(): void {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query( 'TRUNCATE TABLE ' . esc_sql( Schema::activityTable() ) );
	}
}
