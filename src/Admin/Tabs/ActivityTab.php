<?php
/**
 * Activity Log tab.
 *
 * Read-only view of all login activity records. No settings to save here —
 * this tab only displays data from the activity log table.
 *
 * @package PenalisLogin\Admin\Tabs
 */

declare(strict_types=1);

namespace PenalisLogin\Admin\Tabs;

use PenalisLogin\Database\ActivityRepository;
use PenalisLogin\Helpers;

/**
 * Class ActivityTab
 *
 * Renders the Activity Log tab content.
 */
final class ActivityTab {

	/** Number of records to show per page. */
	private const PER_PAGE = 50;

	/**
	 * @param ActivityRepository $repository Activity log repository.
	 * @param Helpers            $helpers    Shared helper utilities (for retention setting).
	 */
	public function __construct(
		private readonly ActivityRepository $repository,
		private readonly Helpers $helpers
	) {}

	// -------------------------------------------------------------------------
	// Render
	// -------------------------------------------------------------------------

	/**
	 * Renders the full activity log tab content.
	 *
	 * @return void
	 */
	/**
	 * Renders the activity header: heading, record count, and Clear Log button.
	 *
	 * The Clear Log button is a standalone <form> — call this method OUTSIDE
	 * the settings <form> to avoid nested forms.
	 *
	 * @return void
	 */
	public function renderHeader(): void {
		$total = $this->repository->getTotal();
		?>
		<h2><?php esc_html_e( 'Activity Records', 'penalis-login' ); ?></h2>
		<div class="penalis-activity-header">
			<p class="description">
				<?php
				printf(
					/* translators: %d: total number of records */
					esc_html__( 'Showing login activity. %d total records.', 'penalis-login' ),
					$total
				);
				?>
			</p>
			<?php $this->renderClearLogForm(); ?>
		</div>
		<?php
	}

	/**
	 * Renders the activity log table and pagination only.
	 *
	 * Includes a standalone GET form and must render outside the settings form.
	 *
	 * @return void
	 */
	public function render(): void {
		$groups = [
			'all'     => [],
			'failed'  => [ ActivityRepository::EVENT_LOGIN_FAILED ],
			'success' => [ ActivityRepository::EVENT_LOGIN_SUCCESS ],
			'blocked' => [ ActivityRepository::EVENT_LOGIN_BLOCKED, ActivityRepository::EVENT_IP_BLOCKED ],
		];
		$labels = [
			'all' => __( 'All', 'penalis-login' ), 'failed' => __( 'Failed', 'penalis-login' ),
			'success' => __( 'Successful', 'penalis-login' ), 'blocked' => __( 'Blocked', 'penalis-login' ),
		];
		$failure_reasons = [
			'staff_access_required' => __( 'WordPress admin access required', 'penalis-login' ),
			'invalid_credentials'   => __( 'Invalid credentials', 'penalis-login' ),
		];
		$sources = [
			'' => __( 'All sources', 'penalis-login' ),
			'dashboard' => __( 'Penalis Dashboard', 'penalis-login' ),
			'wordpress' => __( 'WordPress Login', 'penalis-login' ),
			'unknown' => __( 'Unknown', 'penalis-login' ),
		];
		$result = sanitize_key( wp_unslash( $_GET['result'] ?? '' ) );
		$source = sanitize_key( wp_unslash( $_GET['source'] ?? '' ) );
		$result = isset( $groups[ $result ] ) ? $result : 'all';
		$source = isset( $sources[ $source ] ) ? $source : '';
		$counts = $this->repository->getEventCounts( $source );
		$totals = [];
		foreach ( $groups as $key => $events ) {
			$totals[ $key ] = $events ? array_sum( array_intersect_key( $counts, array_flip( $events ) ) ) : array_sum( $counts );
		}

		$total = $totals[ $result ];
		$total_pages = (int) ceil( $total / self::PER_PAGE );
		$current_page = max( 1, min( (int) ( $_GET['paged'] ?? 1 ), $total_pages ) );
		$records = $this->repository->getPaginated( self::PER_PAGE, $current_page, $groups[ $result ], $source );
		$base_url = add_query_arg(
			[ 'page' => 'penalis-login-settings', 'tab' => 'activity', 'source' => $source ],
			admin_url( 'options-general.php' )
		);
		?>
		<div class="penalis-activity-filters">
			<nav aria-label="<?php esc_attr_e( 'Filter by login result', 'penalis-login' ); ?>">
				<ul class="subsubsub">
					<?php foreach ( $labels as $key => $label ) : ?>
						<li><a href="<?php echo esc_url( add_query_arg( 'result', $key, $base_url ) ); ?>"
							<?php if ( $result === $key ) : ?>class="current" aria-current="page"<?php endif; ?>>
							<?php echo esc_html( $label ); ?> <span class="count">(<?php echo esc_html( number_format_i18n( $totals[ $key ] ) ); ?>)</span></a></li>
					<?php endforeach; ?>
				</ul>
			</nav>
			<form method="get" action="<?php echo esc_url( admin_url( 'options-general.php' ) ); ?>">
				<input type="hidden" name="page" value="penalis-login-settings" />
				<input type="hidden" name="tab" value="activity" />
				<input type="hidden" name="result" value="<?php echo esc_attr( $result ); ?>" />
				<label for="penalis-login-source"><?php esc_html_e( 'Login source', 'penalis-login' ); ?></label>
				<select id="penalis-login-source" name="source">
					<?php foreach ( $sources as $key => $label ) : ?>
						<option value="<?php echo esc_attr( $key ); ?>" <?php selected( $source, $key ); ?>><?php echo esc_html( $label ); ?></option>
					<?php endforeach; ?>
				</select>
				<button type="submit" class="button"><?php esc_html_e( 'Filter', 'penalis-login' ); ?></button>
			</form>
		</div>
		<?php if ( empty( $records ) ) : ?>
			<p class="penalis-activity-empty"><?php esc_html_e( 'No activity records match this view.', 'penalis-login' ); ?></p>
		<?php else : ?>
			<table class="widefat striped penalis-activity-table">
				<thead><tr>
					<th scope="col"><?php esc_html_e( 'Date / Time', 'penalis-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Account', 'penalis-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Result', 'penalis-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Reason', 'penalis-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Login source', 'penalis-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'IP Address', 'penalis-login' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $records as $record ) : ?>
					<tr>
						<td class="penalis-activity-date"><?php echo esc_html( $this->formatDate( $record->occurred_at ) ); ?></td>
						<td><?php echo '' !== $record->username ? esc_html( $record->username ) : '—'; ?></td>
						<td>
							<span class="penalis-event-badge penalis-event-badge-<?php echo esc_attr( $record->event_type ); ?>"><?php echo esc_html( $this->getEventLabel( $record->event_type ) ); ?></span>
						</td>
						<td>
							<?php if ( isset( $failure_reasons[ $record->failure_reason ] ) ) : ?>
								<?php echo esc_html( $failure_reasons[ $record->failure_reason ] ); ?>
							<?php else : ?>
								<span class="penalis-muted">—</span>
							<?php endif; ?>
						</td>
						<td><?php echo esc_html( $sources[ $record->login_source ] ?? $sources['unknown'] ); ?></td>
						<td><code><?php echo esc_html( $record->ip_address ); ?></code></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>

			<?php if ( $total_pages > 1 ) : ?>
				<div class="penalis-pagination tablenav bottom">
					<div class="tablenav-pages">
						<span class="displaying-num">
							<?php
							printf(
								/* translators: %s: total number of records */
								esc_html( _n( '%s item', '%s items', $total, 'penalis-login' ) ),
								esc_html( number_format_i18n( $total ) )
							);
							?>
						</span>
						<span class="pagination-links">
							<?php
							$base_url = add_query_arg( 'result', $result, $base_url );

							echo wp_kses_post(
								paginate_links(
									[
										'base'      => $base_url . '%_%',
										'format'    => '&paged=%#%',
										'current'   => $current_page,
										'total'     => $total_pages,
										'prev_text' => '&lsaquo;',
										'next_text' => '&rsaquo;',
									]
								)
							);
							?>
						</span>
					</div>
				</div>
			<?php endif; ?>
		<?php endif; ?>
		<?php
	}

	// -------------------------------------------------------------------------
	// Clear Log form (standalone — must be outside the settings <form>)
	// -------------------------------------------------------------------------

	/**
	 * Renders the Clear Log button as a standalone form.
	 *
	 * Called by SettingsPage OUTSIDE the settings <form> to avoid nested forms.
	 * HTML does not allow nested forms — browsers would merge all fields into
	 * the outer form, causing the Save Settings button to submit the wrong action.
	 *
	 * @return void
	 */
	public function renderClearLogForm(): void {
		$total = $this->repository->getTotal();

		if ( $total <= 0 ) {
			return;
		}
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
			<?php wp_nonce_field( 'penalis_clear_activity_log', 'penalis_activity_nonce' ); ?>
			<input type="hidden" name="action" value="penalis_clear_activity_log" />
			<button
				type="submit"
				class="button button-secondary penalis-btn-danger"
				onclick="return confirm('<?php echo esc_js( __( 'Clear all activity log records? This cannot be undone.', 'penalis-login' ) ); ?>')"
			>
				<?php esc_html_e( 'Clear All Activity Records', 'penalis-login' ); ?>
			</button>
		</form>
		<?php
	}

	// -------------------------------------------------------------------------
	// Retention settings (rendered below the log table)
	// -------------------------------------------------------------------------
	/**
	 * Renders the Log Settings section with the retention field.
	 *
	 * Called by SettingsPage inside the settings <form>, after render().
	 * Keeping it separate from render() makes the form boundary explicit.
	 *
	 * @return void
	 */
	public function renderRetentionSettings(): void {
		$retention_days = $this->helpers->getLogRetentionDays();
		?>
		<hr class="penalis-section-divider" />
		<h2><?php esc_html_e( 'Log Settings', 'penalis-login' ); ?></h2>
		<table class="form-table" role="presentation"><tbody>
			<tr>
				<th scope="row">
					<label for="penalis_log_retention_days"><?php esc_html_e( 'Log Retention', 'penalis-login' ); ?></label>
				</th>
				<td>
					<input
						type="number"
						id="penalis_log_retention_days"
						name="<?php echo esc_attr( Helpers::OPTION_KEY ); ?>[log_retention_days]"
						value="<?php echo esc_attr( (string) $retention_days ); ?>"
						min="0"
						max="3650"
						class="small-text"
					/>
					<span class="description"><?php esc_html_e( 'days', 'penalis-login' ); ?></span>
					<p class="description">
						<?php esc_html_e( 'Automatically delete activity log records older than this many days. Set to 0 to keep records forever.', 'penalis-login' ); ?>
					</p>
					<p class="description" style="color:#646970;">
						<?php
						if ( 0 === $retention_days ) {
							esc_html_e( 'Auto-pruning is disabled. Records will be kept indefinitely.', 'penalis-login' );
						} else {
							printf(
								/* translators: %d: number of days */
								esc_html__( 'Records older than %d day(s) will be deleted automatically once per day.', 'penalis-login' ),
								$retention_days
							);
						}
						?>
					</p>
				</td>
			</tr>
		</tbody></table>
		<?php
	}

	// -------------------------------------------------------------------------
	// Private helpers
	// -------------------------------------------------------------------------
	/**
	 * Formats a UTC datetime string for display in the site's local timezone.
	 *
	 * @param  string $utc_datetime UTC datetime string (Y-m-d H:i:s).
	 * @return string
	 */
	private function formatDate( string $utc_datetime ): string {
		$timestamp = strtotime( $utc_datetime );

		if ( false === $timestamp ) {
			return $utc_datetime;
		}

		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $timestamp );
	}

	/**
	 * Returns a human-readable label for an event type.
	 *
	 * @param  string $event_type The event_type value from the database.
	 * @return string
	 */
	private function getEventLabel( string $event_type ): string {
		return match ( $event_type ) {
			ActivityRepository::EVENT_LOGIN_SUCCESS => __( 'Login Success', 'penalis-login' ),
			ActivityRepository::EVENT_LOGIN_FAILED  => __( 'Login Failed', 'penalis-login' ),
			ActivityRepository::EVENT_LOGIN_BLOCKED => __( 'Blocked (Rate Limit)', 'penalis-login' ),
			ActivityRepository::EVENT_IP_BLOCKED    => __( 'Blocked (IP Rule)', 'penalis-login' ),
			default                                 => ucwords( str_replace( '_', ' ', $event_type ) ),
		};
	}

}
