<?php
/**
 * WordPress Dashboard widget — Penalis Login Security Summary.
 *
 * Displays a compact 7-day authentication overview (success, failed, blocked)
 * and recent suspicious attempts for Administrators on `/wp-admin/index.php`.
 *
 * @package PenalisLogin\Admin
 */

declare(strict_types=1);

namespace PenalisLogin\Admin;

use PenalisLogin\Database\ActivityRepository;
use PenalisLogin\Database\IpRulesRepository;

/**
 * Class DashboardWidget
 */
final class DashboardWidget {

	/** @var ActivityRepository */
	private ActivityRepository $activityRepo;

	/** @var IpRulesRepository */
	private IpRulesRepository $ipRepo;

	/**
	 * Constructor.
	 *
	 * @param ActivityRepository $activityRepo Activity repository.
	 * @param IpRulesRepository  $ipRepo       IP rules repository.
	 */
	public function __construct(
		ActivityRepository $activityRepo,
		IpRulesRepository $ipRepo
	) {
		$this->activityRepo = $activityRepo;
		$this->ipRepo       = $ipRepo;
	}

	/**
	 * Register WP Dashboard widget and scoped inline styles.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'wp_dashboard_setup', [ $this, 'addWidget' ] );
		add_action( 'admin_enqueue_scripts', [ $this, 'enqueueStyles' ] );
	}

	/**
	 * Add the dashboard widget for Administrators only.
	 *
	 * @return void
	 */
	public function addWidget(): void {
		if ( ! current_user_can( 'manage_options' ) || ! function_exists( 'wp_add_dashboard_widget' ) ) {
			return;
		}

		wp_add_dashboard_widget(
			'penalis_login_security_widget',
			'Penalis Login — Keamanan 7 Hari',
			[ $this, 'render' ]
		);
	}

	/**
	 * Enqueue compact scoped CSS on `/wp-admin/index.php` only.
	 *
	 * @param string $hook Current admin page hook.
	 * @return void
	 */
	public function enqueueStyles( string $hook ): void {
		if ( 'index.php' !== $hook || ! current_user_can( 'manage_options' ) || ! function_exists( 'wp_add_inline_style' ) ) {
			return;
		}

		wp_add_inline_style(
			'dashboard',
			'.pl-dw-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-bottom:14px;}' .
			'.pl-dw-kpi{display:flex;flex-direction:column;gap:2px;padding:10px 10px;border:1px solid #dcdcde;border-radius:6px;background:#f6f7f7;text-decoration:none;color:#1d2327;}' .
			'.pl-dw-kpi:hover{border-color:#7c3aed;background:#faf5ff;color:#1d2327;}' .
			'.pl-dw-kpi--warn{border-color:#f59e0b;background:#fffbeb;}' .
			'.pl-dw-kpi--danger{border-color:#fca5a5;background:#fef2f2;}' .
			'.pl-dw-kpi__label{font-size:11px;font-weight:600;color:#646970;text-transform:uppercase;letter-spacing:.02em;}' .
			'.pl-dw-kpi__val{font-size:19px;font-weight:700;line-height:1.2;color:#1d2327;}' .
			'.pl-dw-kpi--warn .pl-dw-kpi__val{color:#b45309;}' .
			'.pl-dw-kpi--danger .pl-dw-kpi__val{color:#b91c1c;}' .
			'.pl-dw-kpi__sub{font-size:11px;color:#646970;}' .
			'.pl-dw-head{margin:0 0 8px;font-size:12px;font-weight:600;color:#1d2327;}' .
			'.pl-dw-list{margin:0;padding:0;list-style:none;border-top:1px solid #f0f0f1;}' .
			'.pl-dw-item{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 0;border-bottom:1px solid #f0f0f1;font-size:12px;}' .
			'.pl-dw-item:last-child{border-bottom:0;}' .
			'.pl-dw-item__main{min-width:0;display:flex;flex-direction:column;gap:1px;}' .
			'.pl-dw-item__ip{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#1d2327;}' .
			'.pl-dw-item__meta{font-size:11px;color:#646970;}' .
			'.pl-dw-badge{flex-shrink:0;font-size:10.5px;font-weight:600;padding:2px 7px;border-radius:99px;}' .
			'.pl-dw-badge--failed{background:#fef3c7;color:#92400e;}' .
			'.pl-dw-badge--blocked{background:#fee2e2;color:#991b1b;}' .
			'.pl-dw-empty{margin:6px 0 0;padding:10px 12px;border-radius:6px;background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;font-size:12.5px;}' .
			'.pl-dw-foot{display:flex;flex-wrap:wrap;gap:12px;margin-top:12px;padding-top:10px;border-top:1px solid #f0f0f1;font-size:12px;}' .
			'.pl-dw-foot a{text-decoration:none;font-weight:500;}'
		);
	}

	/**
	 * Render the security overview widget.
	 *
	 * @return void
	 */
	public function render(): void {
		$summary      = $this->activityRepo->getSummarySince( 7 );
		$alerts       = $this->activityRepo->getRecentAlerts( 4 );
		$blocked_ips  = count( $this->ipRepo->getIpList( IpRulesRepository::TYPE_BLOCK ) );
		$base_url     = admin_url( 'options-general.php?page=' . SettingsPage::PAGE_SLUG );
		$activity_url = add_query_arg( 'tab', 'activity', $base_url );
		$protect_url  = add_query_arg( 'tab', 'protection', $base_url );
		?>
		<div class="pl-dw-grid">
			<a href="<?php echo esc_url( $activity_url ); ?>" class="pl-dw-kpi">
				<span class="pl-dw-kpi__label">Sukses</span>
				<span class="pl-dw-kpi__val"><?php echo esc_html( number_format_i18n( $summary['login_success'] ) ); ?></span>
			</a>

			<a href="<?php echo esc_url( $activity_url ); ?>" class="pl-dw-kpi <?php echo $summary['login_failed'] > 0 ? 'pl-dw-kpi--warn' : ''; ?>">
				<span class="pl-dw-kpi__label">Gagal</span>
				<span class="pl-dw-kpi__val"><?php echo esc_html( number_format_i18n( $summary['login_failed'] ) ); ?></span>
			</a>

			<a href="<?php echo esc_url( $protect_url ); ?>" class="pl-dw-kpi <?php echo $summary['blocked'] > 0 ? 'pl-dw-kpi--danger' : ''; ?>">
				<span class="pl-dw-kpi__label">Diblokir</span>
				<span class="pl-dw-kpi__val"><?php echo esc_html( number_format_i18n( $summary['blocked'] ) ); ?></span>
				<?php if ( $blocked_ips > 0 ) : ?>
					<span class="pl-dw-kpi__sub"><?php echo esc_html( number_format_i18n( $blocked_ips ) ); ?> IP di blocklist</span>
				<?php endif; ?>
			</a>
		</div>

		<p class="pl-dw-head">Percobaan Gagal / Diblokir Terbaru</p>

		<?php if ( empty( $alerts ) ) : ?>
			<p class="pl-dw-empty">Tidak ada percobaan gagal atau blokir yang tercatat.</p>
		<?php else : ?>
			<ul class="pl-dw-list">
				<?php foreach ( $alerts as $row ) : ?>
					<?php
					$type      = (string) ( $row->event_type ?? '' );
					$username  = trim( (string) ( $row->username ?? '' ) );
					$ip        = (string) ( $row->ip_address ?? '-' );
					$occurred  = (string) ( $row->occurred_at ?? '' );
					$ts        = '' !== $occurred ? strtotime( $occurred . ' UTC' ) : false;
					$time_text = false !== $ts ? wp_date( 'j M H:i', $ts ) : $occurred;
					$is_block  = ActivityRepository::EVENT_LOGIN_BLOCKED === $type || ActivityRepository::EVENT_IP_BLOCKED === $type;
					$badge_txt = ActivityRepository::EVENT_IP_BLOCKED === $type
						? 'IP Diblokir'
						: ( ActivityRepository::EVENT_LOGIN_BLOCKED === $type ? 'Rate Limit' : 'Gagal' );
					?>
					<li class="pl-dw-item">
						<div class="pl-dw-item__main">
							<span class="pl-dw-item__ip">
								<?php echo esc_html( $ip ); ?>
								<?php if ( '' !== $username ) : ?>
									&middot; <?php echo esc_html( $username ); ?>
								<?php endif; ?>
							</span>
							<span class="pl-dw-item__meta"><?php echo esc_html( $time_text ); ?></span>
						</div>
						<span class="pl-dw-badge <?php echo $is_block ? 'pl-dw-badge--blocked' : 'pl-dw-badge--failed'; ?>">
							<?php echo esc_html( $badge_txt ); ?>
						</span>
					</li>
				<?php endforeach; ?>
			</ul>
		<?php endif; ?>

		<div class="pl-dw-foot">
			<a href="<?php echo esc_url( $activity_url ); ?>">Log Aktivitas</a>
			<a href="<?php echo esc_url( $protect_url ); ?>">Proteksi &amp; IP</a>
			<a href="<?php echo esc_url( $base_url ); ?>">Pengaturan &rarr;</a>
		</div>
		<?php
	}
}
