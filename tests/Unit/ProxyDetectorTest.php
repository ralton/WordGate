<?php
namespace WordGate\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WordGate\Firewall\ProxyDetector;

final class ProxyDetectorTest extends TestCase {

	public function testDetectsCloudflareAndRecommendsPreset() {
		$server = array(
			'REMOTE_ADDR'           => '173.245.48.10',
			'HTTP_CF_CONNECTING_IP' => '203.0.113.50',
		);
		$diag = ProxyDetector::analyze( $server, 'REMOTE_ADDR', array(), array() );
		$this->assertSame( 'warning', $diag['status'] );
		$this->assertSame( 'cdn_detected', $diag['code'] );
		$this->assertSame( 'cloudflare', $diag['preset'] );
		$this->assertSame( 'HTTP_CF_CONNECTING_IP', $diag['recommended_source'] );
		$this->assertContains( '173.245.48.0/20', $diag['recommended_proxies'] );

		// Once Cloudflare preset is applied, diagnosis is clean.
		$cf = ProxyDetector::presets()['cloudflare'];
		$ok = ProxyDetector::analyze( $server, $cf['header'], $cf['ranges'], array() );
		$this->assertSame( 'ok', $ok['status'] );
	}

	public function testDetectsSinglePrivateIpAcrossRecentEvents() {
		$recent = array_fill( 0, 6, '10.0.0.2' );
		$diag   = ProxyDetector::analyze( array( 'REMOTE_ADDR' => '10.0.0.2' ), 'REMOTE_ADDR', array(), $recent );
		$this->assertSame( 'warning', $diag['status'] );
		$this->assertSame( 'single_private_ip', $diag['code'] );
		$this->assertSame( array( '10.0.0.2' ), $diag['recommended_proxies'] );
	}

	public function testWarnsWhenHeaderSetWithoutTrustedProxies() {
		$diag = ProxyDetector::analyze(
			array( 'REMOTE_ADDR' => '203.0.113.5' ),
			'HTTP_X_FORWARDED_FOR',
			array(),
			array()
		);
		$this->assertSame( 'warning', $diag['status'] );
		$this->assertSame( 'missing_trusted_proxies', $diag['code'] );
	}

	public function testWarnsWhenForwardingHeaderUnused() {
		$diag = ProxyDetector::analyze(
			array( 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.9' ),
			'REMOTE_ADDR',
			array(),
			array()
		);
		$this->assertSame( 'warning', $diag['status'] );
		$this->assertSame( 'forwarding_header_unused', $diag['code'] );
		$this->assertSame( 'HTTP_X_FORWARDED_FOR', $diag['recommended_source'] );
	}
}
