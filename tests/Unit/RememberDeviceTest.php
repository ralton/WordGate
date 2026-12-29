<?php
namespace WordGate\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WordGate\Login\TwoFactor;

final class RememberDeviceTest extends TestCase {

	public function testValidDeviceTokenVerifies() {
		$secret = 'server-secret-value';
		$now    = 1700000000;
		$token  = TwoFactor::makeDeviceToken( 42, '$P$BhashOne', 0, $now + 86400, $secret );

		$this->assertTrue( TwoFactor::verifyDeviceToken( $token, 42, '$P$BhashOne', 0, $secret, $now ) );
	}

	public function testPasswordChangeInvalidatesRememberedDevice() {
		$secret = 'server-secret-value';
		$now    = 1700000000;
		$token  = TwoFactor::makeDeviceToken( 42, '$P$BhashOne', 0, $now + 86400, $secret );

		$this->assertFalse( TwoFactor::verifyDeviceToken( $token, 42, '$P$BhashTwo', 0, $secret, $now ) );
	}

	public function testEpochBumpRevokesAllDevices() {
		$secret = 'server-secret-value';
		$now    = 1700000000;
		$token  = TwoFactor::makeDeviceToken( 42, '$P$BhashOne', 0, $now + 86400, $secret );

		$this->assertFalse( TwoFactor::verifyDeviceToken( $token, 42, '$P$BhashOne', 1, $secret, $now ) );
	}

	public function testExpiredWrongUserOrForgedTokenRejected() {
		$secret = 'server-secret-value';
		$now    = 1700000000;
		$token  = TwoFactor::makeDeviceToken( 42, '$P$BhashOne', 0, $now - 1, $secret );

		$this->assertFalse( TwoFactor::verifyDeviceToken( $token, 42, '$P$BhashOne', 0, $secret, $now ) );
		$this->assertFalse( TwoFactor::verifyDeviceToken( $token, 99, '$P$BhashOne', 0, $secret, $now - 10 ) );
		$this->assertFalse( TwoFactor::verifyDeviceToken( '42|0|9999999999|forged', 42, '$P$BhashOne', 0, $secret, $now ) );
		$this->assertFalse( TwoFactor::verifyDeviceToken( $token, 42, '$P$BhashOne', 0, 'other-secret', $now - 10 ) );
	}
}
