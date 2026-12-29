<?php
namespace WordGate\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WordGate\Hardening\Hardening;

final class HardeningTest extends TestCase {

	public function testShouldBlockAdminGrant() {
		// Exploit-style registration / promotion to admin by non-admin -> blocked.
		$this->assertTrue( Hardening::shouldBlockAdminGrant( true, false, false ) );
		// Legit admin with promote_users -> allowed.
		$this->assertFalse( Hardening::shouldBlockAdminGrant( true, true, false ) );
		// WP-CLI -> allowed.
		$this->assertFalse( Hardening::shouldBlockAdminGrant( true, false, true ) );
		// Non-admin role -> allowed.
		$this->assertFalse( Hardening::shouldBlockAdminGrant( false, false, false ) );
	}

	public function testApplicationPasswordPolicy() {
		$this->assertTrue( Hardening::isAppPasswordAllowed( 'off', false ) );
		$this->assertTrue( Hardening::isAppPasswordAllowed( 'off', true ) );
		$this->assertFalse( Hardening::isAppPasswordAllowed( 'non_admins', false ) );
		$this->assertTrue( Hardening::isAppPasswordAllowed( 'non_admins', true ) );
		$this->assertFalse( Hardening::isAppPasswordAllowed( 'all', false ) );
		$this->assertFalse( Hardening::isAppPasswordAllowed( 'all', true ) );
	}
}
