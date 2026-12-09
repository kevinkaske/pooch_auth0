<?php
// Copy to controllers/auth_controller.php and adjust auth0CreateUser() to your users table.
class AuthController extends ApplicationController{
	use PoochAuth0\Auth0Actions;

	// Pooch answers anything but POST with 405 before these run.
	public $post_only_actions = array('link', 'confirm', 'separate', 'logout', 'dev');

	protected function auth0CreateUser(array $claims): int {
		return (int) $this->db->insert('users', array(
			'name' => isset($claims['name']) ? mb_substr((string) $claims['name'], 0, 190) : null,
			'email' => isset($claims['email']) ? $claims['email'] : null, // contact only
			'created_at' => gmdate('Y-m-d H:i:s'),
		));
	}
}
