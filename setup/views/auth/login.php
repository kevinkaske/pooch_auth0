<?php use PoochAuth0\Connections; ?>
<h1>Sign in</h1>
<?php if ($view_data['configured']) { ?>
	<?php foreach ($view_data['connections'] as $connection) { ?>
		<p><a href="<?php echo h(basePath()); ?>/auth/start?connection=<?php echo h(rawurlencode($connection)); ?>"><?php echo h(Connections::connectionLabel($connection)); ?></a></p>
	<?php } ?>
<?php } else { ?>
	<p>Sign-in is not configured yet.</p>
<?php } ?>

<?php if ($view_data['dev_login']) { ?>
	<form method="post" action="<?php echo h(basePath()); ?>/auth/dev">
		<?php echo csrfField(); ?>
		<label for="subject">Test identity (development only)</label>
		<input id="subject" name="subject" type="text" placeholder="someone@example.test" required>
		<button type="submit">Sign in</button>
	</form>
<?php } ?>
