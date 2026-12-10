<?php use PoochAuth0\Connections; ?>
<h1>You already have an account</h1>
<p>An account using <?php echo h($view_data['email']); ?> already exists. Sign in the way you did before to connect your <?php echo h(Connections::providerLabel($view_data['provider'])); ?> sign-in to it. After that, either one opens the same account.</p>
<?php foreach ($view_data['connections'] as $connection) { ?>
	<form method="post" action="<?php echo h(basePath()); ?>/auth/confirm">
		<?php echo csrfField(); ?>
		<input type="hidden" name="connection" value="<?php echo h($connection); ?>">
		<button type="submit"><?php echo h(Connections::connectionLabel($connection)); ?></button>
	</form>
<?php } ?>
<?php if ($view_data['allow_separate']) { ?>
	<form method="post" action="<?php echo h(basePath()); ?>/auth/separate">
		<?php echo csrfField(); ?>
		<button type="submit">Create a separate account instead</button>
	</form>
<?php } ?>
