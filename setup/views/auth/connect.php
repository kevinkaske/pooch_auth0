<?php use PoochAuth0\Connections; use PoochAuth0\StartLinks; ?>
<h1>You already have an account</h1>
<p>An account using <?php echo h($view_data['email']); ?> already exists. Sign in the way you did before to connect your <?php echo h(Connections::providerLabel($view_data['provider'])); ?> sign-in to it. After that, either one opens the same account.</p>
<?php foreach ($view_data['connections'] as $connection) { ?>
	<p><a href="<?php echo h(StartLinks::confirm($connection)); ?>"><?php echo h(Connections::connectionLabel($connection)); ?></a></p>
<?php } ?>
<?php if ($view_data['allow_separate']) { ?>
	<form method="post" action="<?php echo h(basePath()); ?>/auth/separate">
		<?php echo csrfField(); ?>
		<button type="submit">Create a separate account instead</button>
	</form>
<?php } ?>
