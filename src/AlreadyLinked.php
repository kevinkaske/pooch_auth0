<?php
declare(strict_types=1);

namespace PoochAuth0;

use RuntimeException;

/** The identity being linked already belongs to a different user. */
final class AlreadyLinked extends RuntimeException
{
}
