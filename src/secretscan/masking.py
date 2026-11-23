"""Enmascarado de secretos para no guardarlos ni mostrarlos completos."""

MASK_CHAR = "*"
MASK_LENGTH = 8
MIN_LENGTH_TO_REVEAL = 16
REVEALED_CHARS = 4


def mask_secret(value: str) -> str:
    """Devuelve una versión enmascarada de un secreto.

    Los valores más cortos que ``MIN_LENGTH_TO_REVEAL`` se enmascaran
    por completo. Los más largos conservan los primeros y los últimos
    ``REVEALED_CHARS`` caracteres, con una máscara de largo fijo en el
    medio para no revelar el largo original.

    Args:
        value: El valor secreto a enmascarar.

    Returns:
        El texto enmascarado. Nunca contiene el valor original completo.

    Examples:
        >>> mask_secret("AKIAIOSFODNN7EXAMPLE")
        'AKIA********MPLE'
        >>> mask_secret("short")
        '********'
    """
    if len(value) < MIN_LENGTH_TO_REVEAL:
        return MASK_CHAR * MASK_LENGTH
    return (
        value[:REVEALED_CHARS]
        + MASK_CHAR * MASK_LENGTH
        + value[-REVEALED_CHARS:]
    )
