"""Interfaz común que deben cumplir todos los detectores."""

from abc import ABC, abstractmethod

from secretscan.models import Finding


class Detector(ABC):
    """Contrato de un detector de secretos.

    Un detector recibe un texto y devuelve los hallazgos que encuentra
    en él. Así, el escáner puede usar cualquier detector (regex,
    entropía, etc.) sin saber cómo funciona por dentro.
    """

    @abstractmethod
    def detect(self, text: str, file_path: str) -> list[Finding]:
        """Busca secretos en un texto.

        Args:
            text: Contenido a analizar, posiblemente de varias líneas.
            file_path: Ruta del archivo de origen, para informarla en
                cada hallazgo.

        Returns:
            Lista de hallazgos. Está vacía si no se encontró nada.
        """
