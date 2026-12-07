from abc import ABC, abstractmethod
from typing import Any, Dict
import logging


class BaseModule(ABC):
    """Abstract base class that all ReconKit modules must inherit from."""

    name: str = "base"
    description: str = "Base reconnaissance module"
    category: str = "general"

    def __init__(self, config: Dict[str, Any], logger: logging.Logger) -> None:
        self.config = config
        self.logger = logger

    @abstractmethod
    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Execute the reconnaissance task against `target`.

        Args:
            target: Root domain (e.g., 'example.com').
            context: Shared scan state/results collected by earlier modules.

        Returns:
            A dictionary structured to merge into the unified results schema.
        """
        raise NotImplementedError
