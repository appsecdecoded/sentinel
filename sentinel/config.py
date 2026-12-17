from pathlib import Path
import yaml
from pydantic import ValidationError
from sentinel.models import SecurityContext


def load_security_context(config_path: Path | str | None) -> SecurityContext:
    """Load security context from YAML, or return defaults if no path is given."""
    if config_path is None:
        return SecurityContext()

    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Security context config not found at: {path}")

    try:
        with path.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except yaml.YAMLError as e:
        raise ValueError(f"Error parsing YAML config file {path}: {e}") from e

    if data is None:
        return SecurityContext()

    if not isinstance(data, dict):
        raise ValueError(f"YAML content in {path} must be a mapping/dictionary.")

    try:
        return SecurityContext.model_validate(data)
    except ValidationError as e:
        raise ValueError(f"Invalid configuration structure in {path}: {e}") from e
