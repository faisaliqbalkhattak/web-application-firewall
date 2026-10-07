import logging
from pythonjsonlogger import jsonlogger
from pathlib import Path

def get_logger(name: str) -> logging.Logger:
    """Configure and return a JSON logger."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    log_dir = Path("data/logs")
    log_dir.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_dir / "app.log")
    formatter = jsonlogger.JsonFormatter("%(asctime)s %(name)s %(levelname)s %(message)s")
    handler.setFormatter(formatter)
    logger.handlers = [handler]
    return logger