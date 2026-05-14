from __future__ import annotations
import logging

from flask import Flask
from flask_cors import CORS

from .api.routes import triage_bp
from .config import Config, load_config
from . import yara_engine, attack_bundle

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


def create_app(config: Config | None = None) -> Flask:
    cfg = config or load_config()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = cfg.upload_max_bytes
    CORS(app, origins=["http://localhost:5173", "http://localhost:3000"])
    yara_engine.get_rules(cfg.yara_rules_dir)
    logger.info("YARA rules compiled")
    attack_bundle.get_attack_src(cfg.attack_bundle_path)
    logger.info("ATT&CK bundle loaded")
    app.register_blueprint(triage_bp)
    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=5000, debug=False, threaded=True)
