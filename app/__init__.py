"""Flask 애플리케이션 팩토리. localhost에만 바인딩하고 디버그 모드를 외부에 노출하지 않는다."""
import json
from pathlib import Path

from flask import Flask

ROOT = Path(__file__).resolve().parent.parent


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SERVER_ITEMS"] = load_json(ROOT / "data" / "definitions" / "server_items.json")["items"]
    app.config["WEB_ITEMS"] = load_json(ROOT / "data" / "definitions" / "web_items.json")["items"]

    from app.routes import bp as main_bp
    app.register_blueprint(main_bp)

    return app
