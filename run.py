"""Flask 앱 실행 진입점. localhost에만 바인딩하고 디버그는 끈다(외부 노출 방지)."""
from app import create_app
from db.database import init_db

if __name__ == "__main__":
    init_db()
    app = create_app()
    app.secret_key = "dev-only-not-for-production"  # 세션/flash용, 운영 배포 시 교체 필요
    app.run(host="127.0.0.1", port=5000, debug=False)
