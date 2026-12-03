from pathlib import Path
import re

from backend.app import create_app
from backend.tests.auth_helper import authenticate_test_client


def test_flask_serves_production_dist_and_spa_routes(tmp_path: Path):
    project_root = Path(__file__).resolve().parent.parent.parent
    dist_index = project_root / "dist" / "index.html"
    assert dist_index.is_file(), "dist/index.html must exist (run `npm run build`)"

    app = create_app(
        sandbox_root=tmp_path / "sandbox",
        db_path=tmp_path / "data" / "forensics.db",
    )
    client = app.test_client()

    # Root serves built React index.html
    root_resp = client.get("/")
    assert root_resp.status_code == 200
    html = root_resp.data.decode("utf-8")
    assert "STRIVE Secure Forensics" in html

    # Verify built JS and CSS assets referenced by index.html serve 200 OK
    asset_urls = re.findall(r'(?:src|href)="(/assets/[^"]+)"', html)
    assert len(asset_urls) >= 2
    for asset_url in asset_urls:
        a_resp = client.get(asset_url)
        assert a_resp.status_code == 200
        assert len(a_resp.data) > 0

    # SPA direct navigation / browser refresh routes serve index.html
    for spa_route in ["/cases", "/audit", "/fixtures", "/erasure", "/recovery", "/reports"]:
        r = client.get(spa_route)
        assert r.status_code == 200
        assert "STRIVE Secure Forensics" in r.data.decode("utf-8")

    # Unauthenticated unknown API route fails closed (401); authenticated returns JSON 404
    assert client.get("/api/nonexistent/route").status_code == 401
    authenticate_test_client(client)
    api_404 = client.get("/api/nonexistent/route")
    assert api_404.status_code == 404
    assert api_404.get_json()["code"] == "NOT_FOUND"
