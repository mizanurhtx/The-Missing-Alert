import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch

import asyncio
import httpx

from missing_alert.api import create_app
from missing_alert.engine import run
from missing_alert.schema import MAX_BYTES, Suite, decode
from missing_alert.history import History
from missing_alert.reports import explain
from missing_alert.twin import scenario
from missing_alert.windows import convert

HEADERS = {"X-TMA": "1", "Content-Type": "application/json"}


class LocalClient:
    """Exercise the ASGI interface without a listener or test-only middleware."""
    def __init__(self, app):
        self.app = app

    async def request(self, method, path, **kwargs):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app),
                                     base_url="http://127.0.0.1:8765") as client:
            return await client.request(method, path, **kwargs)

    def get(self, path, **kwargs):
        return asyncio.run(self.request("GET", path, **kwargs))

    def post(self, path, **kwargs):
        return asyncio.run(self.request("POST", path, **kwargs))


class WebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "history.sqlite"
        with patch.dict(os.environ, {"TMA_MODEL": ""}):
            self.client = LocalClient(create_app(self.db))

    def post(self, payload):
        return self.client.post("/api/runs", headers=HEADERS, json=payload)

    def test_home_and_assets(self):
        self.assertEqual(self.client.get("/healthz").json()["status"], "ok")
        response=self.client.get("/")
        self.assertIn("The Missing Alert", response.text)
        self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
        self.assertEqual(self.client.get("/api/config").json()["ai"],False)
        for path in ("app.js","app.css"):
            self.assertEqual(self.client.get("/static/"+path).status_code,200)

    def test_history_roundtrip(self):
        result=self.post({"profile":"incident"})
        self.assertEqual(result.status_code,201)
        body=result.json()
        path="/api/runs/"+body["id"]
        self.assertEqual(self.client.get(path).json(),body)
        self.assertIn("REVIEW REQUIRED",self.client.get(path+"/report").text)
        self.assertEqual(self.client.get("/api/runs").json()[0]["id"],body["id"])
        self.assertEqual(self.client.post(path+"/explain",headers=HEADERS,json={}).status_code,409)

    def test_import_and_siem_outcomes(self):
        for name,ok in [("investigate",False),("verified",True)]:
            payload=json.loads(Path(f"examples/{name}.json").read_text())
            body=self.post(payload).json()
            self.assertEqual(body["ok"],ok)
            self.assertNotIn("203.0.113.45",str(body))

    def test_reject_bad_inputs(self):
        for data in [{},{"profile":5},{"profile":"oops"},{"cases":[]},
                     {"profile":"drift","repair":True},{"cases":[{"expected":True}]}]:
            self.assertEqual(self.post(data).status_code,422)
        self.assertEqual(self.client.get("/api/runs").json(),[])
        self.assertEqual(self.client.get("/api/runs/missing").status_code,404)

    def test_size_and_encoding(self):
        for size,code in [(MAX_BYTES+1,413),(100,422)]:
            r=self.client.post("/api/runs",headers=HEADERS,content=b"x"*size)
            self.assertEqual(r.status_code,code)
        for data in [b'{"profile":"delay","profile":"drift"}',b'{"profile":NaN}',b'{"profile":"\\ud800"}']:
            with self.assertRaises(ValueError):
                decode(data)

    def test_origin_and_host(self):
        self.assertEqual(self.client.get("/",headers={"Host":"attacker.invalid"}).status_code,400)
        self.assertEqual(self.client.post("/api/runs",json={}).status_code,403)
        r=self.client.post("/api/runs",headers={**HEADERS,"Origin":"https://elsewhere.invalid"},json={})
        self.assertEqual(r.status_code,403)
        r=self.client.post("/api/runs",headers={"X-TMA":"1"},content=b"{}")
        self.assertEqual(r.status_code,415)

    def test_invalid_time_and_duplicate_cases(self):
        for value in ["2026-10-10","2028-01-01T01:01:01Z",True,None]:
            suite=scenario("baseline").model_dump(mode="json")
            suite["cases"][0]["events"][0]["timestamp"]=value
            self.assertEqual(self.post(suite).status_code,422)
        for field in ["id","siem_alert","expected"]:
            suite=scenario("baseline").model_dump(mode="json")
            suite["cases"][1][field]={"id":"AUTH-01","siem_alert":False,"expected":"false"}[field]
            self.assertEqual(self.post(suite).status_code,422)

    def test_retention_and_concurrency(self):
        db=History(self.db)
        r=run("baseline")
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda i: db.save(dict(r,id=str(i))),range(56)))
        self.assertEqual(len(db.latest()),50)
        self.assertEqual(len({x["id"] for x in db.latest()}),50)

    @patch("missing_alert.reports.HTTPConnection")
    def test_model_boundary(self, connection):
        reply=connection.return_value.getresponse.return_value
        reply.status=200
        reply.read.return_value=b'{"response":"Review this case."}'
        r=run("drift")
        self.assertEqual(explain(r,"local"),"Review this case.")
        connection.assert_called_once_with("127.0.0.1",11434,timeout=30)
        payload=connection.return_value.request.call_args.args[2]
        for v in ("AUTH-01","203.0.113.45",r["id"],"jdoe"):
            self.assertNotIn(v,payload)
        reply.status=503
        with self.assertRaises(ValueError):
            explain(r,"local")

    def test_windows_import(self):
        suite=convert(Path("examples/windows.csv"),"failed_logons",True,11)
        self.assertTrue(self.post(suite.model_dump(mode="json")).json()["ok"])
        path=Path(self.tmp.name)/"bad.csv"
        path.write_text("TimeCreated,Computer\n1,A\n")
        with self.assertRaises(ValueError):
            convert(path,"failed_logons",True,1)
