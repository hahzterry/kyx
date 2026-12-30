import unittest, os, tempfile, hashlib, json, base64, io
os.environ["KYX_DATA"]=tempfile.mkdtemp()
KEY="x"*40
os.environ["KYX_KEYS"]=json.dumps({hashlib.sha256(KEY.encode()).hexdigest():{"daily":8,"admin":True}})
from main import app
from fastapi.testclient import TestClient
from PIL import Image
c=TestClient(app)
b=io.BytesIO(); Image.new("RGB",(64,64),"white").save(b,"JPEG")
payload={"sku":"TEST","media":base64.b64encode(b.getvalue()).decode(),"authorized":True}
headers={"Authorization":"Bearer "+KEY}
class Tests(unittest.TestCase):
    def test_no_key(self): self.assertEqual(c.post("/v1/scan",json=payload).status_code,401)
    def test_no_consent(self): self.assertEqual(c.post("/v1/scan",json=dict(payload,authorized=False),headers=headers).status_code,400)
    def test_reference_and_scan(self):
        self.assertEqual(c.post("/v1/reference",json=payload,headers=headers).status_code,200)
        r=c.post("/v1/scan",json=payload,headers=headers); self.assertEqual(r.status_code,200)
        self.assertFalse(r.json()["verified"]); self.assertEqual(r.json()["risk"],"insufficient_evidence"); self.assertEqual(r.json()["reference_count"],1)
    def test_url_unavailable(self):
        r=c.post("/v1/scan-url",json={"sku":"TEST","url":"https://www.tiktok.com/@test/video/123","authorized":True},headers=headers)
        self.assertEqual(r.status_code,422)
    def test_url_wrong_host(self):
        r=c.post("/v1/scan-url",json={"sku":"TEST","url":"https://example.com/@test/video/123","authorized":True},headers=headers)
        self.assertEqual(r.status_code,400)
    def test_bad_media(self): self.assertEqual(c.post("/v1/scan",json=dict(payload,media="!!!!"),headers=headers).status_code,400)
if __name__=="__main__": unittest.main()
