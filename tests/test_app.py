import io
import unittest
import json
import hashlib
from app import app, links, parse
from src.analyzer import analyze,prepare,rf,km,iso,threshold,pd,ROOT


class TestSOC(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=pd.read_csv("data/processed/validation_prepared.csv",nrows=160)
        cls.data=analyze(cls.raw)

    def setUp(self):
        self.client=app.test_client()

    def upload(self,blob=None):
        return self.client.post("/upload",data={"file":(io.BytesIO(
            self.raw.to_csv(index=False).encode() if blob is None else blob),"events.csv")},follow_redirects=True)

    def test_hashes(self):
        for path,digest in json.loads((ROOT/"reports/freeze.json").read_text())["hashes"].items():
            self.assertEqual(hashlib.sha256((ROOT/path).read_bytes()).hexdigest(),digest)

    def test_models(self):
        d=self.data
        x=d[iso["features"]]
        self.assertTrue((rf.predict(x)==d.classification.eq("Suspicious")).all())
        self.assertTrue((km.predict(x)==d.cluster).all())
        self.assertTrue(((-iso["pipeline"].score_samples(x)>=threshold)==d.anomaly).all())
        pd.testing.assert_frame_equal(analyze(self.raw.drop(columns=["sus","evil"])),d,atol=1e-14,rtol=0)
        self.assertTrue(d.explanation.str.len().min()>0)
        for r in d.itertuples():
            self.assertEqual(r.priority,["Low","Medium","High"][int(r.anomaly)+int(r.classification=="Suspicious")])

    def test_input(self):
        x=self.raw.head(3).drop(columns="returnSign").assign(returnValue=[-1,0,1],processName="unknownxyz")
        self.assertEqual(analyze(x).returnSign.tolist(),["negative","zero","positive"])
        for bad in [x.drop(columns="eventName"),x.assign(userId=None),x.assign(argsNum=-1),x.assign(processName="")]:
            with self.assertRaises(ValueError):
                prepare(bad)

    def test_invalid(self):
        for blob in [b"",b"a,b\n1",b"\xff",b"wrong\n1",b'a\n"broken']:
            self.assertEqual(self.upload(blob).status_code,400)
        self.assertEqual(self.client.post("/upload",data=b"x"*8388609).status_code,413)

    def test_routes(self):
        for page in links:
            self.assertEqual(self.client.get("/"+page,follow_redirects=True).status_code,200)
        response=self.upload()
        self.assertEqual(response.status_code,200)
        for label,value in [("Events",160),("Anomalies",self.data.anomaly.sum()),
            ("RF suspicious",self.data.classification.eq("Suspicious").sum()),
            ("High priority",self.data.priority.eq("High").sum()),("Groups",self.data.group.nunique())]:
            self.assertIn(f"{label}<strong>{value}</strong>",response.text)
        for page in links:
            self.assertEqual(self.client.get("/"+page,follow_redirects=True).status_code,200)
        self.assertIn("#26<",self.client.get("/events?n=2").text)
        self.assertIn("No matching",self.client.get("/events?q=absent987").text)
        for key in ["priority","classification","anomaly","cluster","group","q"]:
            col=self.data["processName" if key=="q" else key].astype(str)
            v=col.iloc[0]
            res=self.client.get("/export",query_string={key:v})
            exported=pd.read_csv(io.BytesIO(res.data))
            if key!="q":
                self.assertEqual(exported.row.tolist(),self.data.row[col==v].tolist())
            else:
                self.assertIn(1,exported.row.tolist())

    def test_escape(self):
        self.upload(self.raw.head(1).assign(processName="<script>",eventName="=1").to_csv(index=False).encode())
        self.assertIn("&lt;script&gt;",self.client.get("/events").text)
        self.assertIn("'=1",self.client.get("/export").text)

