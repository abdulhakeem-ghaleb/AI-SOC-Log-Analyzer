import io
import re
import unittest
from html import unescape
from app import app, activity, downloads, pd, ROOT


class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        with (ROOT/"data/demo.csv").open("rb") as source:
            self.assertEqual(self.client.post("/upload",data={"file":(source,"demo.csv")}).status_code,302)

    def test_demo_and_cards(self):
        d=pd.read_csv(io.BytesIO(self.client.get("/export").data))
        self.assertEqual(len(d),200)
        self.assertEqual(d.classification.value_counts().to_dict(),{"Normal":181,"Suspicious":19})
        self.assertEqual(d.priority.value_counts().to_dict(),{"Low":179,"Medium":10,"High":11})
        self.assertEqual(int(d.anomaly.sum()),13)
        self.assertEqual(d.group.nunique(),19)
        html=self.client.get("/").text
        for path in re.findall('href="(/events[^"]*)"',html):
            response=self.client.get(unescape(path))
            self.assertEqual(response.status_code,200)
            self.assertIn('class="inspect"',response.text)

    def test_sorting_and_export(self):
        for page in ("events","groups"):
            html=self.client.get("/"+page).text
            links=re.findall('href="([?]sort=[^"]+)"',html)
            self.assertGreaterEqual(len(links),5)
            for path in links:
                for direction in ["asc","desc"]:
                    query=unescape(path).replace("desc",direction)
                    self.assertEqual(self.client.get("/"+page+query).status_code,200)
        for col in ["row","rf_score","anomaly_score","cluster","processName","eventName","classification","priority"]:
            frame=pd.read_csv(io.BytesIO(self.client.get("/export?sort="+col+"&dir=desc").data))
            v=frame[col]
            if col=="priority":
                v=v.map({"High":2,"Medium":1,"Low":0})
            self.assertTrue(v.is_monotonic_decreasing)

    def test_reports_and_locale(self):
        self.client.set_cookie("language","ar")
        html=self.client.get("/reports").text
        self.assertIn('dir="rtl"',html)
        for name in downloads:
            self.assertIn('data-preview="'+name+'"',html)
            with self.client.get("/files/"+name) as response:
                self.assertEqual(response.data,(ROOT/"reports"/name).read_bytes())

    def test_time_axis(self):
        self.assertIsNone(activity(pd.DataFrame({"timestamp":[1,2]})))
        self.assertIsNone(activity(pd.DataFrame(dict(timestamp=["unknown","5"],hostName=["x","x"]))))
        data=pd.DataFrame(dict(timestamp=[2,3,4,1000,"bad"],hostName=["x","x","x","y","x"]))
        hist=activity(data)
        self.assertEqual((hist["host"],sum(hist["counts"]),max(hist["edges"])),("x",3,4))

