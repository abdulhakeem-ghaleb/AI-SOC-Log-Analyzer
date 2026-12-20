from pathlib import Path
import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
rf, iso, km = [joblib.load(ROOT/"models"/(name+".joblib"))
               for name in ("random_forest","isolation_forest","kmeans")]
features = iso["features"]
threshold = iso["threshold"]


def prepare(raw):
    missing = set(features[:-1])-set(raw)
    if missing or not {"returnValue","returnSign"}.intersection(raw):
        raise ValueError("Required: processName, eventName, userId, argsNum and returnValue or returnSign.")
    if raw.empty:
        raise ValueError("No event rows.")
    cols = features + ["timestamp","hostName","processId","threadId","eventId","returnValue"]
    d = raw[[c for c in cols if c in raw]].reset_index(drop=True).copy()
    for c in ["processName","eventName"]:
        d[c] = d[c].astype("string").str.strip()
        if d[c].fillna("").str.len().between(1,256).all() == False:
            raise ValueError("Missing or oversized "+c)
    for c in ["userId","argsNum","returnValue"]:
        if c in d:
            v = pd.to_numeric(d[c],errors="coerce")
            if v.isna().any() or not v.between(-2**53,2**53).all() or (v%1 != 0).any():
                raise ValueError("Expected finite integers in "+c)
            d[c] = v.astype("int64")
    if (d.argsNum<0).any():
        raise ValueError("Negative argsNum.")
    if "returnValue" in d:
        sign = np.sign(d.returnValue).map({-1:"negative",0:"zero",1:"positive"})
        if "returnSign" in d and not d.returnSign.fillna("").eq(sign).all():
            raise ValueError("Inconsistent returnSign.")
        d["returnSign"] = sign
    if not d.returnSign.isin(["negative","zero","positive"]).all():
        raise ValueError("Invalid returnSign.")
    return d


def analyze(raw):
    d = prepare(raw)
    x = d[features]
    d["row"] = np.arange(1,len(d)+1)
    d["rf_score"] = rf.predict_proba(x)[:,1]
    d["anomaly_score"] = -iso["pipeline"].score_samples(x)
    d["cluster"] = km.predict(x)
    a = d.rf_score > .5
    b = d.anomaly_score >= threshold
    d["classification"] = np.where(a,"Suspicious","Normal")
    d["anomaly"] = b
    d["priority"] = np.select([a & b,a | b],["High","Medium"],default="Low")
    d["explanation"] = np.select([a & b,a,b],[
        "RF flagged suspicion and anomaly score met threshold.",
        "RF flagged suspicion only.","Only the anomaly score met threshold."],
        default="Neither model flagged this event.")
    d["recommendation"] = np.select([a & b,a | b],[
        "Review host and process history first.","Inspect related records manually."],
        default="Retain for context.")
    host = d.get("hostName",pd.Series("",index=d.index)).fillna("").astype(str).str.strip()
    keys = pd.DataFrame(dict(host=host,cluster=d.cluster,solo=d.row.where(host=="",0)))
    d["group"] = "G"+(keys.groupby(list(keys),sort=False).ngroup()+1).astype(str)
    return d

