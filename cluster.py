import json
import joblib
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.cluster import KMeans
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import silhouette_score

cat = ["processName","eventName","userId","returnSign"]
x = pd.read_csv("data/processed/training_prepared.csv",usecols=cat+["argsNum"]).sample(50000,random_state=42)
prep = ColumnTransformer([("cat",OneHotEncoder(handle_unknown="ignore"),cat),("num",StandardScaler(),["argsNum"])])
z = prep.fit_transform(x)
rows = []
models = {}
for k in range(2,11):
    m = KMeans(k,n_init=10,random_state=42).fit(z)
    models[k] = m
    score = silhouette_score(z,m.labels_,sample_size=2000,random_state=42)
    rows.append(dict(k=k,inertia=m.inertia_,silhouette=score,sizes=np.bincount(m.labels_).tolist()))
    print(rows[-1],flush=True)
best = max(rows,key=lambda r:r["silhouette"])["k"]
model = Pipeline([("prep",prep),("cluster",models[best])])
summary = x.assign(cluster=model.predict(x)).groupby("cluster").agg(
    count=("eventName","size"),process=("processName",lambda s:s.mode()[0]),
    event=("eventName",lambda s:s.mode()[0]),mean_args=("argsNum","mean"),
    event_share=("eventName",lambda s:s.value_counts(normalize=True).iloc[0]))
print(summary)
summary.to_csv("reports/cluster_summary.csv")
joblib.dump(model,"models/kmeans.joblib")
assert np.array_equal(joblib.load("models/kmeans.joblib").predict(x),models[best].labels_)
with open("reports/kmeans_evaluation.json","w") as f:
    json.dump(dict(seed=42,n=50000,silhouette_sample=2000,k=best,criterion="Maximum sampled silhouette",results=rows,reload_match=True),f,indent=2)
for key in ["inertia","silhouette"]:
    plt.figure()
    plt.plot(range(2,11),[r[key] for r in rows],"o-")
    plt.xlabel("K")
    plt.ylabel(key)
    plt.title("BETH training sample")
    plt.savefig("reports/"+key+".png")
