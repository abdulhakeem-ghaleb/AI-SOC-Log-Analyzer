import hashlib
import json
import time
import platform
import sklearn
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn import metrics as mt
from src.analyzer import ROOT, analyze, features, rf, iso, km, pd, np, threshold, joblib

out = ROOT/"reports"
def fingerprint():
    return {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in [*sorted((ROOT/"models").glob("*.joblib")),ROOT/"src/analyzer.py",ROOT/"evaluate.py"]}

freeze = dict(hashes=fingerprint(),features=features,threshold=threshold,k=km[-1].n_clusters,
              python=platform.python_version(),sklearn=sklearn.__version__,pandas=pd.__version__,
              numpy=np.__version__,joblib=joblib.__version__,rules="RF > .5; IF >= threshold; both High, one Medium, neither Low")
path = out/"freeze.json"
if path.exists():
    assert json.loads(path.read_text())==freeze,"Frozen run differs"
else:
    path.write_text(json.dumps(freeze,indent=2))
raw = pd.read_csv(ROOT/"data/raw/labelled_testing_data.csv",usecols=features[:-1]+["returnValue","sus","evil","hostName"])
y = raw.sus
evil = raw.evil.eq(1)
start = time.perf_counter()
d = analyze(raw)
elapsed = time.perf_counter()-start
result = dict(n=len(y),seconds=elapsed,rows_per_second=len(y)/elapsed,hosts=raw.hostName.value_counts().to_dict(),
              reference="sus; evil subset separately",unseen={},metrics={})
for name,pipeline in [("RF",rf),("IF",iso["pipeline"]),("KM",km)]:
    _,enc,cols = pipeline[0].transformers_[0]
    result["unseen"][name] = {c:int((~d[c].isin(vals)).sum()) for c,vals in zip(cols,enc.categories_)}
fig,axes = plt.subplots(2,2,figsize=(9,8),layout="constrained")
pr,pa = plt.subplots()
roc,ra = plt.subplots()
errors = []
for ax,(name,pred,score) in zip(axes.flat,[
    ("RF",d.classification=="Suspicious",d.rf_score),
    ("IF",d.anomaly,d.anomaly_score),
    ("High",d.priority=="High",None),
    ("Medium or High",d.priority!="Low",None)]):
    cm = mt.confusion_matrix(y,pred)
    tn,fp,fn,tp = map(int,cm.ravel())
    r = dict(tn=tn,fp=fp,fn=fn,tp=tp,positive=tp+fp,negative=tn+fn,
             accuracy=mt.accuracy_score(y,pred),precision=mt.precision_score(y,pred,zero_division=0),
             recall=mt.recall_score(y,pred),f1=mt.f1_score(y,pred),fpr=fp/(fp+tn),fnr=fn/(fn+tp),
             evil_detection=pred[evil].mean())
    if score is not None:
        r.update(auc=mt.roc_auc_score(y,score),ap=mt.average_precision_score(y,score))
        mt.PrecisionRecallDisplay.from_predictions(y,score,name=name,ax=pa)
        mt.RocCurveDisplay.from_predictions(y,score,name=name,ax=ra)
    result["metrics"][name]=r
    mt.ConfusionMatrixDisplay(cm).plot(ax=ax,colorbar=False,values_format="d",cmap="Blues")
    ax.set_title(name+" vs sus")
    detail = d[["processName","eventName"]].assign(rule=name,sus=y,evil=raw.evil,
        outcome=np.select([pred & y.eq(1),pred,y.eq(1)],["TP","FP","FN"],default="TN"))
    errors.append(detail.value_counts().reset_index())
pd.concat(errors).to_csv(out/"error_analysis.csv",index=False)
pd.crosstab([y,raw.evil],d.priority).to_csv(out/"test_support.csv")
for f,key in [(fig,"final_confusion_matrices"),(pr,"precision_recall_curves"),(roc,"roc_curves")]:
    f.savefig(out/(key+".png"),bbox_inches="tight")
assert fingerprint()==freeze["hashes"]
pd.DataFrame(result["metrics"]).T.to_csv(out/"final_model_comparison.csv")
(out/"final_test_results.json").write_text(json.dumps(result,indent=2))
print(result)

