import pandas as pd
from src.analyzer import analyze,rf,features
from sklearn.metrics import confusion_matrix

v = pd.read_csv("data/processed/validation_prepared.csv")
d = analyze(v)
assert (rf.predict(d[features]) == (d.classification=="Suspicious")).all()
print(confusion_matrix(v.sus,d.classification=="Suspicious"))
print(confusion_matrix(v.sus,d.anomaly))
table = pd.crosstab(v.sus,d.priority)
print(table)
table.to_csv("reports/priority_validation.csv")
assert d.groupby("group").hostName.nunique().max()==1
pd.testing.assert_frame_equal(analyze(v.head(20)),analyze(v.head(20)),atol=1e-14,rtol=0)
for split in ["training","validation"]:
    raw = pd.read_csv("data/raw/labelled_"+split+"_data.csv",usecols=["hostName","sus","evil"])
    print(split,raw.groupby(["sus","evil"]).size(),(raw.hostName=="ubuntu").sum())
    if split=="validation":
        assert raw.loc[raw.hostName!="ubuntu","hostName"].reset_index(drop=True).equals(v.hostName)

