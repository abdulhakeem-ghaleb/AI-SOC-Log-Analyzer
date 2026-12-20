import csv
import io
import json
import secrets
import time
from threading import Lock

from flask import Flask, render_template, request, redirect, session, send_from_directory, Response
from src.analyzer import ROOT, analyze, threshold, pd

app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_bytes(32), MAX_CONTENT_LENGTH=8*1024**2,
                  TRUSTED_HOSTS=["localhost","127.0.0.1"], SESSION_COOKIE_SAMESITE="Strict")
reports = ROOT/"reports"
metrics = json.loads((reports/"final_test_results.json").read_text())
validation = {k:json.loads((reports/f"{k}_validation.json").read_text())
              for k in ["random_forest","isolation_forest"]}
links = {"dashboard":"Dashboard","upload":"Log Analyzer","events":"Security Events",
         "groups":"Incident Groups","evaluation":"Model Evaluation","reports":"Reports"}
downloads = sorted(p.name for p in reports.iterdir() if p.suffix in {".png",".json",".csv"})
cache = {}
lock = Lock()
clustering = json.loads((reports/"kmeans_evaluation.json").read_text())


@app.context_processor
def interface():
    arabic = request.cookies.get("language") == "ar"
    return dict(ar=arabic, t=lambda en, arab: arab if arabic else en,
                clustering=clustering, threshold=threshold)


def activity(data):
    """Bin source values on one host only. Never infer wall-clock dates."""
    import numpy as np
    if "timestamp" not in data or "hostName" not in data:
        return None
    host = data.hostName.fillna("").astype(str)
    values = pd.to_numeric(data.timestamp, errors="coerce")
    valid = np.isfinite(values) & host.str.strip().ne("") & values.abs().le(2**53)
    if not valid.any():
        return None
    target = host[valid].value_counts().index[0]
    subset = values[valid & host.eq(target)]
    span = subset.max() - subset.min()
    if span <= 0:
        return None
    counts, edges = np.histogram(subset, bins=min(24,len(subset)))
    return dict(host=target, counts=counts.tolist(), edges=edges.tolist(), n=len(subset))


def export_rows(subset):
    safe=subset.copy()
    for col in safe.select_dtypes(include=["object","string"]):
        safe[col]=safe[col].map(lambda s:"'"+s if isinstance(s,str) and s.lstrip().startswith(("=","+","-","@")) else s)
    return Response("\ufeff"+safe.to_csv(index=False),mimetype="text/csv",
                    headers={"Content-Disposition":"attachment; filename=events.csv"})


def parse(blob):
    if b"\x00" in blob:
        raise ValueError("Binary input is unsupported.")
    reader = csv.reader(io.StringIO(blob.decode("utf-8-sig"),newline=""),strict=True)
    header = next(reader,[])
    if not header or len(set(header))!=len(header) or len(header)>64 or "" in header:
        raise ValueError("Expected unique CSV headers (up to 64).")
    rows = []
    for row in reader:
        if not row:
            continue
        if len(row)!=len(header) or len(rows)>=20000:
            raise ValueError("Uneven CSV rows or more than 20,000 events.")
        rows.append(row)
    return pd.DataFrame(rows,columns=header)


@app.after_request
def protect(res):
    res.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    res.headers["Cache-Control"]="no-store"
    res.headers["X-Content-Type-Options"]="nosniff"
    return res


@app.errorhandler(413)
def large(_):
    return render_template("main.html",links=links,page="upload",error="Request exceeds 8 MiB."),413


@app.get("/files/<name>")
def file(name):
    if name not in downloads:
        return "Unknown report",404
    return send_from_directory(reports,name)


@app.route("/",defaults={"page":"dashboard"})
@app.route("/<page>",methods=["GET","POST"])
def view(page):
    if page not in [*links,"export"]:
        return "Page unavailable",404
    if request.method=="POST":
        if page!="upload" or request.headers.get("Sec-Fetch-Site","same-origin")!="same-origin":
            return "Unsupported request",400
        upload = request.files.get("file")
        try:
            if not upload or not upload.filename.lower().endswith(".csv"):
                raise ValueError("Choose a CSV file.")
            start = time.perf_counter()
            data = analyze(parse(upload.read()))
            key = secrets.token_hex(16)
            with lock:
                cache.pop(session.get("key"),None)
                if len(cache)>=3:
                    cache.pop(next(iter(cache)))
                cache[key]=(data,upload.filename[:100],time.perf_counter()-start)
            session["key"]=key
            session["fresh"]=True
            return redirect("/")
        except (ValueError,csv.Error,OverflowError) as exc:
            return render_template("main.html",links=links,page=page,error=str(exc)[:200]),400
    data,name,seconds = cache.get(session.get("key"),(None,None,0))
    ctx = dict(page=page,links=links,name=name,seconds=seconds,metrics=metrics,validation=validation,
               downloads=downloads,threshold=threshold)
    if data is not None:
        if page=="dashboard":
            ctx.update(activity=activity(data),fresh=session.pop("fresh",False),
                       clusters=data.cluster.value_counts().sort_index().to_dict(),
                       processes=data.processName.value_counts().head(5).to_dict())
        filters = {c:sorted(data[c].astype(str).unique()) for c in
                   ["priority","classification","anomaly","cluster"]}
        subset = data
        if page in ("events","export"):
            for c in [*filters,"group"]:
                if request.args.get(c):
                    subset=subset[subset[c].astype(str)==request.args[c]]
            q=request.args.get("q","").strip()
            if q:
                match = pd.Series(False,index=subset.index)
                for col in ["processName","eventName","hostName","userId","row","processId"]:
                    if col in subset:
                        match |= subset[col].astype(str).str.contains(q,regex=False,case=False,na=False)
                subset=subset[match]
        grouped=data.groupby("group",sort=False)
        if page=="groups":
            subset=grouped.agg(cluster=("cluster","first"),events=("row","size"),
                               priority=("priority","min"),process=("processName","first"))
            subset["priority"]=data.priority.map({"High":2,"Medium":1,"Low":0}).groupby(data.group).max()
            subset=subset.sort_values(["priority","events"],ascending=False).reset_index()
            subset["priority"]=subset.priority.map({2:"High",1:"Medium",0:"Low"})
            if "hostName" in data:
                subset["hostName"]=subset.group.map(grouped.hostName.first())
        order=request.args.get("sort","")
        if page in ("groups","events","export") and order in {
                "row","processName","eventName","priority","rf_score","anomaly_score",
                "cluster","events","hostName","group","classification"} and order in subset:
            key = (lambda s:s.map({"High":2,"Medium":1,"Low":0})) if order=="priority" else None
            subset=subset.sort_values(order,ascending=request.args.get("dir")!="desc",
                                      kind="stable",key=key)
        if page=="export":
            return export_rows(subset)
        pages=max(1,(len(subset)+24)//25)
        n=max(1,min(pages,request.args.get("n",1,type=int)))
        rows=subset.iloc[(n-1)*25:n*25] if page!="dashboard" else data.tail(6).iloc[::-1]
        ctx.update(rows=rows.to_dict("records"),filters=filters,n=n,pages=pages,total=len(subset),
                   query={k:v for k,v in request.args.items() if k in [*filters,"q","group","sort","dir"]},
                   counts={"Events":len(data),"RF normal":int((data.classification=="Normal").sum()),
                           "RF suspicious":int((data.classification=="Suspicious").sum()),
                           "Anomalies":int(data.anomaly.sum()),"High priority":int((data.priority=="High").sum()),
                           "Groups":grouped.ngroups},types=data.eventName.value_counts().head(6).to_dict(),
                   priorities=data.priority.value_counts().to_dict())
    elif page=="export":
        return "Analyze a CSV first.",400
    return render_template("main.html",**ctx)


if __name__=="__main__":
    app.run(host="127.0.0.1",port=5050,debug=False,use_reloader=False)

