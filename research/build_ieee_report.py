"""Build the IEEE-style report. Result numbers are read from the saved metric files.

  ml-engine\\venv\\Scripts\\python.exe research\\build_ieee_report.py --author "Name" --affiliation "Dept., Institution, City"
"""
import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, Frame, FrameBreak, Image, KeepTogether, NextPageTemplate, PageTemplate,
                                Paragraph, Preformatted, Spacer, Table, TableStyle)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ap = argparse.ArgumentParser()
ap.add_argument("--author", default="[Author Name]")
ap.add_argument("--affiliation", default="[Department, Institution, City, Country]")
ap.add_argument("--email", default="[email address]")
A = ap.parse_args()

# ---------- data
J = lambda p: json.loads((ROOT / p).read_text(encoding="utf-8"))
M = {k: J(f"ml-engine/reports/{k}_metrics.json") for k in ("tfidf_logreg", "tfidf_linear_svm", "codebert")}
T = {k: v["test"] for k, v in M.items()}
CWE, ST, SS = J("ml-engine/reports/cwe_classifier_metrics.json"), J("ml-engine/reports/static_real_evaluation.json"), J("ml-engine/reports/static_synthetic_metrics.json")["results"]
DS, PP, SY = J("ml-engine/data/processed/dataset_summary.json"), J("ml-engine/data/processed/preprocessing_report.json"), J("ml-engine/data/processed/synthetic_summary.json")
MAN = J("ml-engine/data/processed/source_manifest.json")
LEAK = J("ml-engine/data/processed/leakage_check.json")
LR, SVM, CB = T["tfidf_logreg"], T["tfidf_linear_svm"], T["codebert"]
ORDER, NAMES = ["tfidf_logreg", "tfidf_linear_svm", "codebert"], ["LogReg", "SVM", "CodeBERT"]
p1 = lambda v: f"{100 * v:.1f}%"
f3 = lambda v: f"{v:.3f}"
n = lambda v: f"{v:,}"
pair = lambda t: t["paired_test"]["ranking_accuracy"]

# ---------- fonts and styles
F = Path(r"C:\Windows\Fonts")
for name, file in (("T", "times"), ("TB", "timesbd"), ("TI", "timesi"), ("TBI", "timesbi"), ("C", "consola")):
    pdfmetrics.registerFont(TTFont(name, str(F / f"{file}.ttf")))
pdfmetrics.registerFontFamily("T", normal="T", bold="TB", italic="TI", boldItalic="TBI")
S = lambda name, **k: ParagraphStyle(name, **{"fontName": "T", "fontSize": 10, "leading": 11.6, **k})
BODY = S("b", alignment=TA_JUSTIFY, firstLineIndent=10)
ABS = S("a", fontName="TB", fontSize=9, leading=10.4, alignment=TA_JUSTIFY, firstLineIndent=10)
H1 = S("h1", alignment=TA_CENTER, spaceBefore=9, spaceAfter=4, keepWithNext=1)
H2 = S("h2", fontName="TI", spaceBefore=6, spaceAfter=3, keepWithNext=1)
CAP = S("c", fontSize=8, leading=9.4, alignment=TA_JUSTIFY, spaceBefore=3, spaceAfter=8)
TCAP = S("tc", fontSize=8, leading=9.6, alignment=TA_CENTER, spaceBefore=6, spaceAfter=3)
CELL = S("cell", fontSize=7.6, leading=8.8)
REF = S("r", fontSize=8, leading=9.3, alignment=TA_JUSTIFY, leftIndent=16, firstLineIndent=-16)
BUL = S("bu", alignment=TA_JUSTIFY, leftIndent=12, bulletIndent=3)
CODE = S("code", fontName="C", fontSize=6.7, leading=8.2, spaceBefore=3, spaceAfter=5)
COL = 3.5 * inch
story, roman, cnt = [], ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII", "XIII", "XIV", "XV"], {"h": 0, "s": 0, "t": 0, "f": 0}


def caps(s):
    """Small capitals: full-size initials, reduced remaining letters."""
    return " ".join(w[0].upper() + f'<font size="8">{w[1:].upper()}</font>' if w else "" for w in s.split(" "))


def h1(s, numbered=True):
    if numbered:
        s_ = f"{roman[cnt['h']]}. {caps(s)}"
        cnt["h"] += 1
    else:
        s_ = caps(s)
    cnt["s"] = 0
    story.append(Paragraph(s_, H1))


def h2(s):
    story.append(Paragraph(f"{chr(65 + cnt['s'])}. {s}", H2))
    cnt["s"] += 1


P = lambda s: story.append(Paragraph(" ".join(s.split()), BODY))


def bullets(*items):
    story.extend(Paragraph(" ".join(i.split()), BUL, bulletText="\u2022") for i in items)
    story.append(Spacer(1, 3))


def table(caption, rows, widths, left=1):
    cnt["t"] += 1
    data = [[Paragraph(f"<b>{c}</b>" if i == 0 else str(c), CELL) for c in r] for i, r in enumerate(rows)]
    t = Table(data, colWidths=[COL * w for w in widths], repeatRows=1)
    t.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, 0), .8, colors.black), ("LINEBELOW", (0, 0), (-1, 0), .5, colors.black),
                           ("LINEBELOW", (0, -1), (-1, -1), .8, colors.black), ("TOPPADDING", (0, 0), (-1, -1), 1.4), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.8),
                           ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(KeepTogether([Paragraph(f"TABLE {roman[cnt['t'] - 1]}<br/>{caps(caption)}", TCAP), t, Spacer(1, 8)]))


def figure(path, caption, ratio=None):
    cnt["f"] += 1
    w, h = plt.imread(path).shape[1::-1]
    story.append(KeepTogether([Spacer(1, 4), Image(str(path), COL, COL * h / w), Paragraph(f"Fig. {cnt['f']}. {caption}", CAP)]))


# ---------- figures drawn from the metric files
OUT = HERE / "figures"
OUT.mkdir(exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
C3 = ["#1f3b73", "#6f8fc9", "#b5651d"]


def save(fig, name):
    fig.tight_layout(pad=.4)
    fig.savefig(OUT / name, dpi=300)
    plt.close(fig)
    return OUT / name


fig, ax = plt.subplots(figsize=(3.5, 3.0))
ax.set(xlim=(0, 10), ylim=(0, 10.3))
ax.axis("off")
for x, y, w, h, s, c in [(1.2, 9, 7.6, 1, "React + TypeScript + Monaco (127.0.0.1:5173)", "#e8eef9"), (1.2, 7.2, 5.4, 1, "FastAPI (127.0.0.1:8000)", "#e8eef9"),
                         (7.3, 7.2, 2.5, 1, "SQLite", "#f3f3f3"), (1.2, 5.4, 5.4, 1, "Analysis engine and fusion", "#dfe8d8"), (7.3, 5.4, 2.5, 1, "Train / eval jobs", "#f3f3f3"),
                         (0, 3.2, 2.2, 1.2, "Tree-sitter\nrules", "#fff3dc"), (2.6, 3.2, 2.2, 1.2, "Semgrep*", "#fff3dc"), (5.2, 3.2, 2.2, 1.2, "Cppcheck*", "#fff3dc"),
                         (7.8, 3.2, 2.2, 1.2, "ML predictor*", "#fff3dc"), (2.6, .7, 2.2, 1.3, "TF-IDF +\nLogReg", "#f6e3e3"), (5.2, .7, 2.2, 1.3, "CWE\nclassifier", "#f6e3e3"), (7.8, .7, 2.2, 1.3, "CodeBERT\nworker*", "#f6e3e3")]:
    ax.add_patch(plt.Rectangle((x, y), w, h, fc=c, ec="black", lw=.7))
    ax.text(x + w / 2, y + h / 2, s, ha="center", va="center", fontsize=7.5)
for a, b in [((4, 9), (4, 8.2)), ((6.6, 7.7), (7.3, 7.7)), ((4, 7.2), (4, 6.4)), ((6.6, 7.3), (7.5, 6.4)), ((2.6, 5.4), (1.1, 4.4)), ((3.7, 5.4), (3.7, 4.4)),
             ((5.2, 5.4), (6.2, 4.4)), ((6.4, 5.4), (8.6, 4.4)), ((8.2, 3.2), (4.0, 2.0)), ((8.5, 3.2), (6.6, 2.0)), ((8.9, 3.2), (8.9, 2.0))]:
    ax.annotate("", b, a, arrowprops={"arrowstyle": "-|>", "lw": .7, "color": "black"})
F_ARCH = save(fig, "architecture.png")

fig, ax = plt.subplots(figsize=(3.5, 2.1))
for k, (key, name) in enumerate(zip(ORDER, NAMES)):
    vals = [T[key][m] for m in ("precision", "recall", "f1", "pr_auc", "roc_auc")]
    b = ax.bar([i + (k - 1) * .27 for i in range(5)], vals, .26, color=C3[k], label=name)
    ax.bar_label(b, [f"{v:.2f}" for v in vals], fontsize=5.5, padding=1)
ax.set_xticks(range(5), ["Precision", "Recall", "F1", "PR-AUC", "ROC-AUC"])
ax.set_ylim(0, 1)
ax.legend(frameon=False, fontsize=7, loc="upper left")
F_MET = save(fig, "metrics.png")

fig, ax = plt.subplots(figsize=(3.5, 1.7))
b = ax.bar(NAMES, [pair(T[k]) for k in ORDER], .5, color=C3)
ax.bar_label(b, [p1(pair(T[k])) for k in ORDER], fontsize=8, label_type="center", color="white")
ax.axhline(.5, ls="--", c="black", lw=.8)
ax.text(-.2, .515, "chance", ha="left", fontsize=8)
ax.set(ylim=(0, .65), ylabel="Ranking accuracy")
F_PAIR = save(fig, "paired.png")

fig, ax = plt.subplots(figsize=(3.5, 2.7))
ids = [c for c in LR["per_cwe"] if c in CB["per_cwe"]][::-1]
ax.barh([i + .2 for i in range(len(ids))], [LR["per_cwe"][c]["recall"] for c in ids], .38, color=C3[0], label="LogReg")
ax.barh([i - .2 for i in range(len(ids))], [CB["per_cwe"][c]["recall"] for c in ids], .38, color=C3[2], label="CodeBERT")
ax.set_yticks(range(len(ids)), [f"{c} (n={LR['per_cwe'][c]['n']})" for c in ids], fontsize=7)
ax.set_xlabel("Recall")
ax.legend(frameon=False, fontsize=7)
F_CWE = save(fig, "per_cwe.png")

fig, ax = plt.subplots(figsize=(3.5, 1.6))
hist = M["codebert"]["history"]
for key, lab, c in (("train_loss", "training", C3[0]), ("val_loss", "validation", C3[2])):
    ax.plot([h["epoch"] for h in hist], [h[key] for h in hist], "o-", c=c, label=lab)
ax.set_xticks([h["epoch"] for h in hist])
ax.set(xlabel="Epoch", ylabel="Weighted loss")
ax.legend(frameon=False, fontsize=7)
F_LOSS = save(fig, "loss.png")

# ---------- front matter
story += [Paragraph("CodeLens X: A Local, Evidence-Reporting Platform for C/C++ Vulnerability Detection Using Static Analysis and Machine Learning",
                    S("title", fontSize=22, leading=25, alignment=TA_CENTER, spaceAfter=10)),
          Paragraph(f"{A.author}<br/><i>{A.affiliation}</i><br/>{A.email}", S("au", fontSize=11, leading=13, alignment=TA_CENTER)),
          NextPageTemplate("later"), FrameBreak()]
story.append(Paragraph(f"""<i>Abstract</i>\u2014Machine learning detectors for software vulnerabilities often report high accuracy on benchmarks that hide class imbalance and data leakage.
This report presents CodeLens X, a zero-cost platform that runs locally and combines syntax-tree rules, Semgrep, linear models and a fine-tuned CodeBERT model
behind a web interface that attaches evidence and limitations to each finding. The models were trained on PrimeVul v0.1 after removing duplicates and
cross-split leakage, and evaluated on {n(LR['n'])} held-out functions of which {p1(LR['pr_auc_random'])} are vulnerable. Logistic regression over TF-IDF features reached
PR-AUC {f3(LR['pr_auc'])} (chance {f3(LR['pr_auc_random'])}), precision {p1(LR['precision'])} and recall {p1(LR['recall'])}, and outperformed CodeBERT trained under a 4 GB GPU
constraint (PR-AUC {f3(CB['pr_auc'])}). On {LR['paired_test']['pairs']} pairs of vulnerable and patched functions all three models scored below chance
({p1(pair(LR))}, {p1(pair(SVM))} and {p1(pair(CB))}), indicating that they learned the appearance of vulnerability-prone code rather than the defects. The built-in static
rules detected {p1(ST['recall'])} of vulnerable functions. The system is a research prototype and is not suitable for production use.""".replace("\n", " "), ABS))
story.append(Spacer(1, 4))
story.append(Paragraph("<i>Index Terms</i>\u2014vulnerability detection, static analysis, machine learning, CodeBERT, data leakage, explainability, software security, C/C++.", ABS))

# ---------- I
h1("Introduction")
P("""Memory-safety and input-validation defects in C and C++ remain a major source of security vulnerabilities. Static analyzers find known patterns but miss defects that
depend on program logic. Learned detectors promise to generalize beyond fixed rules, yet PrimeVul showed that results on earlier datasets are inflated by noisy labels,
duplicated samples and unrealistic evaluation [1].""")
P("""CodeLens X was built to explore what can be achieved, and honestly measured, on a consumer laptop with no budget. Its requirements were: no paid service; local operation on
Windows 11 with 8 GB of RAM and a 4 GB GPU; operation without a trained model; no execution of submitted code; and no fabricated or unsupported result. The contributions are:""")
bullets("a reproducible PrimeVul pipeline with hash verification, deduplication and independent leakage checks;",
        "an evaluation at natural class balance that includes a vulnerable-versus-patched ranking test, per-CWE recall and the static rules;",
        "an integrated application that separates static, ML and combined findings, and reports the kind and limits of each confidence value;",
        "negative results, reported in full, that identify where this approach fails.")

h1("Background and Related Work")
P("""<b>Datasets.</b> Devign introduced a manually labeled function-level dataset with graph neural networks [2]. Big-Vul linked CVE records to code changes [3]. DiverseVul enlarged the
set of projects and weakness types [4]. PrimeVul merged and relabeled earlier sources, removed duplicates, adopted chronological splits and added paired evaluation [1]. CodeLens X uses PrimeVul
alone, because it already reuses earlier data and merging overlapping sources would risk leakage.""")
P("""<b>Models.</b> CodeBERT is a bimodal transformer pretrained on natural and programming language [5]. GraphCodeBERT adds data-flow information [6]. Linear models over TF-IDF features are an
inexpensive baseline whose individual predictions can be decomposed into feature contributions.""")
P("""<b>Static analysis.</b> Tree-sitter produces concrete syntax trees that tolerate errors [7]. Semgrep matches syntactic patterns [8]. Cppcheck is an open-source C/C++ analyzer [9]. Weaknesses
are identified using the Common Weakness Enumeration (CWE) [10].""")

h1("System Architecture")
P("""Fig. 1 shows the architecture. Every component except the syntax-tree rules is optional, and a missing component yields an explicit warning rather than a substituted result.""")
figure(F_ARCH, "System architecture. Components marked * are optional. Cppcheck was not installed in the evaluated setup.")
table("Technology Stack", [["Layer", "Technology"], ["Interface", "React, TypeScript, Vite, Tailwind CSS, Monaco Editor, Recharts, React Router"],
      ["API", "FastAPI, Pydantic, SQLAlchemy, SQLite/PostgreSQL, Uvicorn, ReportLab"], ["Static analysis", "Tree-sitter (C, C++), Semgrep 1.187.0, Cppcheck (optional)"],
      ["ML", "Python 3.11.9, scikit-learn 1.9.1, PyTorch 2.14.1 (CUDA 12.6), Transformers 5.24.1"], ["Hardware", "Intel Core i5-11260H, 8 GB RAM, RTX 2050 4 GB, Windows 11"]], [.25, .75])
P("""PyTorch and Semgrep use separate virtual environments. CodeBERT inference runs in a worker process that exchanges JSON lines with the API, so a failure in that process cannot stop the service. Datasets, models
and the database are stored outside the synchronized project folder. The total software and data cost is zero.""")

h1("Dataset")
h2("Source and Integrity")
P(f"""PrimeVul v0.1 (MIT license) was obtained from a community mirror at pinned revision {MAN['revision'][:12]}. Four files totaling {sum(f['bytes'] for f in MAN['files'].values()) / 1e6:.0f} MB were verified by
size and SHA-256. The hashes are those published by the mirror, so they establish integrity but not equality with the authors' original distribution. A label of 1 denotes a function
changed by a vulnerability fix. Contained functions remain under the licenses of their projects.""")
h2("Preprocessing")
P("""Rows are validated and mapped to a common schema. Comments and whitespace are ignored when computing an exact fingerprint. Near-duplicates are estimated with MinHash [11] over
five-token shingles using 32 permutations, eight bands and a similarity threshold of 0.85. The official splits are kept. A sample that leaks between splits is removed from the split with
lower priority, in the order test, validation, train. Duplicates with conflicting labels are removed.""")
sp = PP["splits"]
g = lambda s, k: n(sp[s].get(k, 0))
table("Preprocessing Results", [["", "Train", "Validation", "Test"]] + [[lab] + [g(s, k) for s in ("train", "validation", "test")] for lab, k in
      (("Raw rows", "raw"), ("Invalid", "invalid"), ("Conflicting labels", "conflicting_label_duplicates"), ("Exact duplicates", "exact_duplicates"), ("Commit overlap", "commit_overlap"), ("Near-duplicates", "near_duplicates"))]
      + [[lab] + [n(DS["splits"][s][k]) for s in ("train", "validation", "test")] for lab, k in (("Kept", "records"), ("Vulnerable", "vulnerable"), ("Projects", "projects"))], [.4, .2, .2, .2])
ov = PP["project_overlap_test_train"]
P(f"""An independent pass over the written files found {sum(LEAK.values())} exact-duplicate or commit overlaps across all three split pairs. However, {ov['shared']} of {ov['test_projects']} test projects also occur in training,
so the results do not measure generalization to unseen projects.""")
h2("Synthetic Data")
P(f"""A generator produces paired safe and vulnerable C functions for CWE-78, 120, 134, 190, 416, 476 and 787. Training ({SY['splits']['train']['records']} records) and test ({SY['splits']['test']['records']} records) use different
templates and identifiers. Every record is marked synthetic. Synthetic data was not used to train the reported models and is reported separately.""")

h1("Machine Learning Methods")
h2("Linear Baselines")
tr = M["tfidf_logreg"]["train"]
P(f"""Functions are tokenized with comments removed and represented by TF-IDF unigrams and bigrams (at most 60,000 features). Logistic regression and a linear SVM are trained with balanced
class weights on all {n(tr['positives'])} vulnerable functions and five sampled safe functions per vulnerable function ({n(tr['n'])} in total), using scikit-learn [12]. Scores are calibrated by Platt scaling [13], and the threshold that
maximizes F1 is selected. Both steps use only the validation split at natural balance.""")
h2("CodeBERT")
ar = M["codebert"]["train"]["args"]
P(f"""CodeBERT was fine-tuned on {n(M['codebert']['train']['n'])} functions (two safe per vulnerable) for {ar['epochs']} epochs with a class-weighted loss, learning rate {ar['lr']}, {ar['max_length']}-token inputs, batch size {ar['batch_size']},
{ar['accumulate']}x gradient accumulation, mixed precision, and the embeddings and {ar['freeze_layers']} of 12 encoder layers frozen. Observed GPU memory use during training was about 1.7 GB. The epoch with the best validation PR-AUC was kept
(epoch 2, {hist[-1]['val_pr_auc']:.3f}, against {hist[0]['val_pr_auc']:.3f} for epoch 1). Fig. 2 shows that validation loss rose while training loss fell.""")
figure(F_LOSS, "CodeBERT class-weighted loss by epoch. Training and validation have different class ratios, so compare trends and not levels.")
h2("CWE Classification")
P(f"""A multinomial logistic regression predicts one of {len(CWE['classes'])} CWE classes that have at least {CWE['min_train_support']} training examples. It abstains unless its probability exceeds the lowest validation threshold that reaches 60% precision.""")
h2("Explanations and Localization")
P("""For a flagged function, the product of each TF-IDF value and its coefficient gives a feature contribution, which is mapped to source lines. These are correlations and not causes. When CodeBERT
makes the prediction, the interface still attributes the displayed features to the linear model. ML localization is limited to functions. Line-level locations come only from static rules.""")

h1("Static Analysis and Fusion")
P("""Table III lists the built-in rules, which operate within a single function. Five local Semgrep rules cover strncpy termination (CWE-170), file races (CWE-367), permissions
(CWE-732), weak cryptography (CWE-327) and variable alloca (CWE-770).""")
table("Built-in Syntax-Tree Rules", [["Rule", "CWE", "Detects"], ["GETS", "242", "Use of gets()"], ["UNBOUNDED-COPY", "120", "strcpy, strcat, stpcpy with non-literal source"], ["SPRINTF", "120", "Unbounded formatted write"],
      ["SCANF", "120", "%s without width"], ["COPY-LEN", "120", "Unchecked length into fixed array"], ["COMMAND", "78", "Non-literal shell command"], ["FORMAT", "134", "Non-literal format string"],
      ["ALLOC-MUL", "190", "Unchecked allocation product"], ["UAF", "416", "Use after free"], ["DOUBLE-FREE", "415", "Second free without reassignment"], ["NULL", "476", "Unchecked nullable result"],
      ["OFF-BY-ONE", "787/125", "Loop reaches one past array end"], ["TMPNAM", "377", "Predictable temporary name"], ["RAND", "338", "Weak random source"]], [.32, .16, .52])
P("""Fusion assigns one of three sources. A static finding in a function that the ML model also flags is <i>combined</i>. Other static findings are <i>static</i>. A flagged function without a static finding yields one
<i>ml</i> finding that spans the function and has severity of at most medium. ML confidence is a calibrated probability, whereas rule confidence is an author estimate, and the interface labels the difference.""")
P("""Each finding carries a remediation template for its CWE: why the code is unsafe, a generic attack scenario, an unsafe and a safer pattern, the change, and its limitations. Templates are
marked as suggestions that require review. User code is never modified.""")

h1("Application")
h2("Backend")
table("REST Interface", [["Endpoint (/api)", "Purpose"], ["GET /health", "Status and analyzers"], ["/auth/*", "Sign-up, login, logout, account"], ["POST /analyze", "Analyze source text"], ["POST /analyze/file", "Analyze one file"], ["POST /analyze/project", "Analyze up to 50 files"],
      ["GET /findings[/{id}]", "Filtered list or one finding"], ["GET /reports[/{id}]", "Reports; JSON, CSV, PDF export"], ["GET /models/status", "Components, metrics, runs"], ["GET /datasets/status", "Datasets and leakage checks"],
      ["POST /models/train", "Start a training job"], ["POST /models/evaluate", "Start an evaluation job"], ["GET /analytics/summary", "Dashboard totals"]], [.48, .52])
P("""The database (SQLite or PostgreSQL) stores users, sessions, projects, scans, findings, reports, dataset versions, model versions, training runs and evaluation runs. A schema version is checked at startup. The security score of a scan is""")
story.append(Paragraph("<i>S</i> = max(0, 100 \u2212 \u03a3<sub rise='2' size='7'><i>i</i></sub> <i>w</i><sub rise='2' size='7'><i>i</i></sub> <i>c</i><sub rise='2' size='7'><i>i</i></sub>) &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; (1)", S("eq", alignment=TA_CENTER, leading=14, spaceBefore=3, spaceAfter=5)))
P("""where <i>c<sub rise='2' size='7'>i</sub></i> is the confidence of finding <i>i</i> and <i>w<sub rise='2' size='7'>i</sub></i> is 25, 10, 3 or 1 for critical, high, medium or low severity. The weights are design choices and have not been validated. The dashboard
averages the latest 20 scans and displays the formula.""")
h2("Frontend")
P("""The interface provides a landing page, dashboard, Monaco-based analyzer, filterable findings, finding details, model analytics, dataset management and reports. The landing page uses an X-ray lens metaphor:
moving a lens over sample code reveals the recorded findings of an actual scan, and a button runs the scan live. The editor marks vulnerable lines and clears the marks when the code changes. Model analytics displays the
unfavorable results of Section IX next to the favorable ones.""")
SHOT = OUT / "interface.png"
if SHOT.exists():
    figure(SHOT, "Landing page after a live scan of the sample program. Five potential issues are marked. Captured with fallback fonts.")

h1("Security Design")
table("Threats and Controls", [["Threat", "Control"], ["Execution of submitted code", "Code is parsed only; never compiled or run"], ["Command injection", "Fixed argument lists, no shell, internal file names"], ["Path traversal", "Upload names become sanitized labels only"],
      ["Oversized input", "300 kB per file, 6 MB per request counted while streaming, 50 files, 180 s"], ["Temporary files", "Private directory, removed on error"], ["Cross-site requests", "Origin and Host allowlists, restricted CORS"],
      ["CSV formula injection", "Cell prefixing"], ["Data disclosure", "Local rules, metrics off, bundled editor and fonts; source not logged"]], [.34, .66])
P("""Accounts use Argon2id password hashes and revocable server-side sessions, and every data query is filtered by owner. Ten deliberate removals of ownership, administrator and CSRF checks were all caught by the tests. Email verification and reset emails are not implemented. Residual risks are that in-process parsing cannot be killed after a timeout, native parsers run without a sandbox, snippets are stored
unencrypted, and serialized models can execute code when loaded.""")

h1("Results")
h2("Function-Level Detection")
P(f"""Table VI and Fig. {cnt['f'] + 1} report the held-out test split ({n(LR['n'])} functions, {LR['positives']} vulnerable). Thresholds were fixed on validation. Each model was trained once, so no variance estimate is available.""")
R = lambda lab, fn: [lab] + [fn(T[k]) for k in ORDER]
cm = lambda k: (lambda t: n(t["confusion_matrix"][k]))
table("Held-out Test Results", [["Metric", *NAMES], R("Precision", lambda t: p1(t["precision"])), R("Recall", lambda t: p1(t["recall"])), R("F1", lambda t: f3(t["f1"])), R("Macro F1", lambda t: f3(t["macro_f1"])),
      R("ROC-AUC", lambda t: f3(t["roc_auc"])), R("PR-AUC", lambda t: f3(t["pr_auc"])), R("Accuracy", lambda t: p1(t["accuracy"])), R("False positive rate", lambda t: p1(t["false_positive_rate"])),
      R("False negative rate", lambda t: p1(t["false_negative_rate"])), R("True positives", cm("tp")), R("False positives", cm("fp")), R("False negatives", cm("fn")), R("True negatives", cm("tn")),
      R("Paired ranking", lambda t: p1(pair(t)))], [.37, .21, .21, .21])
figure(F_MET, "Detection metrics on the held-out test split.")
P(f"""PR-AUC exceeds the chance level of {f3(LR['pr_auc_random'])} for every model, so the scores carry some information for prioritization. Nevertheless, about {1 - LR['precision']:.0%} of logistic regression alarms are false, and
it misses {p1(LR['false_negative_rate'])} of vulnerable functions. Always predicting <i>safe</i> yields {p1(LR['always_negative_accuracy'])} accuracy, higher than every model, which shows that accuracy is uninformative here.""")
h2("Vulnerable Versus Patched Functions")
P(f"""For {LR['paired_test']['pairs']} pairs, Fig. {cnt['f'] + 1} gives the share in which the vulnerable version scores higher than its patch. All models fall below 50%. Because this was unexpected, the pairing was audited: the median textual
similarity is 0.98, the labels of all matched functions agree with the test split, and no paired function occurs in training. The patched function is longer in 79.9% of pairs, and logistic regression ranks the vulnerable version higher in only 24.9%
of those pairs. A plausible explanation is that added code accumulates features associated with vulnerable functions. This is strong evidence that the models do not recognize the defects themselves.""")
figure(F_PAIR, "Share of pairs in which the vulnerable function scores above its patched version.")
h2("Recall by Weakness")
P(f"""Fig. {cnt['f'] + 1} shows recall for CWEs with at least ten vulnerable test functions. Small groups make individual values imprecise.""")
figure(F_CWE, "Detection recall by CWE.")
h2("CWE Classification")
ab = CWE["abstention"]
P(f"""On {CWE['n_test']} supported test functions ({CWE['n_test_excluded_unsupported_cwe']} with other CWEs excluded) accuracy was {p1(CWE['accuracy'])} and macro F1 {f3(CWE['macro_f1'])}, against {p1(CWE['majority_class_accuracy'])} accuracy for the most frequent class. No validation
threshold reached 60% precision. The classifier therefore abstains on every input (coverage {p1(ab['coverage'])}), and CWE identifiers shown to users come from static rules.""")
table("CWE Classifier Per-Class Results", [["CWE", "Precision", "Recall", "F1", "n"]] + [[k[4:], f3(v["precision"]), f3(v["recall"]), f3(v["f1-score"]), int(v["support"])] for k, v in sorted(CWE["per_class"].items(), key=lambda kv: -kv[1]["support"])], [.2, .2, .2, .2, .2])
h2("Static Rules on Real Code")
P(f"""On the same split, where any finding counts and Semgrep is excluded, the built-in rules had precision {p1(ST['precision'])}, recall {p1(ST['recall'])} ({ST['tp']} of {ST['tp'] + ST['fn']}) and a false positive rate of {p1(ST['false_positive_rate'])}
({ST['fp']} of {n(ST['fp'] + ST['tn'])}). Only {round(ST['recall_with_matching_cwe'] * (ST['tp'] + ST['fn']))} vulnerable functions had a finding with the labeled CWE. A function labeled safe may still contain a risky call, so some false positives are legitimate warnings.""")
table("Static Rule Firings on the Test Split", [["Rule", "Vulnerable", "Safe"]] + [[k[4:], v["vulnerable_functions"], v["safe_functions"]] for k, v in sorted(ST["rules"].items(), key=lambda kv: -sum(kv[1].values()))], [.5, .25, .25])
h2("Synthetic Test")
sx = {k: M[k]["synthetic_test"] for k in ORDER}
P(f"""On the {sx['codebert']['n']} synthetic test functions the models reached ROC-AUC {', '.join(f3(sx[k]['roc_auc']) for k in ORDER[:2])} and {f3(sx['codebert']['roc_auc'])} (LogReg, SVM, CodeBERT) and 0% recall at their thresholds: they do not
transfer to short textbook examples. Table IX gives the static rules. The rules and templates have the same author, so these values only confirm that the rules behave as designed.""")
table("Static Rules on Synthetic Data", [["Set and CWE", "TP", "FN", "FP", "TN"]] + [[k, v["tp"], v["fn"], v["fp"], v["tn"]] for k, v in SS.items()], [.44, .14, .14, .14, .14])

h1("Verification")
P("""The automated suite comprises 114 Python tests (run on SQLite and PostgreSQL 16) and 28 frontend tests, all passing at the time of writing. They cover preprocessing and planted leaks, duplicate detection, training and inference, evaluation against known values,
most static rules (11 on unsafe code and 10 safe counterexamples), API validation, size limits, path traversal, non-execution of submitted code, exports, filters and error states. The production build succeeds. An end-to-end test exercised the running
frontend, API, Semgrep, CodeBERT and exports. Scans took roughly 6\u201313 s, dominated by optional tools, and the first CodeBERT scan took 41 s.""")
P("""The redesigned interface was inspected in a headless browser at desktop and phone widths. A final browser pass after the last visual refinements was not completed. Not tested: installation on a clean computer, hosted PostgreSQL, public deployment, the login pages in a browser, Cppcheck,
GraphCodeBERT, training started from the web page, and large projects.""")

h1("Discussion and Limitations")
bullets(f"<b>Why the baseline won.</b> CodeBERT saw 256-token truncated inputs, fewer safe examples and partly frozen layers. The result ({f3(CB['pr_auc'])} against {f3(LR['pr_auc'])} PR-AUC) reflects these limits and does not show that transformers are inferior in general. The training sets also differ in sampling ratio.",
        "<b>Construct validity.</b> Labels derive from commits and contain noise. A function can be changed by a fix without containing the root cause.",
        "<b>External validity.</b> Most test projects occur in training, and only C/C++ open-source code from one dataset was used. Near-duplicate removal is approximate.",
        "<b>Internal validity.</b> One run and one seed per model were used. GPU training is not bit-for-bit reproducible.",
        "<b>Analysis scope.</b> Rules see one function at a time, without interprocedural or cross-file data flow. Project scans analyze files independently.",
        "<b>Explanations.</b> There is no token attribution for CodeBERT, and remediation is template-based.")

h1("Future Work")
P("""The paired result suggests training with patched counterparts as hard negatives, tuned on validation pairs because the test split has already been reported. Further steps are project-disjoint evaluation, repeated runs with confidence
intervals, longer inputs and unfrozen layers on larger hardware, interprocedural data flow, transformer attribution, and support for Python and Java, which requires new rules and training data.""")

h1("Conclusion")
P(f"""CodeLens X demonstrates that a complete code-security platform can be built and evaluated locally at no cost. Its software components work together, but its detection ability is weak: the best PR-AUC is {f3(max(LR['pr_auc'], SVM['pr_auc'], CB['pr_auc']))}, all models rank
patches above vulnerabilities more often than not, and the static rules find {p1(ST['recall'])} of vulnerable functions. Its main value is the evaluation, which shows how leakage control, natural class balance and paired testing expose weaknesses that accuracy alone conceals.""")

h1("Appendix: Reproduction", False)
P("""Run in PowerShell from the project folder:""")
story.append(Preformatted(r"""powershell -ExecutionPolicy Bypass `
  -File scripts\setup.ps1 -Semgrep -Transformer
cd ml-engine
.\venv\Scripts\python.exe -m codelens_ml.download
.\venv\Scripts\python.exe -m codelens_ml.preprocess
.\venv\Scripts\python.exe -m codelens_ml.synthetic
.\venv\Scripts\python.exe -m codelens_ml.baseline
.\venv\Scripts\python.exe -m codelens_ml.cwe
$py = "$env:LOCALAPPDATA\CodeLensX\venv-torch" +
      "\Scripts\python.exe"
& $py -m codelens_ml.transformer train
cd ..
ml-engine\venv\Scripts\python.exe `
  scripts\eval_static_real.py
powershell -ExecutionPolicy Bypass `
  -File scripts\test.ps1
powershell -ExecutionPolicy Bypass `
  -File scripts\start.ps1""", CODE))
h1("Acknowledgment", False)
P("""The software, experiments, figures and text of this report were produced with the assistance of Claude, an AI system by Anthropic, used through Claude Code. The author is responsible for reviewing the content before submission.""")
h1("References", False)
for i, r in enumerate([
    "Y. Ding <i>et al.</i>, \u201cVulnerability detection with code language models: How far are we?,\u201d in <i>Proc. IEEE/ACM Int. Conf. Softw. Eng. (ICSE)</i>, 2025, arXiv:2403.18624.",
    "Y. Zhou, S. Liu, J. Siow, X. Du, and Y. Liu, \u201cDevign: Effective vulnerability identification by learning comprehensive program semantics via graph neural networks,\u201d in <i>Proc. NeurIPS</i>, 2019.",
    "J. Fan, Y. Li, S. Wang, and T. N. Nguyen, \u201cA C/C++ code vulnerability dataset with code changes and CVE summaries,\u201d in <i>Proc. Int. Conf. Mining Softw. Repositories (MSR)</i>, 2020.",
    "Y. Chen, Z. Ding, L. Alowain, X. Chen, and D. Wagner, \u201cDiverseVul: A new vulnerable source code dataset for deep learning based vulnerability detection,\u201d in <i>Proc. RAID</i>, 2023.",
    "Z. Feng <i>et al.</i>, \u201cCodeBERT: A pre-trained model for programming and natural languages,\u201d in <i>Findings of EMNLP</i>, 2020.",
    "D. Guo <i>et al.</i>, \u201cGraphCodeBERT: Pre-training code representations with data flow,\u201d in <i>Proc. ICLR</i>, 2021.",
    "Tree-sitter. [Online]. Available: https://tree-sitter.github.io/tree-sitter/", "Semgrep. [Online]. Available: https://semgrep.dev/", "Cppcheck. [Online]. Available: https://cppcheck.sourceforge.io/",
    "MITRE, \u201cCommon Weakness Enumeration.\u201d [Online]. Available: https://cwe.mitre.org/",
    "A. Z. Broder, \u201cOn the resemblance and containment of documents,\u201d in <i>Proc. Compression and Complexity of Sequences</i>, 1997.",
    "F. Pedregosa <i>et al.</i>, \u201cScikit-learn: Machine learning in Python,\u201d <i>J. Mach. Learn. Res.</i>, vol. 12, pp. 2825\u20132830, 2011.",
    "J. Platt, \u201cProbabilistic outputs for support vector machines and comparisons to regularized likelihood methods,\u201d in <i>Advances in Large Margin Classifiers</i>, MIT Press, 1999."], 1):
    story.append(Paragraph(f"[{i}] {r}", REF))

# ---------- page layout: US Letter, two 3.5 in columns
W, H = letter
LM, TOP, BOT, GAP, HEAD = .625 * inch, .75 * inch, 1 * inch, .25 * inch, 1.75 * inch
fr = lambda x, h, i: Frame(x, BOT, COL, h, 0, 0, 0, 0, id=i)
number = lambda c, d: (c.setFont("T", 8), c.drawCentredString(W / 2, .55 * inch, str(d.page)))
full = H - TOP - BOT
doc = BaseDocTemplate(str(HERE / "CodeLens_X_IEEE_Report.pdf"), pagesize=letter, title="CodeLens X: IEEE-format technical report", author=A.author if "[" not in A.author else "")
doc.addPageTemplates([
    PageTemplate("first", [Frame(LM, H - TOP - HEAD, W - 2 * LM, HEAD, 0, 0, 0, 0), fr(LM, full - HEAD, "a"), fr(LM + COL + GAP, full - HEAD, "b")], onPage=number),
    PageTemplate("later", [fr(LM, full, "c"), fr(LM + COL + GAP, full, "d")], onPage=number)])
doc.build(story)
print("pages", doc.page, "tables", cnt["t"], "figures", cnt["f"])
