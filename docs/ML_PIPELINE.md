# ML pipeline

| Model | Training data | Selection |
|---|---|---|
| TF-IDF + logistic regression / linear SVM | All vulnerable + 5 safe per vulnerable | Calibrated and thresholded on validation |
| CodeBERT (optional) | All vulnerable + 2 safe per vulnerable | Best epoch by validation PR-AUC, then calibrated |
| CWE classifier | Vulnerable, single CWE, at least 100 examples per class | Abstains below a validation-chosen threshold |

Validation and test keep their natural class balance. Seed: 42. GPU training is not bit-for-bit reproducible.

```powershell
cd ml-engine
.\venv\Scripts\python.exe -m codelens_ml.baseline
.\venv\Scripts\python.exe -m codelens_ml.baseline --evaluate-only
.\venv\Scripts\python.exe -m codelens_ml.cwe
.\venv\Scripts\python.exe -m codelens_ml.cwe --evaluate-only
..\ml-engine\venv\Scripts\python.exe ..\scripts\eval_static.py
```

## CodeBERT

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -Transformer   # about 2.5 GB download
cd ml-engine
$py = "$env:LOCALAPPDATA\CodeLensX\venv-torch\Scripts\python.exe"
& $py -m codelens_ml.transformer train
& $py -m codelens_ml.transformer evaluate
```

Memory use is limited by 256-token inputs, batch 8 with 2x gradient accumulation, mixed precision, and freezing the embeddings and 6 of 12
layers. If it runs out of memory, use `--batch-size 4 --accumulate 4`. `--cpu` works but is very slow; add `--max-train 1000`.
`--base microsoft/graphcodebert-base` is accepted but untested. Functions beyond 256 tokens are truncated.

Inference runs on CPU in a worker process.

## Explanations

Token evidence is the linear model's `tf-idf x coefficient`, mapped back to lines. When CodeBERT made the prediction, the UI still names the
linear model as the source of the tokens; they do not explain CodeBERT. ML localization is function-level only.
