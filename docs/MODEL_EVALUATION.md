# Model evaluation

Measured on 2026-11-30 on this project's held-out PrimeVul v0.1 test split: 24,778 functions, 546 vulnerable (2.2%). Thresholds were chosen on
validation. One training run per model, so there are no variance estimates. Raw numbers and plots: `ml-engine/reports`.

| Metric | Logistic regression | Linear SVM | CodeBERT |
|---|---|---|---|
| Precision | 12.5% | 12.9% | 10.4% |
| Recall | 48.7% | 48.2% | 21.4% |
| F1 | 0.198 | 0.203 | 0.140 |
| Macro F1 | 0.576 | 0.580 | 0.555 |
| ROC-AUC | 0.847 | 0.846 | 0.805 |
| PR-AUC (chance 0.022) | 0.124 | 0.125 | 0.081 |
| False positive rate | 7.7% | 7.4% | 4.2% |
| False negative rate | 51.3% | 51.8% | 78.6% |
| Accuracy (always "safe": 97.8%) | 91.3% | 91.7% | 94.2% |
| Vulnerable ranked above its own patch (chance 50%) | 30.4% | 30.1% | 43.6% |
| TN / FP / FN / TP | 22362/1870/280/266 | 22450/1782/283/263 | 23226/1006/429/117 |

## Interpretation

1. **Not production-ready.** About 7 of 8 baseline alarms are false and half of the vulnerable functions are missed. Every model has lower
   accuracy than always answering "safe", which is why accuracy is not a useful metric here.
2. **The baseline beats CodeBERT.** CodeBERT had 256-token inputs, 2 epochs, half its layers frozen and fewer safe examples, all because
   of the hardware. This does not show that transformers are worse in general. Logistic regression is the default model.
3. **The models do not recognize the flaw itself.** On 433 vulnerable/patched pairs all score below chance. Pair alignment was checked: median
   similarity 0.98, labels consistent, none in training. In 80% of pairs the patch makes the function longer, and logistic regression usually
   scores the longer version higher. The models detect code that *looks like* code where vulnerabilities occur.
4. **Project overlap.** 144 of 220 test projects also occur in training, so results on unseen projects may be worse.

## CWE classifier

12 classes, 372 test functions (174 with rarer CWEs excluded): accuracy 28.2%, macro F1 0.218, against 24.2% for always choosing the most common
class. No validation threshold reached the required 60% precision, so **it abstains on every input** and no ML-predicted CWE is shown.
CWE ids in the product come from static rules.

## Synthetic test (reported separately, not a real-world benchmark)

| | LogReg | SVM | CodeBERT |
|---|---|---|---|
| ROC-AUC | 0.258 | 0.277 | 0.458 |
| Recall | 0% | 0% | 0% |

Models trained on real functions fail on short textbook examples. The static rules handle these, missing signed addition overflow and flagging
a guarded `strcat` (`static_synthetic_metrics.json`). The rules and templates have the same author, so those scores only check that the rules
work as designed. 

## Static rules on real code

Built-in tree-sitter rules on the same PrimeVul test split, where any finding counts (Semgrep rules excluded): precision 9.2%, recall 3.8%
(21 of 546), false positive rate 0.9% (207 of 24,232). Only 3 of 546 had a finding with the matching CWE. Most real CVEs depend on logic and context that
pattern rules cannot see. A function labelled safe can still contain a risky call, so some "false positives" are legitimate warnings.
Reproduce: `ml-engine\venv\Scripts\python.exe scripts\eval_static_real.py`
