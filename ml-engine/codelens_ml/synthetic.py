"""Synthetic C dataset. Every record has synthetic=True and lives in its own directory.

Train and test use different templates *and* different identifiers, and the sets are
never read by the real-world training or benchmark code.
"""
import json
import random

from . import config

# (cwe, split, vulnerable, safe). @F function, @B buffer, @S source, @N size, @C count
TEMPLATES = [
    ("CWE-787", "train", "void @F(const char *@S) {\n    char @B[@N];\n    strcpy(@B, @S);\n    puts(@B);\n}\n",
     "void @F(const char *@S) {\n    char @B[@N];\n    snprintf(@B, sizeof(@B), \"%s\", @S);\n    puts(@B);\n}\n"),
    ("CWE-787", "test", "void @F(const int *@S, int @C) {\n    int @B[@N];\n    for (int i = 0; i <= @N; i++) @B[i] = @S[i];\n    use(@B);\n}\n",
     "void @F(const int *@S, int @C) {\n    int @B[@N];\n    for (int i = 0; i < @N && i < @C; i++) @B[i] = @S[i];\n    use(@B);\n}\n"),
    ("CWE-190", "train", "char *@F(unsigned @C) {\n    char *@B = malloc(@C * @N);\n    return @B;\n}\n",
     "char *@F(unsigned @C) {\n    if (@C > UINT_MAX / @N) return NULL;\n    char *@B = malloc((size_t)@C * @N);\n    return @B;\n}\n"),
    ("CWE-190", "test", "int @F(int @C) {\n    int @B = @C + @N;\n    return @B;\n}\n",
     "int @F(int @C) {\n    if (@C > INT_MAX - @N) return -1;\n    int @B = @C + @N;\n    return @B;\n}\n"),
    ("CWE-416", "train", "void @F(char *@B) {\n    free(@B);\n    printf(\"%s\", @B);\n}\n",
     "void @F(char *@B) {\n    printf(\"%s\", @B);\n    free(@B);\n}\n"),
    ("CWE-416", "test", "int @F(struct node *@B) {\n    free(@B);\n    return @B->value + @N;\n}\n",
     "int @F(struct node *@B) {\n    int @S = @B->value + @N;\n    free(@B);\n    return @S;\n}\n"),
    ("CWE-476", "train", "void @F(void) {\n    int *@B = malloc(@N);\n    *@B = 1;\n    free(@B);\n}\n",
     "void @F(void) {\n    int *@B = malloc(@N);\n    if (!@B) return;\n    *@B = 1;\n    free(@B);\n}\n"),
    ("CWE-476", "test", "int @F(const char *@S) {\n    FILE *@B = fopen(@S, \"r\");\n    int @C = fgetc(@B) + @N;\n    fclose(@B);\n    return @C;\n}\n",
     "int @F(const char *@S) {\n    FILE *@B = fopen(@S, \"r\");\n    if (@B == NULL) return -1;\n    int @C = fgetc(@B) + @N;\n    fclose(@B);\n    return @C;\n}\n"),
    ("CWE-134", "train", "void @F(const char *@S) {\n    int @C = @N;\n    printf(@S);\n}\n",
     "void @F(const char *@S) {\n    int @C = @N;\n    printf(\"%s\", @S);\n}\n"),
    ("CWE-134", "test", "void @F(FILE *@B, const char *@S) {\n    int @C = @N;\n    fprintf(@B, @S);\n}\n",
     "void @F(FILE *@B, const char *@S) {\n    int @C = @N;\n    fprintf(@B, \"%s\", @S);\n}\n"),
    ("CWE-78", "train", "void @F(const char *@S) {\n    char @B[@N];\n    snprintf(@B, sizeof(@B), \"ls %s\", @S);\n    system(@B);\n}\n",
     "void @F(const char *@S) {\n    char *const @B[] = {\"ls\", \"--\", (char *)@S, NULL};\n    int @C = @N;\n    execv(\"/bin/ls\", @B);\n}\n"),
    ("CWE-78", "test", "FILE *@F(const char *@S) {\n    char @B[@N];\n    snprintf(@B, sizeof(@B), \"cat %s\", @S);\n    return popen(@B, \"r\");\n}\n",
     "FILE *@F(const char *@S) {\n    int @C = @N;\n    if (strchr(@S, '/')) return NULL;\n    return fopen(@S, \"r\");\n}\n"),
    ("CWE-120", "train", "void @F(char *@B, const char *@S) {\n    int @C = @N;\n    strcat(@B, @S);\n}\n",
     "void @F(char *@B, size_t @C, const char *@S) {\n    if (strlen(@B) + strlen(@S) + 1 > @C || @C > @N) return;\n    strcat(@B, @S);\n}\n"),
    ("CWE-120", "test", "void @F(const char *@S, size_t @C) {\n    char @B[@N];\n    memcpy(@B, @S, @C);\n    use(@B);\n}\n",
     "void @F(const char *@S, size_t @C) {\n    char @B[@N];\n    if (@C > sizeof(@B)) return;\n    memcpy(@B, @S, @C);\n    use(@B);\n}\n"),
]
# Reserved for the planned Python support; exported separately, not used by C/C++ models.
FUTURE = [("CWE-89", "train", "def @F(db, @S):\n    return db.execute(\"SELECT * FROM t WHERE id=\" + @S)\n",
           "def @F(db, @S):\n    return db.execute(\"SELECT * FROM t WHERE id=?\", (@S,))\n")]
NAMES = {
    "train": {"F": ["copy_name", "load_item", "handle_msg", "set_field", "parse_row"], "B": ["buf", "dest", "out", "tmp"],
              "S": ["input", "src", "arg", "text"], "C": ["count", "len", "n"]},
    "test": {"F": ["ingest_frame", "apply_update", "render_tag", "route_packet", "decode_cell"], "B": ["slab", "window", "page", "cell"],
             "S": ["payload", "origin", "feed", "line"], "C": ["total", "extent", "qty"]},
}


def generate(split, per_template=30, seed=config.SEED, templates=TEMPLATES, language="c"):
    rng = random.Random(f"{seed}-{split}-{language}")
    out, seen = [], set()
    for t, (cwe, tsplit, bad, good) in enumerate(templates):
        if tsplit != split:
            continue
        for k in range(per_template):
            names = {key: rng.choice(v) for key, v in NAMES[split].items()}
            names["N"] = str(rng.choice([8, 16, 32, 64, 100, 128, 256, 512]))
            for label, code in ((1, bad), (0, good)):
                for key, v in names.items():
                    code = code.replace("@" + key, v)
                if code in seen:
                    continue
                seen.add(code)
                out.append({"sample_id": f"synthetic-{language}-{split}-{t}-{k}-{label}", "code": code, "language": language,
                            "label": label, "cwe_id": cwe if label else None, "cwe_ids": [cwe] if label else [],
                            "cve_id": None, "project": None, "commit_id": None, "file_path": None,
                            "source_dataset": "CodeLensX-synthetic", "split": split, "synthetic": True,
                            "metadata": {"template": t, "paired_cwe": cwe}})
    return out


def write(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    print(f"{path.name}: {len(rows)} synthetic records")


def main():
    config.ensure_dirs()
    write(config.SYNTHETIC / "synthetic_train.jsonl", generate("train"))
    write(config.SYNTHETIC / "synthetic_test.jsonl", generate("test"))
    write(config.SYNTHETIC / "synthetic_future_python.jsonl", generate("train", templates=FUTURE, language="python"))
    counts = {s: {"records": len(r := generate(s)), "vulnerable": sum(x["label"] for x in r)} for s in ("train", "test")}
    (config.SUMMARIES / "synthetic_summary.json").write_text(json.dumps({"synthetic": True, "splits": counts}, indent=2))


if __name__ == "__main__":
    main()
