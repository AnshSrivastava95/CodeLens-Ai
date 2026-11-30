"""CWE descriptions and remediation templates (rule-based; no LLM)."""

REVIEW = "Suggestion only. A developer must review it before use."

# cwe: (name, why unsafe, attack scenario, unsafe example, safer example, what changed, limitations)
_K = {
    "CWE-120": ("Buffer Copy without Checking Size of Input", "Data is copied without proving that it fits the destination.",
                "An attacker supplies oversized input, overwriting adjacent memory to crash the process or redirect execution.",
                "strcpy(dst, src);", "int n = snprintf(dst, sizeof dst, \"%s\", src);\nif (n < 0 || (size_t)n >= sizeof dst) return -1;",
                "The copy is bounded by the destination size and truncation is treated as an error.",
                "sizeof dst is correct only for arrays. For a pointer, pass the capacity explicitly."),
    "CWE-787": ("Out-of-bounds Write", "A write may land outside the bounds of the buffer.",
                "An attacker influences an index or length to corrupt neighbouring memory.",
                "for (i = 0; i <= N; i++) a[i] = v;", "for (i = 0; i < N; i++) a[i] = v;",
                "The loop stops at the last valid index.", "Confirm N really is the element count of the array."),
    "CWE-125": ("Out-of-bounds Read", "A read may access memory outside the buffer.", "Crafted lengths or offsets disclose adjacent memory.",
                "x = a[i];", "if (i >= count) return -1;\nx = a[i];", "The index is checked before use.", "Use an unsigned index or also check i >= 0."),
    "CWE-119": ("Improper Restriction of Operations within a Memory Buffer", "Memory may be accessed outside its intended bounds.",
                "Malformed input drives an access beyond the buffer.", "memcpy(dst, src, n);", "if (n > sizeof dst) return -1;\nmemcpy(dst, src, n);",
                "The length is validated first.", "sizeof dst is correct only for arrays."),
    "CWE-190": ("Integer Overflow or Wraparound", "Size arithmetic can wrap, giving a smaller value than intended.",
                "A huge count makes the allocation tiny; later writes overflow the heap.",
                "p = malloc(n * sizeof *p);", "if (n > SIZE_MAX / sizeof *p) return -1;\np = malloc(n * sizeof *p);",
                "The multiplication is checked before it happens. calloc(n, size) also checks it.", "Signed operands need range checks first."),
    "CWE-416": ("Use After Free", "Memory is used after being released.", "An attacker reclaims the freed chunk with controlled data before it is used.",
                "free(p);\nuse(p);", "use(p);\nfree(p);\np = NULL;", "All uses precede the free and the pointer is cleared.",
                "Clearing one pointer does not clear other aliases."),
    "CWE-415": ("Double Free", "The same memory is released twice.", "Heap metadata corruption can lead to memory control.",
                "free(p);\nfree(p);", "free(p);\np = NULL;", "free(NULL) is a no-op, so a repeat is harmless.", "Aliases still need ownership review."),
    "CWE-476": ("NULL Pointer Dereference", "A call that can fail returns NULL, and the result is used unchecked.",
                "Memory pressure or a missing file crashes the process.", "p = malloc(n);\np[0] = 1;",
                "p = malloc(n);\nif (p == NULL) return -1;\np[0] = 1;", "The failure path is handled first.", "Release other resources on the error path."),
    "CWE-134": ("Use of Externally-Controlled Format String", "A non-constant string is interpreted as a format.",
                "Input such as %x or %n leaks or writes memory.", "printf(input);", "printf(\"%s\", input);",
                "Input is data, never the format.", "Safe already if the variable only ever holds trusted constants."),
    "CWE-78": ("OS Command Injection", "A non-constant command reaches a shell.", "Input containing ; or && runs additional commands.",
               "system(cmd);", "char *const argv[] = {\"tool\", \"--\", arg, NULL};\nexecv(\"/usr/bin/tool\", argv);",
               "Arguments are passed separately, without a shell.", "Validate arguments; the program may interpret them itself."),
    "CWE-242": ("Use of Inherently Dangerous Function", "gets() cannot limit how much it reads.", "Any long line overflows the buffer.",
                "gets(buf);", "if (!fgets(buf, sizeof buf, stdin)) return -1;", "The read is bounded.", "fgets keeps the newline; sizeof needs an array."),
    "CWE-377": ("Insecure Temporary File", "The name is predictable and can be claimed before the file opens.",
                "A local attacker plants a symlink at the predicted path.", "f = fopen(tmpnam(NULL), \"w\");",
                "char t[] = \"/tmp/appXXXXXX\";\nint fd = mkstemp(t);", "Name creation and opening are atomic.", "mkstemp is POSIX; Windows needs another API."),
    "CWE-338": ("Cryptographically Weak PRNG", "rand() output is predictable.", "An attacker predicts tokens derived from it.",
                "token = rand();", "getrandom(&token, sizeof token, 0);", "The OS random source is used.", "Not a problem for non-security uses. getrandom is Linux-only."),
    "CWE-367": ("Time-of-check Time-of-use Race", "The file can change between check and use.", "An attacker swaps the file after the check.",
                "if (!access(p, R_OK)) fd = open(p, O_RDONLY);", "fd = open(p, O_RDONLY | O_NOFOLLOW);\nfstat(fd, &st);",
                "The opened object itself is inspected.", "Needs correct process privileges."),
    "CWE-732": ("Incorrect Permission Assignment", "The resource is world-writable.", "Any local user can modify the file.",
                "chmod(path, 0777);", "chmod(path, 0600);", "Only the owner has access.", "Choose the minimum mode your use requires."),
    "CWE-327": ("Broken or Risky Cryptographic Algorithm", "The algorithm has practical attacks.", "Collisions or brute force defeat the protection.",
                "MD5(d, n, out);", "SHA256(d, n, out);", "A current hash is used.", "Passwords need a password hash such as Argon2."),
    "CWE-170": ("Improper Null Termination", "strncpy does not terminate when the source fills the buffer.", "A later read runs past the buffer.",
                "strncpy(d, s, sizeof d);", "strncpy(d, s, sizeof d - 1);\nd[sizeof d - 1] = '\\0';", "Termination is explicit.", "sizeof d is correct only for arrays."),
    "CWE-770": ("Allocation of Resources Without Limits", "A variable-size stack allocation may exhaust the stack.", "A large size crashes the process.",
                "p = alloca(n);", "if (n > MAX) return -1;\np = malloc(n);", "Size is limited and heap-allocated.", "Remember to free and check for NULL."),
}
GENERIC = ("Potential weakness", "The code matches a pattern associated with vulnerabilities.", "Depends on context; no specific scenario was established.",
           "", "", "No automatic suggestion is available.", "Manual review is required.")


def name(cwe):
    return _K.get(cwe, GENERIC)[0]


def remediation(cwe):
    n, why, attack, before, after, change, limits = _K.get(cwe, GENERIC)
    return {"cwe_name": n, "why_unsafe": why, "attack_scenario": attack, "example_unsafe": before, "safer_alternative": after,
            "explanation": change, "limitations": limits, "notice": REVIEW,
            "reference": f"https://cwe.mitre.org/data/definitions/{cwe[4:]}.html" if cwe else None,
            "secure_coding": "SEI CERT C Coding Standard"}
