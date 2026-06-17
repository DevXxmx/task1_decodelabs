import hmac
import string
import getpass
from enum import Enum
from dataclasses import dataclass, field


_KB_ROWS: tuple[str, ...] = (
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

def _build_keyboard_walks(rows: tuple[str, ...], run: int = 3) -> frozenset[str]:
    walks: set[str] = set()
    for row in rows:
        for i in range(len(row) - run + 1):
            seg = row[i : i + run]
            walks.add(seg)
            walks.add(seg[::-1])
    return frozenset(walks)

_KEYBOARD_WALKS: frozenset[str] = _build_keyboard_walks(_KB_ROWS)


class Strength(Enum):
    WEAK   = "WEAK"
    MEDIUM = "MEDIUM"
    STRONG = "STRONG"


CRITERION_LABELS: dict[str, str] = {
    "min_length":     "Minimum length (>= 8 characters)",
    "good_length":    "Recommended length (>= 12 characters)",
    "has_uppercase":  "Uppercase letter present (A-Z)",
    "has_lowercase":  "Lowercase letter present (a-z)",
    "has_digit":      "Numeric digit present (0-9)",
    "has_symbol":     "Special character present (!@#$% ...)",
    "no_whitespace":  "No whitespace characters",
    "no_common":      "Not found in common-password dictionary",
    "no_kb_walk":     "No sequential keyboard walk (e.g. 'sdf', 'jkl')",
    "no_char_repeat": "No character repeated 3 or more times consecutively",
}


@dataclass
class PasswordReport:
    password    : str
    criteria    : dict[str, bool] = field(default_factory=dict)
    score       : int             = 0
    strength    : Strength        = Strength.WEAK
    issues      : list[str]       = field(default_factory=list)
    remediation : list[str]       = field(default_factory=list)


COMMON_PASSWORDS: frozenset[str] = frozenset({
    "password", "123456", "123456789", "qwerty", "abc123",
    "password1", "iloveyou", "admin", "letmein", "welcome",
    "monkey", "dragon", "master", "sunshine", "princess",
    "passw0rd", "shadow", "superman", "michael", "football",
    "1234567890", "login", "root", "toor", "pass", "test",
    "guest", "changeme", "secret", "default", "qwerty123",
})


def _is_common(password: str) -> bool:
    # constant-time comparison to prevent timing attacks
    candidate = password.lower()
    return any(hmac.compare_digest(candidate, entry) for entry in COMMON_PASSWORDS)


def _has_keyboard_walk(password: str) -> bool:
    lower = password.lower()
    return any(lower[i : i + 3] in _KEYBOARD_WALKS for i in range(len(lower) - 2))


def _has_char_repeat(password: str, threshold: int = 3) -> bool:
    run = 1
    for current, nxt in zip(password, password[1:]):
        if current == nxt:
            run += 1
            if run >= threshold:
                return True
        else:
            run = 1
    return False


def _evaluate_criteria(password: str) -> dict[str, bool]:
    symbols = set(string.punctuation)
    return {
        "min_length"    : len(password) >= 8,
        "good_length"   : len(password) >= 12,
        "has_uppercase" : any(ch.isupper()  for ch in password),
        "has_lowercase" : any(ch.islower()  for ch in password),
        "has_digit"     : any(ch.isdigit()  for ch in password),
        "has_symbol"    : any(ch in symbols for ch in password),
        "no_whitespace" : not any(ch.isspace() for ch in password),
        "no_common"     : not _is_common(password),
        "no_kb_walk"    : not _has_keyboard_walk(password),
        "no_char_repeat": not _has_char_repeat(password, threshold=3),
    }


CRITERION_WEIGHTS: dict[str, int] = {
    "min_length"    : 15,
    "good_length"   : 15,
    "has_uppercase" : 10,
    "has_lowercase" : 10,
    "has_digit"     : 10,
    "has_symbol"    : 15,
    "no_whitespace" :  5,
    "no_common"     : 10,
    "no_kb_walk"    :  5,
    "no_char_repeat":  5,
}

THRESHOLD_STRONG: int = 70
THRESHOLD_MEDIUM: int = 40

# passwords failing either of these are always WEAK regardless of score
HARD_FAIL: tuple[str, ...] = ("min_length", "no_common")


def _compute_score(criteria: dict[str, bool]) -> int:
    return sum(
        CRITERION_WEIGHTS[name]
        for name, passed in criteria.items()
        if passed and name in CRITERION_WEIGHTS
    )


def _classify(score: int, criteria: dict[str, bool]) -> Strength:
    if any(not criteria[key] for key in HARD_FAIL):
        return Strength.WEAK
    if score >= THRESHOLD_STRONG:
        return Strength.STRONG
    if score >= THRESHOLD_MEDIUM:
        return Strength.MEDIUM
    return Strength.WEAK


_ISSUE_MESSAGES: dict[str, str] = {
    "min_length"    : "Length below minimum threshold (8). Brute-force trivial.",
    "good_length"   : "Length under 12. Susceptible to accelerated offline attacks.",
    "has_uppercase" : "No uppercase characters. Reduces effective keyspace by ~26 symbols.",
    "has_lowercase" : "No lowercase characters. Reduces effective keyspace by ~26 symbols.",
    "has_digit"     : "No numeric digits. Keyspace excludes 10 characters.",
    "has_symbol"    : "No special characters. Keyspace excludes ~32 punctuation symbols.",
    "no_whitespace" : "Whitespace detected. May cause parsing errors in some systems.",
    "no_common"     : "Matches a known common-password entry. Will fail dictionary attack instantly.",
    "no_kb_walk"    : "Sequential keyboard walk detected (e.g. 'qwe', 'sdf'). Easily guessed.",
    "no_char_repeat": "Character repeated 3+ times consecutively. Significantly weakens entropy.",
}

_REMEDIATION_MESSAGES: dict[str, str] = {
    "min_length"    : "Increase length to at least 8 characters.",
    "good_length"   : "Target 12 or more characters for resistance to offline attacks.",
    "has_uppercase" : "Include at least one uppercase letter (A-Z).",
    "has_lowercase" : "Include at least one lowercase letter (a-z).",
    "has_digit"     : "Include at least one numeric digit (0-9).",
    "has_symbol"    : "Include at least one special character, e.g. ! @ # $ % ^ & *",
    "no_whitespace" : "Remove all space and tab characters.",
    "no_common"     : "Replace with a unique passphrase. Consider a password manager.",
    "no_kb_walk"    : "Avoid consecutive keyboard sequences (e.g. 'qwe', '123', 'zxc').",
    "no_char_repeat": "Avoid repeating the same character 3 or more times in a row.",
}


def _build_feedback(criteria: dict[str, bool]) -> tuple[list[str], list[str]]:
    issues, remediation = [], []
    for name, passed in criteria.items():
        if not passed and name in _ISSUE_MESSAGES:
            issues.append(_ISSUE_MESSAGES[name])
            remediation.append(_REMEDIATION_MESSAGES[name])
    return issues, remediation


def check_password(password: str) -> PasswordReport:
    if not isinstance(password, str):
        raise TypeError(f"Expected str, got {type(password).__name__!r}")

    criteria            = _evaluate_criteria(password)
    score               = _compute_score(criteria)
    strength            = _classify(score, criteria)
    issues, remediation = _build_feedback(criteria)

    return PasswordReport(
        password    = password,
        criteria    = criteria,
        score       = score,
        strength    = strength,
        issues      = issues,
        remediation = remediation,
    )


_STRENGTH_LABEL: dict[Strength, str] = {
    Strength.WEAK:   "[ WEAK   ]",
    Strength.MEDIUM: "[ MEDIUM ]",
    Strength.STRONG: "[ STRONG ]",
}

_SCORE_BAR_WIDTH: int = 40


def _build_bar(score: int) -> str:
    filled = round(score / 100 * _SCORE_BAR_WIDTH)
    return "[" + "#" * filled + "-" * (_SCORE_BAR_WIDTH - filled) + "]"


def display_report(report: PasswordReport) -> None:
    W   = 62
    SEP = "-" * W

    print()
    print("=" * W)
    print("  PASSWORD STRENGTH ANALYSIS REPORT")
    print("=" * W)
    print(f"  Input    : {'*' * len(report.password):<36} ({len(report.password)} chars)")
    print(f"  Score    : {report.score:>3}/100  {_build_bar(report.score)}")
    print(f"  Result   : {_STRENGTH_LABEL[report.strength]}")
    print(SEP)

    print("  CRITERIA AUDIT")
    print(SEP)
    for name, passed in report.criteria.items():
        status = "PASS" if passed else "FAIL"
        print(f"  [{status}]  {CRITERION_LABELS[name]}")

    if report.issues:
        print(SEP)
        print("  IDENTIFIED WEAKNESSES")
        print(SEP)
        for idx, issue in enumerate(report.issues, start=1):
            print(f"  {idx:>2}.  {issue}")

        print(SEP)
        print("  REMEDIATION")
        print(SEP)
        for idx, step in enumerate(report.remediation, start=1):
            print(f"  {idx:>2}.  {step}")
    else:
        print(SEP)
        print("  No weaknesses detected. All criteria satisfied.")

    print("=" * W)
    print()


def main() -> None:
    W = 62
    print()
    print("=" * W)
    print("  CYBERLAB — PASSWORD STRENGTH CHECKER")
    print("  Pythonic  |  Timing-Attack Safe  |  Policy-Compliant")
    print("=" * W)
    print()
    print("  Policy reference : NIST SP 800-63B")
    print("  Comparison method: hmac.compare_digest (constant-time)")
    print("  Input masking    : getpass (hidden from terminal/history)")
    print()

    while True:
        try:
            password = getpass.getpass("  Enter password (input hidden) or Ctrl+C to exit: ")
        except (EOFError, KeyboardInterrupt):
            print("\n  Session terminated.")
            break

        if not password:
            print("  [WARNING] Empty input. Please enter a password.\n")
            continue

        report = check_password(password)
        display_report(report)


if __name__ == "__main__":
    main()